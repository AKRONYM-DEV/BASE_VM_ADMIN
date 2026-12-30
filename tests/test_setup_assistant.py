"""Assistant d'installation commun, avec un produit d'essai. Aucun réglage de la machine de test n'est touché."""
import http.client
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.parse
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from base_vm_admin import setup_assistant as A

SAISIE = {"nom": "akroket01", "adresse": "127.0.0.1/24", "passerelle": "127.0.0.254", "dns": "127.0.0.2", "ntp": "", "nom_dns": "akroket.test", "reseaux": "127.0.0.0/8",
          "identifiant": "julien", "affiche": "Julien Essai", "mot": "mot-de-passe-de-test", "mot2": "mot-de-passe-de-test", "disque": ""}
CLE = "AKBK1-" + "c" * 43


class Reseau:
    """Même contrat que base_vm_admin.appliance_network.Standalone, en mémoire."""

    def __init__(self, methode="manual", attente=None):
        self.champs = {"ipv4.method": methode, "ipv4.addresses": "127.0.0.1/24", "ipv4.gateway": "127.0.0.254", "ipv4.dns": "127.0.0.2"}
        self.attente, self.faits, self.refuse = attente, [], False

    def state(self):
        return {"fields": self.champs, "ntp": [], "device": "eth0", "stamp": "s"}

    def pending_state(self):
        return self.attente

    def prepare(self, valeurs, stamp):
        assert stamp == "s"
        self.attente = {"id": "n1", "valeurs": valeurs}
        return "n1"

    def activate(self, numero):
        if self.refuse:
            self.attente = None
            raise A.TaskError("Échec de nmcli.")
        self.faits.append("applique")

    def confirm(self, numero):
        self.faits.append("confirme")
        self.attente = None

    def rollback(self, numero=None):
        assert numero      # sans numéro, le socle n'annule que les changements expirés
        self.faits.append("annule")
        self.attente = None
        return True


class Parcours(unittest.TestCase):
    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        d = self.dossier = Path(temporaire.name)
        (d / "bin").mkdir()
        (d / "installer.sh").write_text(f'''printf '%s\\n' "$@" > {d}/arguments; cat {d}/run/mot-de-passe > {d}/mot
printf '\\n[Essai] paquets\\n[Essai] base\\n'
[ -e {d}/panne ] && {{ printf 'NON   pypi.org injoignable\\nErreur : Controle prealable non satisfait\\n'; exit 1; }}
printf '{CLE}\\n' > "$REMISE"
printf "[Essai] Controle final\\nOK    tout\\nNON   Configuration NGINX\\nAVIS  Sans vTPM\\nAVIS  Provisoire\\n"\n''')
        for nom, fichier in (("hostnamectl", "nom"), ("chpasswd", "linux")):
            suite = "cat" if nom == "chpasswd" else 'echo "$@"'
            (d / "bin" / nom).write_text(f"#!/bin/sh\n{suite} > {d}/{fichier}\n")
            (d / "bin" / nom).chmod(0o755)
        self.produit = A.Produit(nom="Essai", cle="essai", version="1.2.3", marqueur=d / "marqueur", sauvegardes="/var/backups/essai",
                                 etapes=(("paquets", "Paquets"), ("base", "Base de données"), ("Controle final", "Contrôle final")),
                                 commande=lambda v, dossier: (["bash", str(d / "installer.sh"), v["nom_dns"], v["disque"]], {"REMISE": str(dossier / "remise")}),
                                 cles=lambda dossier: (("Clé de sauvegarde", (dossier / "remise").read_text().strip()),), remarques=(("Sans vTPM", "Ajouter un vTPM"), ("Provisoire", "")),
                                 suite=("Remplacer le certificat",), deja=("<code>essai --verify</code>",))
        self.permanents = []
        p = patch.dict(os.environ, {"PATH": f"{d}/bin:/usr/bin:/bin"})
        p.start()
        self.addCleanup(p.stop)
        for nom, valeur in (("vtpm", lambda: True), ("sauvegardes_montees", lambda p: False), ("disques_vides", lambda: [("/dev/sdb", "20 Gio Essai")]), ("adresses", lambda n: []),
                            ("compte_verrouille", lambda c: bool(c)), ("reseau_permanent", self.permanents.append)):
            self.remplacer(nom, valeur)
        p = patch.object(A.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def remplacer(self, nom, valeur):
        p = patch.object(A, nom, valeur)
        p.start()
        self.addCleanup(p.stop)

    def ouvrir(self, reseau=None):
        self.reseau = reseau or Reseau()
        self.a = A.Assistant(self.produit, self.reseau, self.dossier / "run", self.dossier / "journal")
        self.serveur = A.Serveur(("127.0.0.1", 0), A.gestionnaire(self.a))
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()
        self.addCleanup(self.serveur.server_close)
        self.addCleanup(self.serveur.shutdown)
        self.cookie = ""
        return self

    def demander(self, methode, chemin, champs=None, csrf=True, serveur=None):
        c = http.client.HTTPConnection(*(serveur or self.serveur).server_address, timeout=10)
        corps = urllib.parse.urlencode({**({"csrf": self.a.csrf()} if csrf and self.a.session else {}), **(champs or {})}) if methode == "POST" else None
        c.request(methode, chemin, corps, {"Cookie": self.cookie, "Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        texte = r.read().decode()
        if r.getheader("Set-Cookie"):
            self.cookie = r.getheader("Set-Cookie").split(";")[0]
        return r.status, texte

    def page(self):
        return self.demander("GET", "/")[1]

    def poster(self, chemin, **champs):
        statut, texte = self.demander("POST", chemin, champs)
        return self.page() if statut == 303 else texte

    def entrer(self):
        return self.poster("/code", code=self.a.code)

    def attendre(self, *phases):
        fin = time.monotonic() + 10
        while self.a.phase not in phases and time.monotonic() < fin:
            self.page()      # comme un navigateur qui actualise la page
            threading.Event().wait(0.02)
        assert self.a.phase in phases, (self.a.phase, self.a.erreur)
        return self.page()

    def test_parcours_complet(self):
        b = self.ouvrir()
        assert "Code d’accès" in b.page() and b.demander("GET", "/cle.txt")[0] == 303
        assert 'value="127.0.0.1/24"' in b.entrer()
        recap = b.poster("/verifier", **SAISIE)
        assert "Récapitulatif" in recap and "n’existe pas encore dans le DNS" in recap and "Changement de réseau" not in recap and SAISIE["mot"] not in recap
        b.poster("/installer")
        fin = b.attendre("fin", "echec")
        assert CLE in fin and "Contrôle non satisfait : Configuration NGINX" in fin and "Ajouter un vTPM" in fin and "Provisoire" not in fin and "La clé est rangée" in fin and "Remplacer le certificat" in fin
        assert (b.dossier / "nom").read_text().split() == ["set-hostname", "--static", "akroket01"]
        arguments = (b.dossier / "arguments").read_text().split("\n")
        assert arguments == ["akroket.test", "", ""] and self.permanents == [b.reseau]
        assert (b.dossier / "mot").read_text() == SAISIE["mot"] + "\n" and not b.a.fichier_mot.exists() and not b.a.mot
        assert SAISIE["mot"] not in (b.dossier / "journal").read_text() and CLE not in (b.dossier / "journal").read_text()
        statut, texte = b.demander("GET", "/cle.txt")
        assert statut == 200 and CLE in texte
        assert "est installé" in b.poster("/terminer")      # clé pas encore rangée
        assert "Terminé" in b.poster("/terminer", enregistree="1") and not (b.dossier / "run/remise").exists() and b.demander("GET", "/cle.txt")[0] == 404
        assert b.reseau.faits == []

    def test_saisie_refusee(self):
        b = self.ouvrir()
        b.entrer()
        for champs, attendu in [
            ({"nom": "akroket.test"}, "sans domaine"), ({"adresse": "127.0.0.1"}, "ajouter le masque"), ({"adresse": "127.0.0.300/24"}, "Adresse de la VM : adresse IPv4 invalide"),
            ({"passerelle": "10.9.9.9"}, "Passerelle 10.9.9.9 hors du réseau 127.0.0.0/24."), ({"passerelle": "127.0.0.1"}, "Les adresses et la passerelle doivent être différentes."),
            ({"dns": ""}, "DNS 1"), ({"dns": "1.1.1.1 1.0.0.1 9.9.9.9"}, "Deux serveurs DNS"), ({"ntp": "a_b"}, "NTP 1"), ({"nom_dns": "akroket"}, "nom complet"),
            ({"reseaux": "10.0.0.5/24"}, "écrire 10.0.0.0/24"), ({"reseaux": ""}, "au moins un réseau"), ({"reseaux": "0.0.0.0/0"}, "pas tout Internet"), ({"identifiant": "a b"}, "Identifiant"),
            ({"affiche": ""}, "Nom affiché"), ({"mot": "court", "mot2": "court"}, "14 caractères"), ({"mot2": "autre"}, "différentes"), ({"disque": "/dev/sda"}, "introuvable ou déjà utilisé")]:
            with self.subTest(attendu):
                page = b.poster("/verifier", **{**SAISIE, **champs})
                m = re.search(r'role="alert">(.*?)</p>', page)
                assert m and attendu in m[1] and "nœud" not in m[1] and SAISIE["mot"] not in page and b.a.phase == "saisie"

    def test_disque_et_vtpm_absent(self):
        self.remplacer("vtpm", lambda: False)
        b = self.ouvrir()
        b.entrer()
        assert "n’a pas de vTPM" in b.poster("/verifier", **{**SAISIE, "disque": "/dev/sdb"})
        b.poster("/verifier", **{**SAISIE, "disque": "/dev/sdb", "sans_vtpm": "1"})
        assert "Récapitulatif" in b.poster("/installer") and not (b.dossier / "arguments").exists()      # effacement non coché
        b.poster("/installer", effacer="1")
        b.attendre("fin")
        assert (b.dossier / "arguments").read_text().split() == ["akroket.test", "/dev/sdb"]

    def test_reseau_garde_si_la_page_est_retrouvee(self):
        b = self.ouvrir()
        b.entrer()
        recap = b.poster("/verifier", **{**SAISIE, "dns": "127.0.0.3"})
        assert "Changement de réseau" in recap and "désactivé sur cette VM" in recap
        assert 'content="3;url=/"' in b.poster("/installer")      # même adresse : la page revient seule
        b.attendre("fin")
        assert b.reseau.faits == ["applique", "confirme"] and b.a.reglage["dns1"] == "127.0.0.3"

    def test_nouvelle_adresse_jamais_retrouvee(self):
        self.remplacer("DELAI_RESEAU", 0.3)
        b = self.ouvrir()
        b.entrer()
        b.poster("/verifier", **{**SAISIE, "adresse": "127.0.0.9/24"})
        page = b.demander("POST", "/installer")[1]
        assert "https://127.0.0.9:9443/" in page and b.a.code_affiche in page and "refresh" not in page
        page = b.attendre("saisie")      # les requêtes reçues sur l'ancienne adresse ne confirment rien
        assert "https://127.0.0.1:9443/" in (b.dossier / "run/console.txt").read_text()
        assert b.reseau.faits == ["applique", "annule"] and "l’ancien réseau est revenu" in page and 'value="127.0.0.9/24"' in page and not (b.dossier / "arguments").exists()

    def test_nouvelle_adresse_retrouvee(self):
        b = self.ouvrir()
        b.entrer()
        b.poster("/verifier", **{**SAISIE, "adresse": "127.0.0.9/24"})
        b.demander("POST", "/installer")
        nouveau = A.Serveur(("127.0.0.9", 0), A.gestionnaire(b.a))
        threading.Thread(target=nouveau.serve_forever, daemon=True).start()
        try:
            b.cookie = ""
            while not b.a.applique:
                threading.Event().wait(0.02)
            assert "Code d’accès" in b.demander("GET", "/", serveur=nouveau)[1] and b.reseau.faits == ["applique"]      # page vue, mais personne n'est connecté
            assert "https://127.0.0.9:9443/" in (b.dossier / "run/console.txt").read_text()
            b.demander("POST", "/code", {"code": b.a.code}, serveur=nouveau)
            assert "Continuer à la nouvelle adresse" not in b.demander("GET", "/", serveur=nouveau)[1]
            b.attendre("fin")
        finally:
            nouveau.shutdown()
            nouveau.server_close()
        assert b.reseau.faits == ["applique", "confirme"]

    def test_reseau_refuse_par_la_vm(self):
        b = self.ouvrir()
        b.reseau.refuse = True
        b.entrer()
        b.poster("/verifier", **{**SAISIE, "ntp": "ntp.exemple.fr"})
        b.poster("/installer")
        assert "Échec de nmcli. L’ancien est resté en place" in b.attendre("saisie")

    def test_adresse_dhcp_devient_fixe(self):
        b = self.ouvrir(Reseau("auto"))
        b.entrer()
        assert "vient du DHCP" in b.poster("/verifier", **SAISIE) and b.a.change

    def test_changement_interrompu_annule_au_demarrage(self):
        b = self.ouvrir(Reseau(attente={"id": "vieux"}))
        assert b.reseau.faits == ["annule"] and "interrompu a été annulé" in b.entrer()

    def test_panne_puis_reprise(self):
        b = self.ouvrir()
        b.entrer()
        (b.dossier / "panne").touch()
        b.poster("/verifier", **SAISIE)
        b.poster("/installer")
        page = b.attendre("echec")
        assert "<li class=\"erreur\">pypi.org injoignable</li>" in page and not b.a.fichier_mot.exists()
        page = b.poster("/modifier")
        assert 'value="akroket.test"' in page and SAISIE["mot"] not in page
        (b.dossier / "panne").unlink()
        b.poster("/verifier", **SAISIE)
        b.poster("/installer")
        assert "pypi.org injoignable" not in b.attendre("fin")

    def test_acces_protege(self):
        b = self.ouvrir()
        assert b.demander("POST", "/verifier", SAISIE)[0] == 303 and b.a.phase == "saisie"      # sans code
        b.entrer()
        assert b.demander("POST", "/verifier", SAISIE, csrf=False)[0] == 303 and b.a.phase == "saisie"      # sans jeton
        premier = b.cookie
        b.demander("POST", "/code", {"code": b.a.code[:4] + "-" + b.a.code[4:].lower()})
        assert b.cookie != premier and "Réglages" in b.page()
        b.cookie = premier
        assert "Code d’accès" in b.page()      # une seule session à la fois
        for _ in range(A.ESSAIS):
            assert b.demander("POST", "/code", {"code": "ZZZZZZZZ"})[0] == 403
        assert "Trop d’essais" in b.demander("POST", "/code", {"code": b.a.code})[1]

    def test_vm_deja_installee(self):
        (self.dossier / "marqueur").write_text("complete\n")
        b = self.ouvrir()
        assert "déjà installé" in b.entrer() and "déjà installé" in b.poster("/verifier", **SAISIE) and "Terminé" in b.poster("/terminer")

    def test_disques_proposes(self):
        disque = {"type": "disk", "size": 20 * 2 ** 30, "model": "Essai", "ro": False, "fstype": None, "mountpoints": [None]}
        liste = [{**disque, "name": "/dev/sda", "children": [{"name": "/dev/sda1"}]}, {**disque, "name": "/dev/sdb"}, {**disque, "name": "/dev/sdc", "fstype": "xfs"}, {**disque, "name": "/dev/sdd", "ro": True},
                 {**disque, "name": "/dev/sde", "mountpoints": ["/mnt"]}, {**disque, "name": "/dev/zram0"}, {**disque, "name": "/dev/sdf", "size": 1024}, {**disque, "name": "/dev/sdg"}, {**disque, "name": "/dev/sr0", "type": "rom"}]
        self.remplacer("run", lambda c, *_: (0, json.dumps({"blockdevices": liste})) if c[0] == "lsblk" else (0 if c[-1] == "/dev/sdg" else 2, ""))      # sdg porte une signature
        assert A.disques_vides() == [("/dev/sdb", "20 Gio Essai")]

    def test_plusieurs_cles_et_champs_propres(self):
        """Ce dont ACM a besoin : parts, jeton et champ client, contrôlé par le produit."""
        def controler(v):
            if not v["client"].isascii():
                raise A.Refus("Client : sans accent.")
        self.produit = replace(self.produit, champs=(("Client", (("client", "Nom du client", ""),)),), controler=controler, cles=lambda d: (("Part 1", "aaa"), ("Jeton", "<bbb>")), port=":8443", mot_minimum=16)
        b = self.ouvrir()
        assert "Nom du client" in b.entrer() and "sans accent" in b.poster("/verifier", **SAISIE, client="É")
        assert "Exemple SA" in b.poster("/verifier", **SAISIE, client="Exemple SA")
        b.poster("/installer")
        fin = b.attendre("fin", "echec")
        assert "Part 1" in fin and "&lt;bbb&gt;" in fin and "Les clés sont rangées" in fin and "https://akroket.test:8443/" in fin
        assert "Part 1 : aaa" in b.demander("GET", "/cle.txt")[1]

    def test_compte_linux_verrouille(self):
        self.produit = replace(self.produit, compte="essaiadmin")
        b = self.ouvrir()
        assert "Compte Linux essaiadmin" in b.entrer()
        for linux, linux2, attendu in (("court", "court", "14 caractères"), ("un:mot:de:passe:long", "un:mot:de:passe:long", "deux-points"), ("autre-mot-de-passe", "x", "différentes"), (SAISIE["mot"], SAISIE["mot"], "deux mots de passe différents")):
            assert attendu in b.poster("/verifier", **SAISIE, linux=linux, linux2=linux2)
        assert "autre-mot-de-passe" not in b.poster("/verifier", **SAISIE, linux="autre-mot-de-passe", linux2="autre-mot-de-passe")
        b.poster("/installer")
        b.attendre("fin", "echec")
        assert "essaiadmin:autre-mot-de-passe" in (b.dossier / "linux").read_text() and not b.a.mot_linux and "autre-mot" not in (b.dossier / "journal").read_text()


class Systeme(unittest.TestCase):
    def test_profil_temporaire_rendu_permanent(self):
        for avant, attendu in (("no", 2), ("yes", 1)):
            appels = []
            with patch.object(A.appliance_network, "run", side_effect=lambda *c: appels.append(c) or avant):
                A.reseau_permanent(type("R", (), {"profile": lambda self: ("uuid", "eth0")})())
            self.assertEqual(len(appels), attendu)

    def test_compte_verrouille(self):
        for texte, attendu in (("arpadmin LK 2026-01-01 0 99999 7 -1 (Password locked.)", True), ("arpadmin PS 2026-01-01 0 99999 7 -1", False), ("arpadmin L 2026-01-01", True)):
            with patch.object(A, "run", return_value=(0, texte)):
                self.assertEqual(A.compte_verrouille("arpadmin"), attendu)
        self.assertFalse(A.compte_verrouille(""))


if __name__ == "__main__":
    unittest.main()

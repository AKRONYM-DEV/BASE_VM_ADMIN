"""Assistant d'installation temporaire commun : https://IP:9443/, code d'accès, réglages de la VM, installation suivie, remise des clés.

Le produit fournit seulement un `Produit` : noms, étapes, commande d'installation, clés à remettre, champs propres. Tout le reste est ici.
Un changement de réseau n'est gardé que si le navigateur retrouve la page ensuite. Bibliothèque standard ; exécuté en root
dans un service systemd temporaire : la session SSH peut être fermée et l'adresse de la VM peut changer. Python 3.12 (Rocky Linux 10)."""
import hmac
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from html import escape as e
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from socketserver import TCPServer

from . import access_policy, appliance_network, firewall, network
from .system import TaskError, run

PORT = 9443
ESSAIS = 20
DELAI_RESEAU = 240              # secondes pour retrouver la page après un changement de réseau (le socle en compte 300)
INACTIVITE = 3 * 3600
GARDES = ("console.txt", "https.key", "https.crt", "en-cours")      # effacés à l'arrêt seulement
UNITES = Path("/run")
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ETIQUETTE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
NOM_DNS = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}")
RESEAU = (("nom", "Nom court de la VM", "minuscules, chiffres et tirets"), ("adresse", "Adresse IPv4 fixe et masque", "ex. 10.0.0.20/24"), ("passerelle", "Passerelle", ""),
          ("dns", "Serveurs DNS", "un ou deux, séparés par un espace"), ("ntp", "Serveurs de temps (NTP)", "facultatif, deux au plus"))


@dataclass(frozen=True)
class Produit:
    """Ce qu'un produit déclare. Les textes marqués HTML sont écrits par le produit, jamais par l'utilisateur."""
    nom: str                            # « AkroKet »
    cle: str                            # « akroket » : service, dossiers temporaires, journal, cookie
    version: str
    marqueur: Path                      # contient « complete » quand le produit est installé
    sauvegardes: str                    # point de montage du disque de sauvegarde
    etapes: tuple                       # ((début de la ligne « [Nom] … » du journal, texte de la page), …)
    commande: object                    # (valeurs, dossier) -> (argv, variables d'environnement) ; mot de passe dans dossier/mot-de-passe
    cles: object                        # (dossier) -> ((libellé, valeur), …) à remettre une seule fois
    texte_cles: str = ""                # HTML sous les clés
    sans_cles: str = ""                 # HTML si aucune clé n'est disponible
    suite: tuple = ()                   # HTML, une entrée par étape à faire ensuite
    deja: tuple = ()                    # HTML, commandes utiles si le produit est déjà installé
    remarques: tuple = ()               # ((ligne AVIS du journal, texte de la page ou ""), …)
    champs: tuple = ()                  # ((titre, ((nom, libellé, aide, facultatif), …)), …) propres au produit
    controler: object = None            # (valeurs) -> None, lève Refus ; pour les champs propres
    compte: str = ""                    # compte Linux créé par le choix de produit ; mot de passe demandé s'il est verrouillé
    relance: str = "sudo bash install/assistant.sh"
    port: str = ""                      # « :8443 » si l'interface n'est pas sur 443
    mot_minimum: int = 14
    internet: str = "les dépôts Rocky Linux, pypi.org et github.com"

    @property
    def dossier(self):
        return UNITES / f"{self.cle}-assistant"

    @property
    def attente(self):
        return Path(f"/var/lib/{self.cle}-assistant")      # ancien réseau, gardé tant que le nouveau n'est pas confirmé

    @property
    def journal(self):
        return Path(f"/var/log/{self.cle}-assistant.log")

    @property
    def groupes(self):
        return (("Cette VM", RESEAU), (f"Interface {self.nom}", (("nom_dns", "Nom DNS de l’interface", f"ex. {self.cle}.exemple.fr"),
                                                                ("reseaux", "Réseaux autorisés", f"d’où l’équipe ouvre {self.nom}, séparés par des espaces"))),
                *self.champs, ("Premier administrateur", (("identifiant", "Identifiant", ""), ("affiche", "Nom affiché", "ex. Prénom Nom"))))


STYLE = """:root{color-scheme:light}body{margin:0;background:#faf7f8;color:#262227;font:16px/1.55 system-ui,sans-serif}
header{background:#681630;color:#fff;border-bottom:5px solid #dfff19;padding:18px 6vw;font-weight:650}
main{max-width:760px;margin:28px auto;padding:0 5vw}section{background:#fff;border:1px solid #e6dce0;border-radius:14px;padding:22px 26px}
h1{font-size:1.4rem;color:#681630;margin:0 0 14px}h2{font-size:1.1rem;color:#681630;margin:28px 0 0}
label{display:block;margin:14px 0 4px;font-weight:600}label.case{display:flex;gap:10px;align-items:baseline;font-weight:400}
input[type=text],input[type=password],select{width:100%;box-sizing:border-box;padding:9px 11px;border:1px solid #a8979d;border-radius:8px;font:inherit;background:#fff}
button{margin:20px 8px 0 0;background:#681630;color:#fff;border:1px solid #681630;border-radius:8px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer}
button.second{background:#fff;color:#681630}:focus-visible{outline:3px solid #b9d400;outline-offset:2px}form.suite{display:inline}
a{color:#681630}small{color:#5b5157;font-weight:400}.erreur{color:#9f253e;font-weight:600}.bon{color:#19613a;font-weight:600}.avis{color:#7a4f00;font-weight:600}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#fbf7f8;border:1px solid #e6dce0;border-radius:10px;padding:12px;font-size:.8rem;max-height:380px;overflow:auto}
code{overflow-wrap:anywhere}code.cle{display:block;background:#fbf7f8;border:2px solid #681630;border-radius:8px;padding:12px;margin:10px 0;font-size:1.05rem;user-select:all}
table{border-collapse:collapse;width:100%}td{padding:7px 8px 7px 0;border-bottom:1px solid #eee;vertical-align:top;overflow-wrap:anywhere}td:first-child{color:#5b5157;width:38%;overflow-wrap:normal}
ol.etapes{padding-left:1.4em}ol.etapes li{color:#5b5157}ol.etapes li.fait{color:#19613a}ol.etapes li.encours{color:#262227;font-weight:650}"""


class Refus(ValueError):
    """Saisie à corriger, message affiché tel quel."""


# ----- État de la VM -------------------------------------------------------------------------------

def installe(p):
    try:
        return p.marqueur.read_text().strip() == "complete"
    except OSError:
        return False


def vtpm():
    return Path("/dev/tpmrm0").exists()


def compte_verrouille(compte):
    """Compte d'administration créé sans mot de passe par le choix de produit : sans mot de passe, la VM n'est plus accessible."""
    if not compte:
        return False
    code, texte = run(["passwd", "-S", compte], 15)
    return code == 0 and texte.split()[1:2] in (["LK"], ["L"])


def sauvegardes_montees(p):
    return run(["findmnt", "-n", p.sauvegardes], 15)[0] == 0


def disques_vides():
    """[(chemin, description)] des disques entiers sans partition, signature ni montage. L'installateur recontrôle avant d'écrire."""
    try:
        inventaire = json.loads(run(["lsblk", "--json", "--bytes", "--paths", "--output", "NAME,TYPE,SIZE,MODEL,RO,FSTYPE,MOUNTPOINTS"], 20)[1])["blockdevices"]
    except (ValueError, KeyError, TypeError):
        return []
    trouves = []
    for d in inventaire:
        occupe = d.get("children") or d.get("fstype") or any(d.get("mountpoints") or []) or d.get("ro")
        if d.get("type") != "disk" or occupe or int(d.get("size") or 0) < 2 ** 30 or re.match(r"/dev/(zram|ram|loop)", d["name"]):
            continue
        if run(["blkid", "-p", d["name"]], 20)[0] == 2:       # 2 : aucune signature reconnue
            trouves.append((d["name"], f"{int(d['size']) / 2 ** 30:.0f} Gio {d.get('model') or ''}".strip()))
    return trouves


def adresses(nom):
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(nom, None, socket.AF_INET)})
    except OSError:
        return []


def reseau_permanent(reseau):
    """Le profil posé par le choix de produit ne revient pas au redémarrage : le rendre permanent."""
    profil, _ = reseau.profile()
    if appliance_network.run("nmcli", "-g", "connection.autoconnect", "connection", "show", "uuid", profil) == "no":
        appliance_network.run("nmcli", "connection", "modify", "uuid", profil, "connection.autoconnect", "yes", "connection.autoconnect-priority", "100")


def lire(chemin):
    try:
        return chemin.read_text()
    except OSError:
        return ""


def ecrire(chemin, texte):
    with open(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write(texte)


# ----- Déroulement ---------------------------------------------------------------------------------

class Assistant:
    """saisie -> recap -> reseau (si l'adresse, la passerelle ou le DNS change) -> installation -> fin | echec -> termine"""

    def __init__(self, produit, reseau=None, dossier=None, journal=None):
        self.p = produit
        self.reseau = reseau or appliance_network.Standalone(produit.attente)
        self.dossier, self.journal = Path(dossier or produit.dossier), Path(journal or produit.journal)
        self.dossier.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fichier_mot, self.en_cours = self.dossier / "mot-de-passe", self.dossier / "en-cours"
        self.code = "".join(secrets.choice(ALPHABET) for _ in range(8))
        self.session, self.echecs = None, 0
        self.verrou, self.fini, self.retrouve = threading.RLock(), threading.Event(), threading.Event()
        self.activite = time.monotonic()
        self.phase = "installe" if installe(produit) else "saisie"
        self.valeurs, self.reglage, self.avis, self.erreur, self.mot, self.mot_linux = {}, {}, [], "", "", ""
        self.change = self.applique = False
        self.debut, self.empreinte = 0, ""
        if self.annuler_reseau():      # assistant ou VM arrêtés pendant un changement jamais confirmé
            self.erreur = "Un changement de réseau interrompu a été annulé : l’ancien réglage est de nouveau en place."
        self.lire_reseau()

    def annuler_reseau(self):
        """Remet l'ancien réseau si un changement attend encore sa confirmation."""
        attente = self.reseau.pending_state()
        return bool(attente and self.reseau.rollback(attente["id"]))

    def lire_reseau(self):
        etat = self.reseau.state()
        lu = etat["fields"]
        mots = lambda t: [x for x in re.split(r"[\s,|]+", t or "") if x]      # noqa: E731
        self.actuel = {"adresse": (mots(lu["ipv4.addresses"]) or [""])[0], "passerelle": lu["ipv4.gateway"], "dns": " ".join(mots(lu["ipv4.dns"])),
                       "ntp": " ".join(etat["ntp"]), "dhcp": lu["ipv4.method"] != "manual", "carte": etat["device"]}
        return etat

    @property
    def ip(self):
        return self.actuel["adresse"].split("/")[0]

    @property
    def code_affiche(self):
        return f"{self.code[:4]}-{self.code[4:]}"

    def annoncer(self, ip):
        """Message du terminal : toujours l'adresse du moment."""
        ecrire(self.dossier / "console.txt", f"""
Assistant d'installation {self.p.nom} {self.p.version}. Ouvrir depuis un poste d'administration :

      https://{ip}:{PORT}/

      Code d'acces :  {self.code_affiche}

Certificat provisoire (avertissement du navigateur normal), empreinte SHA-256 :
  {self.empreinte}

La session SSH peut etre fermee. Revoir ce message : {self.p.relance}
Fermer l'assistant : {self.p.relance} --arret
""")

    # --- accès ---
    def entrer(self, code):
        with self.verrou:
            if self.echecs >= ESSAIS:
                return False
            if hmac.compare_digest(re.sub(r"[^A-Z0-9]", "", code.upper()).encode(), self.code.encode()):
                self.session = secrets.token_urlsafe(32)
                return True
            self.echecs += 1
            return False

    def reconnu(self, jeton):
        return bool(self.session and jeton and hmac.compare_digest(jeton.encode(), self.session.encode()))

    def csrf(self):
        return hmac.new(self.session.encode(), b"csrf", "sha256").hexdigest()

    def vu(self, adresse_locale):
        """Requête d'un navigateur connecté : si elle arrive par la nouvelle adresse, le nouveau réseau fonctionne."""
        self.activite = time.monotonic()
        if self.phase == "reseau" and self.applique and adresse_locale == self.valeurs["adresse"].split("/")[0]:
            self.retrouve.set()

    # --- saisie ---
    def valider(self, f, poste):
        """Contrôle le formulaire ; les valeurs restent affichées en cas de refus, jamais les mots de passe."""
        v = {nom: " ".join(f.get(nom, "").split()) for _, champs in self.p.groupes for nom, *_ in champs}
        v.update({k: v[k].lower() for k in ("nom", "nom_dns", "identifiant")}, disque=f.get("disque", ""), sans_vtpm=bool(f.get("sans_vtpm")))
        self.valeurs = v
        if not ETIQUETTE.fullmatch(v["nom"]):
            raise Refus(f"Nom de la VM : minuscules, chiffres et tirets, sans domaine (ex. {self.p.cle}01).")
        dns, ntp = v["dns"].split(), v["ntp"].split()
        if len(dns) > 2 or len(ntp) > 2:
            raise Refus("Deux serveurs DNS et deux serveurs de temps au plus.")
        adresse, _, masque = v["adresse"].partition("/")
        if not masque:
            raise Refus("Adresse de la VM : ajouter le masque, par exemple 10.0.0.20/24.")
        dns, ntp = dns + ["", ""], ntp + ["", ""]
        reglage = {"node1_ip": adresse, "prefix": masque, "gateway": v["passerelle"], "dns1": dns[0], "dns2": dns[1], "ntp1": ntp[0], "ntp2": ntp[1]}
        try:
            r = network.validate(reglage, False)
        except network.NetError as erreur:      # messages du socle, écrits pour deux nœuds
            texte = str(erreur).replace("Adresse du nœud 1", "Adresse de la VM").replace(" des nœuds", "").replace(", la passerelle et la VIP", " et la passerelle")
            raise Refus(texte.rstrip(".") + ".") from None
        v.update(adresse=f"{r['node1_ip']}/{r['prefix']}", passerelle=r["gateway"], dns=" ".join(r["dns"]), ntp=" ".join(r["ntp"]))
        if not NOM_DNS.fullmatch(v["nom_dns"]):
            raise Refus(f"Nom DNS de l’interface : nom complet, par exemple {self.p.cle}.exemple.fr.")
        try:
            reseaux = access_policy.parse_networks(v["reseaux"])
        except ValueError as erreur:
            raise Refus(f"Réseaux autorisés : {erreur}") from None
        if not reseaux or any(ip_network(x).prefixlen == 0 for x in reseaux):
            raise Refus("Réseaux autorisés : indiquer au moins un réseau, et pas tout Internet.")
        v["reseaux"] = " ".join(reseaux)
        if not re.fullmatch(r"[a-z0-9._@-]{2,80}", v["identifiant"]):
            raise Refus("Identifiant : 2 à 80 caractères parmi minuscules, chiffres, points, tirets et @.")
        if not 1 <= len(v["affiche"]) <= 80 or not v["affiche"].isprintable():
            raise Refus("Nom affiché : 1 à 80 caractères.")
        mot = f.get("mot", "")
        if not self.p.mot_minimum <= len(mot) <= 200 or "\n" in mot or "\r" in mot:
            raise Refus(f"Mot de passe : {self.p.mot_minimum} caractères au minimum.")
        if mot != f.get("mot2"):
            raise Refus("Mot de passe : les deux saisies sont différentes.")
        linux = f.get("linux", "") if compte_verrouille(self.p.compte) else ""
        if compte_verrouille(self.p.compte):
            if not 14 <= len(linux) <= 200 or any(x in linux for x in ":\n\r\0"):
                raise Refus(f"Compte Linux {self.p.compte} : 14 caractères au minimum, sans deux-points.")
            if linux != f.get("linux2"):
                raise Refus(f"Compte Linux {self.p.compte} : les deux saisies sont différentes.")
            if linux == mot:
                raise Refus("Choisir deux mots de passe différents pour l’interface et pour Linux.")
        if self.p.controler:
            self.p.controler(v)
        if v["disque"] and v["disque"] not in dict(disques_vides()):
            raise Refus(f"Disque de sauvegarde {v['disque']} : introuvable ou déjà utilisé.")
        if not vtpm() and not v["sans_vtpm"]:
            raise Refus("Cette VM n’a pas de vTPM : l’ajouter (conseillé) ou accepter de continuer sans.")
        self.lire_reseau()
        self.change = self.actuel["dhcp"] or any(v[k] != self.actuel[k] for k in ("adresse", "passerelle", "dns", "ntp"))
        self.reglage, self.mot, self.mot_linux, self.avis = reglage, mot, linux, self.remarques(v, reseaux, poste)
        self.phase = "recap"

    def remarques(self, v, reseaux, poste):
        """Points à vérifier, sans bloquer."""
        ip, avis = v["adresse"].split("/")[0], []
        trouvees = adresses(v["nom_dns"])
        if ip not in trouvees:
            avis.append(f"{v['nom_dns']} {'pointe vers ' + ', '.join(trouvees) if trouvees else 'n’existe pas encore dans le DNS'} : le faire pointer vers {ip}.")
        if not any(ip_address(poste) in ip_network(x) for x in reseaux):
            avis.append(f"Ce poste ({poste}) n’est pas dans les réseaux autorisés : il ne pourra pas ouvrir {self.p.nom}.")
        if self.actuel["dhcp"]:
            avis.append("L’adresse actuelle vient du DHCP. Elle devient fixe : la retirer de la plage distribuée par le DHCP.")
        return avis

    def modifier(self):
        with self.verrou:
            if self.phase in ("recap", "echec"):
                self.phase, self.mot, self.mot_linux, self.erreur = "saisie", "", "", ""

    # --- installation ---
    def lancer(self):
        with self.verrou:
            if self.phase != "recap":
                return
            self.phase, self.erreur, self.applique = "reseau" if self.change else "installation", "", False
            self.retrouve.clear()
        threading.Thread(target=self.travailler, daemon=True).start()

    def travailler(self):
        try:
            if self.change and not self.changer_reseau():
                return
            self.installer()
        except Exception as erreur:      # affiché dans la page
            self.erreur, self.phase = str(erreur) or type(erreur).__name__, "echec"
        finally:
            self.mot = self.mot_linux = ""
            self.effacer(self.fichier_mot)
            self.en_cours.unlink(missing_ok=True)

    def changer_reseau(self):
        """Vrai si le navigateur a retrouvé la page. Sinon l'ancien réseau revient et la saisie reprend."""
        time.sleep(2)       # le navigateur reçoit d'abord la page qui donne la nouvelle adresse
        try:
            numero = self.reseau.prepare(self.reglage, self.lire_reseau()["stamp"])
            self.reseau.activate(numero)      # en cas d'erreur, remet lui-même l'ancien réglage
        except (TaskError, OSError, subprocess.SubprocessError) as erreur:
            self.erreur, self.phase = f"Réglage refusé par la VM : {str(erreur).rstrip('.')}. L’ancien est resté en place, rien n’est installé.", "saisie"
            return False
        self.annoncer(self.valeurs["adresse"].split("/")[0])
        self.applique = True
        if self.retrouve.wait(DELAI_RESEAU):
            self.reseau.confirm(numero)
            self.lire_reseau()
            return True
        self.reseau.rollback(numero)
        self.annoncer(self.ip)
        self.erreur = f"La page n’a pas été retrouvée sur https://{self.valeurs['adresse'].split('/')[0]}:{PORT}/ : l’ancien réseau est revenu, rien n’est installé."
        self.phase = "saisie"
        return False

    def installer(self):
        v, self.phase = self.valeurs, "installation"
        self.en_cours.touch()
        for chemin in self.dossier.iterdir():      # restes d'un essai précédent
            if chemin.name not in GARDES:
                self.effacer(chemin)
        ecrire(self.fichier_mot, self.mot + "\n")
        commande, variables = self.p.commande(v, self.dossier)
        with open(os.open(self.journal, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab", buffering=0) as journal:
            self.debut = self.journal.stat().st_size
            journal.write(f"\n[{self.p.nom}] Nom de la VM\n".encode())
            if subprocess.run(["hostnamectl", "set-hostname", "--static", v["nom"]], stdout=journal, stderr=journal).returncode:
                raise RuntimeError("Le système a refusé le nouveau nom de la VM.")
            reseau_permanent(self.reseau)
            if self.mot_linux and subprocess.run(["chpasswd"], input=f"{self.p.compte}:{self.mot_linux}\n".encode(), stdout=journal, stderr=journal).returncode:
                raise RuntimeError(f"Le mot de passe du compte Linux {self.p.compte} a été refusé.")
            code = subprocess.run(commande, stdin=subprocess.DEVNULL, stdout=journal, stderr=journal, cwd="/", env={**os.environ, **variables}).returncode
        if code:
            raise RuntimeError("L’installation s’est arrêtée.")
        self.phase = "fin"

    def lignes(self):
        """Journal de l'essai en cours."""
        try:
            with open(self.journal, encoding="utf-8", errors="replace") as f:
                f.seek(self.debut)
                return f.read().splitlines()
        except OSError:
            return []

    def cles(self):
        """((libellé, valeur), …) ; vide si l'installation n'a rien remis."""
        try:
            return tuple(self.p.cles(self.dossier))
        except (OSError, ValueError, KeyError):
            return ()

    @staticmethod
    def effacer(chemin):
        try:
            with open(chemin, "r+b") as f:
                f.write(b"\0" * chemin.stat().st_size)
        except OSError:
            pass
        chemin.unlink(missing_ok=True)

    def terminer(self):
        for chemin in self.dossier.iterdir():
            if chemin.name not in GARDES:
                self.effacer(chemin)
        self.phase = "termine"
        threading.Timer(5, self.fini.set).start()

    def attendre_fin(self):
        while not self.fini.wait(5):
            if self.phase not in ("reseau", "installation") and time.monotonic() - self.activite > INACTIVITE:
                return


# ----- Pages ---------------------------------------------------------------------------------------

def document(a, titre, corps, actualiser=False):
    return (f'<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'{'<meta http-equiv="refresh" content="3;url=/">' if actualiser else ''}<title>{e(titre)} · {e(a.p.nom)}</title><style>{STYLE}</style></head>'
            f'<body><header>{e(a.p.nom)} {e(a.p.version)} — installation</header><main><section><h1>{e(titre)}</h1>{corps}</section></main></body></html>')


def bouton(a, action, texte, classe="", avant=""):
    return (f'<form class="suite" method="post" action="/{action}"><input type="hidden" name="csrf" value="{a.csrf()}">{avant}'
            f'<button{f" class={classe}" if classe else ""}>{e(texte)}</button></form>')


def message(a):
    return f'<p class="erreur" role="alert">{e(a.erreur)}</p>' if a.erreur else ""


def page_code(a, refus=False):
    texte = ("Trop d’essais : arrêter puis relancer l’assistant dans le terminal pour obtenir un nouveau code." if a.echecs >= ESSAIS else "Code incorrect." if refus else "")
    return document(a, "Code d’accès", f'''{f'<p class="erreur" role="alert">{texte}</p>' if texte else ""}
<p>Saisir le code affiché dans le terminal de la VM. Pour le revoir : <code>{e(a.p.relance)}</code></p>
<form method="post" action="/code"><label for="code">Code</label><input type="text" id="code" name="code" autocomplete="off" autocapitalize="characters" spellcheck="false"
 autofocus required placeholder="XXXX-XXXX"><button>Continuer</button></form>''')


def deux_mots(nom, libelle, minimum):
    return (f'<label for="{nom}">{e(libelle)} <small>{minimum} caractères au minimum</small></label><input type="password" id="{nom}" name="{nom}" autocomplete="new-password" required minlength="{minimum}" maxlength="200">'
            f'<label for="{nom}2">Le même, une seconde fois</label><input type="password" id="{nom}2" name="{nom}2" autocomplete="new-password" required>')


def page_saisie(a):
    nom = socket.gethostname().split(".")[0].lower()
    v = {"nom": nom if ETIQUETTE.fullmatch(nom) and nom != "localhost" else a.p.cle, **a.actuel, "reseaux": "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16",
         "identifiant": "admin", "affiche": "", **a.valeurs}
    blocs = []
    for titre, champs in a.p.groupes:
        lignes = "".join(f'<label for="{c}">{e(libelle)}{f" <small>{e(aide)}</small>" if aide else ""}</label>'
                         f'<input type="text" id="{c}" name="{c}" value="{e(v.get(c, ""))}" autocomplete="off" spellcheck="false"{"" if c == "ntp" or facultatif else " required"}>' for c, libelle, aide, *facultatif in champs)
        blocs.append(f"<h2>{titre}</h2>{lignes}")
    if sauvegardes_montees(a.p):
        disque = '<p class="bon">Un disque est déjà monté pour les sauvegardes : il sera réutilisé sans formatage.</p>'
    else:
        choix = "".join(f'<option value="{e(d)}"{" selected" if v.get("disque") == d else ""}>{e(d)} — {e(t)}</option>' for d, t in disques_vides())
        disque = ('<label for="disque">Disque réservé aux sauvegardes <small>facultatif, seuls les disques vides sont proposés</small></label>'
                  f'<select id="disque" name="disque"><option value="">Aucun : sauvegardes sur le disque système</option>{choix}</select>')
    coffre = ('<p class="bon">vTPM détecté : le coffre s’ouvrira seul au démarrage, et une copie du disque ne suffira pas à le lire.</p>' if vtpm() else
              f'''<p class="avis">Cette VM n’a pas de vTPM. Le mieux est de l’éteindre, d’en ajouter un, puis de relancer l’assistant.</p>
<label class="case"><input type="checkbox" name="sans_vtpm" value="1"{" checked" if v.get("sans_vtpm") else ""}>
<span>Continuer sans vTPM : une copie complète du disque suffira à lire les secrets</span></label>''')
    linux = f"<h2>Compte Linux {e(a.p.compte)}</h2>" + deux_mots("linux", "Mot de passe pour la console et SSH", 14) if compte_verrouille(a.p.compte) else ""
    return document(a, "Réglages", f'''{message(a)}<form method="post" action="/verifier"><input type="hidden" name="csrf" value="{a.csrf()}">{"".join(blocs)}
{deux_mots("mot", "Mot de passe", a.p.mot_minimum)}{linux}
<h2>Sauvegardes</h2>{disque}<h2>Coffre OpenBao</h2>{coffre}<button>Vérifier</button></form>''')


def page_recap(a):
    v = a.valeurs
    lignes = [("VM", v["nom"]), ("Adresse", v["adresse"]), ("Passerelle", v["passerelle"]), ("Serveurs DNS", v["dns"]), ("Serveurs de temps", v["ntp"] or "inchangés")]
    if a.change:
        lignes.append(("IPv6", "désactivé sur cette VM"))
    lignes += [("Interface", f"https://{v['nom_dns']}{a.p.port}/"), ("Réseaux autorisés", v["reseaux"]), *((libelle, v[c] or "—") for _, champs in a.p.champs for c, libelle, *_ in champs), ("Compte admin", f"{v['affiche']} ({v['identifiant']})"),
               ("Sauvegardes", f"{v['disque']} ({dict(disques_vides()).get(v['disque'], '?')}), réservé aux sauvegardes" if v["disque"] else ("disque déjà monté" if sauvegardes_montees(a.p) else "disque système")), ("Clé du coffre", "protégée par le vTPM" if vtpm() else "gardée sur le disque, sans vTPM")]
    tableau = "".join(f"<tr><td>{e(k)}</td><td>{e(x)}</td></tr>" for k, x in lignes)
    avis = "".join(f'<li class="avis">{e(x)}</li>' for x in a.avis)
    suite = ""
    if a.change:
        nouvelle = f"https://{v['adresse'].split('/')[0]}:{PORT}/"
        suite = (f'<h2>Changement de réseau</h2><p>L’adresse passe de {e(a.actuel["adresse"])} à <strong>{e(v["adresse"])}</strong>. Il faudra ouvrir <strong>{e(nouvelle)}</strong> et saisir le même code, <strong>{a.code_affiche}</strong>.</p>'
                 if v["adresse"] != a.actuel["adresse"] else "<h2>Changement de réseau</h2><p>Le nouveau réglage est appliqué d’abord. L’installation commence dès que cette page répond de nouveau.</p>")
        suite += f"<p>Si la page n’est pas retrouvée en {DELAI_RESEAU // 60} minutes, l’ancien réseau revient et rien n’est installé.</p>"
    efface = (f'<label class="case"><input type="checkbox" name="effacer" value="1" required><span class="erreur">Effacer entièrement {e(v["disque"])} ({e(dict(disques_vides()).get(v["disque"], "?"))})</span></label>'
              if v["disque"] else "")
    return document(a, "Récapitulatif", f'''<table>{tableau}</table>{f"<h2>À vérifier</h2><ul>{avis}</ul>" if avis else ""}{suite}
<p><small>Durée : 5 à 10 minutes. La VM doit joindre {e(a.p.internet)}.</small></p>
{bouton(a, "installer", "Installer", avant=efface)}{bouton(a, "modifier", "Modifier", "second")}''')


def page_reseau(a):
    v = a.valeurs
    if v["adresse"] == a.actuel["adresse"]:
        return document(a, "Changement de réseau", "<p>Le réglage est en cours d’application. L’installation suit dès que cette page répond de nouveau. Si le navigateur affiche une erreur, recharger la page.</p>", True)
    nouvelle = f"https://{v['adresse'].split('/')[0]}:{PORT}/"
    return document(a, "Continuer à la nouvelle adresse", f'''<p>Dans quelques secondes, cette page ne répondra plus. Ouvrir :</p>
<p><a href="{e(nouvelle)}"><strong>{e(nouvelle)}</strong></a></p><p>Accepter le certificat provisoire et saisir le même code, <strong>{a.code_affiche}</strong> : l’installation commence à ce moment-là.</p>
<p><small>Sans nouvelle connexion en {DELAI_RESEAU // 60} minutes, l’ancienne adresse ({e(a.actuel["adresse"])}) revient et rien n’est installé. Recharger alors cette page.</small></p>''')


def etapes(a, lignes):
    """Étapes connues : faites, en cours, à venir."""
    marque, connues = f"[{a.p.nom}] ", (("Nom de la VM", "Nom de la VM"), *a.p.etapes)
    vues = [x.removeprefix(marque) for x in lignes if x.startswith(marque)]
    rang = max((i for i, (cle, _) in enumerate(connues) if any(x.startswith(cle) for x in vues)), default=-1)
    liste = ""
    for i, (cle, texte) in enumerate(connues):
        if cle == "disque de sauvegarde" and not a.valeurs.get("disque"):
            continue
        classe = "encours" if i == rang else "fait" if i < rang else ""
        liste += f'<li class="{classe}">{e(texte)}{" …" if i == rang else " ✓" if i < rang else ""}</li>'
    return f'<ol class="etapes">{liste}</ol>'


def journal(lignes, nombre):
    return f'<pre aria-label="Journal">{e(chr(10).join([x for x in lignes if x.strip()][-nombre:]))}</pre>'


def page_installation(a):
    lignes = a.lignes()
    return document(a, "Installation en cours", f"{etapes(a, lignes)}<p><small>La page s’actualise seule. L’installation continue même si elle est fermée.</small></p>{journal(lignes, 14)}", True)


def page_echec(a):
    lignes = a.lignes()
    causes = [x.split(None, 1)[1] if x.startswith("NON ") else x for x in lignes if x.startswith(("NON ", "Erreur :", "Error:"))]
    return document(a, "Installation interrompue", f'''{message(a)}{"<ul>" + "".join(f'<li class="erreur">{e(x)}</li>' for x in causes[-8:]) + "</ul>" if causes else ""}
<p>Corriger la cause, puis reprendre : les réglages sont gardés, seul le mot de passe est à saisir de nouveau.</p>{bouton(a, "modifier", "Revenir aux réglages")}
<h2>Journal</h2>{journal(lignes, 60)}<p><small>Journal complet : <code>{e(str(a.journal))}</code></small></p>''')


def page_fin(a):
    v, cles, lignes = a.valeurs, a.cles(), a.lignes()
    controle = lignes[max((i for i, x in enumerate(lignes) if x.startswith(f"[{a.p.nom}] {a.p.etapes[-1][0]}")), default=len(lignes)):]
    connues, reserves = dict(a.p.remarques), []
    for ligne in controle:
        if ligne.startswith(("NON ", "AVIS ")):
            texte = ligne.split(None, 1)[1]
            reserves.append(f"Contrôle non satisfait : {texte}" if ligne.startswith("NON ") else connues.get(texte, texte))
    reserves = "".join(f'<li class="avis">{e(x)}</li>' for x in reserves if x)
    plusieurs = len(cles) > 1
    bloc = a.p.sans_cles
    if cles:
        valeurs = "".join(f'{f"<p>{e(libelle)}</p>" if plusieurs else ""}<code class="cle">{e(valeur)}</code>' for libelle, valeur in cles)
        bloc = (f'<p class="erreur">{"Affichées" if plusieurs else "Affichée"} une seule fois : {"les" if plusieurs else "la"} ranger maintenant dans le coffre-fort de mots de passe, hors de cette VM.</p>'
                f'{valeurs}<p><a href="/cle.txt">Télécharger {"les clés" if plusieurs else "la clé"} (.txt)</a></p>{a.p.texte_cles}')
    titre = "Clés à garder" if plusieurs else cles[0][0] if cles else "Clés"
    case = ('<label class="case"><input type="checkbox" name="enregistree" value="1" required>'
            f'<span>{"Les clés sont rangées" if plusieurs else "La clé est rangée"} hors de cette VM</span></label>') if cles else ""
    interface, secours = f"https://{v['nom_dns']}{a.p.port}/", f"https://{a.ip}{a.p.port}/"
    return document(a, f"{a.p.nom} est installé", f'''<p class="bon">Interface : <a href="{e(interface)}">{e(interface)}</a>, compte <code>{e(v["identifiant"])}</code>.
En secours : <a href="{e(secours)}">{e(secours)}</a></p>{f"<h2>{e(titre)}</h2>{bloc}" if bloc else ""}{f"<h2>À reprendre</h2><ul>{reserves}</ul>" if reserves else ""}
{"<h2>Ensuite</h2><ol>" + "".join(f"<li>{x}</li>" for x in a.p.suite) + "</ol>" if a.p.suite else ""}{bouton(a, "terminer", "Terminer et fermer l’assistant", avant=case)}''')


def page_installe(a):
    return document(a, f"{a.p.nom} est déjà installé", f'''<p>Cette VM porte déjà {e(a.p.nom)}. L’assistant ne sert qu’à la première installation.</p>
<ul>{"".join(f"<li>{x}</li>" for x in a.p.deja)}</ul>{bouton(a, "terminer", "Fermer l’assistant")}''')


def page_courante(a):
    if a.phase == "reseau" and a.retrouve.is_set():
        return document(a, "Adresse confirmée", "<p>L’installation commence.</p>", True)
    if a.phase == "termine":
        return document(a, "Terminé", '<p class="bon">Les clés sont effacées de la VM et l’assistant se ferme. Cet onglet peut être fermé.</p>')
    return {"saisie": page_saisie, "recap": page_recap, "reseau": page_reseau, "installation": page_installation, "echec": page_echec, "fin": page_fin, "installe": page_installe}[a.phase](a)


# ----- Serveur -------------------------------------------------------------------------------------

def gestionnaire(a):
    class Gestionnaire(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "assistant", "", 30

        def log_message(self, *_):
            pass

        def repondre(self, code, corps, entetes=(), genre="text/html"):
            octets = corps.encode()
            self.send_response(code)
            for nom, valeur in (("Content-Type", f"{genre}; charset=utf-8"), ("Content-Length", str(len(octets))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                                ("Referrer-Policy", "no-referrer"), ("Connection", "close"),
                                ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"), *entetes):
                self.send_header(nom, valeur)
            self.end_headers()
            self.wfile.write(octets)

        def aller(self, *entetes):
            self.repondre(303, "", (("Location", "/"), *entetes))

        def reconnu(self):
            m = re.search(rf"(?:^|;\s*){re.escape(a.p.cle)}_assistant=([A-Za-z0-9_-]+)", self.headers.get("Cookie", ""))
            if not a.reconnu(m[1] if m else ""):
                return False
            a.vu(self.connection.getsockname()[0])
            return True

        def do_GET(self):
            if not self.reconnu():
                return self.repondre(200, page_code(a)) if self.path == "/" else self.aller()
            if self.path == "/cle.txt" and a.phase == "fin" and a.cles():
                corps = "\n\n".join(f"{libelle} : {valeur}" for libelle, valeur in a.cles())
                texte = (f"{a.p.nom} : https://{a.valeurs['nom_dns']}{a.p.port}/ (VM {a.valeurs['nom']}), {time.strftime('%d/%m/%Y')}\n\n{corps}\n\nÀ garder hors de la VM.\n")
                return self.repondre(200, texte, (("Content-Disposition", f'attachment; filename="cles-{a.valeurs["nom"]}.txt"'),), "text/plain")
            self.repondre(200, page_courante(a)) if self.path == "/" else self.repondre(404, document(a, "Page inconnue", '<p><a href="/">Retour</a></p>'))

        def do_POST(self):
            taille = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"\d{1,5}", taille) or int(taille) > 16384:
                return self.repondre(413, document(a, "Requête refusée", '<p><a href="/">Retour</a></p>'))
            f = {k: x[0] for k, x in urllib.parse.parse_qs(self.rfile.read(int(taille)).decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=40).items()}
            if self.path == "/code":
                if a.entrer(f.get("code", "")):
                    return self.aller(("Set-Cookie", f"{a.p.cle}_assistant={a.session}; Path=/; Secure; HttpOnly; SameSite=Strict"))
                return self.repondre(403, page_code(a, True))
            if not self.reconnu() or not hmac.compare_digest(f.get("csrf", "").encode(), a.csrf().encode()):
                return self.aller()
            if self.path == "/verifier" and a.phase == "saisie":
                a.erreur = ""
                try:
                    a.valider(f, self.client_address[0])
                except (Refus, TaskError) as erreur:
                    a.erreur = str(erreur)
            elif self.path == "/installer" and (f.get("effacer") or not a.valeurs.get("disque")):
                a.lancer()
                if a.phase == "reseau":      # réponse directe : une redirection pourrait arriver après le changement d'adresse
                    return self.repondre(200, page_reseau(a))
            elif self.path == "/modifier":
                a.modifier()
            elif self.path == "/terminer" and (a.phase == "installe" or a.phase == "fin" and (f.get("enregistree") or not a.cles())):
                a.terminer()
            self.aller()
    return Gestionnaire


class Serveur(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, adresse, traitement, contexte=None):
        self.contexte = contexte
        super().__init__(adresse, traitement)

    def server_bind(self):
        TCPServer.server_bind(self)      # sans la recherche DNS inverse de http.server
        self.server_name, self.server_port = "assistant", self.server_address[1]

    def finish_request(self, connexion, client):
        """Négociation TLS dans le fil de la requête : une connexion muette ne bloque pas les autres."""
        connexion.settimeout(20)
        if not self.contexte:
            return super().finish_request(connexion, client)
        with self.contexte.wrap_socket(connexion, server_side=True) as tls:
            super().finish_request(tls, client)

    def handle_error(self, *_):
        pass


def certificat(dossier, ip, nom):
    """(contexte TLS, empreinte) d'un certificat provisoire de sept jours."""
    cle, cert = dossier / "https.key", dossier / "https.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "7", "-subj", "/CN=Assistant AKRONYM",
                    "-addext", f"subjectAltName=IP:{ip},DNS:{nom}", "-keyout", str(cle), "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    empreinte = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"], check=True, capture_output=True, text=True).stdout.strip().split("=", 1)[1]
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexte.minimum_version = ssl.TLSVersion.TLSv1_2
    contexte.load_cert_chain(cert, cle)
    return contexte, empreinte


def port_ouvert(action):
    """Règle en mémoire seulement : elle disparaît au redémarrage, même si l'assistant est tué."""
    if firewall.running():
        firewall.call("--zone=" + firewall.zone(), f"--{action}-port={PORT}/tcp")


def servir(produit):
    """Corps du service : sert la page jusqu'à « Terminer », l'arrêt ou trois heures sans visite."""
    try:
        a = Assistant(produit)
    except (TaskError, OSError, ValueError, KeyError) as erreur:
        sys.exit(f"Réseau de la VM illisible : {erreur}")
    contexte, a.empreinte = certificat(a.dossier, a.ip, socket.gethostname().split(".")[0] or produit.cle)
    serveur = Serveur(("0.0.0.0", PORT), gestionnaire(a), contexte)
    port_ouvert("add")
    a.annoncer(a.ip)
    signal.signal(signal.SIGTERM, lambda *_: a.fini.set())      # systemctl stop : nettoyer avant de partir
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    try:
        a.attendre_fin()
    finally:
        nettoyer(a)
        serveur.shutdown()


def nettoyer(a):
    try:
        a.annuler_reseau()
        port_ouvert("remove")
    except (TaskError, OSError, subprocess.SubprocessError) as erreur:
        print(f"Nettoyage incomplet : {erreur}", file=sys.stderr)
    for chemin in a.dossier.iterdir():
        a.effacer(chemin)
    for dossier in (a.dossier, a.p.attente):
        try:
            dossier.rmdir()
        except OSError:
            pass


def principal(produit, programme, arguments):
    """Commande du produit : sans argument, démarre le service et affiche l'adresse et le code ; --arret ; --console (reste affiché) ; --service (interne)."""
    unite, console = f"{produit.cle}-assistant", produit.dossier / "console.txt"
    if arguments not in ([], ["--arret"], ["--console"], ["--service"]):
        sys.exit("Option inconnue. Sans option : affiche l'adresse et le code. --arret : ferme l'assistant.")
    if os.geteuid():
        sys.exit("Exécuter avec sudo.")
    os.umask(0o077)
    if arguments == ["--service"]:
        return servir(produit)
    if arguments == ["--arret"]:
        if (produit.dossier / "en-cours").exists():
            sys.exit("Une installation est en cours : attendre la fin dans la page.")
        run(["systemctl", "stop", unite + ".service"], 90)
        return print("Assistant arrêté.")
    if not actif(unite):
        console.unlink(missing_ok=True)
        run(["systemctl", "reset-failed", unite + ".service"], 15)
        code, texte = run(["systemd-run", "--quiet", "--unit=" + unite, "--collect", "--property=Type=exec", "--property=UMask=0077", "--property=LimitCORE=0",
                           "/usr/bin/python3", "-I", "-B", str(programme), "--service"], 60)
        if code:
            sys.exit(f"Démarrage impossible : {texte.strip()}")
    for _ in range(40):
        if lire(console) or not actif(unite):
            break
        time.sleep(0.5)
    affiche = lire(console)
    if not affiche:
        sys.exit(run(["journalctl", "-u", unite, "-n", "15", "--no-pager", "-o", "cat"], 15)[1] + "L'assistant n'a pas démarré (raison ci-dessus).")
    print(affiche, flush=True)
    while arguments == ["--console"] and actif(unite):      # console de la VM au premier démarrage : suit le changement d'adresse
        time.sleep(2)
        texte = lire(console)
        if texte and texte != affiche:
            affiche = texte
            print(texte, flush=True)


def actif(unite):
    return run(["systemctl", "is-active", "--quiet", unite + ".service"], 15)[0] == 0

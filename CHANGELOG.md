# Journal des versions

## 0.7.32

- Liaison AkroSOC : `vm_inventory.exchange()` envoie une demande et renvoie la réponse, avec la même liaison que l'inventaire.

## 0.7.31

- Catalogue d'administration : tuile « Messagerie Microsoft 365 », pour les produits qui lisent ou envoient des courriels métier.

## 0.7.30

- **Microsoft 365** : `m365_mail.Session` sait aussi lire une boîte (`inbox`, `attachments`, `attachment`) ; l'envoi accepte une adresse de réponse, des en-têtes et des pièces jointes.

## 0.7.29

- **AkroKet a toutes les briques du menu commun** : réseau, SSH, sécurité, alertes, certificats depuis ACM, Cortex, support, DNS, composants inutiles et liaison avec AkroSOC s'ajoutent.
- **Moteurs repris d'AkroSOC pour tous les produits** : `notifications.cycle()` (une alerte par canal, rappels, retour à la normale, PRTG) et `ssh_actions.py` (clés nominatives et mode « clé uniquement »).
- Écran Accès HTTPS : plus de débordement sur téléphone.
- Inventaire pour les CVE : AkroSOC accepte les VM AkroKet dès qu'il embarque cette version du socle.

## 0.7.28

- **Rôle « technicien »**, entre administrateur et lecteur, pour le SSO et les comptes locaux. Réservé aux produits qui le demandent : ACM, ARP et AkroSOC ne changent pas.
- **AkroKet dans le menu d'administration commun** : certificat, accès HTTPS, SSO et son journal, comptes, sauvegardes, historique, contrôle, mises à jour, coffre OpenBao.
- Formulaires communs : la case à cocher reste sur la ligne de son libellé.
- Comptes : nom affiché et confirmation d'identité, à la demande du produit.

## 0.7.27

- **Assistant d'installation commun** (`setup_assistant.py`, repris d'AkroKet 0.4.0) : page temporaire sur 9443 avec code d'accès, réglages de la VM, disque de sauvegarde,
  vTPM, suivi de l'installation et remise unique des clés. Le produit déclare ses étapes, sa commande, ses clés et ses champs propres.
- Un changement de réseau est annulé tout seul si le navigateur ne retrouve pas la page. Assistant arrêté ou tué : l'ancien réseau revient.
- **AkroKet dans le choix de produits** (AkroKet 0.5.0 et suivantes).
- ACM, ARP et AkroSOC gardent leur assistant actuel ; ils pourront adopter celui-ci un par un.

## 0.7.26

- **Composants inutiles, liste élargie** : client Active Directory (sssd, realmd, adcli), lecteur d'empreintes, surveillance de disques et de processeur physiques,
  micrologiciels Wi-Fi, vidéo et audio, `at` et `psacct`, polices et sons du bureau, reste des conteneurs. Le client Active Directory reste si la VM est
  membre d'un domaine ou si la connexion Linux passe par sssd ; le matériel n'est visé que sur une VM.
- Un paquet dont un paquet conservé a besoin n'est plus affiché : les dépendances réelles sont lues dans la base RPM.
- **Pare-feu** : l'écran propose de fermer les ouvertures sans service (Cockpit, client DHCPv6…), même si le paquet a été retiré à la main.

## 0.7.25

- **Composants inutiles** : `iw` n'est plus listé, `tuned` en a besoin. Il bloquait le retrait de Bluetooth et laissait une ligne « Conservé » sans action
  possible.

## 0.7.24

- **Accès SSH dans les sauvegardes, commun à ACM, ARP et AkroSOC** (`ssh_backup.py`, venu d'AkroSOC 0.8.5) : comptes d'administration avec leur mot de
  passe haché et leurs clés, mode « clé uniquement », réseaux autorisés, empreinte SSH de la VM et clé de déploiement. Le produit donne ses chemins et range
  le résultat dans son archive chiffrée.
- Restauré en ajout, seulement sur une autre machine. L'archive de l'autre nœud d'un cluster ne remplace ni l'empreinte ni la clé de déploiement.

## 0.7.23

- **Composants inutiles** (`cleanup.py`, écran `admin_system.cleanup_body`, menu Maintenance) : Cockpit, bureau graphique, conteneurs, impression,
  Bluetooth, Wi-Fi, annonce réseau et anciens services. La VM simule le retrait avec dnf, affiche tout ce qui partirait, puis désinstalle à la demande.
- Un retrait qui emporterait un paquet protégé, installé volontairement ou d'un autre éditeur est abandonné pour ce composant. Services du produit
  contrôlés après l'opération, ouverture de Cockpit retirée du pare-feu.

## 0.7.22

- **Pare-feu de la VM, commun à ACM, ARP et AkroSOC** : `firewall.py` lit firewalld (zone, services, ports, règles) et
  `admin_system.firewall_body` l'affiche en clair, regroupé par port. Lecture seule ; chaque produit garde son réglage des réseaux autorisés.
- `firewall.open_port` ouvre le port d'une console, tout de suite et après redémarrage.
- `firewall.ssh_access` et `admin_system.ssh_access_body` : réseaux autorisés en SSH, pour les produits qui n'ont pas déjà ce réglage.

## 0.7.21

- Menu Administration d'ACM : « Autorités ACME » retiré, ACM lui consacre un onglet.

## 0.7.20

- `vm_inventory.py` : inventaire d'une VM (paquets Rocky, bibliothèques Python, noyau, redémarrage en attente) et envoi à AkroSOC, qui cherche les CVE.
  Commun à ACM, ARP et AkroSOC. Ni adresse, ni compte, ni configuration dans l'inventaire.
- Écran « AkroSOC » du menu Administration également pour ACM : liaison par identifiant et jeton.

## 0.7.19

- `m365_mail.py` : envoi de courriels par Microsoft 365 (Graph, application Entra), avec version texte et images intégrées. Remplace un mot de passe SMTP,
  que Microsoft désactive. Aucun écran : le produit fournit la configuration et le contenu.

## 0.7.18

- **Menu Administration : mêmes couleurs, mêmes règles et mêmes textes dans ACM, ARP et AkroSOC.** Vert : en ordre. Jaune : à regarder. Rouge : problème. Gris : information ou fonction non utilisée.
- `admin_states.py` : règles communes (certificat, réseau, sauvegarde, mises à jour, 2FA, SSH, alertes…). Le produit ne fournit que des faits ; une lecture impossible est rouge, jamais verte.
- La couleur neutre des étiquettes passe du bordeaux au gris : elle se confondait avec le rouge. Portée (cluster, mixte, local) en bleu.
- Diagnostic vTPM : « vTPM présent » en vert, « vTPM absent » en information.

## 0.7.17

- Comptes locaux : plus de confirmation d'identité avant de modifier un compte (`unlock` retiré), une session ouverte suffit.
  Le champ mot de passe n'apparaît que pour l'action « Nouveau mot de passe ».

## 0.7.16

- **SSH : les constats se corrigent depuis l'écran.** « Clé uniquement » (ou « Appliquer les bonnes pratiques » sur une VM déjà durcie)
  retire les algorithmes faibles (hmac-sha1, CBC…) de ceux acceptés par la VM et limite SSH aux groupes qui s'en servent : admins, comptes
  ayant des clés et comptes de service. Un compte qui reçoit une clé ensuite est ajouté automatiquement. Configuration refusée : l'état
  précédent est rétabli.
- **« Mon compte » visible** dans le bandeau, aussi sur téléphone (`account_url`), et proposé dans la colonne 2FA de Comptes locaux.
- **Comptes locaux : « Exiger la 2FA » compte par compte**, ou dès la création. La colonne 2FA affiche « exigée, à activer » en attendant.
- Écran Sécurité : l'ancien réglage « Clé uniquement » est retiré, il vit dans Administration › SSH.

## 0.7.15

- **Écrans Réseau, Accès HTTPS, Sauvegardes, Certificats depuis ACM, Sécurité et Historique uniques, d'après ARP**
  (`admin_system.py`). Ils remplacent `network_body`, `access_body`, `proxy_access_body`, `backups_body`, `restore_body`, `acm_body`
  et `security_body` d'`admin_pages`. Les moteurs réseau, pare-feu et sauvegarde ne changent pas : les archives existantes restent lisibles.
- Réseau : les changements sont toujours montrés avant d'être appliqués ; compte à rebours de confirmation.
- `appliance_network` : `state()` donne aussi l'état réel (adresses, routes, résolveurs, NTP).
- `screen_guard` couvre ces écrans et le journal SSO.

## 0.7.14

- **Comptes locaux et Mon compte : écrans uniques d'après ARP** (`admin_accounts.py`), avec code QR pour la 2FA.
  Remplacent `password_body`, `local_accounts_body` et `mfa_body`.

## 0.7.13

- `acm_client` : avec une fiche ARP, un nom DNS couvert par un wildcard désigne aussi la source.

## 0.7.12

- `acm_client` : les fiches ACM de type ARP (`/api/arp/…`) sont acceptées en plus des fiches Web (`/api/web-tls/…`). La source qui
  couvre le nom de la VM est choisie automatiquement. Refus d'ACM expliqués (jeton, coffre, accès HTTPS, CA).

## 0.7.11

- Confirmation d'identité : le champ nomme le compte connecté, dont le mot de passe est attendu (`reauth_field(account)`).

## 0.7.10

- **Parcours de mise à jour unique, d'après ACM** : rechercher, lire les notes, confirmer une fois, suivre, lire le résultat.
  Les badges (nouvelle version, installée, en retard, dernière opération) sont calculés par le socle.
- `admin-refresh.js` : l'écran se met à jour seul pendant une opération et reprend après le redémarrage de l'interface.
- Session SSO non confirmée : le bouton des formulaires concernés reste inactif (`sso_confirmation`).
- `release_policy.version_key()` et `changelog()` communs.
- `updates_body` : l'opération `cluster` est remplacée par `install` avec la case de suivi (`follow`).

## 0.7.9

- Écrans **Alertes**, **Certificat HTTPS** et **Version et mises à jour** uniques pour ACM, ARP et AkroSOC
  (`admin_operations.py`). Remplacent `notifications_body`, `certificate_body`, `updates_body` et `system_content`.
- Alertes : formulaire, règles et envois (SMTP, Teams, SNMP, PRTG) désormais communs aux trois produits. Un produit
  n'affiche que ses options ; un champ absent conserve sa valeur. Causes d'échec lisibles, sans secret.
- Changer de serveur SMTP ou de compte demande de saisir à nouveau le mot de passe. Compte SMTP sans TLS refusé.
- `screen_guard` : garde-fou de CI qui signale un écran commun redessiné dans un produit.

## 0.7.8

- **Signature des versions supprimée** partout (socle, produits, OVA, installateur Rocky), ainsi que les modes
  Production / Pilote et `publier-tag.sh`. Restent contrôlés : dépôt AKRONYM officiel, clé d'hôte GitHub épinglée et
  `VERSION` identique au tag. Les OVA antérieures exigent encore une signature : les reconstruire.
- Écran Sécurité commun (`security_body`).
- Menu Administration groupé par domaine (Certificats, Comptes et connexion, Haute disponibilité, Maintenance, Réseau,
  Sécurité, Supervision et journaux), domaines et fonctions par ordre alphabétique, identique dans tous les produits.
- Écran SSH unique : mêmes blocs, même ordre et mêmes textes pour ACM, ARP et AkroSOC, d'après l'écran ARP. Un ou deux
  nœuds, transmission au pair ACM, confirmation d'identité du produit et téléchargement unique de la clé générée.
  `ssh_body(nodes, s, ...)` remplace `ssh_body(st, s)` et `ssh_forms`.
- Écrans Cortex, Support et diagnostic, Contrôle de l'installation et Outil DNS uniques pour les trois produits
  (`cortex_body`, `support_body`, `verify_body`, `dns_body`) : un ou deux nœuds, pair ACM, recette ARP. « Contrôle de
  l'installation » est désormais présent dans ACM.
- Style `.admin-screen` : rendu identique des écrans communs, y compris dans ACM qui a sa propre feuille de style.

## 0.7.7

- Complète le profil AkroSOC (17 entrées applicables) : SSO, journal SSO, accès HTTPS, réseau modifiable, comptes nominatifs et MFA TOTP.
- Moteurs autonomes mutualisés : validation TOTP et anti-rejeu, politique HTTPS nftables isolée et persistante, NetworkManager avec instantané et confirmation/retour arrière, nouveaux formulaires communs.
- Les adaptateurs gardent la persistance et la confirmation de l'identité ; les profils et les formats d'ARP/ACM restent inchangés.

## 0.7.6

- Catalogue d’administration unique : 25 entrées, profils ARP/ACM/AkroSOC, rôle lecteur ARP, cluster ACM, fonctions non raccordées masquées.
- Écrans/formulaires réutilisables (HTTPS, DNS, SSO, journal SSO, accès HTTPS, SSH, ACM, sauvegardes AKBK1, notifications, Cortex, mises à jour, diagnostics et comptes), chargement d’archives commun ; validation CIDR et réseau/NetworkManager extraite d’ARP.
- Routage métier, authentification, persistance, formats historiques et transactions cluster restent aux adaptateurs.

- Moteurs mutualisés : client ACM Web TLS (HTTPS vérifié, validation de la paire et de l’empreinte), chiffrement de sauvegardes en flux AKBK1 (X25519/HKDF/AES-GCM), notifications SMTP/Teams/SNMP/PRTG repris d’ARP.
- Première intégration dans AkroSOC ; les formats d’archives et les moteurs opérationnels ARP/ACM existants ne sont pas modifiés dans cette version.

## 0.7.5

- Mode pilote explicite dans le catalogue HTTPS et API commune de politique de signature. Socle public toujours signé ; uniquement les dépôts privés AKRONYM via SSH épinglé, tags sans signature autorisés en pilote ; signatures invalides toujours refusées.
- Récupération explicite de la référence du tag et contrôle du commit/VERSION avant extraction.

## 0.7.4

- Interface commune : CSS et logo repris à l’identique d’ARP 0.30.2 (charte ACM), rendu partagé
  du bandeau, de la navigation, du pied de page, de la connexion et de la grille Administration.
- Catalogue ordonné des menus transverses : liens vers les fonctions réellement disponibles ;
  capacités non intégrées signalées sans action fictive.
- Composants chrome et grille réutilisables par les gabarits Jinja ARP et le rendu ACM ;
  annotations cluster et politiques de visibilité conservées.
- Contrôles système communs en lecture seule (réseau, sécurité, vérification de l'installation)
  s'appuyant sur les commandes bornées du moteur Support.

## 0.7.3

- Bibliothèque commune de validation et description HTTPS : certificat PEM, chaîne, clé privée, FQDN et validité.

## 0.7.2

- Préparation des kits GitHub en arrière-plan, statut/diagnostic et journal borné dans la session HTTPS,
  bouton Réessayer sans nouveau code, vérification explicite des tags légers non signés. Expiration après
  30 minutes d’inactivité, fenêtre maximale de trois heures pour tenir compte des opérations longues.
- AkroSOC 0.2.1+ : configuration et installation dans cette même session ; pas de second code, étapes et erreurs
  affichées côté web, aucune réinstallation automatique de données partielles. Les autres assistants et la
  restauration ARP/ACM conservent leurs étapes spécifiques existantes sur console.
- `appliance/publier-tag.sh` sur le poste de publication : créer, vérifier et pousser les tags signés de chaque
  produit avec la même clé AKRONYM, sans modifier les références distantes annotées ou concurrentes.

## 0.7.1

- Déploiement HTTPS : même code court qu’ARP et ACM (`XXXX-XXXX`, alphabet sans caractères ambigus),
  avec 20 tentatives maximales par ouverture. Échange unique contre une session HTTPS protégée et jeton CSRF ;
  aucun code console transmis dans les formulaires suivants. Ce changement s’applique aussi à l’assistant AkroSOC.

## 0.7.0

- Choix du produit exclusivement dans l’assistant HTTPS commun (`9443`) après configuration réseau et
  actualisation du catalogue signé public ; code aléatoire sur la console, accès IPv4/CIDR facultatif.
- Clé de déploiement, sélection stable/bêta et confirmation du tag dans le navigateur. Les anciennes
  OVA signées 0.6.0 chargent ce sélecteur sans reconstruction. Les propriétés OVF spécifiques sont retirées
  des nouvelles OVA ; les anciens `vm.role` ne sont que des présélections.
- Ajout d’AkroSOC (release privée signée 0.2.0+, installation en ligne) et helper HTTPS partagé avec son
  assistant. Aucun disque de sauvegarde supplémentaire formaté pour AkroSOC à ce stade.
- Parcours de sauvegarde/restauration ARP et ACM conservés sur console, après choix web.

## 0.6.0

- **Restauration par import HTTPS au premier démarrage** : réception temporaire de l’archive chiffrée
  avec filtre source IPv4/CIDR facultatif, code de réception unique, contrôle de taille et empreinte SHA-256, puis
  authentification native sur la console. Disque de sauvegarde neuf facultatif. Aucun serveur
  de réception permanent, aucune clé de déchiffrement envoyée au navigateur.

- **Réinstallation avec conservation du disque de sauvegarde (OVA / Rocky)** : détection du volume
  LVM ARP/ACM, inventaire des archives en XFS lecture seule sans rejeu du journal, confirmation
  explicite et remontage persistant sans formatage. Sélection de l’archive et lancement du moteur
  de restauration du produit dès le premier démarrage (kit compatible), sans assistant neuf ; prise en charge des anciens PV sur partition dédiée.
- La sélection et la confirmation de tout nouveau disque de sauvegarde sont aussi requises sur l'OVA.

- **Installation directe sur Rocky Linux 10 x86_64** : `appliance/installer-rocky.sh` (Proxmox, KVM,
  Hyper-V ou serveur physique), même catalogue et mêmes kits signés, sans VMware. Disque de sauvegarde LVM/XFS facultatif,
  sélection et confirmation explicites, revalidation avant formatage ; réseau existant conservé par le socle. Assistant final du produit sur console graphique ou série.

- Premier démarrage en ligne facultatif : réseau DHCP ou OVF, recherche de la dernière étiquette stable du
  socle public et chargement de son sélecteur signé (catalogue extensible). L'OVA embarquée reste le secours.
- Distribution des produits privés : clé SSH Ed25519 générée sur chaque VM et réutilisée par ARP/ACM ;
  déclaration manuelle en lecture seule sur le dépôt GitHub du produit, test d'accès, canal stable ou bêta.
- Installation en ligne uniquement depuis une étiquette Git annotée et signée par un signataire de confiance
  embarqué à la fabrication (`--signataires`), vérification avant extraction/exécution ; empreinte d'hôte
  GitHub épinglée. Les autres kits restent en place tant que le kit sélectionné n'est pas prêt.
- Choix hors ligne explicite dans l'OVF, confirmation avant repli sur le kit embarqué, ajout d'un produit au
  catalogue central sans changement du descripteur OVF générique (choix à la console).

## 0.5.0 — 2026-12-19

- **Appliance commune ACM / ARP** (`appliance/`, `docs/appliance.md`) : une seule OVA vSphere (ESXi 7.0+, vmx-17)
  installable sans Internet, avec les kits hors ligne des deux produits. Produit choisi au déploiement (propriété
  OVF `vm.role`) ou à la console ; un seul produit par VM : disque de sauvegarde, compte d'administration et
  suppression de l'autre produit au premier démarrage, puis assistant du produit (inchangé).
- `construire-ova.sh` (hôte KVM : libvirt ou qemu) assemble ARP et ACM aux étiquettes choisies ; chaque produit
  fournit son `appliance/kit.sh` (RPM, wheels, OpenBao, assistant), partagé avec sa propre OVA.
- Propriétés OVF : produit, réseau commun (`vm.*`), puis celles de chaque produit lues dans son `appliance/ovf.py`.

## 0.4.0 — 2026-12-18

- `support` : support et diagnostic local repris d'ACM et d'ARP (code identique à 90 %). Moteur commun
  (`Support`) : dossiers sûrs sous /run, mode debug borné (30 min, temps monotone et heure murale), archive avec
  commandes communes en lecture seule, journaux bornés, masquage prudent (union des règles des deux produits),
  rapport de constats, capture PCAP (interface, filtre BPF validé par tcpdump, 1/5/15 min, 100 Mio,
  enregistrements complets), fichiers prêts expirant après 1 h, commande `main()` (actions, `get`, workers).
- `Profile` : ce qui reste au produit — nom et version, dossier, unités, commande, groupe lecteur de l'interface
  (ACM) ou fichiers réservés à root (ARP), commandes, journaux, fichiers, paquets, services surveillés, constats
  et ajouts propres (réplication, coffre, VRRP, certificats…).
- Constats communs enrichis : SELinux (mode, refus AVC), NTP, unités en échec nommées, disques ≥ 90 %, paquets
  absents (requis / facultatifs), services surveillés inactifs, vTPM.

## 0.3.0 — 2026-12-18

- `oidc` : cœur OpenID Connect commun à ACM et ARP (Keycloak, Entra ID, Duo SSO). Formulaire validé (avec ou
  sans rôle lecteur), requête d'autorisation PKCE (`reauth` : nouvelle authentification exigée), découverte,
  échange du code, vérification du jeton d'identité (RS/PS/ES, iss, aud/azp, exp, iat, nonce, décalage 2 min),
  attribution des rôles admin / lecteur par utilisateur ou groupe (chemins Keycloak compris). Aucun stockage :
  configuration, secret et connexions en attente restent au produit.
- Journal SSO : étapes communes (`STAGES`), motif lisible d'un refus de droits (`refusal_reason`) et diagnostic
  des erreurs (`diagnose`) : codes OAuth du fournisseur (access_denied, invalid_client, invalid_grant…), horloge,
  audience, émetteur, attributs absents, groupes, fournisseur injoignable, retour expiré.
- Dépendance de ce seul module : `cryptography` (environnement Python des applications).

## 0.2.0 — 2026-12-18

- `os_updates` : mises à jour Rocky Linux (dnf) reprises d'ACM et d'ARP. Recherche avec dépôts rafraîchis et
  3 essais (dnf occupé, réseau pas prêt au démarrage), avis de sécurité (`security` vaut `None` et
  `security_error` est renseigné s'ils sont illisibles), noyau concerné ; état JSON écrit atomiquement.
  Mise à jour complète ou sécurité seule en unité transitoire, avec étapes préalables fournies par le produit
  (ex. mode maintenance), redémarrage nécessaire, nouvelle recherche ; redémarrage différé de 10 secondes.
- `cortex` : agent Cortex XDR. Contrôle de l'archive avant tout (fichiers ordinaires, chemins relatifs, un .rpm au
  nom sûr et un cortex.conf, tailles bornées, rpm -K), extraction dans un dossier 0700, installation
  (`/etc/panw/cortex.conf` puis `rpm -i`/`-U`) en unité transitoire, état (paquets, services, cytool, journal).
  `version` vaut « version-release ».
- `dns_tool` : outil DNS (serveur au choix, UDP/TCP, récursion ou autorité, DNS sur HTTPS), bibliothèque et
  commande JSON.
- `system` : commandes, unités transitoires, fin de journal, empreintes, écriture atomique.
- Mode `dev=True` (tests des produits sans root) : ni rpm, ni dnf, ni systemd.

## 0.1.1 — 2026-12-18

- Comptes de service : une règle sudo limitée à une commande (ex. `rpadmin ALL=(root) NOPASSWD: /usr/local/sbin/rpadmin-helper *`)
  ne fait plus un administrateur ; seules les règles `ALL` comptent.
- Clés à commande forcée (`command="…"`) marquées `forced` : elles ne comptent pas comme clé d'administrateur pour
  le garde-fou du durcissement, et `key-remove` refuse de les retirer (clé d'un outil, ex. lien entre nœuds ARP).

## 0.1.0 — 2026-12-18

- Module SSH : inventaire (`sshd -T`, comptes avec shell ou clés, état du mot de passe, sudo, clés autorisées
  avec type, taille, empreinte et origine, connexions réussies et échecs sur 30 jours), constats classés
  (critique, avertissement, information) avec la correction proposée, note sur 100.
- Ajout et retrait de clés autorisées (droits et contexte SELinux corrigés, pas de clé pour root, RSA < 3072 et
  DSA refusées).
- Durcissement « clé uniquement » (root et mots de passe interdits, essais limités, tunnels et X11 coupés) avec
  garde-fou : refusé sans compte sudo muni d'une clé, ou sans connexion par clé de ce compte dans le journal des
  30 derniers jours (sauf confirmation explicite) ; `sshd -t` avant rechargement.
- Génération de clés ed25519 pour un administrateur : OpenSSH et PuTTY (.ppk v3), contrôlées avec `puttygen`.

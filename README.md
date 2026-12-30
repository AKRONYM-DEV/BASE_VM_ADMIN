# BASE_VM_ADMIN

Socle commun des appliances d'administration AKRONYM (**ACM**, **ARP**) : ce qui est identique d'un produit à
l'autre est écrit, testé et corrigé une seule fois ici, puis embarqué par chaque produit.

## Contenu

| Module | Rôle | Exécution |
|---|---|---|
| `base_vm_admin/ssh_admin.py` | Inventaire de l'accès SSH (sshd effectif, comptes, mots de passe, sudo, clés autorisées, connexions et échecs), constats classés avec correction, ajout/retrait de clés, durcissement « clé uniquement » avec garde-fou anti-blocage | root, via l'outil privilégié du produit ; Python standard, sortie JSON |
| `base_vm_admin/sshkeys.py` | Paire de clés ed25519 générée pour un administrateur, remise une fois : OpenSSH et PuTTY (.ppk v3) | compte de service de l'application ; rien n'est conservé |
| `base_vm_admin/os_updates.py` | Mises à jour Rocky Linux : recherche avec avis de sécurité, mise à jour complète ou sécurité en tâche de fond, redémarrage nécessaire, redémarrage | root, importé par l'outil privilégié du produit |
| `base_vm_admin/cortex.py` | Agent Cortex XDR : contrôle strict de l'archive (.rpm + cortex.conf), extraction, installation, état | root, importé par l'outil privilégié du produit |
| `base_vm_admin/dns_tool.py` | Outil DNS : serveur au choix, UDP/TCP, récursion ou autorité, DNS sur HTTPS | tout compte ; bibliothèque ou commande JSON |
| `base_vm_admin/oidc.py` | Connexion OpenID Connect : formulaire, requête PKCE, découverte, échange du code, vérification du jeton, rôles admin / lecteur, diagnostic des erreurs pour le journal SSO | processus de l'application ; dépend de `cryptography` |
| `base_vm_admin/support.py` | Support et diagnostic : archive avec rapport de constats, mode debug temporaire, capture PCAP bornée ; profil propre au produit | root (outil privilégié ou unité transitoire) |
| `base_vm_admin/setup_assistant.py` | Assistant d'installation temporaire (`https://IP:9443/`) : code d'accès, réseau avec retour arrière, disque, vTPM, suivi, remise unique des clés | root, service systemd temporaire ; Python 3.12 |
| `base_vm_admin/system.py` | Commandes, unités systemd transitoires, journaux, empreintes | utilisé par les modules ci-dessus |

Python 3.9+, bibliothèque standard uniquement ; `ssh-keygen` (openssh), `dnf`, `rpm`, `systemd-run` selon les modules ; `cryptography` pour `oidc` uniquement. Testé sous Rocky Linux 10.

## Intégration dans un produit

Copie figée par version (pas de sous-module ni de paquet) : la release du produit embarque le code du
socle, et l'OVA fonctionne hors ligne. Voir [docs/integration.md](docs/integration.md).

## Versions

Une étiquette `vX.Y.Z` par version ; [CHANGELOG.md](CHANGELOG.md).

## Appliance commune

`appliance/` fabrique une OVA unique (choix du produit dans le navigateur après actualisation du catalogue, un seul par VM, sans
Internet chez le client). Avec Internet, le premier démarrage actualise le
catalogue depuis BASE_VM_ADMIN public, puis propose une release du dépôt privé choisi (clé SSH de
déploiement propre à la VM). Pas de jeton GitHub embarqué. Voir [docs/appliance.md](docs/appliance.md).

Sur une Rocky Linux 10 x86_64 neuve (Proxmox, KVM, Hyper-V, physique…), utiliser
`appliance/installer-rocky.sh` : même catalogue,
mêmes clés de déploiement, sans OVA ni outils VMware, avec choix facultatif d’un disque de sauvegarde. En réinstallation, l’ancien disque ARP/ACM peut être détecté, consulté en lecture seule et remonté sans formatage (OVA ou Rocky). Voir [installation directe](docs/appliance.md#installation-directe-sur-rocky-linux).

Depuis 0.7.0, le catalogue web propose aussi AkroSOC en ligne. Les versions ne sont plus signées depuis 0.7.8 : reconstruire les OVA plus anciennes.

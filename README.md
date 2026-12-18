# BASE_VM_ADMIN

Socle commun des appliances d'administration AKRONYM (**ACM**, **ARP**) : ce qui est identique d'un produit à
l'autre est écrit, testé et corrigé une seule fois ici, puis embarqué par chaque produit.

## Contenu

| Module | Rôle | Exécution |
|---|---|---|
| `base_vm_admin/ssh_admin.py` | Inventaire de l'accès SSH (sshd effectif, comptes, mots de passe, sudo, clés autorisées, connexions et échecs), constats classés avec correction, ajout/retrait de clés, durcissement « clé uniquement » avec garde-fou anti-blocage | root, via l'outil privilégié du produit ; Python standard, sortie JSON |
| `base_vm_admin/sshkeys.py` | Paire de clés ed25519 générée pour un administrateur, remise une fois : OpenSSH et PuTTY (.ppk v3) | compte de service de l'application ; rien n'est conservé |

Python 3.9+, bibliothèque standard uniquement, `ssh-keygen` (openssh). Testé sous Ubuntu et Rocky Linux 10.

## Intégration dans un produit

Copie figée par version (pas de sous-module ni de paquet) : la release du produit embarque et signe le code du
socle, et l'OVA fonctionne hors ligne. Voir [docs/integration.md](docs/integration.md).

## Versions

Une étiquette `vX.Y.Z` par version ; [CHANGELOG.md](CHANGELOG.md).

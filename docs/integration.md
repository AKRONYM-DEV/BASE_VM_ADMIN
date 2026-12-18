# Intégrer BASE_VM_ADMIN dans un produit

1. **Copie figée** : le produit copie `base_vm_admin/` d'une étiquette du socle dans son propre dépôt (ARP :
   `app/base_vm_admin/`) avec un script de synchronisation qui note la version (`BASE_VERSION`). La copie n'est
   jamais modifiée dans le produit : toute correction se fait ici, puis une nouvelle version est recopiée.
2. **Côté root** : l'outil privilégié du produit (helper, broker…) lance
   `python3 -I <app>/base_vm_admin/ssh_admin.py <commande>` avec un environnement minimal, relaie l'entrée
   standard (clé publique) et la sortie JSON. Arguments validés par le produit avant l'appel.
3. **Côté interface** : `sshkeys.generate(commentaire)` dans le processus de l'application (compte de service) ;
   la clé privée est remise une fois puis oubliée ; la clé publique est posée sur chaque nœud par `key-add`.
4. **Cluster** : l'inventaire et les actions sont locaux à un nœud ; le produit les exécute sur chaque nœud
   (même clé publique posée partout, même durcissement).
5. **Fichier de durcissement** : propre au produit (`/etc/ssh/sshd_config.d/00-<produit>-hardening.conf`), passé
   à `harden`.

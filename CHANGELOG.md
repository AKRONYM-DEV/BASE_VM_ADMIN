# Journal des versions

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

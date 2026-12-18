# Journal des versions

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

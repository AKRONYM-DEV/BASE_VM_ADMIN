# Politique de signature des versions

Le mode Production est le comportement par défaut, y compris si le fichier de
politique locale est absent ou invalide. Le socle public BASE_VM_ADMIN reste
obligatoirement signé, indépendamment du mode des produits.

Pour les VM de test déjà installées, mettre d'abord à jour vers la dernière
release de transition signée, puis ouvrir Administration > Sécurité > Signature
des versions. Choisir Pilote / bêta et confirmer explicitement. Dans ACM,
sélectionner le canal bêta et effectuer ce réglage sur chacun des nœuds.
Pour une nouvelle installation, choisir Pilote / bêta dans le catalogue HTTPS.

Le mode pilote autorise les tags Git légers ou annotés sans signature depuis le
dépôt privé officiel AKRONYM-DEV du produit par SSH (clé de déploiement et clé
d'hôte GitHub épinglée). Il ne permet pas de publier des mises à jour non signées
sur le canal stable d'ACM ni de contourner une signature invalide. Le tag doit
correspondre exactement au fichier VERSION du commit. Le mode pilote réduit la
protection contre une compromission du dépôt : il est réservé au laboratoire.

La politique est locale à chaque VM, conservée lors d'une mise à jour, et n'est
pas héritée d'une sauvegarde. Les signataires existants ne sont pas supprimés.
Revenir à Production dans le même menu avant d'installer les releases stables.
Sur les installations hors OVA, configurer au besoin le fichier de signataires
publics `/etc/akronym-appliance/signataires-versions` (propriétaire root,
non modifiable par groupe/autres) au format Git allowedSignersFile, une clé SSH
publique de signature par ligne :

```
akronym namespaces="git" ssh-ed25519 CLE_PUBLIQUE_DE_SIGNATURE
```

Ne jamais recopier la clé privée de signature sur les VM. Les clés SSH de
déploiement restent distinctes et en lecture seule sur GitHub.

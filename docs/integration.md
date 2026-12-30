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

## Mises à jour, Cortex, DNS (0.2.0)

Modules importés par l'outil root du produit (paquet `base_vm_admin` chargé depuis la copie figée) :

- **Mises à jour** : `os_updates.check(état)`, `status(état, journal, unité)`,
  `start_upgrade(portée, unité, journal, commande_de_recherche, before=[...], busy_units=[...])`,
  `reboot(journal, busy_units)`. Le produit garde son orchestration : mode maintenance (étapes `before`),
  verrou du cluster, noms d'unités et chemins (ex. ACM `acm-os-upgrade`, ARP `rpadmin-os-upgrade`).
- **Cortex** : `cortex.check(archive, sha256, dossier)`, `start_install(dossier, unité, journal)`,
  `status(dossier, unité, journal)`. Le dépôt de l'archive (envoi HTTP, transfert au pair) reste au produit.
- **DNS** : `dns_tool.lookup(...)` dans l'application, ou `python3 -I dns_tool.py NOM TYPE SERVEUR PORT udp|tcp 1|0`.
- Les erreurs présentables sont des `system.TaskError` (`cortex.CortexError` en dérive) : message prêt à afficher.

## SSO OpenID Connect (0.3.0)

`oidc` tourne dans l'application (pas dans l'outil root). Le produit garde :

- la **configuration** et le **secret client** (ACM : PostgreSQL et chiffrement OpenBao ; ARP : settings.json
  répliqué) ;
- les **connexions en attente** : `authorization_request()` donne l'URL et les valeurs ; le produit conserve
  `digest(state)`, `digest(binding)`, `nonce`, `verifier` 10 minutes, pose `binding` en cookie, et au retour
  contrôle `valid_state()` puis compare les empreintes ;
- les **sessions**, cookies et pages.

Échange : `exchange_code(config, secret, code, verifier, nonce, redirect_uri)` -> revendications vérifiées ;
`authorized()` -> (utilisateur, rôle). Journal SSO : une ligne par étape (`STAGES`), motif d'erreur, et
`diagnose(motif)` affiché à côté pour l'administrateur.

## Support et diagnostic (0.4.0)

Le produit garde un `support.py` court : un `Profile` (nom, dossier `/run/<produit>-support`, préfixe des unités,
commande qui relance ce fichier, groupe lecteur éventuel, commandes, journaux, fichiers, paquets, services,
constats et ajouts propres) et `main(Support(profil), sys.argv[1:])`. Les pages et le transport (socket système
d'ACM, helper d'ARP) restent au produit. `Bundle` (passé au crochet `extra`) offre `probe()`, `command()`,
`add_text()` (masquage appliqué), `findings` et `outputs`.

## Certificat HTTPS (0.7.3)

`tls_admin.validate(fullchain_pem, private_key_pem, fqdn)` vérifie la paire serveur,
le nom, les dates et la chaîne fournie (CA privée explicitement fournie autorisée).
`tls_admin.describe(path)` renvoie seulement les informations et la chaîne publique.
L'application conserve son contrôle d'accès, son transport privilégié, les permissions,
la publication atomique, le redémarrage et le retour arrière spécifiques au produit.


## Interface commune (0.7.4)

Le socle détient désormais le rendu graphique commun : `base_vm_admin/common_ui.py`, les
ressources `base_vm_admin/ui_assets/` (CSS et logo AKRONYM inchangés depuis ARP 0.30.2,
commit `8b53b3f4311c5af86a7c15d3b2dca67a1dd8e70f34fd9c8e95e905e5bdecd847`)
et les options communes complémentaires. Ne pas redéfinir la palette dans les produits.

- Embarquer le module et le dossier entier de ressources à partir d'une version figée du socle.
- Servir les ressources locales autorisées par `common_ui.ASSET_TYPES` et `common_ui.asset(name)`.
- Utiliser `common_ui.document(title, body, product=..., name=..., subtitle=..., version=...,
  node=..., csrf=..., sections=..., active=...)` pour le bandeau, les onglets, le contenu et le pied de page.
- Utiliser `common_ui.admin_tiles(routes, states=..., descriptions=...)` pour conserver les mêmes
  libellés, ordre et composants d'administration. Les routes et droits d'accès restent vérifiés
  côté produit. Les entrées non raccordées restent non interactives.
- Les fragments HTML métier sont produits et échappés par l'application ; sessions, CSRF, SSO,
  permissions et opérations privilégiées restent contrôlés par les produits.

ARP 0.30.3, ACM 0.27.0-beta.23 et AkroSOC 0.3.1 utilisent ce moteur dans leurs nouveaux kits.
ARP conserve ses gabarits Jinja métier et son JavaScript : le bandeau, la navigation, le pied de
page et le catalogue sont rendus par les fonctions partagées. ACM conserve ses styles métier
(PKI, certificats, appareils, etc.) et ajoute `shell_css()` pour aligner le chrome et le menu.
Les comptes, CSRF, droits lecteur/admin, annotations de portée cluster et routes restent propres au produit.
Les entrées non applicables peuvent être masquées (`hidden`), et les entrées spécifiques
ajoutées (`extra`), sans modifier les libellés communs.

## Contrôles et support

`diagnostics.snapshot(engine, mode, services=...)` utilise les commandes bornées du moteur
Support, en lecture seule ; les modes réseau, sécurité et vérification de l'installation sont
fermés et les unités proviennent du profil statique du produit. Le mot « conforme » ne vaut que
pour le contrôle effectué (pas une certification de sécurité).
AkroSOC raccorde également `support.Profile` et `Support.dispatch` (archive, debug temporaire,
PCAP tronqué, suppression et expiration). Le broker privilégié expose uniquement des opérations
fermées ; l'interface lit des exports temporaires de root avec validation de propriétaire et
permissions. Jamais de contenu de base client dans l'archive.
Ne pas confondre les diagnostics en lecture seule avec une modification du réseau ou une
protection active des secrets. Les mécanismes de configuration, sauvegarde/restauration,
SSO et haute disponibilité existants restent spécifiques aux produits jusqu'à leur migration validée.

## Administration applicative (0.7.6)

- `acm_client.configuration(values, current)` et `fetch(config, hostname, known)` : abonnement Web TLS ACM, HTTPS avec validation de CA, jeton conservé seulement sur la même destination, contrôle de l'empreinte et de la paire TLS. Le produit doit installer la paire transactionnellement.
- `backup_crypto.generate()`, `encrypt_file()`, `decrypt_file()` : moteur AKBK1 commun chiffré par blocs, authentification des métadonnées et fin d'archive. Le produit doit définir un périmètre d'archives strict, vérifier la restauration et conserver la clé publique. La clé privée est remise une seule fois à l'administrateur. Nécessite le paquet Python cryptography. Ne pas confondre AKBK1 et les formats historiques ARP/ACM.
- `notifications.parse_form()`, `dispatch()`, `send_push()` : validation commune et transports SMTP, Teams, SNMP et PRTG. Le produit conserve l'état des contrôles et rappels ; ne jamais publier les champs secrets.
- `notifications` est utilisé par les trois produits depuis 0.7.9 (`context()` décrit l'émetteur ; ACM déchiffre ses secrets par OpenBao juste avant l'envoi). `acm_client` et `backup_crypto` ne servent encore qu'à AkroSOC : les archives historiques ARP et ACM doivent rester restaurables.

## Catalogue d’administration unique (0.7.6)

Le fichier `base_vm_admin/admin_catalog.py` est la seule source des **25 entrées** :
clé stable, libellé, description, moteur, périmètre (tous les produits, produits
spécifiques, exclusion, cluster), routes historiques et visibilité des lecteurs.
Le code du produit choisit son profil ; le navigateur ne peut pas le sélectionner.

```python
from base_vm_admin import admin_catalog, common_ui

# ARP : role = session validée ; states = états des routes remontés par le produit.
html = common_ui.product_admin_tiles("ARP", role=role, cluster=has_peer, route_states=states)
# ACM : seule l'annotation HA et les états de fonctionnement sont fournis localement.
routes = admin_catalog.route_map("ACM", cluster=has_peer)
html = common_ui.product_admin_tiles("ACM", cluster=has_peer, passive=is_secondary,
                                     states=states_by_key, annotations=scope_badges)
# AkroSOC ou future appliance : les routes non raccordées ne sont pas affichées.
html = common_ui.product_admin_tiles("AKROSOC")
```

| Entrée/capacité | ARP | ACM | AkroSOC |
|---|---|---|---|
| HTTPS, SSH, DNS, Cortex, alertes, sauvegardes, sécurité, support, mises à jour, comptes, historique | Oui | Oui | Oui |
| Configuration réseau | Oui | Oui | Oui (autonome) |
| Accès HTTPS, SSO, journal SSO | Oui | Oui | Oui |
| Contrôle de l'installation | Oui | Oui | Oui |
| Certificats depuis ACM | Oui | Non applicable | Oui |
| EDL, connecteur de collecte AkroSOC | Oui | Non applicable | Non applicable |
| PKI/ACME, coffre OpenBao, journal d'audit séparé | Non applicable | Oui | Non applicable |
| Synchronisation et haute disponibilité dédiées | Non applicable (HA dans ses écrans réseau/métier) | Cluster uniquement | Non applicable |

`entries(product, include_missing=True)` permet de connaître les capacités non raccordées.
Elles ne sont pas remplacées par une route fictive ; jamais de menu d'un autre produit.
La restriction d'une entrée n'est **pas** une autorisation HTTP/root. Les handlers authentifiés
doivent toujours vérifier les rôles, le CSRF, la confirmation sensible et la portée HA.
Le profil ACM secondaire conserve les états et les annotations « Local / Cluster / Mixte » ;
les opérations primaires continuent de passer par le mécanisme de navigation historiquement prévu.

### Composants communs, adaptateurs

`admin_operations.py` (0.7.9) contient `alerts_body`, `https_body` et `updates_body`. Le produit fournit l'état et une
fonction qui donne, pour chaque opération, la route et les champs cachés, ou `None` si elle n'est pas permise.
`admin_accounts.py` (0.7.14) : `users_body` et `account_body`, d'après ARP. Stockage, politique et droits restent dans le produit.
`admin_system.py` (0.7.15) : réseau, accès HTTPS, sauvegardes, certificats depuis ACM, sécurité et historique, d'après ARP. Une capacité absente
du produit ne s'affiche pas. `access_policy()` traduit la zone de texte pour les politiques à deux modes : une liste vide n'ouvre jamais l'accès.

Parcours de mise à jour : ACM fait référence. Le produit masque toutes les actions pendant une opération, tient un
historique avec résultat et sert `/static/admin-refresh.js` (sauf si sa politique interdit les scripts, comme ACM).
`screen_guard.violations()` est à lancer dans les tests de chaque produit : il échoue si un écran commun est redessiné.

`admin_pages.py` contient les écrans autonomes et les formulaires (sans FastAPI, état de base
ni appels root) : DNS, SSH, certificats HTTPS et abonnements ACM, notifications, sauvegardes AKBK1,
import Cortex, mises à jour, support, contrôles, compte local, SSO et journal SSO,
politique HTTPS simple et variante reverse-proxy. Les paramètres sont des états filtrés,
un dictionnaire de session limité à `csrf`, et des routes statiques ; le produit conserve
les contrôleurs et les transports vers ses helpers. Les fragments de confirmation fournis par
l'adaptateur doivent être déjà échappés et provenir du code serveur. Ne jamais transmettre de
secret enregistré à une vue et ne jamais inférer une autorisation d'une tuile affichée.

Les formulaires de transfert utilisent `ui_assets/admin-upload.js`, servi comme
`/static/admin-upload.js`. Les endpoints d'import restent bornés et authentifiés côté produit.
`access_policy.py` centralise la validation CIDR stricte. `network.py` valide les paramètres
IPv4/IPv6/DNS/NTP et construit les arguments NetworkManager, sans exécuter de commande.
ARP conserve ses transactions réseau, snapshots, Keepalived et rollback ; ACM conserve
ses mécanismes HA PostgreSQL/OpenBao, AkroSOC ses données SQLite.

Pour ajouter un produit, déclarer son profil de routes et capacités **dans ce seul catalogue**,
raccorder les handlers aux moteurs et vues communs et tester les rôles/liaisons. Une fonction
particulière (p. ex. EDL) a une seule déclaration dans `FEATURES` et un adaptateur métier.
Le paquet est toujours figé à un commit du socle ; ne pas télécharger du code public à
l'exécution d'une VM. Ne jamais copier les secrets, bases client ou code métier privé dans le socle.

**Règle des écrans communs (0.7.8)** : mêmes titres, mêmes blocs, même ordre et mêmes textes dans tous les
produits. Un bloc sans objet pour un produit est masqué par un paramètre, jamais redessiné dans le produit.
Le menu est groupé par `GROUPS` : toute nouvelle fonction doit y être placée, dans un seul domaine.
Écrans migrés dans les trois produits : SSH, Cortex, Support, Contrôle de l'installation, DNS, SSO. Chaque produit garde un test
vérifiant qu'il utilise cet écran et ne contient plus de version locale.

État de migration : toutes les listes de menus sont communes ; les vues génériques
sont consommées par AkroSOC, DNS/SSO/journal/accès par ARP, SSO/accès par ACM.
Les vues historiques de certains modules ARP/ACM conservent leurs formulaires et leurs
contrats propres, notamment sauvegardes/format, notifications, réseau éditable, HA, gestion
de comptes et PKI. On ne remplace pas un mécanisme historisé en production par un autre
simplement pour uniformiser le menu. Leur migration doit conserver les capacités et formats.


### Profil autonome (0.7.7)

Les trois nouveaux modules `appliance_identity`, `appliance_access` et
`appliance_network` s'ajoutent aux moteurs historiques, sans migration des produits
ARP/ACM. Le premier fournit TOTP et anti-rejeu ; le second applique uniquement une
table nftables désignée par le profil (ne supprime pas les règles du pare-feu tiers).
Le dernier conserve un instantané root du profil NetworkManager et du fichier Chrony,
avec confirmation explicite et surveillance systemd périodique pour rétablir les
réglages à expiration. Les formulaires associés sont dans `admin_pages.py`.
Le profil AkroSOC raccorde toutes ses 17 entrées ; historique des paramètres non secrets
et audit, restauration globale par sauvegarde chiffrée. Les tests réseau réels restent
à exécuter sur une VM Rocky Linux.

## Pare-feu (0.7.22)

`firewall.snapshot(port)` côté root, puis `admin_system.firewall_body([(nœud, état)])` sous l'écran Accès HTTPS. `port` seulement si
firewalld ouvre le port à tous et que le produit filtre lui-même (AkroSOC). ACM et ARP écrivent des règles par réseau : appel sans `port`.
`open_port` s'appelle après la mise en place du filtre du produit, jamais avant.

## Composants inutiles (0.7.23)

Côté root : `cleanup.status(état, unité)` pour l'écran, `cleanup.count()` pour le menu, `cleanup.start(empreinte, state=…, unit=…, log=…,
services=[…], busy_units=[…])`. `services` : unités du produit à retrouver actives. Le produit transmet l'empreinte affichée sans la modifier.
`plan["openings"]` : services firewalld sans usage, fermés par la même action. L'empreinte couvre les paquets et ces ouvertures.

## Accès SSH dans les sauvegardes (0.7.24)

`ssh_backup.collect(profil)` au moment de la sauvegarde, dans l'archive chiffrée uniquement ; `ssh_backup.restore(données, profil, client)` une fois le produit
restauré, et afficher les lignes renvoyées. Le service qui sauvegarde doit pouvoir lire `/home` et `/root` (`ProtectHome=read-only`), celui qui restaure doit
pouvoir y écrire : sinon, lancer `python3 -I ssh_backup.py restore PROFIL` par `systemd-run --wait --pipe`.

## Assistant d'installation (0.7.27)

`setup_assistant` porte toute la page temporaire. Le produit écrit un petit fichier qui crée un `setup_assistant.Produit` et appelle
`principal(produit, fichier, sys.argv[1:])` ; exemple complet : `install/assistant.py` d'AkroKet.

- `commande(valeurs, dossier)` renvoie la commande d'installation et ses variables. Le mot de passe est dans `dossier/mot-de-passe` (0600), jamais en argument.
  L'installateur dépose ses clés dans ce même dossier (mémoire, effacé à la fin) et `cles(dossier)` les renvoie pour affichage unique.
- L'installateur écrit `[Nom] étape` à chaque étape, puis `NON …` ou `AVIS …` pour les points à reprendre. Il ne doit pas recharger firewalld : le port 9443 n'est ouvert qu'en mémoire.
- `champs` et `controler` ajoutent les réglages propres au produit. `compte` : compte Linux créé verrouillé par le choix de produit, dont l'assistant demande le mot de passe.
- Non couvert : nœud 2 et échange de clés d'un cluster (ACM, ARP), désinstallation (ACM).

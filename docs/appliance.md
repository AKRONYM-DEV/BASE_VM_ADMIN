# Appliance AKRONYM commune (ACM ou ARP)

**Une seule OVA pour les produits AKRONYM**, pour vSphere (ESXi 7.0 et ultérieur, matériel `vmx-17`), installable
**sans accès Internet** : les kits hors ligne d'ARP et d'ACM (RPM Rocky, wheels Python, OpenBao, code à
l'étiquette) sont dans l'image. Le produit est choisi au déploiement ; **un seul produit par VM** :
ARP est exposé (DMZ), ACM détient l'autorité de certification et les clés privées (réseau interne).
À partir de 0.6.0, l'OVA peut également découvrir les futurs produits au premier démarrage et télécharger une
version publiée depuis le dépôt privé du produit. Le catalogue est le sélecteur de la dernière release stable
signée du dépôt public BASE_VM_ADMIN ; le socle n'écrase pas l'ancien sélecteur embarqué.

Sur un autre hyperviseur (KVM, Proxmox, Hyper-V…) ou un serveur physique, installer Rocky Linux 10 x86_64
(10.3 recommandé), puis utiliser l'[installateur universel Rocky](#installation-directe-sur-rocky-linux).
L'OVA reste spécifique à vSphere ; l'installateur direct n'a besoin d'aucun outil VMware.

| | |
|---|---|
| Matériel | 2 vCPU, 4 Go, UEFI, PVSCSI, VMXNET3 ; réduire à 2 Go pour ARP si besoin, après déploiement |
| Disques | système 40 Gio (`vg_akronym`) ; sauvegardes 20 Gio, préparé au premier démarrage selon le produit |
| Comptes | `root` verrouillé ; `arpadmin` ou `acmadmin` (sudo) créé selon le produit, mot de passe dans l'assistant |
| Contenu | `/opt/arp-kit` et `/opt/akronym-cm-kit` (celui du produit non choisi est supprimé au premier démarrage) |

## 1. Fabriquer l'OVA (AKRONYM, sur votre hôte KVM)

Sur l'hôte Rocky/Cockpit (KVM, AVX2), avec Internet pendant la fabrication :

```bash
dnf install virt-install libvirt-daemon-kvm qemu-img xorriso edk2-ovmf git openssh-clients
systemctl enable --now libvirtd
git clone https://github.com/AKRONYM-DEV/BASE_VM_ADMIN.git
git clone git@github.com:AKRONYM-DEV/REVERSE-PROXY.git && git -C REVERSE-PROXY fetch --tags
git clone git@github.com:AKRONYM-DEV/ACM.git && git -C ACM fetch --tags
# ISO Rocky Linux 10.3 x86_64 dans /var/lib/libvirt/images/
sudo bash BASE_VM_ADMIN/appliance/construire-ova.sh --iso /var/lib/libvirt/images/Rocky-10.3-x86_64-boot.iso \
    --arp REVERSE-PROXY --arp-tag v0.28.5 --acm ACM --acm-tag v0.27.0-beta.21
```

Les étiquettes doivent contenir `appliance/kit.sh` (ARP 0.28.5, ACM 0.27.0-beta.21 et ultérieures). Le script
installe Rocky dans une VM jetable (30 à 45 minutes), y prépare les deux kits par le `appliance/kit.sh` de chaque
produit, puis écrit `sortie-ova/akronym-appliance-arpX-acmY.ova` et son empreinte `.sha256`.
Mêmes options que les OVA de chaque produit (`--sortie`, `--garder`, `--rocky`, `--methode`, `--travail`), plus
`--arp-origine` / `--acm-origine` (dépôts des mises à jour ; défaut : origine des clones).

### Activer le catalogue et les téléchargements GitHub

La fabrication actuelle conserve toujours les kits ARP et ACM. Pour activer les téléchargements au premier
boot, préparer une **clé SSH de signature des releases**, distincte des clés de déploiement des VM. Elle reste
sur le poste de publication AKRONYM, jamais dans l'OVA ou GitHub (seule sa partie publique est embarquée).
Par exemple, une fois :

```bash
ssh-keygen -t ed25519 -C akronym-release -f ~/.ssh/akronym-release-signing
```

Conserver une sauvegarde protégée de cette clé. Dans chaque dépôt (BASE_VM_ADMIN, REVERSE-PROXY, ACM et futurs
produits), configurer Git pour signer les nouveaux tags. Exemple pour BASE_VM_ADMIN :

```bash
git -C BASE_VM_ADMIN config gpg.format ssh
git -C BASE_VM_ADMIN config user.signingkey "$HOME/.ssh/akronym-release-signing"
git -C BASE_VM_ADMIN tag -s v0.6.0 -m "BASE_VM_ADMIN 0.6.0"
git -C BASE_VM_ADMIN push origin refs/tags/v0.6.0
```

Créer le tag sur le commit validé dont `VERSION` vaut exactement `0.6.0` ; ne jamais recréer/modifier un tag déjà
publié. Procéder de même pour les futures releases de chaque produit, y compris les tags bêta si souhaité.
Un tag léger, non signé, signé par une clé inconnue, ou dont `VERSION` diffère est refusé pour l'installation
en ligne. Le dernier tag stable (ou bêta si demandé pour le produit) est proposé ; une release non valide n'est
pas exécutée, même si le serveur est accessible.

Ajouter à la commande de fabrication :

```bash
--signataires "$HOME/.ssh/akronym-release-signing.pub"
```

Le fichier peut contenir plusieurs clés publiques SSH, une par ligne (rotation planifiée). **Sans cette
option, l'OVA fonctionne comme en 0.5.0, exclusivement avec les kits embarqués.** Ne pas placer dans ce fichier
la clé privée, ni une clé de déploiement. Une OVA déjà fabriquée sans ce mécanisme doit être reconstruite une
fois ; les suivantes pourront charger le nouveau catalogue sans reconstruction, dans la limite de la
compatibilité de Rocky Linux, du matériel virtuel et des signataires embarqués.

## 2. Déployer

Dans vCenter : **Déployer un modèle OVF**. Étape **Personnaliser le modèle** : réseau commun
(nom d’hôte, IPv4/CIDR, passerelle, DNS, domaine de recherche et NTP) et mode catalogue (Automatique / Hors ligne).
Les nouvelles OVA n’ont plus de propriété Produit ni de propriétés spécifiques ARP/ACM. Le vTPM demeure
recommandé pour ARP et requis pour ACM en déverrouillage automatique. ESXi seul : réseau saisi en console si nécessaire.

## 3. Premier démarrage

1. **Réseau et catalogue** : DHCP ou IPv4 statique OVF/console. En mode automatique, recherche du dernier tag
   stable de BASE_VM_ADMIN sur GitHub public, vérification de sa signature et exécution de son sélecteur.
   Pas de `git pull main` en root. Une OVA 0.6.0 créée avec les mêmes signataires charge le nouveau catalogue
   dès la publication de la release signée `v0.7.0`, sans reconstruction. Sans réseau Internet, secours embarqué ;
   si l’OVA est ancienne et ne peut pas récupérer la 0.7.0, l’ancien sélecteur console reste disponible.
2. **Choix du produit dans le navigateur** : ouvrir l’adresse `https://IP_VM:9443/` affichée en console, vérifier
   l’empreinte du certificat temporaire, saisir le code court `XXXX-XXXX`, comme dans ARP/ACM (majuscules ou minuscules, tiret facultatif).
   Une session HTTPS protégée évite de ressaisir le code ; 20 tentatives au maximum. Filtre IPv4/CIDR administrateur facultatif ;
   expiration à 30 minutes d’inactivité (jusqu’à trois heures pour les tâches longues). Choisir ARP, ACM, AkroSOC ou un futur produit du catalogue signé. Un ancien `vm.role`
   ou `--produit` ne fait que présélectionner : confirmation web obligatoire.
3. **Clé GitHub par VM** : choisir GitHub et le canal, copier la clé publique affichée et la déclarer dans
   **Settings > Deploy keys > Add deploy key**, sans Allow write access. Tester l’accès dans le navigateur.
   La clé privée reste dans `/root/.ssh/` (`arp_deploy`, `acm_deploy`, `akrosoc_deploy`).
4. **Préparation du kit** : confirmer la version proposée. La signature et VERSION sont vérifiées avant
   exécution du kit ; suivi automatique et diagnostic dans le navigateur, bouton Réessayer sans nouveau code. Aucun formatage ni nettoyage
   avant que le kit soit prêt. ARP/ACM peuvent aussi utiliser leur kit embarqué, sur confirmation.
5. **ARP/ACM** : poursuivre sur console locale pour la préparation ou restauration du disque, puis dans
   l’assistant du produit (voir son `docs/appliance-ova.md`). Les protections existantes sont conservées.
   **AkroSOC** : aucun disque supplémentaire modifié ; poursuivre dans la même session web,
   saisir le FQDN, les deux mots de passe et les IPv4/CIDR d’administration et des collecteurs ARP.
   Suivi des étapes et erreurs dans le navigateur ; aucun écrasement d’installation partielle.
   AkroSOC nécessite une release signée 0.2.1+ et l’accès aux dépôts Rocky/PyPI ; il sera accessible sur 8443.
   La restauration complète et les mises à jour intégrées d’AkroSOC restent à développer.


La clé de déploiement n'expire pas automatiquement et donne accès en lecture au code du dépôt. Supprimer sa
déclaration GitHub à la décommission de la VM ou en cas de compromission. En cluster, une clé par nœud.
La signature du premier démarrage ne remplace pas les mécanismes de vérification des mises à jour des produits
après installation (à configurer dans chaque produit). Le port SSH 22 et l'accès aux dépendances peuvent
être indisponibles chez certains clients ; l'installation hors ligne reste alors le secours.

Le choix est définitif pour la VM (`/etc/akronym-appliance/produit`). Pour l'autre produit : redéployer l'OVA.

## Installation directe sur Rocky Linux

Pour les infrastructures hors VMware : une installation **neuve et dédiée** de Rocky Linux 10 x86_64
(minimale, version 10.3 recommandée), avec NetworkManager, une adresse IP, une passerelle, DNS, SELinux
Enforcing et firewalld actif. Prévoir une seule carte Ethernet connectée, sans pont, VLAN ni bond dans
l’OS invité (limite des assistants ARP et ACM actuels). Une console locale, graphique ou série Linux,
doit rester accessible.
Dimensionner la machine comme pour l'OVA ; prévoir un vTPM si ACM doit déverrouiller automatiquement son
coffre. Ce script n'est pas destiné aux conteneurs ni aux installations de produits déjà en service.

Le point d'entrée est `appliance/installer-rocky.sh`. Le script installe les dépendances communes (dont
Git, Python, OpenSSH et createrepo_c), installe le sélecteur commun, consulte la dernière release stable
signée du catalogue public, puis lance **le même parcours de sélection et de clé GitHub** que l'OVA. Il
télécharge le kit du produit privé sélectionné ; il n'existe pas de kit de secours embarqué sur une Rocky
neuve. Le réseau actuel sert au téléchargement, sans reconfiguration DHCP ou OVF par le socle.

### Récupérer le script en vérifiant sa provenance

Depuis AKRONYM, communiquer à l'opérateur la **clé publique de signature** par un canal de confiance
indépendant du téléchargement. Ne copier aucune clé privée de signature sur la VM.
Par exemple, placer la clé publique dans `~/akronym-release-signing.pub`, puis, une fois la version 0.6.0
publiée avec un tag SSH signé, depuis la console de la nouvelle Rocky :

```bash
sudo dnf -y install git openssh-clients
(
    set -e
    git clone --no-checkout https://github.com/AKRONYM-DEV/BASE_VM_ADMIN.git BASE_VM_ADMIN
    SIGNERS=$(mktemp)
    trap 'rm -f -- "$SIGNERS"' EXIT
    awk 'NF && $1 !~ /^#/ {printf "akronym namespaces=\"git\" %s %s\n", $1, $2}' "$HOME/akronym-release-signing.pub" > "$SIGNERS"
    test -s "$SIGNERS"
    git -C BASE_VM_ADMIN -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$SIGNERS" verify-tag refs/tags/v0.6.0
    git -C BASE_VM_ADMIN checkout --detach refs/tags/v0.6.0
    sudo bash BASE_VM_ADMIN/appliance/installer-rocky.sh --signataires "$HOME/akronym-release-signing.pub"
)
```

Le tag 0.6.0 est le point d'entrée initial ; le sélecteur pourra charger une version signée du socle
plus récente au lancement. Ne pas exécuter directement un script téléchargé depuis la branche main.
Le paramètre facultatif `--produit ARP` (`--produit ACM`, etc.) présélectionne le produit.
Sélectionner le canal stable ou bêta, déclarer la clé publique de déploiement sur le dépôt privé
correspondant et confirmer le téléchargement. La signature de la release du produit reste obligatoire.

### Assistant final, réseau et sauvegardes

- Le socle propose un **disque dédié aux sauvegardes facultatif** après la préparation du kit. Le choix
  par défaut est `0` (aucun formatage) sur l'OVA comme sur Rocky. Pour un formatage, il n'affiche comme
  candidats que les disques entiers accessibles, sans partition, montage, dépendance bloc ni signature
  détectable (y compris LVM, RAID et systèmes de fichiers). Les disques amovibles ou en lecture seule
  sont exclus. Taille, modèle et numéro de série sont affichés lorsqu'ils sont disponibles.
- Pour préparer un disque, sélectionner son numéro puis saisir le texte de confirmation exact, par exemple
  `FORMATER /dev/sdb`. Cela peut détruire toute donnée présente sur ce disque, même sans signature
  identifiable : **ne sélectionner qu'un disque neuf réservé aux sauvegardes**. Le socle contrôle de
  nouveau son identité et son état avant écriture ; il refuse un groupe LVM, montage ou répertoire de
  sauvegarde déjà utilisé. Ni effacement forcé de signature ni acceptation automatique d'un écrasement.
- Après confirmation, LVM et XFS sont configurés comme dans l'OVA, avec montage persistant dans
  `/etc/fstab` : `rpadmin/sauvegardes` sous `/var/backups/rpadmin` ou
  `vg_sauvegarde/sauvegardes` sous `/var/backups/akronym-cm`. Si le choix est annulé, aucun disque
  n'est modifié. Si une étape LVM échoue ou est interrompue, vérifier l'état des volumes et de fstab avant
  de relancer : aucune suppression/réinitialisation automatique d'un volume partiellement créé.
  Le socle ne supprime pas de kit ou de clé d'un autre produit sur une Rocky déjà installée.
- Les assistants actuels des produits configurent le réseau définitif (ils peuvent remplacer les
  profils NetworkManager Ethernet), le nom d'hôte et les mots de passe. Ne pas les lancer dans un
  pseudo-terminal SSH : une connexion peut être coupée. Si l'installateur a été lancé sur une console
  locale Linux, il y ouvre directement l'assistant ; depuis SSH, il bascule l'assistant sur tty1.
- Après le catalogue web commun, l’assistant final reste celui du produit (adresse et code affichés en console).
- Si le choix est interrompu avant la préparation, relancer le script (la même clé SSH sera conservée).
  Après le choix définitif, reprendre depuis la console avec
  `sudo /usr/local/sbin/arp-premier-demarrage` ou `sudo /usr/local/sbin/acm-premier-demarrage`.
  Ne pas relancer un deuxième assistant si l'unité est déjà active sur tty1 : utiliser cette console.
- Une fois installé, les mises à jour sont gérées par le produit comme avec l'OVA.

### Réinstallation et disque de sauvegarde existant

Ce parcours est disponible aussi bien sur l'OVA commune que sur une Rocky 10 neuve. Pour une
réinstallation, arrêter l'ancienne VM, conserver une copie indépendante du disque de sauvegarde,
réinstaller **uniquement le disque système**, puis attacher l'ancien disque de sauvegarde (par
exemple un VMDK existant). Ne pas démarrer en parallèle deux nœuds avec la même identité réseau.

Après le choix du même produit et la préparation de son kit :

1. Le socle recherche le volume LVM dédié connu : `rpadmin/sauvegardes` (ARP),
   `vg_sauvegarde/sauvegardes` ou l'ancien `acm/sauvegardes` (ACM). Il accepte un PV sur le
   disque entier ou sur sa partition unique (anciennes OVA), un seul PV et un seul LV XFS.
   Il refuse les montages actifs, groupes incomplets et volumes concurrents.
2. Choisir `1` pour afficher les archives locales reconnues (nom et taille, sans déchiffrement).
   Le volume est temporairement monté avec `ro,norecovery,nosuid,nodev,noexec` puis démonté :
   pas de formatage ni de rejeu du journal XFS à ce stade. Une archive affichée n'est pas encore
   authentifiée ; un système XFS endommagé ou un volume non pris en charge nécessite une
   intervention manuelle, jamais une réparation automatique.
3. Confirmer explicitement par `MONTER /dev/rpadmin/sauvegardes` ou le chemin ACM affiché.
   Le socle recontrôle l'identité du PV, du VG, du LV et de XFS, enregistre si nécessaire le PV
   auprès de LVM et monte le volume existant au chemin habituel du produit, avec entrée dans
   `/etc/fstab`. Aucune commande d'initialisation de disque n'est exécutée dans ce parcours.
   Si le choix est annulé, aucun autre disque n'est formaté.
4. Sélectionner l'archive à restaurer dès la consultation (avant le remontage). Le socle transmet son nom,
   sa taille et l'UUID du volume dans un marqueur root 0600, sans aucune clé. Une release du produit
   compatible (`appliance/recovery.py`) est obligatoire. Sur la console locale, son assistant de
   récupération vérifie la clé et l'archive, reprend les paramètres disponibles, demande uniquement
   ceux qui manquent et prépare les composants sans nouveau compte web. Il applique ensuite la
   restauration native avant de signaler la fin de l'installation. En cas d'échec, il ne bascule
   pas vers une installation neuve.
   - ARP : les nouvelles archives comprennent les paramètres du site. Les anciennes ne contiennent
     pas ce fichier ; renseigner les paramètres indispensables. L’assistant prévoit l’échange de codes publics des deux nouveaux nœuds, puis la jonction depuis le nœud 1.
   - ACM : archive autonome Raft, clé de secours OpenBao/vTPM ou parts Shamir si nécessaire.
     Une archive de cluster (coffre PostgreSQL) est restaurée une fois sur le primaire ; le même fichier est utilisé sur le secondaire pour valider l’identité du cluster et reconstruire la réplication.

Le montage final est en lecture-écriture : le produit peut ensuite créer des sauvegardes et
appliquer sa rétention. Conserver une copie indépendante et la clé d'origine hors VM ; le fait de
conserver le disque ne garantit pas la possibilité de déchiffrer ses archives.

### Restaurer depuis un fichier (sans ancien disque)

Après le choix du produit et de la release compatible, sélectionner **2. Restaurer une archive envoyée
depuis un navigateur**. La VM doit disposer d’une IPv4 joignable ; indiquer facultativement l’adresse IPv4 ou le sous-réseau CIDR du poste administrateur (Entrée : toute source IPv4 routable). Le socle affiche une URL HTTPS sur le port temporaire 9443, une empreinte SHA-256 du
certificat autosigné à vérifier dans le navigateur, et un code unique à saisir sur cette page.
Sélectionner le fichier chiffré `.rpbk` (ARP) ou `.acmbk` (ACM). Aucune clé privée de sauvegarde
ne doit être saisie dans la page. Le transfert est limité à 30 minutes, à un seul fichier, à 512 Mio (ARP) ou 8 Gio (ACM) au maximum, et au tiers de l’espace libre après
une réserve de 2 Gio ; de grosses archives ou leur décompression peuvent nécessiter davantage
d’espace et de mémoire. Firewalld ouvre ce port uniquement vers l’IPv4 de réception, avec le filtre source facultatif ; la règle est retirée à la fin. Sans filtre, utiliser un réseau de confiance. Le certificat temporaire est supprimé.

L’archive chiffrée est conservée dans un répertoire root 0700 sur le disque système, avec un fichier
0600 et une empreinte SHA-256. Un nouveau disque de sauvegarde peut être choisi, seulement vide et
sur confirmation explicite. Le moteur produit valide et déchiffre l’archive avec la clé d’origine
sur la console avant l’installation. Il conserve l’archive dans le répertoire natif des sauvegardes ;
la copie temporaire n’est supprimée qu’après réussite. Un échec ne déclenche jamais une installation
neuve. Ne supprimer ni le marqueur de récupération ni la copie reçue sans avoir contrôlé l’état
de l’installation ; pour changer d’archive après un échec, repartir d’un disque système neuf.

## Mises à jour

L'appliance installée est une installation normale du produit : mises à jour depuis son interface. Le sélecteur
public ne met pas à jour directement un produit déjà installé. L'OVA n'est à refaire que lors
d'une évolution de base incompatible (OS, matériel, clés de confiance, kits hors ligne).

## Ajouter un produit

Intégrer le nouveau produit au catalogue `PRODUCTS` de `appliance/choix-produit.py`, avec son dépôt privé
sous AKRONYM-DEV, son dossier de kit sous /opt, le sous-dossier de clonage, sa clé SSH, son compte, son volume
de sauvegarde, son service, le chemin de son assistant (`assistant`) et ses fichiers d'assistant. Le dépôt produit contient `VERSION` et
`appliance/kit.sh DOSSIER_HORS_LIGNE installer` qui prépare les dépendances et installe son assistant non
activé, comme ARP/ACM. Il doit utiliser la même clé de déploiement pour ses propres mises à jour et vérifier
les dépendances téléchargées. Publier des tags signés compatibles du produit et une nouvelle release stable
signée du socle. Le nouveau produit apparaît alors dans le navigateur des OVA compatibles non encore initialisées.

### Publication simplifiée des tags signés (poste AKRONYM)

La même clé privée de signature SSH correspond à la clé publique embarquée en OVA, quel que soit le produit
ou la version. Chaque signature est néanmoins calculée sur le nouveau tag/commit : elle ne peut être réutilisée
sur un autre code. La clé privée ne doit jamais être envoyée aux VM ni ajoutée à GitHub.

Depuis un clone local de BASE_VM_ADMIN 0.7.2 ou ultérieur, utiliser :

```bash
bash BASE_VM_ADMIN/appliance/publier-tag.sh AKROSOC v0.2.1 COMMIT_DE_FUSION /home/julnath/.ssh/akronym-release-signing
```

L'outil récupère le commit, contrôle VERSION, signe le tag, vérifie sa signature et le pousse vers `origin`
avec les droits GitHub du poste de publication. Créer ensuite la release à partir du tag existant dans GitHub.
Un tag léger déjà publié sur le même commit peut être corrigé explicitement avec `--replace-lightweight` ;
les tags distants annotés ou sur un autre commit ne sont jamais écrasés. Les paramètres Git d’identité doivent
être configurés sur le poste de publication. Les clés de déploiement des VM restent strictement en lecture seule.

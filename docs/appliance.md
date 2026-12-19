# Appliance AKRONYM commune (ACM ou ARP)

**Une seule OVA pour les produits AKRONYM**, pour vSphere (ESXi 7.0 et ultérieur, matériel `vmx-17`), installable
**sans accès Internet** : les kits hors ligne d'ARP et d'ACM (RPM Rocky, wheels Python, OpenBao, code à
l'étiquette) sont dans l'image. Le produit est choisi au déploiement ; **un seul produit par VM** :
ARP est exposé (DMZ), ACM détient l'autorité de certification et les clés privées (réseau interne).
À partir de 0.6.0, l'OVA peut également découvrir les futurs produits au premier démarrage et télécharger une
version publiée depuis le dépôt privé du produit. Le catalogue est le sélecteur de la dernière release stable
signée du dépôt public BASE_VM_ADMIN ; le socle n'écrase pas l'ancien sélecteur embarqué.

Sur un autre hyperviseur (KVM, Proxmox, Hyper-V…), installer Rocky Linux 10.3 puis le produit avec son
`install/prepare.sh` (README de chaque produit) : l'OVA ne sert qu'à vSphere.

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

Dans vCenter : **Déployer un modèle OVF**. Étape **Personnaliser le modèle** :

| Groupe | À renseigner |
|---|---|
| Produit | **Produit à installer** : `ARP` ou `ACM` (ou « à choisir à la console » pour les futurs produits) |
| Catalogue | Automatique (si signataires configurés) ou Hors ligne |
| Réseau | nom d'hôte, IPv4/CIDR, passerelle, DNS, domaine de recherche et NTP (facultatifs) — communs aux deux produits |
| ARP — Haute disponibilité, ARP | seulement si Produit = ARP (comme l'OVA ARP : numéro de nœud, pair, VIP, client…) |
| ACM | seulement si Produit = ACM (client, nom DNS, réseaux HTTPS, déverrouillage du coffre) |

Ajouter le **vTPM** avant le premier démarrage (recommandé pour ARP, requis pour ACM en déverrouillage
automatique). Sans vCenter (ESXi seul), les propriétés ne sont pas proposées : la console demande le produit,
puis l'assistant du produit demande le reste.

## 3. Premier démarrage

1. **Réseau et catalogue** : si activé, réseau DHCP ou IPv4/CIDR, passerelle, DNS OVF ; saisie statique à la
   console si nécessaire. HTTPS vers `github.com:443` pour identifier et récupérer le dernier tag stable du
   socle, puis vérification de sa signature et exécution de son sélecteur seulement s'il est plus récent.
   Pas de `git pull main` exécuté en root. Si le réseau ou la mise à jour échoue, catalogue embarqué.
2. **Choix du produit** (console) : lu dans la propriété, sinon demandé. Les produits à venir peuvent être
   sélectionnés dans le menu actualisé même si leur nom n'apparaît pas dans l'ancien descripteur vCenter.
   Pour ARP/ACM, choisir le kit embarqué ou télécharger une release. Pour un futur produit sans kit embarqué,
   accès en ligne obligatoire.
3. **Clé GitHub par VM** : le sélecteur génère une clé Ed25519 privée sous `/root/.ssh/arp_deploy` ou
   `/root/.ssh/acm_deploy` selon le produit, avant le clonage. Il affiche uniquement la clé publique.
   Dans le dépôt privé correspondant, **Settings > Deploy keys > Add deploy key** ; coller la clé publique,
   laisser **Allow write access** décoché, puis valider. Sur la console, Entrée permet de retester l'accès
   via SSH à `github.com:22`. Les clés de déploiement ne sont ni partagées entre VM ni intégrées à l'OVA.
   ARP et ACM réutilisent cette même clé pour leurs mises à jour ultérieures. Prévoir aussi l'accès aux
   dépôts Rocky, PyPI (et GitHub/OpenBao pour ACM) pour construire le kit.
4. **Préparation du kit** : choisir le canal stable ou bêta, confirmer la version. Vérification du tag signé
   avant extraction du code ; préparation des RPM, wheels et assistant. En cas d'échec, la console permet de
   réessayer ou de choisir le kit embarqué s'il existe. Aucune suppression des autres produits ni préparation
   du disque de sauvegarde avant que le kit choisi soit prêt.
5. Préparation : second disque → volume de sauvegarde du produit (`rpadmin/sauvegardes` sur `/var/backups/rpadmin`,
   ou `vg_sauvegarde/sauvegardes` sur `/var/backups/akronym-cm`), compte d'administration, suppression des
   autres kits, assistants et clés privées éventuellement générées lors de précédentes tentatives.
6. **Assistant du produit**, identique à son OVA : réseau définitif, puis adresse et code de l'assistant web.
   Suite : guide `docs/appliance-ova.md` du produit (ARP : nœud 1, nœud 2, échange des clés, haute disponibilité).

La clé de déploiement n'expire pas automatiquement et donne accès en lecture au code du dépôt. Supprimer sa
déclaration GitHub à la décommission de la VM ou en cas de compromission. En cluster, une clé par nœud.
La signature du premier démarrage ne remplace pas les mécanismes de vérification des mises à jour des produits
après installation (à configurer dans chaque produit). Le port SSH 22 et l'accès aux dépendances peuvent
être indisponibles chez certains clients ; l'installation hors ligne reste alors le secours.

Le choix est définitif pour la VM (`/etc/akronym-appliance/produit`). Pour l'autre produit : redéployer l'OVA.

## Mises à jour

L'appliance installée est une installation normale du produit : mises à jour depuis son interface. Le sélecteur
public ne met pas à jour directement un produit déjà installé. L'OVA n'est à refaire que lors
d'une évolution de base incompatible (OS, matériel, clés de confiance, kits hors ligne).

## Ajouter un produit

Intégrer le nouveau produit au catalogue `PRODUCTS` de `appliance/choix-produit.py`, avec son dépôt privé
sous AKRONYM-DEV, son dossier de kit sous /opt, le sous-dossier de clonage, sa clé SSH, son compte, son volume
de sauvegarde, son service et ses fichiers d'assistant. Le dépôt produit contient `VERSION` et
`appliance/kit.sh DOSSIER_HORS_LIGNE installer` qui prépare les dépendances et installe son assistant non
activé, comme ARP/ACM. Il doit utiliser la même clé de déploiement pour ses propres mises à jour et vérifier
les dépendances téléchargées. Publier des tags signés compatibles du produit et une nouvelle release stable
signée du socle. Le nouveau produit apparaît alors à la console des OVA compatibles non encore initialisées.

# Appliance AKRONYM commune (ACM ou ARP)

**Une seule OVA pour les deux produits**, pour vSphere (ESXi 7.0 et ultérieur, matériel `vmx-17`), installable
**sans accès Internet** : les kits hors ligne d'ARP et d'ACM (RPM Rocky, wheels Python, OpenBao, code à
l'étiquette) sont dans l'image. Le produit est choisi au déploiement ; **un seul produit par VM** :
ARP est exposé (DMZ), ACM détient l'autorité de certification et les clés privées (réseau interne).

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
dnf install virt-install libvirt-daemon-kvm qemu-img xorriso edk2-ovmf git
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

## 2. Déployer

Dans vCenter : **Déployer un modèle OVF**. Étape **Personnaliser le modèle** :

| Groupe | À renseigner |
|---|---|
| Produit | **Produit à installer** : `ARP` ou `ACM` (ou « à choisir à la console ») |
| Réseau | nom d'hôte, IPv4/CIDR, passerelle, DNS, domaine de recherche et NTP (facultatifs) — communs aux deux produits |
| ARP — Haute disponibilité, ARP | seulement si Produit = ARP (comme l'OVA ARP : numéro de nœud, pair, VIP, client…) |
| ACM | seulement si Produit = ACM (client, nom DNS, réseaux HTTPS, déverrouillage du coffre) |

Ajouter le **vTPM** avant le premier démarrage (recommandé pour ARP, requis pour ACM en déverrouillage
automatique). Sans vCenter (ESXi seul), les propriétés ne sont pas proposées : la console demande le produit,
puis l'assistant du produit demande le reste.

## 3. Premier démarrage

1. **Choix du produit** (console) : lu dans la propriété, sinon demandé (`1` ARP, `2` ACM, confirmation).
2. Préparation : second disque → volume de sauvegarde du produit (`rpadmin/sauvegardes` sur `/var/backups/rpadmin`,
   ou `vg_sauvegarde/sauvegardes` sur `/var/backups/akronym-cm`), compte d'administration, **suppression de
   l'autre produit** (kit, assistant).
3. **Assistant du produit**, identique à son OVA : réseau, puis adresse et code de l'assistant web. Suite : guide
   `docs/appliance-ova.md` du produit (ARP : nœud 1, nœud 2, échange des clés, haute disponibilité).

Le choix est définitif pour la VM (`/etc/akronym-appliance/produit`). Pour l'autre produit : redéployer l'OVA.

## Mises à jour

L'appliance installée est une installation normale du produit : mises à jour depuis son interface. L'OVA n'est
refaite que pour de nouveaux déploiements.

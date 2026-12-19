#!/usr/bin/env bash
# Appliance AKRONYM commune (ACM ou ARP) - fabrication de l'OVA vSphere sur un hote Linux KVM (votre serveur Cockpit).
# Une seule OVA pour les deux produits : le produit est choisi au deploiement (propriete OVF) ou a la console,
# un seul produit par VM. Sans Internet chez le client : kits hors ligne d'ARP et d'ACM embarques.
# Voir docs/appliance.md.
#
#   sudo bash appliance/construire-ova.sh --iso Rocky-10.3-x86_64-boot.iso \
#       --arp ~/REVERSE-PROXY --arp-tag v0.28.5 --acm ~/ACM --acm-tag v0.27.0-beta.21
#
# Options :
#   --iso FICHIER        ISO Rocky Linux 10.3 x86_64 (boot, minimal ou dvd) : sert seulement a demarrer l'installeur
#   --arp DOSSIER        clone du depot ARP (REVERSE-PROXY), etiquettes recuperees (git fetch --tags)
#   --arp-tag vX.Y.Z     etiquette ARP a embarquer (defaut : v + VERSION du clone)
#   --acm DOSSIER        clone du depot ACM
#   --acm-tag vX.Y.Z     etiquette ACM a embarquer (defaut : v + VERSION du clone ; -beta.N accepte)
#   --sortie DOSSIER     dossier du .ova (defaut : ./sortie-ova)
#   --travail DOSSIER    dossier de travail (defaut : /var/lib/libvirt/images avec libvirt, sinon /var/tmp)
#   --methode M          libvirt (virt-install, Rocky/Fedora/Cockpit) ou qemu (Debian/Proxmox) ; defaut : detectee
#   --arp-origine URL    depot des mises a jour d'ARP depuis l'interface (defaut : origine du clone ARP)
#   --acm-origine URL    idem pour ACM
#   --signataires FICHIER  cles publiques SSH de signature (une par ligne) ; active GitHub au premier boot
#   --rocky URL          depots Rocky 10.3 (defaut : https://dl.rockylinux.org/pub/rocky/10.3)
#   --ovmf-code FICHIER  micrologiciel UEFI pour la methode qemu (detecte)
#   --ovmf-vars FICHIER  variables UEFI modeles pour la methode qemu (detecte)
#   --garder             conserver le dossier de travail (disques qcow2, journal)
#
# Hote Rocky/Fedora : dnf install virt-install libvirt-daemon-kvm qemu-img xorriso edk2-ovmf git openssh-clients
# Hote Debian/Proxmox : apt install qemu-system-x86 qemu-utils ovmf xorriso git openssh-client
# Il faut aussi /dev/kvm et un acces Internet (depots Rocky, GitHub pour OpenBao, PyPI).
# Sans --signataires, installation entierement hors ligne chez le client.
set -Eeuo pipefail
umask 022

BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly BASE
ISO='' OUT=$PWD/sortie-ova ROCKY=https://dl.rockylinux.org/pub/rocky/10.3
ARP_REPO='' ARP_TAG='' ARP_ORIGIN='' ACM_REPO='' ACM_TAG='' ACM_ORIGIN=''
OVMF_CODE='' OVMF_VARS='' KEEP=0 METHOD='' WORKROOT='' SIGNERS='-'
# Disques dimensionnes pour ACM (le plus exigeant) ; allocation dynamique dans vSphere.
readonly SYSTEM_GIB=40 BACKUP_GIB=20 TIMEOUT_MINUTES=180

die() { printf 'Erreur : %s\n' "$*" >&2; exit 1; }
log() { printf '\n[OVA] %s\n' "$*"; }

while (($#)); do
    case $1 in
        --help|-h) sed -n '2,29p' "${BASH_SOURCE[0]}"; exit 0 ;;
        --iso) ISO=$(realpath -e -- "${2:?}") || die "ISO introuvable : $2"; shift ;;
        --arp) ARP_REPO=$(realpath -e -- "${2:?}") || die "Clone ARP introuvable : $2"; shift ;;
        --acm) ACM_REPO=$(realpath -e -- "${2:?}") || die "Clone ACM introuvable : $2"; shift ;;
        --arp-tag) ARP_TAG=${2:?}; shift ;;
        --acm-tag) ACM_TAG=${2:?}; shift ;;
        --arp-origine) ARP_ORIGIN=${2:?}; shift ;;
        --acm-origine) ACM_ORIGIN=${2:?}; shift ;;
        --sortie) OUT=$(realpath -m -- "${2:?}"); shift ;;
        --signataires) SIGNERS=$(realpath -e -- "${2:?}") || die "Signataires introuvables."; shift ;;
        --rocky) ROCKY=${2%/}; shift ;;
        --ovmf-code) OVMF_CODE=$(realpath -e -- "${2:?}"); shift ;;
        --ovmf-vars) OVMF_VARS=$(realpath -e -- "${2:?}"); shift ;;
        --garder) KEEP=1 ;;
        --methode) METHOD=${2:?}; shift ;;
        --travail) WORKROOT=$(realpath -e -- "${2:?}") || die "Dossier introuvable : $2"; shift ;;
        *) die "Option inconnue : $1 (voir --help)" ;;
    esac
    shift
done

[[ -n $ISO ]] || die 'Option --iso requise (ISO Rocky Linux 10.3 x86_64).'
[[ -n $ARP_REPO && -n $ACM_REPO ]] || die 'Options --arp et --acm requises (clones des depots ARP et ACM).'
[[ -e /dev/kvm ]] || die '/dev/kvm absent (virtualisation materielle requise).'
grep -qw avx2 /proc/cpuinfo || die 'Processeur sans AVX2 : Rocky Linux 10 exige x86-64-v3.'
if [[ -z $METHOD ]]; then
    if command -v virt-install >/dev/null; then METHOD=libvirt
    elif command -v qemu-system-x86_64 >/dev/null; then METHOD=qemu
    else die 'Ni virt-install ni qemu-system-x86_64 : voir les prerequis (--help).'; fi
fi
case $METHOD in
    libvirt) tools=(virt-install virsh) ;;
    qemu) tools=(qemu-system-x86_64) ;;
    *) die "Methode inconnue : $METHOD (libvirt ou qemu)." ;;
esac
for tool in "${tools[@]}" qemu-img xorriso git python3 tar sha256sum timeout ssh-keygen; do
    command -v "$tool" >/dev/null || die "Commande requise : $tool."
done
if [[ $METHOD == libvirt ]]; then
    [[ $EUID -eq 0 ]] || die 'Methode libvirt : lancer en root (sudo), pour utiliser libvirt systeme et son reseau default.'
    virsh -q net-info default >/dev/null 2>&1 || die 'Reseau libvirt "default" absent (virsh net-define / net-start).'
    [[ $(virsh -q net-info default | awk '$1 == "Active:" {print $2}') == yes ]] || virsh -q net-start default
    WORKROOT=${WORKROOT:-/var/lib/libvirt/images}
elif [[ -z $OVMF_CODE ]]; then
    for candidate in /usr/share/pve-edk2-firmware/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_CODE.fd; do
        [[ -f $candidate ]] && { OVMF_CODE=$candidate; break; }
    done
fi
if [[ $METHOD == qemu ]]; then
[[ -w /dev/kvm ]] || die '/dev/kvm inaccessible (groupe kvm ou root).'
[[ -n $OVMF_CODE ]] || die 'Micrologiciel UEFI introuvable : installer ovmf ou passer --ovmf-code.'
if [[ -z $OVMF_VARS ]]; then
    for candidate in "${OVMF_CODE/CODE/VARS}" /usr/share/pve-edk2-firmware/OVMF_VARS_4M.fd \
        /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd /usr/share/edk2/ovmf/OVMF_VARS.fd; do
        [[ -f $candidate ]] && { OVMF_VARS=$candidate; break; }
    done
fi
[[ -n $OVMF_VARS ]] || die 'Variables UEFI introuvables : passer --ovmf-vars.'
fi

# Produit : etiquette, version, depot des mises a jour, appliance/kit.sh present (versions recentes).
product() {
    local name=$1 repo=$2 tag=$3 origin=$4
    tag=${tag:-v$(< "$repo/VERSION")}
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?$ ]] || die "$name : etiquette invalide : $tag"
    git -C "$repo" rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null ||
        die "$name : etiquette $tag absente du clone (git fetch --tags)."
    git -C "$repo" cat-file -e "$tag:appliance/kit.sh" 2>/dev/null ||
        die "$name : l'etiquette $tag ne contient pas appliance/kit.sh (version trop ancienne pour l'appliance commune)."
    origin=${origin:-$(git -C "$repo" remote get-url origin 2>/dev/null || true)}
    [[ $origin =~ ^(git@[A-Za-z0-9.-]+:|ssh://|https://)[A-Za-z0-9./:@_-]+$ ]] ||
        die "$name : origine des mises a jour invalide : '$origin' (--${name,,}-origine)."
    printf '%s %s %s\n' "$tag" "$(git -C "$repo" show "$tag:VERSION")" "$origin"
}
read -r ARP_TAG ARP_VERSION ARP_ORIGIN < <(product ARP "$ARP_REPO" "$ARP_TAG" "$ARP_ORIGIN") || exit 1
read -r ACM_TAG ACM_VERSION ACM_ORIGIN < <(product ACM "$ACM_REPO" "$ACM_TAG" "$ACM_ORIGIN") || exit 1
[[ -n $ARP_VERSION && -n $ACM_VERSION ]] || die 'Etiquettes ARP ou ACM invalides.'
[[ $ROCKY =~ ^https?://[A-Za-z0-9./_-]+$ ]] || die "URL Rocky invalide : $ROCKY"
BASE_TAG=$(git -C "$BASE" describe --tags --always 2>/dev/null || cat "$BASE/VERSION")
BASE_VERSION=$(cat "$BASE/VERSION")
TAG_VERSION=arp$ARP_VERSION-acm$ACM_VERSION
NAME=akronym-appliance-$TAG_VERSION

WORKROOT=${WORKROOT:-${TMPDIR:-/var/tmp}}
WORK=$(mktemp -d "$WORKROOT/akronym-ova.XXXXXXXX")
chmod 0755 "$WORK"
DOMAIN=akronym-ova-fabrication-${WORK##*.}
cleanup() {
    local code=$?
    [[ -n ${QEMU_PID:-} ]] && kill "$QEMU_PID" 2>/dev/null
    if [[ $METHOD == libvirt ]] && virsh -q dominfo "$DOMAIN" >/dev/null 2>&1; then
        virsh -q destroy "$DOMAIN" >/dev/null 2>&1
        virsh -q undefine "$DOMAIN" --nvram >/dev/null 2>&1 || virsh -q undefine "$DOMAIN" >/dev/null 2>&1
    fi
    if ((KEEP || code != 0)); then
        printf '\nDossier de travail conserve : %s\n' "$WORK" >&2
    else
        rm -rf -- "$WORK"
    fi
}
trap cleanup EXIT

log "Appliance $NAME depuis l'ISO $(basename -- "$ISO") (methode $METHOD, travail : $WORK)."
log "Kickstart : ARP $ARP_TAG, ACM $ACM_TAG, choix du produit (BASE_VM_ADMIN $BASE_TAG)."
mkdir "$WORK/oem"
git -C "$ARP_REPO" bundle create "$WORK/arp.bundle" "refs/tags/$ARP_TAG" 2>/dev/null
git -C "$ACM_REPO" bundle create "$WORK/acm.bundle" "refs/tags/$ACM_TAG" 2>/dev/null
git -C "$ARP_REPO" show "$ARP_TAG:appliance/ovf.py" > "$WORK/arp-ovf.py"
git -C "$ACM_REPO" show "$ACM_TAG:appliance/ovf.py" > "$WORK/acm-ovf.py"
python3 -I "$BASE/appliance/kickstart.py" "$BASE/appliance/akronym.ks" "$WORK/oem/ks.cfg" "$ROCKY" "$BASE_TAG" \
    "$ARP_TAG" "$ARP_ORIGIN" "$WORK/arp.bundle" "$ACM_TAG" "$ACM_ORIGIN" "$WORK/acm.bundle" \
    "$BASE/appliance/choix-produit.py" "$BASE/appliance/akronym-premier-demarrage.service" "$BASE_VERSION" "$SIGNERS"
rm -f -- "$WORK/arp.bundle" "$WORK/acm.bundle"
qemu-img create -q -f qcow2 "$WORK/systeme.qcow2" "${SYSTEM_GIB}G"
qemu-img create -q -f qcow2 "$WORK/sauvegardes.qcow2" "${BACKUP_GIB}G"

log "Installation automatique de Rocky Linux et preparation du kit hors ligne (${TIMEOUT_MINUTES} min max)."
# Journal de la console serie de l'installeur. Avec libvirt, il est ecrit par virtlogd dans
# /var/log/libvirt/qemu : QEMU (utilisateur qemu, SELinux svirt) ne peut pas ecrire dans le dossier de travail.
CONSOLE=$WORK/console.log
[[ $METHOD == libvirt ]] && CONSOLE=/var/log/libvirt/qemu/$DOMAIN-console.log
printf '%s\n' "Suivi : tail -f $CONSOLE"
EXTRA="inst.text console=ttyS0,115200 inst.notmux"
if [[ $METHOD == libvirt ]]; then
    # virt-install lit le noyau dans l'ISO et injecte le kickstart (qui contient le depot) dans l'installeur.
    timeout "$((TIMEOUT_MINUTES * 60))" virt-install --name "$DOMAIN" --osinfo rocky9 --memory 6144 --vcpus 2 \
        --cpu host-passthrough --machine q35 \
        --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no \
        --disk "path=$WORK/systeme.qcow2,format=qcow2,bus=virtio,discard=unmap" \
        --disk "path=$WORK/sauvegardes.qcow2,format=qcow2,bus=virtio,discard=unmap" \
        --location "$ISO" --initrd-inject "$WORK/oem/ks.cfg" \
        --extra-args "inst.ks=file:/ks.cfg $EXTRA" --network network=default,model=virtio \
        --graphics none --serial "pty,log.file=$CONSOLE,log.append=off" --noautoconsole --noreboot --wait -1 ||
        die "virt-install en echec ou delai depasse : voir $CONSOLE."
else
LABEL=$(xorriso -indev "$ISO" -pvd_info 2>/dev/null | sed -n "s/^Volume Id *: *//p" | head -n 1)
[[ -n $LABEL ]] || die "Etiquette de volume introuvable dans $ISO."
xorriso -osirrox on -indev "$ISO" -extract /images/pxeboot/vmlinuz "$WORK/vmlinuz" \
    -extract /images/pxeboot/initrd.img "$WORK/initrd.img" >/dev/null 2>&1 ||
    die "Noyau d'installation introuvable dans $ISO (images/pxeboot)."
xorriso -as mkisofs -quiet -V OEMDRV -J -R -o "$WORK/oemdrv.iso" "$WORK/oem"
cp -- "$OVMF_VARS" "$WORK/vars.fd"
qemu-system-x86_64 -name "$NAME-fabrication" -enable-kvm -machine q35 -cpu host -smp 2 -m 6144 \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" -drive "if=pflash,format=raw,file=$WORK/vars.fd" \
    -drive "file=$WORK/systeme.qcow2,if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap" \
    -drive "file=$WORK/sauvegardes.qcow2,if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap" \
    -drive "file=$ISO,media=cdrom,readonly=on" -drive "file=$WORK/oemdrv.iso,media=cdrom,readonly=on" \
    -kernel "$WORK/vmlinuz" -initrd "$WORK/initrd.img" \
    -append "inst.stage2=hd:LABEL=${LABEL// /\\x20} inst.ks=hd:LABEL=OEMDRV:/ks.cfg $EXTRA" \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0 -display none -serial "file:$WORK/console.log" \
    -no-reboot &
QEMU_PID=$!
deadline=$((SECONDS + TIMEOUT_MINUTES * 60))
while kill -0 "$QEMU_PID" 2>/dev/null; do
    ((SECONDS < deadline)) || die "Delai depasse : voir $WORK/console.log."
    sleep 10
done
wait "$QEMU_PID" || true
QEMU_PID=''
fi
! grep -q 'AKRONYM-KIT-ERREUR' "$CONSOLE" ||
    die "Erreur pendant l'installation : voir la fin de $CONSOLE (bloc Error d'anaconda)."
grep -q 'AKRONYM-KIT-OK' "$CONSOLE" ||
    die "L'installation n'a pas abouti : voir $CONSOLE (et /root/akronym-kit.log dans systeme.qcow2)."

log 'Conversion des disques au format VMware (streamOptimized) et descripteur OVF.'
mkdir -p "$OUT"
STAGE=$WORK/ova
mkdir "$STAGE"
for disk in systeme sauvegardes; do
    qemu-img convert -q -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic,compat6 \
        "$WORK/$disk.qcow2" "$STAGE/$NAME-$disk.vmdk"
done
python3 -I "$BASE/appliance/ovf.py" "$STAGE/$NAME.ovf" "$TAG_VERSION" "$WORK/arp-ovf.py" "$WORK/acm-ovf.py" \
    "$NAME-systeme.vmdk:$SYSTEM_GIB" "$NAME-sauvegardes.vmdk:$BACKUP_GIB"
(
    cd "$STAGE"
    # Pas de manifeste .mf : VMware Workstation rejette le manifeste SHA-256 pourtant exact (empreintes
    # verifiees a part). L'integrite est garantie par l'empreinte SHA-256 de l'.ova publiee a cote.
    # Ordre impose par OVF : descripteur, puis disques.
    tar --format=ustar --owner=0 --group=0 -cf "$OUT/$NAME.ova.partiel" \
        "$NAME.ovf" "$NAME-systeme.vmdk" "$NAME-sauvegardes.vmdk"
)
mv -f -- "$OUT/$NAME.ova.partiel" "$OUT/$NAME.ova"
(cd "$OUT" && sha256sum "$NAME.ova" > "$NAME.ova.sha256")
log "Appliance prete : $OUT/$NAME.ova ($(du -h "$OUT/$NAME.ova" | cut -f1))"
printf '%s\n' "Empreinte : $(cut -d' ' -f1 "$OUT/$NAME.ova.sha256")"

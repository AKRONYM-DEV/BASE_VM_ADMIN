#!/usr/bin/env bash
# Installateur universel pour Rocky Linux 10 x86_64 deja installe.
# A lancer depuis un checkout de release BASE_VM_ADMIN authentifie (voir docs/appliance.md).
# Le catalogue interroge GitHub public, puis l'utilisateur declare la cle de la VM sur le depot prive.
set -Eeuo pipefail
umask 022
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin LANG=C.UTF-8
readonly BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly CONFIG=/etc/akronym-appliance
SIGNERS=''
PRODUCT=''
die() { printf 'Erreur : %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Installation universelle AKRONYM sur Rocky Linux 10 x86_64 (serveur ou VM neuve).

  sudo bash appliance/installer-rocky.sh --signataires /chemin/signature.pub [--produit NOM]

--signataires FICHIER   Cle(s) publique(s) de signature AKRONYM, une par ligne (obligatoire).
--produit NOM           Preselection facultative dans le navigateur ; confirmation web obligatoire.
--help                  Affiche cette aide sans modification.

Disque de sauvegarde facultatif : selection et confirmation explicites avant tout formatage.
Le reseau actuel est conserve pour le telechargement.
Le produit choisi demandera ensuite ses parametres reseau definitifs sur la console locale.
Internet requis : aucun kit embarque sur une Rocky neuve. Une seule interface Ethernet connectee,
sans topologie reseau complexe (VLAN, bond, pont dans l'OS invite).
HELP
}
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --signataires) (($# >= 2)) || die 'Fichier manquant.'; SIGNERS=$2; shift ;;
        --produit) (($# >= 2)) || die 'Produit manquant.'; PRODUCT=$2; shift ;;
        *) die "Option inconnue : $1" ;;
    esac
    shift
done
[[ -n $SIGNERS && $SIGNERS != - && -f $SIGNERS && -r $SIGNERS ]] || die 'Fichier de cles publiques --signataires obligatoire.'
[[ -z $PRODUCT || $PRODUCT =~ ^[A-Za-z0-9_-]+$ ]] || die 'Nom de produit invalide.'
[[ $EUID -eq 0 ]] || die 'Lancer avec sudo depuis une console.'
[[ -t 0 && -t 1 ]] || die 'Terminal interactif requis.'
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == rocky && ${VERSION_ID%%.*} == 10 && $(uname -m) == x86_64 ]] || die 'Rocky Linux 10 x86_64 requis.'
[[ -d /run/systemd/system ]] || die 'Un systeme complet avec systemd est requis (pas un conteneur).'
if systemd-detect-virt --quiet --container; then die 'Les conteneurs ne sont pas pris en charge.'; fi
[[ -f $BASE/VERSION && -f $BASE/appliance/choix-produit.py && -f $BASE/appliance/kickstart.py ]] ||
    die 'Checkout BASE_VM_ADMIN incomplet.'
version=$(< "$BASE/VERSION")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'VERSION invalide.'
exec 9>/run/lock/akronym-installation.lock
flock -n 9 || die 'Une installation est deja en cours.'
[[ ! -e /etc/akronym-appliance.version ]] || die 'OVA existante : utiliser son selecteur de premier demarrage.'
[[ ! -e $CONFIG/produit ]] || die "Un produit est deja choisi : $(< "$CONFIG/produit"). Suivre la procedure de reprise."
# Refuser les installations existantes, y compris celles provenant des installateurs historiques.
for path in /etc/rpadmin /opt/rpadmin /var/lib/rpadmin /etc/akronym-cm /opt/akronym-cm /var/lib/akronym-cm /etc/akrosoc /opt/akrosoc /var/lib/akrosoc; do
    [[ ! -e $path ]] || die "Installation existante detectee : $path. Utiliser une nouvelle VM."
done
for account in arpadmin acmadmin rpadmin acm akrosocadmin akrosoc; do
    if getent passwd "$account" >/dev/null; then die "Compte existant detecte : $account. Utiliser une nouvelle VM."; fi
done
systemctl is-active --quiet NetworkManager || die 'NetworkManager doit etre actif et le reseau configure.'
printf '\nSocle AKRONYM %s : preparation de Rocky Linux 10 (disque de sauvegarde facultatif).\n' "$version"
printf 'Le produit choisi modifiera ensuite son reseau definitif : prevoir un acces console hors SSH.\n'
read -r -p 'Continuer sur ce serveur dedie neuf ? Taper OUI : ' answer
[[ $answer == OUI ]] || die 'Installation annulee.'
# Paquets du kickstart commun, sans outils VMware ; LVM/XFS pour le disque de sauvegarde facultatif. DNF conserve les depots de la VM.
dnf -y install ca-certificates git python3 python3-pip openssl openssh-clients openssh-server curl tar \
    createrepo_c firewalld chrony policycoreutils sudo lvm2 xfsprogs util-linux
[[ $(getenforce) == Enforcing ]] || die 'SELinux Enforcing requis. Corriger la configuration de Rocky.'
if ! systemctl is-active --quiet firewalld; then
    # Ne pas mettre en route un pare-feu depuis une session distante sans visibilite console.
    die 'firewalld inactif : depuis la console locale, executer sudo systemctl enable --now firewalld puis relancer.'
fi
# Conversion commune des cles publiques ; refuse les cles privees. Ne jamais remplacer la racine de confiance
# deja installee lors d'une reprise sans intervention explicite.
temp=$(mktemp /run/akronym-signataires.XXXXXX)
trap 'rm -f -- "$temp"' EXIT
python3 -I -c 'import runpy,sys; print(runpy.run_path(sys.argv[1])["signers"](sys.argv[2]), end="")' \
    "$BASE/appliance/kickstart.py" "$SIGNERS" > "$temp"
if [[ -e $CONFIG/signataires-versions ]] && ! cmp -s "$temp" "$CONFIG/signataires-versions"; then
    die 'Les signataires ne correspondent pas a la racine de confiance deja installee.'
fi
systemctl enable --now chronyd
install -d -o root -g root -m 0755 "$CONFIG"
install -o root -g root -m 0644 "$temp" "$CONFIG/signataires-versions"
printf '%s\n' "$version" > "$CONFIG/base.version"
chmod 0644 "$CONFIG/base.version"
install -o root -g root -m 0755 "$BASE/appliance/choix-produit.py" /usr/local/sbin/akronym-choix-produit
# L'unite commune est installee mais jamais activee automatiquement hors OVA.
install -o root -g root -m 0644 "$BASE/appliance/akronym-premier-demarrage.service" \
    /etc/systemd/system/akronym-premier-demarrage.service
restorecon -R "$CONFIG" /usr/local/sbin/akronym-choix-produit /etc/systemd/system/akronym-premier-demarrage.service
systemctl daemon-reload
rm -f -- "$temp"
trap - EXIT
args=(--installation-directe)
[[ -z $PRODUCT ]] || args+=(--produit "$PRODUCT")
exec /usr/local/sbin/akronym-choix-produit "${args[@]}"

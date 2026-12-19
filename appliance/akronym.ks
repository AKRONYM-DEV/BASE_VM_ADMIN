# Appliance AKRONYM (ACM ou ARP) - Rocky Linux 10.3 - kickstart de l'OVA commune.
# Utilise par appliance/construire-ova.sh, qui remplace les valeurs @...@ (dont les depots ARP et ACM, en git
# bundle base64). Les deux produits et leurs kits hors ligne sont dans l'image ; le produit est choisi au premier
# demarrage (propriete OVF vm.role ou console), l'autre kit est alors supprime. Un seul produit par VM.
# Aucun mot de passe ici : root est verrouille ; le compte d'administration du produit choisi (arpadmin ou
# acmadmin) est cree au premier demarrage et recoit son mot de passe dans l'assistant du produit.
text
lang fr_FR.UTF-8
keyboard fr
timezone Europe/Paris --utc
network --bootproto=dhcp --device=link --activate
url --url=@ROCKY_URL@/BaseOS/x86_64/os/
repo --name=AppStream --baseurl=@ROCKY_URL@/AppStream/x86_64/os/
rootpw --lock
selinux --enforcing
firewall --enabled --service=ssh
services --enabled=sshd,chronyd,firewalld,vmtoolsd
firstboot --disabled
bootloader --timeout=3
zerombr
ignoredisk --only-use=vda,vdb
clearpart --all --initlabel --drives=vda,vdb
# Disque 1 : systeme. Disque 2 : laisse vide, prepare au premier demarrage pour les sauvegardes du produit choisi
# (meme volume et point de montage que l'OVA du produit).
part /boot/efi --fstype=efi --size=600 --ondisk=vda
part /boot --fstype=xfs --size=1024 --ondisk=vda
part pv.akronym --size=1 --grow --ondisk=vda
volgroup vg_akronym pv.akronym
logvol swap --vgname=vg_akronym --name=swap --size=2048
logvol / --vgname=vg_akronym --name=root --fstype=xfs --size=1 --grow
poweroff

%packages
@^minimal-environment
open-vm-tools
git
curl
python3
python3-pip
openssl
openssh-clients
firewalld
chrony
tar
createrepo_c
lvm2
xfsprogs
%end

# En cas d'erreur, la VM s'eteint (au lieu d'attendre une touche) : construire-ova.sh le detecte.
%onerror
echo AKRONYM-KIT-ERREUR > /dev/ttyS0
sleep 5
poweroff -f
%end

%post --erroronfail --log=/root/akronym-kit.log
set -euxo pipefail
# Depots Rocky 10.3 figes pour la fabrication (meme version mineure que la cible des install.sh).
PINNED=(--disablerepo='*' --repofrompath="kit-baseos,@ROCKY_URL@/BaseOS/x86_64/os/"
        --repofrompath="kit-appstream,@ROCKY_URL@/AppStream/x86_64/os/"
        --enablerepo=kit-baseos --enablerepo=kit-appstream
        --setopt=kit-baseos.gpgcheck=1 --setopt=kit-appstream.gpgcheck=1
        --setopt=kit-baseos.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10
        --setopt=kit-appstream.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10)

# Initramfs generique : la VM est installee sous KVM (virtio) mais demarre sous VMware (PVSCSI, VMXNET3).
printf '%s\n' 'hostonly="no"' 'add_drivers+=" vmw_pvscsi vmxnet3 ahci "' > /etc/dracut.conf.d/akronym-appliance.conf
dracut -f --regenerate-all

# ARP : depot a l'etiquette (git bundle base64, aucun identifiant GitHub), kit hors ligne et assistant (non active).
install -d -m 0755 /opt/arp-kit /opt/arp-kit/hors-ligne
base64 -d > /root/arp.bundle <<'ARP_BUNDLE'
@ARP_BUNDLE_B64@
ARP_BUNDLE
git clone --branch '@ARP_TAG@' /root/arp.bundle /opt/arp-kit/ARP
git -C /opt/arp-kit/ARP remote set-url origin '@ARP_ORIGIN@'
rm -f /root/arp.bundle
bash /opt/arp-kit/ARP/appliance/kit.sh /opt/arp-kit/hors-ligne installer "${PINNED[@]}"

# ACM : idem (RPM, OpenBao, wheels).
install -d -m 0755 /opt/akronym-cm-kit /opt/akronym-cm-kit/hors-ligne
base64 -d > /root/acm.bundle <<'ACM_BUNDLE'
@ACM_BUNDLE_B64@
ACM_BUNDLE
git clone --branch '@ACM_TAG@' /root/acm.bundle /opt/akronym-cm-kit/ACM
git -C /opt/akronym-cm-kit/ACM remote set-url origin '@ACM_ORIGIN@'
rm -f /root/acm.bundle
bash /opt/akronym-cm-kit/ACM/appliance/kit.sh /opt/akronym-cm-kit/hors-ligne installer "${PINNED[@]}"
chmod -R a+rX /opt/arp-kit /opt/akronym-cm-kit

# Choix du produit au premier demarrage (console tty1), puis assistant du produit choisi.
base64 -d > /usr/local/sbin/akronym-choix-produit <<'CHOIX'
@CHOIX_B64@
CHOIX
chmod 0755 /usr/local/sbin/akronym-choix-produit
base64 -d > /etc/systemd/system/akronym-premier-demarrage.service <<'SERVICE'
@SERVICE_B64@
SERVICE
# Cle(s) publique(s) de signature de release, distinctes des clefs de deploiement generees sur chaque VM.
install -d -m 0755 /etc/akronym-appliance
base64 -d > /etc/akronym-appliance/signataires-versions <<'SIGNERS'
@SIGNERS_B64@
SIGNERS
printf '%s\n' '@BASE_VERSION@' > /etc/akronym-appliance/base.version
chmod 0644 /etc/akronym-appliance/{signataires-versions,base.version}
systemctl enable akronym-premier-demarrage.service
printf '%s\n' "Appliance AKRONYM : ARP @ARP_TAG@, ACM @ACM_TAG@ (BASE_VM_ADMIN @BASE_TAG@)" > /etc/akronym-appliance.version
restorecon -R /usr/local/sbin /etc/systemd/system /etc/dracut.conf.d /opt /etc/akronym-appliance /etc/akronym-appliance.version

# Generalisation : identite machine, cles SSH et reseau recrees sur la VM du client.
dnf clean all
rm -f /etc/ssh/ssh_host_* /var/lib/systemd/random-seed /root/anaconda-ks.cfg /root/original-ks.cfg
truncate -s 0 /etc/machine-id
rm -f /etc/NetworkManager/system-connections/*
rm -rf /tmp/* /var/tmp/*
%end

%post --nochroot --log=/mnt/sysroot/root/akronym-kit-fin.log
fstrim -v /mnt/sysroot || true
echo AKRONYM-KIT-OK > /dev/ttyS0
%end

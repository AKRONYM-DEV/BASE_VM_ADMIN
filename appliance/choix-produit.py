#!/usr/bin/python3 -I
"""Appliance AKRONYM : choix du produit au premier démarrage (console tty1, root).

Produit lu dans la propriété OVF « vm.role » (vCenter) ; sinon demandé sur la console (ESXi seul). Ensuite :
  - disque de sauvegarde (second disque, vide) préparé comme dans l'OVA du produit : volume LVM, XFS, montage ;
  - compte d'administration du produit (arpadmin ou acmadmin, sudo), verrouillé : l'assistant du produit lui
    donne son mot de passe ;
  - kit, assistant et version de l'autre produit supprimés : un seul produit par VM ;
  - assistant du produit choisi activé et lancé (réseau, puis installation dans le navigateur).

    akronym-choix-produit [--produit ARP|ACM]
"""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
from xml.etree import ElementTree

DONE = Path('/etc/akronym-appliance/produit')
OVF_NS = '{http://schemas.dmtf.org/ovf/environment/1}'
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin', 'LANG': 'C.UTF-8'}
PRODUCTS = {
    'ARP': {'title': 'ARP - AKRONYM Reverse Proxy (reverse proxy Nginx redondé, exposé)',
            'kit': '/opt/arp-kit', 'service': 'arp-premier-demarrage.service', 'account': 'arpadmin',
            'gecos': 'Administrateur ARP', 'vg': 'rpadmin', 'lv': 'sauvegardes', 'mount': '/var/backups/rpadmin',
            'files': ('/usr/local/sbin/arp-premier-demarrage', '/usr/sbin/arp-installer',
                      '/etc/systemd/system/arp-premier-demarrage.service', '/etc/arp-kit.version')},
    'ACM': {'title': 'ACM - AKRONYM Certificate Manager (certificats et PKI, interne)',
            'kit': '/opt/akronym-cm-kit', 'service': 'acm-premier-demarrage.service', 'account': 'acmadmin',
            'gecos': 'Administrateur ACM', 'vg': 'vg_sauvegarde', 'lv': 'sauvegardes',
            'mount': '/var/backups/akronym-cm',
            'files': ('/usr/local/sbin/acm-premier-demarrage', '/usr/sbin/acm-installer',
                      '/etc/systemd/system/acm-premier-demarrage.service', '/etc/akronym-cm-kit.version')},
}


def ovf_role(xml_text):
    """Produit de la propriété OVF vm.role (ARP ou ACM), sinon None (« à choisir à la console »)."""
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        return None
    for item in root.iter(f'{OVF_NS}Property'):
        if item.get(f'{OVF_NS}key') == 'vm.role':
            value = (item.get(f'{OVF_NS}value') or '').strip().upper()
            return value if value in PRODUCTS else None
    return None


def read_ovf():
    try:
        result = subprocess.run(('vmtoolsd', '--cmd', 'info-get guestinfo.ovfEnv'), capture_output=True,
                                text=True, timeout=15, env=ENV)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    return result.stdout if result.returncode == 0 else ''


def data_disk(lsblk_json):
    """Second disque, entièrement vide (ni partition, ni système de fichiers, ni volume), ou None."""
    devices = json.loads(lsblk_json).get('blockdevices', [])
    empty = [d for d in devices if d.get('type') == 'disk' and not d.get('children') and not d.get('fstype')
             and not d.get('ro') and not str(d.get('name', '')).startswith(('/dev/sr', '/dev/loop', '/dev/zram'))]
    return empty[0]['name'] if len(empty) == 1 else None


def plan(product, disk):
    """Commandes de préparation (argv), dans l'ordre ; sans le disque, pas de volume de sauvegarde."""
    p = PRODUCTS[product]
    other = PRODUCTS['ACM' if product == 'ARP' else 'ARP']
    lv = f"/dev/{p['vg']}/{p['lv']}"
    steps = []
    if disk:
        steps += [('pvcreate', '-y', disk), ('vgcreate', p['vg'], disk),
                  ('lvcreate', '-y', '-l', '100%FREE', '-n', p['lv'], p['vg']), ('mkfs.xfs', '-q', lv),
                  ('install', '-d', '-m', '0750', p['mount'])]
    steps += [('useradd', '-m', '-G', 'wheel', '-c', p['gecos'], p['account']), ('passwd', '-l', p['account']),
              ('rm', '-rf', '--', other['kit'], *other['files']),
              ('systemctl', 'daemon-reload'), ('systemctl', 'enable', p['service'])]
    return steps, (f"{lv} {p['mount']} xfs defaults,nofail 0 0\n" if disk else None)


def run(argv):
    print('  $ ' + ' '.join(argv), flush=True)
    subprocess.run(argv, check=True, env=ENV)


def apply(product, disk):
    steps, fstab = plan(product, disk)
    for argv in steps:
        if argv[0] == 'useradd':
            try:
                pwd.getpwnam(argv[-1])
                continue                      # relance après un arrêt : compte déjà créé
            except KeyError:
                pass
        run(argv)
        if argv[0] == 'install' and fstab:
            with open('/etc/fstab', 'a', encoding='ascii') as handle:
                handle.write(fstab)
            run(('mount', PRODUCTS[product]['mount']))
            run(('restorecon', '-R', PRODUCTS[product]['mount']))
    DONE.parent.mkdir(mode=0o755, exist_ok=True)
    DONE.write_text(product + '\n', encoding='ascii')
    os.chmod(DONE, 0o644)
    run(('systemctl', 'disable', 'akronym-premier-demarrage.service'))
    # L'assistant du produit prend la console dès la fin de ce programme.
    run(('systemctl', '--no-block', 'start', PRODUCTS[product]['service']))


def ask():
    print('\nAppliance AKRONYM : produit à installer sur cette VM (un seul par VM)\n')
    for index, (name, p) in enumerate(PRODUCTS.items(), 1):
        print(f'  {index}. {p["title"]}')
    while True:
        answer = input('\nNuméro ou nom du produit : ').strip().upper()
        product = {'1': 'ARP', '2': 'ACM'}.get(answer, answer)
        if product in PRODUCTS:
            confirm = input(f'Installer {product} ? L’autre produit sera supprimé de cette VM. Taper {product} '
                            'pour confirmer : ').strip().upper()
            if confirm == product:
                return product
        print('Réponse non reconnue.')


def main(argv):
    if os.geteuid() != 0:
        sys.exit('À lancer en root.')
    if DONE.exists():
        print(f'Produit déjà choisi : {DONE.read_text().strip()}.')
        return 0
    if argv[:1] == ['--produit'] and len(argv) == 2 and argv[1].upper() in PRODUCTS:
        product = argv[1].upper()
    else:
        product = ovf_role(read_ovf())
        if product:
            print(f'\nProduit choisi au déploiement (propriété OVF) : {PRODUCTS[product]["title"]}')
        else:
            product = ask()
    lsblk = subprocess.run(('lsblk', '-J', '-p', '-o', 'NAME,TYPE,FSTYPE,RO'), capture_output=True, text=True,
                           check=True, env=ENV).stdout
    disk = data_disk(lsblk)
    if not disk:
        print('Second disque vide introuvable : les sauvegardes resteront sur le disque système.')
    apply(product, disk)
    print(f'\n{product} : préparation terminée, lancement de l’assistant {product}.\n', flush=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)

#!/usr/bin/python3 -I
"""Appliance AKRONYM : choix du produit au premier démarrage (console tty1, root).

Après configuration réseau, catalogue signé puis sélection explicite dans un assistant HTTPS temporaire :
  - si des signataires sont embarqués, catalogue public puis version du produit privé, vérifiés ;
  - disque de sauvegarde existant remonté sans formatage, ou disque vide préparé sur confirmation (LVM/XFS) ;
  - compte d'administration du produit (arpadmin ou acmadmin, sudo), verrouillé : l'assistant du produit lui
    donne son mot de passe ;
  - kit, assistant et version de l'autre produit supprimés : un seul produit par VM ;
  - assistant du produit choisi activé et lancé (réseau, puis installation dans le navigateur).

    akronym-choix-produit [--produit NOM] [--hors-ligne | --installation-directe]
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
from urllib.parse import parse_qs
import secrets
import threading
import signal
import runpy
from collections import deque
import ssl
import time
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import sys
from xml.etree import ElementTree

DONE = Path('/etc/akronym-appliance/produit')
CONFIG = DONE.parent
SIGNERS = CONFIG / 'signataires-versions'
BASE_VERSION = CONFIG / 'base.version'
KNOWN_HOSTS = CONFIG / 'github_known_hosts'
BASE_URL = 'https://github.com/AKRONYM-DEV/BASE_VM_ADMIN.git'
TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.(0|[1-9][0-9]*))?')
# Cle d'hote GitHub.com publiee par GitHub (Ed25519). Pas de ssh-keyscan / TOFU.
GITHUB_HOST_KEY = 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

OVF_NS = '{http://schemas.dmtf.org/ovf/environment/1}'
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin', 'LANG': 'C.UTF-8'}
PRODUCTS = {
    'ARP': {'title': 'ARP - AKRONYM Reverse Proxy (reverse proxy Nginx redondé, exposé)',
            'repository': 'REVERSE-PROXY', 'checkout': 'ARP', 'key': '/root/.ssh/arp_deploy',
            'assistant': '/usr/local/sbin/arp-premier-demarrage',
            'kit': '/opt/arp-kit', 'service': 'arp-premier-demarrage.service', 'account': 'arpadmin',
            'gecos': 'Administrateur ARP', 'vg': 'rpadmin', 'lv': 'sauvegardes', 'mount': '/var/backups/rpadmin',
            'files': ('/usr/local/sbin/arp-premier-demarrage', '/usr/sbin/arp-installer',
                      '/etc/systemd/system/arp-premier-demarrage.service', '/etc/arp-kit.version')},
    'ACM': {'title': 'ACM - AKRONYM Certificate Manager (certificats et PKI, interne)',
            'repository': 'ACM', 'checkout': 'ACM', 'key': '/root/.ssh/acm_deploy',
            'assistant': '/usr/local/sbin/acm-premier-demarrage',
            'kit': '/opt/akronym-cm-kit', 'service': 'acm-premier-demarrage.service', 'account': 'acmadmin',
            'gecos': 'Administrateur ACM', 'vg': 'vg_sauvegarde', 'lv': 'sauvegardes',
            'mount': '/var/backups/akronym-cm',
            'files': ('/usr/local/sbin/acm-premier-demarrage', '/usr/sbin/acm-installer',
                      '/etc/systemd/system/acm-premier-demarrage.service', '/etc/akronym-cm-kit.version')},
    'AKROSOC': {'title': 'AkroSOC - Centre de supervision de sécurité',
                'repository': 'AKROSOC', 'checkout': 'AKROSOC', 'key': '/root/.ssh/akrosoc_deploy',
                'assistant': '/usr/local/sbin/akrosoc-premier-demarrage',
                'kit': '/opt/akrosoc-kit', 'service': 'akrosoc-premier-demarrage.service',
                'account': 'akrosocadmin', 'gecos': 'Administrateur AkroSOC',
                'storage': False, 'minimum_tag': 'v0.2.1', 'web_install': True, 'vg': 'akrosoc', 'lv': 'sauvegardes',
                'mount': '/var/backups/akrosoc',
                'files': ('/usr/local/sbin/akrosoc-premier-demarrage',
                          '/etc/systemd/system/akrosoc-premier-demarrage.service', '/etc/akrosoc-kit.version')},
}


def ovf_properties(xml_text):
    """Propriétés OVF, sans interprétation en code ou commandes shell."""
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        return {}
    return {item.get(f'{OVF_NS}key'): (item.get(f'{OVF_NS}value') or '').strip()
            for item in root.iter(f'{OVF_NS}Property')}


def ovf_role(xml_text):
    value = ovf_properties(xml_text).get('vm.role', '').upper()
    return value if value in PRODUCTS else None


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


def empty_disk_rows(lsblk_json):
    """Candidats structurellement vides d'après lsblk ; aucun disque système/partitionné/monté."""
    devices = json.loads(lsblk_json).get('blockdevices')
    if not isinstance(devices, list) or not all(isinstance(d, dict) for d in devices):
        raise ValueError('Inventaire des disques invalide.')
    result = []
    for disk in devices:
        name = str(disk.get('name', ''))
        number = str(disk.get('maj:min', ''))
        if (disk.get('type') != 'disk' or not re.fullmatch(r'/dev/[A-Za-z0-9_.-]+', name)
                or name.startswith(('/dev/sr', '/dev/loop', '/dev/zram', '/dev/ram'))
                or not re.fullmatch(r'[0-9]+:[0-9]+', number)
                or disk.get('ro') not in (False, 0) or disk.get('rm') not in (False, 0)
                or disk.get('children') or disk.get('fstype') or disk.get('pttype') or disk.get('pkname')
                or 'mountpoints' not in disk or any(disk.get('mountpoints') or [])):
            continue
        if not isinstance(disk.get('size'), int) or disk['size'] <= 0:
            continue
        result.append(disk)
    return result


def probe_empty_disk(disk):
    """Sondes en lecture seule : identité bloc, absence de dépendances et de signatures."""
    name, number = disk['name'], disk['maj:min']
    sysdev = Path('/sys/dev/block') / number
    if not sysdev.is_dir() or any((sysdev / 'holders').iterdir()) or any((sysdev / 'slaves').iterdir()):
        return None
    # Une tentative d'ouverture exclusive, sans écrire, écarte notamment un périphérique occupé.
    fd = os.open(name, os.O_RDONLY | os.O_EXCL | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISBLK(info.st_mode) or f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}' != number:
            return None
    finally:
        os.close(fd)
    signatures = json.loads(capture(('wipefs', '--no-act', '--json', '--output', 'TYPE', '--', name)))
    if signatures.get('signatures') != []:
        return None
    try:
        sequence = (sysdev / 'diskseq').read_text(encoding='ascii').strip()
    except FileNotFoundError:
        sequence = ''
    return {**disk, 'diskseq': sequence}


def available_backup_disks():
    """Ne proposer que des disques entiers sans signature détectable ; en cas de doute, les exclure."""
    capture(('udevadm', 'settle', '--timeout=10'))
    raw = capture(('lsblk', '--json', '--paths', '--bytes', '--tree', '--output',
                   'NAME,TYPE,SIZE,MODEL,SERIAL,WWN,MAJ:MIN,RO,RM,FSTYPE,PTTYPE,MOUNTPOINTS,PKNAME'))
    eligible = []
    for disk in empty_disk_rows(raw):
        try:
            checked = probe_empty_disk(disk)
            if checked is not None:
                eligible.append(checked)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            continue
    return eligible


def disk_identity(disk):
    """Comparer aussi la taille et les identifiants matériels, pas seulement le nom /dev/sdX."""
    return tuple(disk.get(key) for key in ('name', 'maj:min', 'size', 'model', 'serial', 'wwn', 'diskseq'))


def check_backup_mount(product):
    """Refuser de masquer un répertoire ou un montage déjà utilisé."""
    p = PRODUCTS[product]
    mount = Path(p['mount'])
    if mount.is_symlink() or (mount.exists() and (not mount.is_dir() or any(mount.iterdir()))):
        raise RuntimeError(f'{mount} existe et n’est pas un répertoire vide.')
    for options in ((), ('--fstab',)):
        result = subprocess.run(('findmnt', *options, '--noheadings', '--mountpoint', str(mount)),
                                capture_output=True, text=True, timeout=15, env=ENV)
        if result.returncode != 1 or result.stdout.strip() or result.stderr.strip():
            raise RuntimeError(f'{mount} est déjà monté/déclaré ou son état ne peut pas être vérifié.')


def check_backup_target(product):
    check_backup_mount(product)
    p = PRODUCTS[product]
    groups = capture(('vgs', '--noheadings', '-o', 'vg_name'))
    if p['vg'] in groups.split():
        raise RuntimeError(f'Le groupe LVM {p["vg"]} existe déjà.')


def describe_disk(disk):
    def human(value):
        # Les valeurs matériel proviennent du noyau ; neutraliser les caractères de contrôle.
        return ''.join(c if c.isprintable() else '?' for c in str(value or '—')).strip()
    return (f"{disk['name']} — {disk['size'] / (1024 ** 3):.1f} Gio — "
            f"{human(disk.get('model'))} — série : {human(disk.get('serial'))}")


def choose_backup_disk(product):
    """Choix explicite sur Rocky déjà installée, jamais de sélection ou de formatage par défaut."""
    try:
        check_backup_target(product)
        disks = available_backup_disks()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'Impossible de proposer un disque de sauvegarde : {exc}. Aucun disque ne sera formaté.')
        return None
    if not disks:
        print('Aucun disque éligible sans signature détectable. Aucun disque ne sera formaté.')
        return None
    print('\nDisque dédié aux sauvegardes (facultatif)')
    print('Les disques système, partitionnés, montés, occupés ou portant une signature sont exclus.')
    print('  0. Aucun disque (conserver le stockage existant)')
    for index, disk in enumerate(disks, 1):
        print(f'  {index}. {describe_disk(disk)}')
    while True:
        answer = input('Sélection du disque [0] : ').strip()
        if answer in ('', '0'):
            return None
        if answer.isascii() and answer.isdecimal() and len(answer) <= 8 and 1 <= int(answer) <= len(disks):
            disk = disks[int(answer) - 1]
            break
        print('Sélection invalide.')
    print(f'ATTENTION : sélectionner {describe_disk(disk)} initialise ce disque en LVM/XFS.')
    print('Toute donnée éventuellement présente, même sans signature détectable, peut être perdue.')
    expected = f'FORMATER {disk["name"]}'
    if input(f'Pour confirmer, saisir exactement « {expected} » : ').strip() != expected:
        print('Confirmation absente : aucun disque ne sera formaté.')
        return None
    return disk


def verify_backup_disk(product, selected):
    """Rejouer les sondes au moment du formatage ; ne jamais substituer un autre disque."""
    if not isinstance(selected, dict):
        raise RuntimeError('Disque non sélectionné par l’assistant.')
    check_backup_target(product)
    current = [disk for disk in available_backup_disks() if disk_identity(disk) == disk_identity(selected)]
    if len(current) != 1:
        raise RuntimeError('Le disque sélectionné a changé ou n’est plus disponible/vide. Formatage annulé.')
    return current[0]['name']


def lvm_report(command, section, fields, disk=None):
    """Lire les métadonnées sans activation ni modification, y compris les PV non enregistrés."""
    scoped = ('--devices', disk) if disk else ()
    raw = capture((command, *scoped, '--readonly', '--reportformat', 'json', '-o', fields))
    return json.loads(raw)['report'][0][section]


def recovery_disk_rows(raw):
    """PV entier ou partition unique d'un ancien disque dédié OVA, jamais le système."""
    for disk in json.loads(raw)['blockdevices']:
        children = disk.get('children') or []
        # Réutiliser les contrôles d'identité du parcours disque vierge sur le disque parent.
        blank = {**disk, 'fstype': None, 'pttype': None, 'children': []}
        if not empty_disk_rows(json.dumps({'blockdevices': [blank]})):
            continue
        if disk.get('fstype') == 'LVM2_member' and not disk.get('pttype'):
            pv = disk
        elif (not disk.get('fstype') and len(children) == 1
              and children[0].get('type') == 'part' and children[0].get('fstype') == 'LVM2_member'):
            pv = children[0]
        else:
            continue
        if (pv.get('ro') not in (False, 0) or 'mountpoints' not in pv or any(pv.get('mountpoints') or [])
                or not re.fullmatch(r'/dev/[A-Za-z0-9_.-]+', str(pv.get('name', '')))
                or not re.fullmatch(r'[0-9]+:[0-9]+', str(pv.get('maj:min', '')))
                or any(c.get('type') != 'lvm' or c.get('children') or any(c.get('mountpoints') or [])
                       for c in pv.get('children') or [])):
            continue
        yield {**disk, 'pv_device': pv['name'], 'pv_number': pv['maj:min']}


def available_recovery_volumes(product):
    p = PRODUCTS[product]
    names = {p['vg']} | ({'acm'} if product == 'ACM' else set())
    capture(('udevadm', 'settle', '--timeout=10'))
    raw = capture(('lsblk', '--json', '--paths', '--bytes', '--tree', '--output',
                   'NAME,TYPE,SIZE,MODEL,SERIAL,WWN,MAJ:MIN,RO,RM,FSTYPE,PTTYPE,MOUNTPOINTS,PKNAME'))
    volumes = []
    for disk in recovery_disk_rows(raw):
        name = disk['pv_device']
        pv = lvm_report('pvs', 'pv', 'pv_name,pv_uuid,vg_name,vg_uuid', name)
        if len(pv) != 1 or pv[0]['vg_name'] not in names:
            continue
        vg = lvm_report('vgs', 'vg', 'vg_name,vg_uuid,pv_count,lv_count,vg_attr', name)
        lv = lvm_report('lvs', 'lv', 'vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,segtype', name)
        if (len(vg) != 1 or len(lv) != 1 or vg[0]['vg_name'] != pv[0]['vg_name']
                or vg[0]['pv_count'] != '1' or vg[0]['lv_count'] != '1'
                or vg[0]['vg_attr'][0:1] != 'w' or vg[0]['vg_attr'][2:4] != '--'
                or lv[0]['lv_name'] != p['lv'] or lv[0]['segtype'] != 'linear'
                or lv[0]['lv_attr'][:2] != '-w'
                or pv[0]['vg_uuid'] != vg[0]['vg_uuid'] or lv[0]['vg_uuid'] != vg[0]['vg_uuid']):
            raise RuntimeError('Ancien groupe de sauvegarde incomplet ou disposition non prise en charge.')
        volumes.append({**disk, 'recovery': True, 'vg_name': vg[0]['vg_name'], 'pv_uuid': pv[0]['pv_uuid'],
                        'vg_uuid': vg[0]['vg_uuid'], 'lv_uuid': lv[0]['lv_uuid']})
    # Deux copies d'un même VG (clonage compris) ne sont jamais proposées.
    if len(volumes) > 1:
        raise RuntimeError('Plusieurs disques de sauvegarde sont présents ; déconnecter les autres.')
    if volumes:
        existing = lvm_report('vgs', 'vg', 'vg_name,vg_uuid')
        if any(g['vg_name'] == volumes[0]['vg_name'] and g['vg_uuid'] != volumes[0]['vg_uuid']
               for g in existing):
            raise RuntimeError('Un autre groupe LVM de même nom est présent.')
    return volumes


def recovery_identity(volume):
    return (*disk_identity(volume), *(volume[k] for k in ('pv_device', 'pv_number', 'pv_uuid', 'vg_name', 'vg_uuid', 'lv_uuid')))


def verify_recovery(product, selected):
    check_backup_mount(product)
    current = available_recovery_volumes(product)
    if len(current) != 1 or recovery_identity(current[0]) != recovery_identity(selected):
        raise RuntimeError('Le disque de récupération a changé ou n’est plus disponible.')
    return current[0]


def recovery_device(product, selected):
    """Vérifier que le mapper activé représente exactement le PV et le LV sélectionnés."""
    p = PRODUCTS[product]
    device = f"/dev/{selected['vg_name']}/{p['lv']}"
    info = os.stat(device)
    if not stat.S_ISBLK(info.st_mode):
        raise RuntimeError('Volume de sauvegarde non bloc.')
    sysdev = Path('/sys/dev/block') / f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
    expected = 'LVM-' + (selected['vg_uuid'] + selected['lv_uuid']).replace('-', '')
    if (sysdev / 'dm/uuid').read_text(encoding='ascii').strip() != expected:
        raise RuntimeError('Identité du volume logique différente.')
    slaves = [(child / 'dev').read_text(encoding='ascii').strip() for child in (sysdev / 'slaves').iterdir()]
    if slaves != [selected['pv_number']]:
        raise RuntimeError('Le volume logique ne dépend pas exclusivement du disque sélectionné.')
    fs = dict(line.split('=', 1) for line in capture(('blkid', '-p', '-o', 'export', device)).splitlines()
              if '=' in line)
    if fs.get('TYPE') != 'xfs' or not re.fullmatch(r'[0-9a-fA-F-]{36}', fs.get('UUID', '')):
        raise RuntimeError('Système de fichiers XFS non reconnu.')
    return device, fs['UUID']


def activate_recovery(product, selected):
    verify_recovery(product, selected)
    p = PRODUCTS[product]
    run(('lvchange', '--devices', selected['pv_device'], '-ay', f"{selected['vg_name']}/{p['lv']}"), noninteractive=True)
    capture(('udevadm', 'settle', '--timeout=10'))
    verify_recovery(product, selected)
    return recovery_device(product, selected)


def recovery_archives(root, product):
    """Lister seulement les archives régulières du produit, sans lire leur contenu."""
    folder = root if product == 'ARP' else root / 'archives'
    if folder.is_symlink() or not folder.is_dir():
        return []
    pattern = (r'rpadmin-[A-Za-z0-9._-]+\.rpbk' if product == 'ARP'
               else r'acm-[A-Za-z0-9._-]+\.acmbk')
    archives = []
    for path in folder.iterdir():
        if re.fullmatch(pattern, path.name):
            info = path.lstat()
            if stat.S_ISREG(info.st_mode):
                archives.append((info.st_mtime, path.name, info.st_size))
    return sorted(archives, reverse=True)


def preview_recovery(product, selected):
    device, uuid = activate_recovery(product, selected)
    folder = Path(tempfile.mkdtemp(prefix='akronym-recovery-', dir='/run'))
    try:
        # norecovery interdit la relecture du journal XFS lors de cette inspection.
        run(('mount', '-t', 'xfs', '-o', 'ro,norecovery,nosuid,nodev,noexec', '--', device, str(folder)))
        try:
            archives = recovery_archives(folder, product)
        finally:
            run(('umount', '--', str(folder)))
    finally:
        # Jamais de suppression récursive d'un point de montage, même en cas d'échec.
        folder.rmdir()
    return uuid, archives


UPLOADS = Path('/var/lib/akronym-recovery/uploads')
UPLOAD_PORT = 9443
UPLOAD_SECONDS = 1800


def upload_limit(product, free):
    # Leave room for the archive, its copy and extraction. ARP's native decryptor uses RAM.
    return max(0, min((512 if product == 'ARP' else 8192) * 1024**2, (free - 2*1024**3)//3))


def receive_archive(stream, length, product, folder, deadline, limit):
    magic = b'RPBK1\n' if product == 'ARP' else b'ACMBK2\n'
    if length <= len(magic) or length > limit:
        raise ValueError('Taille de sauvegarde refusée.')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    name = (f'rpadmin-import-{secrets.token_hex(4)}-{stamp}-importe.rpbk' if product == 'ARP'
            else f'acm-import-{secrets.token_hex(4)}-{stamp}-manuel.acmbk')
    target = folder / name
    digest = hashlib.sha256()
    fd, partial = tempfile.mkstemp(prefix='.upload-', dir=folder)
    try:
        with os.fdopen(fd, 'wb') as handle:
            first = stream.read(len(magic))
            if first != magic:
                raise ValueError('Format de sauvegarde incompatible avec le produit.')
            handle.write(first)
            digest.update(first)
            remaining = length - len(first)
            while remaining:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Délai de réception dépassé.')
                block = getattr(stream, "read1", stream.read)(min(1024**2, remaining))
                if not block:
                    raise ValueError('Transfert incomplet.')
                handle.write(block)
                digest.update(block)
                remaining -= len(block)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(partial, target)  # publication atomique, sans écrasement
    finally:
        os.unlink(partial)
    return {'upload': True, 'archive': name, 'archive_size': length, 'sha256': digest.hexdigest()}


def upload_source(value):
    """Optional IPv4 source restriction. A plain address is a /32."""
    return ipaddress.IPv4Network(value.strip(), strict=False) if value.strip() else None


def source_allowed(network, address):
    return network is None or ipaddress.IPv4Address(address) in ipaddress.IPv4Network(network, strict=False)


def upload_firewall_rule(network, bind):
    source = f' source address="{network}"' if network is not None else ''
    return f'rule family="ipv4"{source} destination address="{bind}/32" port port="{UPLOAD_PORT}" protocol="tcp" accept'


def upload_handler(product, source, code, limit, deadline, result):
    extension = '.rpbk' if product == 'ARP' else '.acmbk'
    nonce = secrets.token_hex(16)
    page = f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>Restaurer {product}</title>
<h1>Restaurer {product}</h1><p>Sélectionner une sauvegarde chiffrée {extension} (maximum {limit//1024**2} Mio).</p>
<p>La clé privée de sauvegarde sera demandée uniquement sur la console de la VM.</p>
<form id="f"><p><label>Code affiché sur la console <input id="code" type="password" required autocomplete="off"></label></p>
<p><label>Archive <input id="file" type="file" accept="{extension}" required></label></p><button>Envoyer</button></form>
<p id="status" role="status"></p><progress id="progress" max="100" value="0"></progress>
<script nonce="{nonce}">
document.getElementById('f').onsubmit = function(e) {{
 e.preventDefault(); const f=document.getElementById('file').files[0], s=document.getElementById('status');
 if (!f || f.size>{limit} || !f.name.toLowerCase().endsWith('{extension}')) {{s.textContent='Archive ou taille incorrecte.';return;}}
 const b=this.querySelector('button'); b.disabled=true; s.textContent='Envoi en cours…';
 const req=new XMLHttpRequest(); req.open('POST','/upload');
 req.setRequestHeader('X-Recovery-Code',document.getElementById('code').value);
 req.setRequestHeader('Content-Type','application/octet-stream');
 req.upload.onprogress=e=>{{if(e.lengthComputable)document.getElementById('progress').value=100*e.loaded/e.total;}};
 req.onload=()=>{{s.textContent=req.responseText;b.disabled=req.status===201;}};
 req.onerror=()=>{{s.textContent='Connexion interrompue.';b.disabled=false;}};req.send(f);
}};
</script></html>""".encode('utf-8')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # ni code, ni données d'archive dans les journaux
        def reply(self, status, data, kind='text/plain'):
            body = data if isinstance(data, bytes) else data.encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', kind + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'")
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
        def do_GET(self):
            if not source_allowed(source, self.client_address[0]):
                self.reply(403, 'Accès interdit.')
            elif self.path != '/':
                self.reply(404, 'Page inconnue.')
            else:
                self.reply(200, page, 'text/html')
        def do_POST(self):
            if not source_allowed(source, self.client_address[0]) or not hmac.compare_digest(
                    self.headers.get('X-Recovery-Code', '').encode('utf-8'), code.encode('ascii')):
                self.reply(403, 'Accès interdit.')
                return
            lengths = self.headers.get_all('Content-Length') or []
            if (self.path != '/upload' or result or self.headers.get('Transfer-Encoding') or
                    self.headers.get('Content-Type') != 'application/octet-stream' or
                    len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,12}', lengths[0])):
                self.reply(400, 'Requête incorrecte.')
                return
            try:
                received = receive_archive(self.rfile, int(lengths[0]), product, UPLOADS, deadline, limit)
            except (OSError, ValueError):
                self.reply(400, 'Archive rejetée : format, espace ou transfert incorrect.')
                return
            result.update(received)
            self.reply(201, 'Archive reçue. Retourner à la console de la VM pour vérifier et déchiffrer la sauvegarde.')
    return Handler


def upload_archive(product):
    p = PRODUCTS[product]
    adapter = Path(p['kit']) / p['checkout'] / 'appliance/recovery.py'
    if not adapter.is_file() or adapter.is_symlink() or 'UPLOADS' not in adapter.read_text(encoding='utf-8'):
        raise RuntimeError('Ce kit ne prend pas en charge les archives importées au premier démarrage.')
    rows = json.loads(capture(('ip', '-j', '-4', 'addr', 'show', 'scope', 'global')))
    addresses = [(row['ifname'], a['local']) for row in rows for a in row.get('addr_info', [])
                 if a.get('family') == 'inet' and a.get('scope') == 'global']
    if not addresses:
        print('Configurer le réseau temporaire avant la réception de l’archive.')
        if not prepare_network({}):
            raise RuntimeError('Pas de réseau disponible pour recevoir une archive.')
        rows = json.loads(capture(('ip', '-j', '-4', 'addr', 'show', 'scope', 'global')))
        addresses = [(row['ifname'], a['local']) for row in rows for a in row.get('addr_info', [])
                     if a.get('family') == 'inet' and a.get('scope') == 'global']
    if not addresses:
        raise RuntimeError('Aucune IPv4 de réception.')
    if len(addresses) == 1:
        iface, bind = addresses[0]
    else:
        print('IPv4 disponibles : ' + ', '.join(addr for _, addr in addresses))
        bind = input('IPv4 de réception : ').strip()
        iface = next((dev for dev, addr in addresses if addr == bind), None)
        if not iface:
            raise RuntimeError('IPv4 non disponible.')
    while True:
        try:
            source = upload_source(input('IPv4 ou sous-réseau CIDR autorisé (Entrée = sans restriction) : '))
            break
        except ValueError:
            print('Adresse IPv4 ou sous-réseau invalide.')
    if source is None:
        print('Réception depuis toute source routable vers cette IPv4 ; code HTTPS obligatoire. Utiliser un réseau de confiance.')
    bind = str(ipaddress.IPv4Address(bind))
    UPLOADS.parent.mkdir(mode=0o700, exist_ok=True)
    UPLOADS.mkdir(mode=0o700, exist_ok=True)
    for folder in (UPLOADS.parent, UPLOADS):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError('Répertoire de réception non sûr.')
    limit = upload_limit(product, shutil.disk_usage(UPLOADS).free)
    if limit < 1024**2:
        raise RuntimeError('Espace insuffisant pour importer et restaurer une archive.')
    code = secrets.token_hex(12)
    result = {}
    deadline = time.monotonic() + UPLOAD_SECONDS
    with tempfile.TemporaryDirectory(prefix='akronym-upload-', dir='/run') as work:
        cert, key = str(Path(work)/'cert.pem'), str(Path(work)/'key.pem')
        capture(('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '1',
                 '-subj', f'/CN={bind}', '-addext', f'subjectAltName=IP:{bind}', '-keyout', key, '-out', cert))
        fingerprint = capture(('openssl', 'x509', '-in', cert, '-noout', '-fingerprint', '-sha256'))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        class Server(HTTPServer):
            def get_request(self):
                conn, addr = super().get_request()
                try:
                    conn.settimeout(15)
                    if not source_allowed(source, addr[0]):
                        raise OSError('Source non autorisée')
                    return context.wrap_socket(conn, server_side=True), addr
                except BaseException:
                    conn.close()
                    raise
        # Firewall runtime only; the same optional CIDR is enforced in the handler.
        try:
            zone = capture(('firewall-cmd', '--get-zone-of-interface', iface)).strip()
        except RuntimeError:
            zone = ''
        if zone in ('', 'no zone'):
            zone = capture(('firewall-cmd', '--get-default-zone')).strip()
        rule = upload_firewall_rule(source, bind)
        fw = ('firewall-cmd', f'--zone={zone}')
        existing = subprocess.run((*fw, f'--query-rich-rule={rule}'), env=ENV, capture_output=True).returncode
        if existing != 1:
            raise RuntimeError('Règle de réception déjà présente ou pare-feu indisponible.')
        with Server((bind, UPLOAD_PORT), upload_handler(product, source, code, limit, deadline, result)) as server:
            server.timeout = 1
            capture((*fw, f'--add-rich-rule={rule}', f'--timeout={UPLOAD_SECONDS}'))
            try:
                print(f'\nOuvrir https://{bind}:{UPLOAD_PORT}/ (source autorisée : {source or "toute IPv4 routable"})')
                print(f'Certificat temporaire autosigné : vérifier son empreinte dans le navigateur : {fingerprint}')
                print(f'Code de réception unique : {code}\nDélai : 30 minutes. Ctrl+C pour annuler.', flush=True)
                while not result and time.monotonic() < deadline:
                    server.handle_request()
            finally:
                subprocess.run((*fw, f'--remove-rich-rule={rule}'), env=ENV, capture_output=True, timeout=15)
    if not result:
        raise RuntimeError('Aucune archive reçue. Aucune installation lancée.')
    print('Archive chiffrée reçue ; elle sera authentifiée avec sa clé avant toute installation.')
    return result


def choose_install_storage(product, direct):
    if not PRODUCTS[product].get('storage', True):
        print('Ce produit ne dispose pas encore de restauration intégrée : aucun disque supplémentaire ne sera modifié.')
        return None
    print('\n  1. Disque de sauvegarde existant ou installation neuve')
    print('  2. Restaurer une archive envoyée depuis un navigateur')
    choice = input('Mode de préparation [1] : ').strip()
    if choice in ('', '1'):
        return choose_storage(product, direct)
    if choice != '2':
        raise RuntimeError('Mode de préparation inconnu.')
    selected = upload_archive(product)
    # A new dedicated backup disk remains optional, with the usual explicit confirmation.
    selected['disk'] = choose_backup_disk(product)
    return selected


def schedule_uploaded(product, selected):
    marker = DONE.parent / 'restauration.json'
    marker.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as handle:
        json.dump({'product': product, 'source': 'upload', 'name': selected['archive'],
                   'size': selected['archive_size'], 'sha256': selected['sha256']}, handle)
        handle.flush()
        os.fsync(handle.fileno())



def choose_storage(product, direct):
    """Préférer une sauvegarde existante à tout formatage, sur OVA comme sur Rocky."""
    try:
        volumes = available_recovery_volumes(product)
        if volumes:
            check_backup_mount(product)
            volume = volumes[0]
            print(f'\nAncien disque de sauvegarde {product} détecté : {describe_disk(volume)}')
            print('  1. Consulter les sauvegardes sans écrire sur le disque')
            print('  0. Ne pas utiliser ce disque (aucun formatage)')
            if input('Choix [0] : ').strip() != '1':
                return None
            uuid, archives = preview_recovery(product, volume)
            if not archives:
                raise RuntimeError('Aucune archive reconnue. Le disque ne sera pas monté en écriture.')
            p = PRODUCTS[product]
            adapter = Path(p['kit']) / p['checkout'] / 'appliance/recovery.py'
            if not adapter.is_file() or adapter.is_symlink():
                raise RuntimeError('Cette version du produit ne prend pas en charge la restauration au premier boot. '
                                   'Choisir une release compatible ; aucune installation neuve ne sera lancée.')
            offered = archives[:20]
            print(f'{len(archives)} archive(s) trouvée(s), les 20 plus récentes (intégrité non vérifiée) :')
            print('  0. Annuler la récupération')
            for index, (_, name, size) in enumerate(offered, 1):
                print(f'  {index}. {name} ({size / 1024**2:.1f} Mio)')
            while True:
                answer = input('Archive à restaurer [0] : ').strip()
                if answer in ('', '0'):
                    raise RuntimeError('Récupération annulée ; relancer pour choisir un autre mode.')
                if answer.isascii() and answer.isdecimal() and len(answer) <= 2 and 1 <= int(answer) <= len(offered):
                    _, archive, size = offered[int(answer) - 1]
                    break
                print('Sélection invalide.')
            expected = f"MONTER /dev/{volume['vg_name']}/{p['lv']}"
            print('Conserver une copie indépendante des archives avant de poursuivre : '
                  'le produit pourra ensuite écrire sur ce disque et appliquer sa rétention.')
            if input(f'Pour remonter sans formatage, saisir exactement « {expected} » : ').strip() != expected:
                raise RuntimeError('Récupération annulée.')
            return {**volume, 'fs_uuid': uuid, 'archive': archive, 'archive_size': size}
        return choose_backup_disk(product)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f'Préparation du stockage impossible : {exc}. Aucun disque ne sera formaté.') from exc
    return None


def mount_recovery(product, selected):
    """Réutiliser le volume existant, sans pvcreate/vgcreate/lvcreate/mkfs."""
    device, uuid = activate_recovery(product, selected)
    if uuid != selected['fs_uuid']:
        raise RuntimeError('Le système de fichiers a changé depuis la consultation.')
    p = PRODUCTS[product]
    # Rocky 10 utilise généralement un fichier local de périphériques LVM.
    config = capture(('lvmconfig', '--type', 'full', 'devices/use_devicesfile'))
    if re.search(r'use_devicesfile\s*=\s*1\b', config):
        run(('lvmdevices', '--adddev', selected['pv_device']), noninteractive=True)
    elif not re.search(r'use_devicesfile\s*=\s*0\b', config):
        raise RuntimeError('Configuration du fichier de périphériques LVM inconnue.')
    verify_recovery(product, selected)
    if recovery_device(product, selected) != (device, uuid):
        raise RuntimeError('Le volume a changé avant son montage.')
    run(('install', '-d', '-m', '0750', p['mount']))
    run(('mount', '-t', 'xfs', '-o', 'nosuid,nodev,noexec', '--', device, p['mount']))
    with open('/etc/fstab', 'a', encoding='ascii') as handle:
        handle.write(f"{device} {p['mount']} xfs defaults,nofail,nosuid,nodev,noexec 0 0\n")
    # Ne pas relabelliser récursivement les anciennes archives ; le produit traite ses permissions.
    print(f'Disque de sauvegarde {product} remonté sans formatage.')
    print('La restauration sera exécutée avant la configuration applicative.')



def schedule_recovery(product, selected):
    """Le marqueur transmet uniquement le nom et l'identité du volume, jamais une clé privée."""
    p = PRODUCTS[product]
    root = Path(p['mount'])
    archives = root if product == 'ARP' else root / 'archives'
    if archives.is_symlink():
        raise RuntimeError('Répertoire des archives non sûr.')
    detected = {name: size for _, name, size in recovery_archives(root, product)}
    name = selected['archive']
    if detected.get(name) != selected['archive_size']:
        raise RuntimeError('L’archive sélectionnée a changé ; restauration annulée.')
    marker = DONE.parent / 'restauration.json'
    if marker.exists() or marker.is_symlink():
        raise RuntimeError('Une récupération est déjà préparée.')
    marker.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as handle:
        json.dump({'product': product, 'name': name, 'size': selected['archive_size'],
                   'fs_uuid': selected['fs_uuid']}, handle)
    print(f'Restauration au premier démarrage : {name}. Clé demandée sur la console locale.')


def plan(product, disk, direct=False):
    """Commandes de préparation (argv), dans l'ordre ; sans le disque, pas de volume de sauvegarde."""
    p = PRODUCTS[product]
    if disk and not p.get('storage', True):
        raise ValueError('Disque de sauvegarde non pris en charge par ce produit.')
    lv = f"/dev/{p['vg']}/{p['lv']}"
    steps = []
    if disk:
        steps += [('pvcreate', disk), ('vgcreate', p['vg'], disk),
                  ('lvcreate', '-y', '-l', '100%FREE', '-n', p['lv'], p['vg']), ('mkfs.xfs', '-q', lv),
                  ('install', '-d', '-m', '0750', p['mount'])]
    steps += [('useradd', '-m', '-G', 'wheel', '-c', p['gecos'], p['account']), ('passwd', '-l', p['account']),
              *[('rm', '-rf', '--', other['kit'], *other['files'], other['key'], other['key'] + '.pub')
                for name, other in PRODUCTS.items() if name != product and not direct],
              ('systemctl', 'daemon-reload'), ('systemctl', 'enable', p['service'])]
    return steps, (f"{lv} {p['mount']} xfs defaults,nofail 0 0\n" if disk else None)


def run(argv, *, noninteractive=False):
    print('  $ ' + ' '.join(argv), flush=True)
    subprocess.run(argv, check=True, env=ENV, stdin=subprocess.DEVNULL if noninteractive else None)


def apply(product, disk, direct=False, *, launch=True, report=None):
    if isinstance(disk, dict) and disk.get('upload'):
        selected = disk
        disk = verify_backup_disk(product, selected['disk']) if selected.get('disk') else None
        schedule_uploaded(product, selected)
    elif isinstance(disk, dict) and disk.get('recovery'):
        mount_recovery(product, disk)
        schedule_recovery(product, disk)
        disk = None
    elif disk is not None:
        disk = verify_backup_disk(product, disk)
    steps, fstab = plan(product, disk, direct=direct)
    for argv in steps:
        if report:
            report('Préparation de la VM : ' + argv[0])
        if argv[0] == 'useradd':
            try:
                pwd.getpwnam(argv[-1])
                continue                      # relance après un arrêt : compte déjà créé
            except KeyError:
                pass
        if report:
            progress_command(argv, report, timeout=600)
        elif argv[0] == 'pvcreate':
            # Aucun -y/-ff : une signature imprévue ne doit jamais pouvoir être confirmée.
            run(argv, noninteractive=True)
        else:
            run(argv)
        if argv[0] == 'install' and fstab:
            with open('/etc/fstab', 'a', encoding='ascii') as handle:
                handle.write(fstab)
            run(('mount', PRODUCTS[product]['mount']))
            run(('restorecon', '-R', PRODUCTS[product]['mount']))
    DONE.parent.mkdir(mode=0o755, exist_ok=True)
    DONE.write_text(product + '\n', encoding='ascii')
    os.chmod(DONE, 0o644)
    if report:
        progress_command(('systemctl', 'disable', 'akronym-premier-demarrage.service'), report, timeout=120)
    else:
        run(('systemctl', 'disable', 'akronym-premier-demarrage.service'))
    if not launch:
        return 0
    # En installation directe, conserver l'accès à une console série éventuelle. Un SSH/PTY
    # n'est pas sûr pour l'assistant existant : celui-ci remplace les profils réseau.
    if direct and local_console():
        print(f'{product} : ouverture de l’assistant sur cette console.', flush=True)
        return subprocess.run((PRODUCTS[product]['assistant'],), env=ENV).returncode
    print(f'{product} : poursuivre sur la console locale tty1 (pas sur SSH).', flush=True)
    run(('systemctl', '--no-block', 'start', PRODUCTS[product]['service']))
    return 0


def local_console():
    """Reconnaître les consoles graphiques et série Linux ; jamais un pseudo-terminal SSH."""
    console = r'/dev/(?:tty[0-9]+|ttyS[0-9]+|hvc[0-9]+|xvc[0-9]+)'
    try:
        if re.fullmatch(console, os.ttyname(sys.stdin.fileno())):
            return True
    except (OSError, ValueError):
        pass
    # Sudo avec use_pty expose un /dev/pts à l'assistant, même si la session d'origine
    # est sur une console physique/série. SUDO_TTY permet de retrouver son origine.
    return bool(re.fullmatch(console, os.environ.get('SUDO_TTY', '')))


def capture(argv, *, env=ENV, timeout=30):
    """Commande non interactive avec délai borné. Aucun secret dans les arguments."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or f'code {result.returncode}').strip()[-400:])
    return result.stdout


def trust_configured():
    try:
        return any(line.strip() and not line.lstrip().startswith('#')
                   for line in SIGNERS.read_text(encoding='ascii').splitlines())
    except (OSError, UnicodeError):
        return False


def version_key(tag):
    m = TAG.fullmatch(tag)
    if not m:
        raise ValueError(f'Version invalide : {tag}')
    return tuple(map(int, m.groups()[:3])) + (int(m[4] is None), int(m[4] or 0))


def release_tags(output, beta=False):
    """Uniquement des refs tags (ni branche, ni commit arbitraire, ni nom de ref dangereux)."""
    tags = []
    for line in output.splitlines():
        _, sep, ref = line.partition('\t')
        if sep and ref.startswith('refs/tags/'):
            tag = ref[len('refs/tags/'):]
            if TAG.fullmatch(tag) and bool('-beta.' in tag) == beta:
                tags.append(tag)
    return sorted(set(tags), key=version_key, reverse=True)


def git_env(key=None):
    env = dict(ENV, HOME='/root', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='https:ssh')
    if key:
        env['GIT_SSH_COMMAND'] = ('ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes '
                                  '-o ConnectTimeout=10 -o StrictHostKeyChecking=yes '
                                  '-o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 '
                                  '-o UserKnownHostsFile=' + shlex.quote(str(KNOWN_HOSTS))
                                  + ' -i ' + shlex.quote(str(key)))
    return env


def git(*args, key=None, timeout=30):
    return capture(('git', *args), env=git_env(key), timeout=timeout)


def latest_tag(url, key=None, beta=False):
    tags = release_tags(git('ls-remote', '--tags', '--refs', url, key=key), beta)
    if not tags:
        raise RuntimeError('Aucune version publiée sur ce canal.')
    return tags[0]


def clone_verified(url, tag, target, key=None, timeout=300, report=None, pilot=False):
    """Le socle public reste signe ; pilote uniquement pour un produit prive fixe."""
    version_key(tag)
    if pilot and (key is None or url == BASE_URL or url not in
                  {f'git@github.com:AKRONYM-DEV/{p["repository"]}.git' for p in PRODUCTS.values()}
                  or (url.endswith('/ACM.git') and '-beta.' not in tag)):
        raise RuntimeError('Mode pilote refuse pour ce depot ou ce canal.')
    ref = 'refs/tags/' + tag
    if report: report(f'Téléchargement de {tag} depuis GitHub')
    git('clone', '--no-checkout', '--single-branch', '--depth=1', '--branch', tag,
        '--', url, str(target), key=key, timeout=timeout)
    # A shallow clone of a lightweight tag may not materialize refs/tags/<tag>.
    # Fetch the exact ref explicitly, and reject a moved tag before checkout.
    initial = git('-C', str(target), 'rev-parse', '--verify', 'HEAD').strip()
    git('-C', str(target), 'fetch', '--depth=1', '--no-tags', 'origin',
        '+' + ref + ':' + ref, key=key, timeout=timeout)
    obj = git('-C', str(target), 'rev-parse', '--verify', ref).strip()
    if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', obj):
        raise RuntimeError('Objet Git invalide.')
    kind = git('-C', str(target), 'cat-file', '-t', obj).strip()
    commit = git('-C', str(target), 'rev-parse', '--verify', obj + '^{commit}').strip()
    if commit != initial or kind not in ('tag', 'commit') or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit):
        raise RuntimeError('Objet de version invalide.')
    signed = False
    if kind == 'tag':
        annotation = git('-C', str(target), 'cat-file', 'tag', obj)
        header = annotation.split('\n\n', 1)[0].splitlines()
        if f'tag {tag}' not in header or 'type commit' not in header or f'object {commit}' not in header:
            raise RuntimeError('Le nom ou la cible de la version est incohérente.')
        signed = bool(re.search(r'(?m)^-----BEGIN [^\r\n]*SIGNATURE-----\s*$', annotation))
        if signed:
            if '-----BEGIN SSH SIGNATURE-----' not in annotation.splitlines():
                raise RuntimeError('La release doit porter une signature SSH.')
            if report: report('Vérification du tag SSH et du signataire AKRONYM')
            git('-C', str(target), '-c', 'gpg.format=ssh', '-c', 'gpg.ssh.program=/usr/bin/ssh-keygen',
                '-c', f'gpg.ssh.allowedSignersFile={SIGNERS}', 'verify-tag', obj)
    if not signed and not pilot:
        raise RuntimeError(f'{tag} est non signé. Publier un tag SSH signé avec la clé AKRONYM.')
    if git('-C', str(target), 'show', commit + ':VERSION').strip() != tag[1:]:
        raise RuntimeError('VERSION ne correspond pas au tag.')
    if report: report('Signature et VERSION conformes' if signed else 'Mode pilote : tag non signé, VERSION conforme')
    git('-C', str(target), 'checkout', '--detach', commit)
    return target


def persist_release_mode(pilot=False):
    """Choix local, non herite d'un autre kit ou d'une sauvegarde."""
    path = CONFIG / 'product-release-policy'
    if not pilot and not path.exists() and not path.is_symlink():
        return
    CONFIG.mkdir(mode=0o755, parents=True, exist_ok=True)
    info = CONFIG.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise RuntimeError('Répertoire de confiance non sûr.')
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise RuntimeError('Politique de release non sûre.')
    with tempfile.NamedTemporaryFile(dir=CONFIG, delete=False) as handle:
        temp = Path(handle.name)
        handle.write(b'pilot\n' if pilot else b'production\n')
        handle.flush()
        os.fsync(handle.fileno())
    try:
        temp.chmod(0o644)
        temp.replace(path)
        capture(('restorecon', str(path)))
    finally:
        temp.unlink(missing_ok=True)


def check_direct_network():
    """Les assistants ARP/ACM actuels remplacent les profils Ethernet : refuser une topologie ambiguë."""
    output = capture(('nmcli', '-t', '--escape', 'no', '-f', 'DEVICE,TYPE,STATE', 'device', 'status'))
    devices = [line.rsplit(':', 2) for line in output.splitlines()]
    devices = [row for row in devices if len(row) == 3]
    ethernet = [row for row in devices if row[1] == 'ethernet']
    if len(ethernet) != 1 or ethernet[0][2] != 'connected':
        raise RuntimeError('Installation directe : une seule interface Ethernet connectée est requise.')
    if any(kind not in ('ethernet', 'loopback') and state.startswith('connected')
           for _, kind, state in devices):
        raise RuntimeError('Réseau complexe détecté (pont, VLAN, bond, etc.). '
                           'Les assistants actuels requièrent un réseau Ethernet simple.')


def configure_network(props):
    """Configurer le réseau AVANT GitHub, uniquement sur l'unique NIC de l'OVA."""
    rows = capture(('nmcli', '-t', '--escape', 'no', '-f', 'DEVICE,TYPE', 'device', 'status')).splitlines()
    devices = [line.rsplit(':', 1)[0] for line in rows if line.endswith(':ethernet')]
    if len(devices) != 1:
        raise RuntimeError('Impossible de déterminer l’interface réseau unique.')
    device = devices[0]
    address = props.get('vm.ip', '')
    gateway = props.get('vm.gateway', '')
    dns = props.get('vm.dns_servers', '')
    if any((address, gateway, dns)):
        if not all((address, gateway, dns)):
            raise ValueError('Réseau statique incomplet : IPv4/CIDR, passerelle, DNS requis.')
        interface = ipaddress.IPv4Interface(address)
        if '/' not in address or ipaddress.IPv4Address(gateway) not in interface.network:
            raise ValueError('Adresse CIDR ou passerelle invalide.')
        servers = ' '.join(str(ipaddress.IPv4Address(ip)) for ip in dns.split())
        # Profil temporaire dédié : le produit reconfigurera proprement son réseau dans son assistant.
        subprocess.run(('nmcli', 'connection', 'delete', 'akronym-bootstrap'), env=ENV,
                       capture_output=True, timeout=10)
        capture(('nmcli', 'connection', 'add', 'type', 'ethernet', 'ifname', device,
                 'con-name', 'akronym-bootstrap', 'connection.autoconnect', 'no',
                 'ipv4.method', 'manual', 'ipv4.addresses', str(interface),
                 'ipv4.gateway', gateway, 'ipv4.dns', servers))
        capture(('nmcli', '--wait', '10', 'connection', 'up', 'akronym-bootstrap'))
    else:
        capture(('nmcli', '--wait', '15', 'device', 'connect', device), timeout=20)


def prepare_network(props):
    """DHCP ou paramètres OVF ; un échec ne bloque pas une installation embarquée."""
    try:
        configure_network(props)
        if not any(row.get('addr_info') for row in json.loads(capture(('ip', '-j', '-4', 'addr', 'show', 'scope', 'global')))):
            raise RuntimeError('Aucune interface IPv4 globale.')
        return True
    except (ValueError, RuntimeError, subprocess.SubprocessError, OSError) as exc:
        print(f'Réseau initial indisponible : {exc}')
    if input('Configurer une IPv4 statique pour accéder à l’assistant web ? [o/N] : ').strip().upper() != 'O':
        return False
    try:
        configure_network({'vm.ip': input('IPv4/CIDR : ').strip(),
                           'vm.gateway': input('Passerelle : ').strip(),
                           'vm.dns_servers': input('DNS (séparés par des espaces) : ').strip()})
        return True
    except (ValueError, RuntimeError, subprocess.SubprocessError, OSError) as exc:
        print(f'Réseau indisponible : {exc}. Mode hors ligne.')
        return False


def refresh_base(argv):
    """Charger le sélecteur d'une version stable signée plus récente, sans écraser le secours embarqué."""
    try:
        current = 'v' + BASE_VERSION.read_text(encoding='ascii').strip()
        tag = latest_tag(BASE_URL)
        if version_key(tag) <= version_key(current):
            print(f'Socle : {current}, aucune mise à jour plus récente.')
            return
        with tempfile.TemporaryDirectory(prefix='akronym-base-', dir='/run') as work:
            checkout = clone_verified(BASE_URL, tag, Path(work) / 'source', timeout=60)
            script = checkout / 'appliance/choix-produit.py'
            if not script.is_file() or script.is_symlink():
                raise RuntimeError('Sélecteur absent de la release.')
            compile(script.read_bytes(), str(script), 'exec')
            print(f'Socle {tag} vérifié : ouverture du catalogue actualisé.', flush=True)
            # Une fois lancé, ne pas relancer l'ancien sélecteur automatiquement après une erreur
            # (le nouveau sélecteur a pu commencer la préparation du disque et des comptes).
            child_env = dict(ENV)
            if '--installation-directe' in argv and local_console() and os.environ.get('SUDO_TTY'):
                child_env['SUDO_TTY'] = os.environ['SUDO_TTY']
            result = subprocess.run((sys.executable, '-I', str(script), '--base-actualise', *argv), env=child_env)
            raise SystemExit(result.returncode)
    except (OSError, ValueError, SyntaxError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'Mise à jour du socle impossible : {exc}. Catalogue embarqué conservé.', flush=True)


def bundled(name):
    p = PRODUCTS[name]
    return (Path(p['kit']) / p['checkout'] / 'appliance/kit.sh').is_file()


def deploy_key(name):
    p = PRODUCTS[name]
    key = Path(p['key'])
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key.parent.chmod(0o700)
    # Ne jamais écraser une clé déjà déclarée dans GitHub, y compris après un abandon.
    if not key.exists():
        machine = Path('/etc/machine-id').read_text(encoding='ascii').strip()[:12]
        capture(('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'{name.lower()}-{machine}', '-f', str(key)))
    key.chmod(0o600)
    public = capture(('ssh-keygen', '-y', '-f', str(key))).strip()
    if not public.startswith('ssh-ed25519 '):
        raise RuntimeError('Clé de déploiement non Ed25519.')
    pubfile = key.with_suffix('.pub')
    pubfile.write_text(public + '\n', encoding='ascii')
    pubfile.chmod(0o644)
    capture(('restorecon', '-R', str(key.parent)))
    return key, public


def restore_assistant(p, backup):
    """Rétablir les fichiers de l'assistant embarqué si la construction du kit échoue."""
    for index, value in enumerate(p['files']):
        path, saved = Path(value), backup / str(index)
        path.unlink(missing_ok=True)
        if saved.exists() or saved.is_symlink():
            shutil.copy2(saved, path, follow_symlinks=False)
            subprocess.run(('restorecon', str(path)), check=False, env=ENV)


def prepare_kit(name, url, tag, key, report=None, pilot=False):
    """Télécharger un produit vérifié et préparer son kit AVANT toute suppression d'un autre kit."""
    p = PRODUCTS[name]
    kit = Path(p['kit'])
    with tempfile.TemporaryDirectory(prefix='.akronym-kit-', dir=kit.parent) as work:
        work = Path(work)
        staged = work / 'kit'
        staged.mkdir(mode=0o755)
        kwargs = {'report': report} if report else {}
        if pilot:
            kwargs['pilot'] = True
        checkout = clone_verified(url, tag, staged / p['checkout'], key, **kwargs)
        script = checkout / 'appliance/kit.sh'
        if not script.is_file() or script.is_symlink():
            raise RuntimeError('Cette version ne propose pas de kit compatible avec l’appliance.')
        offline = staged / 'hors-ligne'
        offline.mkdir(mode=0o755)
        backup = work / 'assistant'
        backup.mkdir()
        for index, value in enumerate(p['files']):
            path = Path(value)
            if path.exists() or path.is_symlink():
                shutil.copy2(path, backup / str(index), follow_symlinks=False)
        old = work / 'ancien'
        try:
            if report:
                report('Construction du kit et installation des dépendances de préparation')
                progress_command(('bash', str(script), str(offline), 'installer'), report, timeout=3600)
            else:
                subprocess.run(('bash', str(script), str(offline), 'installer'), check=True, env=ENV, timeout=3600)
            if not all(Path(f).exists() for f in p['files']):
                raise RuntimeError('Kit incomplet : assistant ou service absent.')
            if kit.exists():
                kit.rename(old)
            staged.rename(kit)
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
            if old.exists() and not kit.exists():
                old.rename(kit)
            restore_assistant(p, backup)
            raise
        # Le clone ne contient jamais la clé privée, qui reste sous /root/.ssh.
        subprocess.run(('restorecon', '-R', str(kit)), check=False, env=ENV)
        print(f'{name} {tag} : kit vérifié et préparé.', flush=True)
        if report: report(f'{name} {tag} : kit vérifié et préparé')


# This server is deliberately self-contained: the 0.6.0 OVA can execute this file
# directly from a verified BASE_VM_ADMIN checkout, without any extra Python packages.
DEPLOY_PORT = 9443
DEPLOY_SECONDS = 1800
MAX_DEPLOY_SECONDS = 10800  # 30 min inactivité, jusqu’à 3 h pour les tâches longues
# Même alphabet et limite globale que les assistants ARP et ACM.
CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_FAILURES = 20
WEB_HELPER = Path('/usr/local/libexec/akronym-deployment.py')


def web_form(csrf, content, action='continue'):
    return (f'<form method="post" action="/"><input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
            f'<input type="hidden" name="action" value="{escape(action, quote=True)}">{content}</form>')


def web_page(title, content):
    return (f'<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width, initial-scale=1"><title>{escape(title)}</title>'
            '<style>body{font:16px system-ui;background:#eef2f6;color:#152435;margin:0}main{max-width:760px;'
            'margin:6vh auto;background:white;padding:2rem;border-radius:12px;box-shadow:0 6px 24px #dce2e8}'
            'h1{font-size:1.55rem}label{display:block;margin:1rem 0}input,select,button,textarea{font:inherit;'
            'box-sizing:border-box;padding:.65rem;max-width:100%;border:1px solid #aeb9c4;border-radius:6px}'
            'input:not([type=radio]):not([type=checkbox]){width:100%}button{background:#163b66;color:white;'
            'cursor:pointer}pre,code{overflow-wrap:anywhere;white-space:pre-wrap;background:#f0f3f6;padding:.6rem}'
            'small{color:#53657a}a{color:#163b66}pre{max-height:28rem;overflow:auto}progress{width:100%}</style><main><small>AKRONYM · Déploiement</small>'
            f'<h1>{escape(title)}</h1>{content}</main></html>')


def deployment_code():
    return ''.join(secrets.choice(CODE_ALPHABET) for _ in range(8))


def display_code(code):
    return f'{code[:4]}-{code[4:]}'


def setup_handler(title, source, code, deadline, callback, result):
    # HTTPServer is single-threaded. A short console code is exchanged once for a
    # high-entropy session; it is never included in the following HTML forms.
    session = None
    failures = 0

    def csrf_token():
        return hmac.new(session.encode('ascii'), b'csrf', 'sha256').hexdigest() if session else ''

    def login_page(message=''):
        if failures >= MAX_FAILURES:
            return '<p>Trop de codes incorrects. Relancer l’assistant depuis la console de la VM.</p>'
        if session is not None:
            return '<p>Une session de déploiement est déjà ouverte. Reprendre dans le navigateur initial ou relancer l’assistant depuis la console.</p>'
        return (('<p>' + escape(message) + '</p>' if message else '') +
                '<p>Saisir le code affiché sur la console de la VM (XXXX-XXXX).</p>'
                '<form method="post" action="/code"><label>Code d’accès '
                '<input name="code" type="text" placeholder="XXXX-XXXX" maxlength="9" required '
                'autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus></label>'
                '<button>Accéder à l’assistant</button></form>')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def reply(self, status, content, refresh=False):
            body = web_page(title, content).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            if refresh:
                self.send_header('Refresh', '2; url=/')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
        def valid(self):
            return not result and time.monotonic() < (deadline() if callable(deadline) else deadline) and source_allowed(source, self.client_address[0])
        def authenticated(self):
            match = re.search(r'(?:^|;\s*)akronym_assistant=([A-Za-z0-9_-]+)(?:;|$)', self.headers.get('Cookie', ''))
            return bool(session and match and hmac.compare_digest(session, match.group(1)))
        def render(self, form):
            if hasattr(deadline, 'touch'): deadline.touch()
            csrf = csrf_token()
            try:
                content, chosen = callback(form, csrf)
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
                self.reply(400, '<p>Opération impossible. Vérifier les paramètres et réessayer.</p>' + web_form(csrf, '<button>Retour</button>', 'start'))
                return
            if chosen:
                result.update(chosen)
            self.reply(200, content, refresh=getattr(callback, 'refresh', False))
        def do_GET(self):
            if self.path != '/' or not self.valid():
                self.reply(403, 'Accès interdit.')
            elif self.authenticated():
                self.render({})
            else:
                self.reply(200, login_page())
        def do_POST(self):
            nonlocal session, failures
            lengths = self.headers.get_all('Content-Length') or []
            if (self.path not in ('/', '/code') or not self.valid() or self.headers.get('Transfer-Encoding') or len(lengths) != 1 or
                    not re.fullmatch(r'[0-9]{1,5}', lengths[0]) or int(lengths[0]) > 16384 or
                    self.headers.get_content_type() != 'application/x-www-form-urlencoded'):
                self.reply(400, 'Requête incorrecte.')
                return
            try:
                raw = self.rfile.read(int(lengths[0]))
                args = parse_qs(raw.decode('utf-8'), keep_blank_values=True, max_num_fields=20, strict_parsing=True)
                if any(len(v) != 1 for v in args.values()):
                    raise ValueError('Paramètres dupliqués.')
                form = {k:v[0] for k,v in args.items()}
            except (UnicodeError, ValueError, OSError):
                self.reply(400, 'Requête incorrecte.')
                return
            # Recheck the deadline after reading the request body.
            if not self.valid():
                self.reply(403, 'Accès interdit.')
                return
            if self.path == '/code':
                if session is not None or failures >= MAX_FAILURES:
                    self.reply(403, login_page())
                    return
                entered = re.sub(r'[^A-Z0-9]', '', form.get('code', '').upper())
                if not hmac.compare_digest(entered, code):
                    failures += 1
                    self.reply(403, login_page('Code incorrect.'))
                    return
                session = secrets.token_urlsafe(32)
                if hasattr(deadline, 'touch'): deadline.touch()
                self.send_response(303)
                self.send_header('Location', '/')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Set-Cookie', f'akronym_assistant={session}; Path=/; Secure; HttpOnly; SameSite=Strict')
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.close_connection = True
                return
            if not self.authenticated() or not hmac.compare_digest(form.pop('csrf', '').encode('utf-8'), csrf_token().encode('ascii')):
                self.reply(403, '<p>Session ou formulaire invalide. Revenir à la page d’accès.</p><a href="/">Reprendre</a>')
                return
            self.render(form)
    return Handler


def web_address():
    rows = json.loads(capture(('ip', '-j', '-4', 'addr', 'show', 'scope', 'global')))
    addresses = [(row['ifname'], str(ipaddress.IPv4Address(a['local']))) for row in rows
                 for a in row.get('addr_info', []) if a.get('family') == 'inet' and a.get('scope') == 'global']
    if not addresses:
        raise RuntimeError('Aucune IPv4 : configurer le réseau avant le déploiement web.')
    if len(addresses) == 1:
        return addresses[0]
    print('IPv4 disponibles : ' + ', '.join(addr for _, addr in addresses))
    bind = input('IPv4 de déploiement : ').strip()
    for iface, addr in addresses:
        if addr == bind:
            return iface, addr
    raise RuntimeError('IPv4 non disponible.')


def serve_setup(title, callback):
    """HTTPS temporaire, secret aléatoire hors URL, règle pare-feu runtime à expiration."""
    iface, bind = web_address()
    while True:
        try:
            source = upload_source(input('IPv4/CIDR administrateur autorisé (Entrée = sans restriction) : '))
            break
        except ValueError:
            print('Adresse IPv4 ou sous-réseau invalide.')
    code = deployment_code()
    deadline = DeploymentWindow(callback)
    if hasattr(callback, 'set_interface'): callback.set_interface(iface)
    result = {}
    with tempfile.TemporaryDirectory(prefix='akronym-deploy-', dir='/run') as work:
        cert, key = str(Path(work)/'cert.pem'), str(Path(work)/'key.pem')
        capture(('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '1',
                 '-subj', f'/CN={bind}', '-addext', f'subjectAltName=IP:{bind}', '-keyout', key, '-out', cert))
        fingerprint = capture(('openssl', 'x509', '-in', cert, '-noout', '-fingerprint', '-sha256'))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        class Server(HTTPServer):
            def get_request(self):
                conn, addr = super().get_request()
                try:
                    conn.settimeout(10)
                    if not source_allowed(source, addr[0]):
                        raise OSError('Source non autorisée')
                    return context.wrap_socket(conn, server_side=True), addr
                except BaseException:
                    conn.close()
                    raise
        try:
            zone = capture(('firewall-cmd', '--get-zone-of-interface', iface)).strip()
        except RuntimeError:
            zone = ''
        if zone in ('', 'no zone'):
            zone = capture(('firewall-cmd', '--get-default-zone')).strip()
        rule = upload_firewall_rule(source, bind)  # même port temporaire que l’import, jamais simultanément
        fw = ('firewall-cmd', f'--zone={zone}')
        if subprocess.run((*fw, f'--query-rich-rule={rule}'), env=ENV, capture_output=True).returncode != 1:
            raise RuntimeError('Règle de déploiement déjà présente ou pare-feu indisponible.')
        with Server((bind, DEPLOY_PORT), setup_handler(title, source, code, deadline, callback, result)) as server:
            server.timeout = 1
            capture((*fw, f'--add-rich-rule={rule}', f'--timeout={MAX_DEPLOY_SECONDS}'))
            try:
                print(f'\nAssistant : https://{bind}:{DEPLOY_PORT}/ (source : {source or "toute IPv4 routable"})')
                print(f'Certificat temporaire : vérifier son empreinte SHA-256 : {fingerprint}')
                print(f'Code d’accès : {display_code(code)}\nDélai : 30 minutes d’inactivité. Ctrl+C pour annuler.', flush=True)
                while not result and time.monotonic() < deadline():
                    server.handle_request()
            finally:
                subprocess.run((*fw, f'--remove-rich-rule={rule}'), env=ENV, capture_output=True, timeout=15)
    if not result:
        if getattr(callback, 'completed', lambda: False)():
            return {'completed': True, 'product': 'AKROSOC'}
        raise RuntimeError('Déploiement annulé ou expiré. Consulter le diagnostic si une préparation a commencé.')
    return result


def catalogue_page(online, direct, hint=None):
    """Action callback: all decisions are authenticated and validated server-side."""
    names = [name for name in PRODUCTS if online or (not direct and not PRODUCTS[name].get('web_install') and bundled(name))]
    tags = {}  # only tags returned by this wizard's authenticated repository check
    pilots = {}
    def callback(form, csrf):
        action = form.get('action', 'start')
        back = web_form(csrf, '<button>Retour au catalogue</button>', 'start')
        if action == 'start':
            options = ''.join(f'<label><input type="radio" name="product" value="{name}" required'
                              + (' checked' if hint == name else '') + f'> {escape(PRODUCTS[name]["title"])}'
                              + (' · kit embarqué disponible' if not direct and not PRODUCTS[name].get('web_install') and bundled(name) else ' · GitHub')
                              + '</label>' for name in names)
            if not options:
                return '<p>Aucun produit installable. Vérifier Internet ou les signataires.</p>', None
            return ('<p>Un seul produit par VM. Choisir celui à installer.</p>' + web_form(csrf, options + '<button>Continuer</button>', 'product')), None
        name = form.get('product', '')
        if name not in names:
            raise ValueError('Produit indisponible.')
        product = PRODUCTS[name]
        field = f'<input type="hidden" name="product" value="{name}">'
        if direct:
            try:
                pwd.getpwnam(product['account'])
            except KeyError:
                pass
            else:
                raise ValueError('Compte déjà présent.')
        if action == 'product':
            options = ''
            if online:
                channels = ('<option value="stable">Stable</option><option value="beta">Bêta</option>' if name == 'ACM'
                            else '<option value="stable">Versions disponibles</option>')
                options += web_form(csrf, field + '<label>Canal <select name="channel">' + channels +
                    '</select></label><label><input type="checkbox" name="pilot" value="yes"> '
                    'Mode pilote / bêta : autoriser les produits non signés depuis le dépôt privé AKRONYM.</label>'
                    '<p>En production, signature SSH obligatoire. Le socle public demeure signé.</p>'
                    '<button>Configurer GitHub</button>', 'key')
            if not direct and not product.get('web_install') and bundled(name):
                options += web_form(csrf, field + '<button>Utiliser le kit embarqué</button>', 'offline')
            return f'<h2>{escape(product["title"])}</h2>' + options + back, None
        if action == 'offline' and not direct and not product.get('web_install') and bundled(name):
            return '<p>Confirmer l’installation du kit embarqué (aucune mise à jour GitHub).</p>' + web_form(csrf, field + '<button>Confirmer</button>', 'confirm-offline') + back, None
        if action == 'confirm-offline' and not direct and not product.get('web_install') and bundled(name):
            return f'<p>{name} sélectionné. Poursuivre les étapes de stockage et de configuration sur la console locale.</p>', {'product': name}
        if not online or action not in ('key', 'test', 'confirm-online'):
            raise ValueError('GitHub indisponible ou étape invalide.')
        if action == 'confirm-online':
            if name not in tags:
                raise ValueError('Tester l’accès au dépôt avant confirmation.')
            pilot = pilots.get(name, False)
            if pilot and form.get('confirm_pilot') != 'yes':
                raise ValueError('Confirmation du mode pilote requise.')
            chosen = {'product': name, 'tag': tags[name]}
            if pilot: chosen['pilot'] = True
            return f'<p>{name} {escape(tags[name])} sélectionné. Préparation du kit.</p>', chosen
        repository = product['repository']
        url = f'git@github.com:AKRONYM-DEV/{repository}.git'
        key, public = deploy_key(name)
        CONFIG.mkdir(mode=0o755, exist_ok=True)
        KNOWN_HOSTS.write_text(GITHUB_HOST_KEY + '\n', encoding='ascii')
        KNOWN_HOSTS.chmod(0o644)
        if action in ('key', 'test'):
            channel = form.get('channel')
            tags.pop(name, None)
            pilots.pop(name, None)
            if channel not in ('stable', 'beta') or (name != 'ACM' and channel == 'beta'):
                raise ValueError('Canal invalide.')
            pilot = form.get('pilot') == 'yes'
            if pilot and name == 'ACM' and channel != 'beta':
                raise ValueError('Le canal stable ACM exige une signature. Choisir le canal bêta.')
            pilot_value = 'yes' if pilot else 'no'
            key_page = (f'<p>Ajouter cette clé publique dans <a href="https://github.com/AKRONYM-DEV/{repository}/settings/keys" target="_blank" rel="noopener noreferrer">GitHub → Settings → Deploy keys</a>, en lecture seule.</p>'
                        f'<pre>{escape(public)}</pre>' + web_form(csrf, field + f'<input type="hidden" name="channel" value="{channel}"><input type="hidden" name="pilot" value="{pilot_value}"><button>Tester l’accès au dépôt</button>', 'test') + back)
            if action == 'key':
                return key_page, None
            try:
                tag = latest_tag(url, key=key, beta=channel == 'beta')
                if 'minimum_tag' in product and version_key(tag) < version_key(product['minimum_tag']):
                    return f'<p>La release {escape(tag)} est trop ancienne : kit compatible à partir de {escape(product["minimum_tag"])}.</p>' + key_page, None
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                return '<p>Accès impossible ou aucune release compatible. Vérifier la clé et le canal.</p>' + f'<pre>{escape(diagnostic(exc))}</pre>' + key_page, None
            tags[name] = tag
            pilots[name] = pilot
            notice = ('Mode pilote : le code non signé du dépôt privé sera autorisé.' if pilot else
                      'La signature sera vérifiée avant tout lancement de code.')
            confirmation = ('<label><input type="checkbox" name="confirm_pilot" value="yes" required> '
                            'Je confirme le mode pilote, réservé aux tests.</label>' if pilot else '')
            return f'<p>Version proposée : <strong>{escape(tag)}</strong>. {notice}</p>' + web_form(csrf, field + confirmation + '<button>Télécharger et confirmer</button>', 'confirm-online') + back, None
        raise ValueError('Étape invalide.')
    return callback


def diagnostic(text):
    """Only bounded, printable command diagnostics; never show credential-bearing lines."""
    text = ''.join(c if c.isprintable() else ' ' for c in str(text))[:1600]
    if re.search(r'-----BEGIN .*PRIVATE KEY-----|-----END .*PRIVATE KEY-----|authorization:|(?:password|passwd|token|secret)\s*[:=]', text, re.I):
        return '[information sensible masquée]'
    return re.sub(r'(https?://)[^/@\s]+@', r'\1[masqué]@', text)


def progress_command(argv, report, *, timeout=3600, input_data=None, sensitive=()):
    """Run trusted, verified installer commands; stream bounded diagnostics; never pass secrets in argv.

    If the command receives a password, only allow explicit stage markers from the signed installer.
    Raw output is never sent to the browser or written to a log file by this helper.
    """
    expose = input_data is None
    with subprocess.Popen(argv, env=ENV, stdin=subprocess.PIPE if not expose else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace',
                          start_new_session=True) as proc:
        def drain():
            for line in iter(lambda: proc.stdout.readline(4096), ''):
                if not expose:
                    # No arbitrary output from commands handling secrets, even if a dependency echoes stdin.
                    if not line.startswith('AKROSOC_STEP: '):
                        continue
                    line = line[len('AKROSOC_STEP: '):]
                    if line.strip() not in ('Dépendances Rocky', 'Compte de service et fichiers',
                                            'Environnement Python et dépendances', 'Certificat HTTPS',
                                            'Initialisation de la base et de l’administrateur', 'Démarrage du service'):
                        continue
                for secret in sensitive:
                    if secret: line = line.replace(secret, '[masqué]')
                if line.strip(): report(diagnostic(line.strip()))
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            if not expose:
                try:
                    proc.stdin.write(input_data)
                except BrokenPipeError:
                    pass
                finally:
                    try: proc.stdin.close()
                    except BrokenPipeError: pass
            proc.wait(timeout=timeout)
        except BaseException:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
            raise
        finally:
            reader.join(timeout=3)
            if reader.is_alive():
                # A child must not keep the pipe open after the verified command terminates.
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                reader.join(timeout=3)
        if proc.returncode:
            raise RuntimeError(f'Échec de {Path(argv[0]).name} (code {proc.returncode}). Consulter la dernière étape ci-dessus.')


class DeploymentWindow:
    def __init__(self, callback):
        now = time.monotonic()
        self.callback = callback
        self.limit = now + MAX_DEPLOY_SECONDS
        self.idle = now + DEPLOY_SECONDS

    def touch(self):
        self.idle = min(self.limit, time.monotonic() + DEPLOY_SECONDS)

    def __call__(self):
        if getattr(self.callback, 'active', lambda: False)():
            self.touch()
            # Never interrupt an installation midway; command timeouts bound the operation.
            return max(self.idle, time.monotonic() + 2)
        return self.idle


class DeploymentJob:
    def __init__(self, task):
        self.lock = threading.Lock()
        self.state = 'running'
        self.events = deque(maxlen=150)
        self.error = ''
        self.started = time.monotonic()
        self.thread = threading.Thread(target=self.execute, args=(task,), daemon=False)
        self.thread.start()

    def report(self, text):
        with self.lock:
            self.events.append(diagnostic(text))

    def execute(self, task):
        try:
            task(self.report)
        except (Exception, SystemExit) as exc:
            with self.lock:
                if isinstance(exc, subprocess.TimeoutExpired):
                    self.error = f'Délai maximal dépassé ({exc.timeout} secondes). Consulter la dernière étape.'
                elif isinstance(exc, subprocess.CalledProcessError):
                    self.error = f'Commande en échec (code {exc.returncode}). Consulter la dernière étape.'
                else:
                    self.error = diagnostic(str(exc)) if isinstance(exc, (ValueError, RuntimeError, OSError)) else f'{type(exc).__name__} : opération interrompue.'
                self.state = 'error'
        else:
            with self.lock: self.state = 'success'

    def snapshot(self):
        with self.lock:
            return self.state, list(self.events), self.error

    def active(self):
        return self.snapshot()[0] == 'running'

    def page(self, title):
        state, events, error = self.snapshot()
        elapsed = int(time.monotonic() - self.started)
        status = {'running': 'En cours', 'success': 'Terminé', 'error': 'Échec'}[state]
        content = f'<h2>{escape(title)}</h2><p><strong>{status}</strong> · {elapsed//60} min {elapsed%60} s</p>'
        if state == 'running': content += '<progress aria-label="Installation en cours"></progress><p>Actualisation automatique. <a href="/">Actualiser</a></p>'
        if error: content += f'<p role="alert"><strong>{escape(error)}</strong></p>'
        content += '<pre aria-label="Journal de déploiement">' + escape('\n'.join(events)) + '</pre>'
        return content, state


class ProductDeployment:
    """Adapter contract: validated product configuration, installation job, final result."""
    def __init__(self, adapter, prepare=None):
        self.adapter = adapter
        self.prepare = prepare
        self.form = adapter['callback_factory'](web_form, escape)
        self.job = None
        self.refresh = False
        self.iface = None
        self.fqdn = None

    def set_interface(self, iface): self.iface = iface
    def active(self): return bool(self.job and self.job.active())
    def completed(self): return bool(self.job and self.job.snapshot()[0] == 'success')

    def __call__(self, values, csrf):
        self.refresh = False
        action = values.get('action')
        if self.job:
            content, state = self.job.page('Installation AkroSOC')
            if state == 'running':
                self.refresh = True
                return content, None
            if state == 'success':
                if action == 'finish-install':
                    return content + '<p>Assistant terminé.</p>', {'completed': True, 'product': 'AKROSOC'}
                link = f'https://{escape(self.fqdn)}:8443/'
                return content + f'<p>AkroSOC installé : <a href="{link}" rel="noopener noreferrer">{link}</a></p>' + web_form(csrf, '<button>Terminer</button>', 'finish-install'), None
            # Only retry when the product reports that no application installation exists.
            if self.adapter['can_retry']():
                if action == 'retry-install':
                    self.job = None
                    return self.form({}, csrf)
                content += web_form(csrf, '<button>Reprendre la configuration</button>', 'retry-install')
            else:
                content += '<p>Installation partielle détectée. Aucune réinstallation ni suppression automatique ; conserver ce diagnostic.</p>'
            return content, None
        if not self.adapter['can_retry']():
            return '<p role="alert">Installation partielle ou existante détectée. Aucune réinstallation automatique.</p>', None
        content, cfg = self.form(values, csrf)
        if not cfg:
            return content, None
        self.fqdn = cfg['fqdn']
        def task(report):
            try:
                if not self.adapter['can_retry'](): raise RuntimeError('Installation existante ou partielle détectée.')
                if self.prepare: self.prepare(report)
                self.adapter['install_config'](cfg, globals(), self.iface, report)
            finally:
                cfg.clear()
        self.job = DeploymentJob(task)
        content, state = self.job.page('Installation AkroSOC')
        self.refresh = True  # always poll once, even if the worker has already finished
        return content, None


def product_setup(adapter, prepare=None):
    return ProductDeployment(adapter, prepare)


class CatalogueDeployment:
    def __init__(self, online, direct, hint=None):
        self.catalogue = catalogue_page(online, direct, hint)
        self.direct = direct
        self.job = None
        self.selected = None
        self.product_flow = None
        self.refresh = False
        self.iface = None

    def set_interface(self, iface): self.iface = iface
    def active(self):
        return self.product_flow.active() if self.product_flow else bool(self.job and self.job.active())
    def completed(self): return bool(self.product_flow and self.product_flow.completed())

    def start_kit(self):
        name, tag = self.selected['product'], self.selected['tag']
        def task(report):
            report(f'Préparation de {name} {tag}')
            key, _ = deploy_key(name)
            kwargs = {"pilot": True} if self.selected.get("pilot") else {}
            prepare_kit(name, f'git@github.com:AKRONYM-DEV/{PRODUCTS[name]["repository"]}.git', tag, key, report=report, **kwargs)
        self.job = DeploymentJob(task)

    def prepare_product(self, report):
        if DONE.exists():
            if DONE.read_text().strip() != 'AKROSOC': raise RuntimeError('Un autre produit est déjà choisi.')
            return  # retry only if adapter has no application installation yet
        if self.direct:
            try:
                pwd.getpwnam(PRODUCTS['AKROSOC']['account'])
            except KeyError:
                pass
            else:
                raise RuntimeError('Compte déjà présent sur cette Rocky ; aucune modification.')
        report('Préparation du compte de VM et du service de reprise')
        install_web_helper()
        persist_release_mode(bool(self.selected.get('pilot')))
        apply('AKROSOC', None, direct=self.direct, launch=False, report=report)

    def __call__(self, form, csrf):
        self.refresh = False
        action = form.get('action')
        if self.product_flow:
            content, chosen = self.product_flow(form, csrf)
            self.refresh = self.product_flow.refresh
            return content, chosen
        if not self.job:
            content, chosen = self.catalogue(form, csrf)
            if not chosen or 'tag' not in chosen:
                return content, chosen
            self.selected = chosen
            self.start_kit()
        content, state = self.job.page('Téléchargement et préparation du kit')
        if state == 'running':
            self.refresh = True
            return content, None
        if state == 'error':
            if action == 'retry-kit':
                self.start_kit()
                content, state = self.job.page('Téléchargement et préparation du kit')
                self.refresh = True
                return content, None
            if action == 'back-kit':
                self.job = None; self.selected = None
                return self.catalogue({}, csrf)
            return content + web_form(csrf, '<button>Réessayer</button>', 'retry-kit') + web_form(csrf, '<button>Retour au catalogue</button>', 'back-kit'), None
        name = self.selected['product']
        if PRODUCTS[name].get('web_install'):
            if action == 'configure-product':
                p = PRODUCTS[name]
                path = Path(p['kit']) / p['checkout'] / 'appliance/premier-demarrage.py'
                try:
                    if not path.is_file() or path.is_symlink():
                        raise RuntimeError('Assistant web produit absent ou non sûr.')
                    adapter = runpy.run_path(str(path))
                    if not all(callable(adapter.get(key)) for key in ('callback_factory', 'install_config', 'can_retry')):
                        raise RuntimeError('Assistant web produit incompatible.')
                except (OSError, RuntimeError, ValueError, SyntaxError) as exc:
                    return content + f'<p role="alert">{escape(diagnostic(exc))}</p>' + web_form(csrf, '<button>Retour au catalogue</button>', 'back-kit'), None
                self.product_flow = product_setup(adapter, self.prepare_product)
                self.product_flow.set_interface(self.iface)
                return self.product_flow({}, csrf)
            if action == 'back-kit':
                self.job = None; self.selected = None
                return self.catalogue({}, csrf)
            return content + web_form(csrf, '<button>Configurer AkroSOC</button>', 'configure-product') + web_form(csrf, '<button>Retour au catalogue</button>', 'back-kit'), None
        if action == 'back-kit':
            self.job = None; self.selected = None
            return self.catalogue({}, csrf)
        if action == 'continue-kit':
            return content + '<p>Reprendre la configuration réseau et stockage sur la console locale.</p>', {'product': name, **({'pilot': True} if self.selected.get('pilot') else {})}
        return content + web_form(csrf, '<button>Continuer vers le stockage et la configuration du produit</button>', 'continue-kit') + web_form(csrf, '<button>Retour au catalogue</button>', 'back-kit'), None


def choose_web(online, direct, hint=None):
    chosen = serve_setup('Choisir un produit', CatalogueDeployment(online, direct, hint))
    if chosen.get('completed'):
        return None
    name = chosen['product']
    if not bundled(name):
        raise RuntimeError('Kit non disponible.')
    persist_release_mode(bool(chosen.get('pilot')))
    return name


def install_web_helper():
    """Product adapters may use the same verified HTTPS deployment helper, including on old OVAs."""
    WEB_HELPER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=WEB_HELPER.parent, delete=False) as handle:
        temp = Path(handle.name)
        handle.write(Path(__file__).read_bytes())
    try:
        temp.chmod(0o644)
        temp.replace(WEB_HELPER)
        capture(('restorecon', str(WEB_HELPER)))
    finally:
        temp.unlink(missing_ok=True)


def main(argv):
    if os.geteuid() != 0:
        sys.exit('À lancer en root.')
    if DONE.exists():
        name = DONE.read_text().strip()
        print(f'Produit déjà choisi : {name}.')
        if name in PRODUCTS:
            print(f'Pour reprendre un assistant interrompu : depuis la console, sudo {PRODUCTS[name]["assistant"]}')
        return 0
    # A pending recovery marker must never be treated as a fresh install if power was lost
    # after mounting the backup disk but before the final product marker was written.
    pending = DONE.parent / 'restauration.json'
    if pending.exists() or pending.is_symlink():
        info = pending.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError('Marqueur de récupération non sûr.')
        name = json.loads(pending.read_text(encoding='ascii')).get('product')
        if name not in PRODUCTS or not bundled(name):
            raise RuntimeError('Kit de récupération indisponible ; ne pas relancer une installation neuve.')
        print(f'Reprise de la préparation de récupération {name}, sans formatage.')
        return apply(name, None, direct=True)
    parser = argparse.ArgumentParser(description='Appliance AKRONYM')
    parser.add_argument('--produit')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--hors-ligne', action='store_true')
    mode.add_argument('--installation-directe', action='store_true',
                      help='Rocky déjà installé : réseau existant, disque de sauvegarde facultatif sur confirmation.')
    parser.add_argument('--base-actualise', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    direct = args.installation_directe
    if direct and not trust_configured():
        sys.exit('Installation directe : une clé publique de signature est requise.')
    if direct:
        try:
            check_direct_network()
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            sys.exit(str(exc))
    xml = '' if direct else read_ovf()
    props = ovf_properties(xml)
    online = not args.hors_ligne and props.get('vm.catalogue') != 'Hors ligne' and trust_configured()
    if not direct and not args.base_actualise:
        if not prepare_network(props):
            sys.exit('Réseau requis pour le choix du produit dans le navigateur. Relancer depuis la console.')
    if online and not args.base_actualise:
        print('Recherche du socle AKRONYM public…', flush=True)
        refresh_base(argv)
    elif not online:
        print('Mode hors ligne : les kits embarqués restent utilisables via le navigateur.', flush=True)
    # Old OVFs and --produit can only preselect a radio button; never bypass browser confirmation.
    hint = args.produit.upper() if args.produit else ovf_role(xml)
    product = choose_web(online, direct, hint)
    if product is None:
        if not direct:
            subprocess.run(('systemctl', '--no-block', 'start', 'getty@tty1.service'), env=ENV, check=False)
        return 0  # installation achevée dans la session web commune
    if direct:
        try:
            pwd.getpwnam(PRODUCTS[product]['account'])
        except KeyError:
            pass
        else:
            sys.exit('Compte d’administration déjà présent : aucun choix définitif effectué.')
    if not bundled(product):
        sys.exit('Kit non disponible, aucun disque ou compte modifié.')
    if product == 'AKROSOC':
        install_web_helper()
    disk = choose_install_storage(product, direct)
    if direct and product != 'AKROSOC':
        print('Attention : l’assistant du produit demandera les paramètres réseau définitifs ; utiliser la console locale.')
    return apply(product, disk, direct=direct)


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f'Installation interrompue : {exc}')

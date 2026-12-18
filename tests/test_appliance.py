"""Appliance commune ACM / ARP : kickstart, descripteur OVF, choix du produit au premier démarrage."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree

REPO = Path(__file__).resolve().parents[1]
APPLIANCE = REPO / 'appliance'


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), APPLIANCE / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARP_OVF = '''PROPERTIES = (
    ('arp.hostname', 'Réseau', 'Nom', 'd', None),
    ('arp.ip', 'Réseau', 'IP', 'd', None),
    ('arp.node', 'Haute disponibilité', 'Numéro', 'd', ('1', '2')),
    ('arp.client_id', 'ARP', 'Client', 'd', None),
)
'''
ACM_OVF = '''PROPERTIES = (
    ('acm.ntp', 'R\\xe9seau', 'NTP', 'd', None),
    ('acm.dns', 'ACM', 'DNS', 'd', None),
)
'''


class Kickstart(unittest.TestCase):
    def test_placeholders_and_render(self):
        ks = (APPLIANCE / 'akronym.ks').read_text(encoding='ascii')
        self.assertEqual(sorted(set(re.findall(r'@[A-Z0-9_]+@', ks))),
                         ['@ACM_BUNDLE_B64@', '@ACM_ORIGIN@', '@ACM_TAG@', '@ARP_BUNDLE_B64@', '@ARP_ORIGIN@',
                          '@ARP_TAG@', '@BASE_TAG@', '@CHOIX_B64@', '@ROCKY_URL@', '@SERVICE_B64@'])
        self.assertIn('%onerror', ks)
        self.assertNotRegex(ks, r'(?m)^(rootpw|user)\b.*--(plaintext|iscrypted|password)')
        self.assertNotRegex(ks, r'(?m)^user\b')                  # compte créé selon le produit choisi
        self.assertIn('kit.sh /opt/arp-kit/hors-ligne installer', ks)
        self.assertIn('kit.sh /opt/akronym-cm-kit/hors-ligne installer', ks)
        self.assertNotIn('--ondisk=vdb', ks)                     # disque de sauvegarde préparé au démarrage
        kickstart = load('kickstart')
        with tempfile.TemporaryDirectory() as folder:
            paths = {}
            for name in ('arp.bundle', 'acm.bundle', 'choix', 'service', 'ks.cfg'):
                paths[name] = Path(folder, name)
                paths[name].write_bytes(b'contenu ' + name.encode())
            argv = ['kickstart.py', str(APPLIANCE / 'akronym.ks'), str(paths['ks.cfg']),
                    'https://dl.rockylinux.org/pub/rocky/10.3', 'v0.5.0', 'v0.28.5', 'git@github.com:A/REVERSE-PROXY.git',
                    str(paths['arp.bundle']), 'v0.27.0-beta.21', 'git@github.com:A/ACM.git', str(paths['acm.bundle']),
                    str(paths['choix']), str(paths['service'])]
            kickstart.main(argv)
            text = paths['ks.cfg'].read_text(encoding='ascii')
            self.assertNotRegex(text, r'@[A-Z0-9_]+@')
            self.assertIn("git clone --branch 'v0.27.0-beta.21'", text)
            with self.assertRaises(SystemExit):
                kickstart.main(argv[:5] + ['v0.5.0; rm -rf /'] + argv[6:])
            with self.assertRaises(ValueError):
                kickstart.render('@INCONNU@', {})

    def test_scripts(self):
        subprocess.run(['bash', '-n', str(APPLIANCE / 'construire-ova.sh')], check=True)
        service = (APPLIANCE / 'akronym-premier-demarrage.service').read_text()
        self.assertIn('ConditionPathExists=!/etc/akronym-appliance/produit', service)
        self.assertIn('ExecStart=/usr/local/sbin/akronym-choix-produit', service)


class Ovf(unittest.TestCase):
    def test_merged_descriptor(self):
        ovf = load('ovf')
        with tempfile.TemporaryDirectory() as folder:
            arp, acm = Path(folder, 'arp.py'), Path(folder, 'acm.py')
            arp.write_text(ARP_OVF, encoding='utf-8')
            acm.write_text(ACM_OVF, encoding='ascii')
            props = ovf.merged(arp, acm)
        keys = [p[0] for p in props]
        self.assertEqual(keys[:7], ['vm.role', 'vm.hostname', 'vm.ip', 'vm.gateway', 'vm.dns_servers',
                                    'vm.dns_search', 'vm.ntp'])
        self.assertEqual(keys[7:], ['arp.node', 'arp.client_id', 'acm.dns'])      # sans les champs réseau
        self.assertEqual(dict((p[0], p[1]) for p in props)['acm.dns'], 'ACM (si produit = ACM)')
        envelope = ElementTree.fromstring(ovf.descriptor('arp0.28.5-acm0.27.0', [('a.vmdk', 10, 40), ('b.vmdk', 20, 20)],
                                                         props))
        ns = '{http://schemas.dmtf.org/ovf/envelope/1}'
        self.assertEqual(len(envelope.findall(f'.//{ns}Property')), len(props))
        self.assertEqual(len(envelope.findall(f'.//{ns}Disk')), 2)
        text = ElementTree.tostring(envelope, encoding='unicode')
        self.assertIn('vmx-17', text)                                     # ESXi 7.0 et ultérieur
        self.assertIn('à choisir à la console', text)


class Choice(unittest.TestCase):
    def setUp(self):
        self.choice = load('choix-produit')

    def env(self, role):
        return ('<?xml version="1.0"?><Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" '
                'xmlns:oe="http://schemas.dmtf.org/ovf/environment/1"><PropertySection>'
                f'<Property oe:key="vm.ip" oe:value="10.0.0.11/24"/><Property oe:key="vm.role" oe:value="{role}"/>'
                '</PropertySection></Environment>')

    def test_ovf_role(self):
        self.assertEqual(self.choice.ovf_role(self.env('ARP')), 'ARP')
        self.assertEqual(self.choice.ovf_role(self.env('acm')), 'ACM')
        self.assertIsNone(self.choice.ovf_role(self.env('à choisir à la console')))
        self.assertIsNone(self.choice.ovf_role('<pas du xml'))
        self.assertIsNone(self.choice.ovf_role(''))

    def test_data_disk(self):
        disks = {'blockdevices': [
            {'name': '/dev/sda', 'type': 'disk', 'fstype': None, 'ro': False,
             'children': [{'name': '/dev/sda1', 'type': 'part', 'fstype': 'vfat'}]},
            {'name': '/dev/sdb', 'type': 'disk', 'fstype': None, 'ro': False},
            {'name': '/dev/sr0', 'type': 'rom', 'fstype': 'iso9660', 'ro': True}]}
        self.assertEqual(self.choice.data_disk(json.dumps(disks)), '/dev/sdb')
        disks['blockdevices'][1]['fstype'] = 'LVM2_member'                  # déjà utilisé : jamais effacé
        self.assertIsNone(self.choice.data_disk(json.dumps(disks)))
        disks['blockdevices'][1]['fstype'] = None
        disks['blockdevices'].append({'name': '/dev/sdc', 'type': 'disk', 'fstype': None, 'ro': False})
        self.assertIsNone(self.choice.data_disk(json.dumps(disks)))      # ambigu : on ne choisit pas

    def test_plan(self):
        steps, fstab = self.choice.plan('ARP', '/dev/sdb')
        self.assertEqual(steps[1], ('vgcreate', 'rpadmin', '/dev/sdb'))
        self.assertEqual(fstab, '/dev/rpadmin/sauvegardes /var/backups/rpadmin xfs defaults,nofail 0 0\n')
        self.assertIn(('useradd', '-m', '-G', 'wheel', '-c', 'Administrateur ARP', 'arpadmin'), steps)
        removal = next(s for s in steps if s[0] == 'rm')
        self.assertIn('/opt/akronym-cm-kit', removal)                       # l'autre produit est supprimé
        self.assertNotIn('/opt/arp-kit', removal)
        self.assertEqual(steps[-1], ('systemctl', 'enable', 'arp-premier-demarrage.service'))
        steps, fstab = self.choice.plan('ACM', None)
        self.assertIsNone(fstab)
        self.assertFalse([s for s in steps if s[0] in ('pvcreate', 'mkfs.xfs')])
        self.assertIn('/opt/arp-kit', next(s for s in steps if s[0] == 'rm'))
        self.assertEqual(steps[-1], ('systemctl', 'enable', 'acm-premier-demarrage.service'))


if __name__ == '__main__':
    unittest.main()

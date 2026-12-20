"""Appliance commune ACM / ARP : kickstart, descripteur OVF, choix du produit au premier démarrage."""
import importlib.util
import io
import hashlib
import time
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch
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
                          '@ARP_TAG@', '@BASE_TAG@', '@BASE_VERSION@', '@CHOIX_B64@', '@ROCKY_URL@', '@SERVICE_B64@',
                          '@SIGNERS_B64@'])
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
                    str(paths['choix']), str(paths['service']), '0.6.0', '-']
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


    def test_direct_installer_help_and_required_signers(self):
        script = str(APPLIANCE / 'installer-rocky.sh')
        subprocess.run(('bash', '-n', script), check=True)
        help_result = subprocess.run(('bash', script, '--help'), capture_output=True, text=True, check=True)
        self.assertIn('--signataires', help_result.stdout)
        self.assertIn('--produit', help_result.stdout)
        missing = subprocess.run(('bash', script), capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('--signataires', missing.stderr)



class Ovf(unittest.TestCase):
    def test_merged_descriptor(self):
        ovf = load('ovf')
        with tempfile.TemporaryDirectory() as folder:
            arp, acm = Path(folder, 'arp.py'), Path(folder, 'acm.py')
            arp.write_text(ARP_OVF, encoding='utf-8')
            acm.write_text(ACM_OVF, encoding='ascii')
            props = ovf.merged(arp, acm)
        keys = [p[0] for p in props]
        self.assertEqual(keys, ['vm.catalogue', 'vm.hostname', 'vm.ip', 'vm.gateway', 'vm.dns_servers',
                                'vm.dns_search', 'vm.ntp'])
        envelope = ElementTree.fromstring(ovf.descriptor('arp0.28.5-acm0.27.0', [('a.vmdk', 10, 40), ('b.vmdk', 20, 20)],
                                                         props))
        ns = '{http://schemas.dmtf.org/ovf/envelope/1}'
        self.assertEqual(len(envelope.findall(f'.//{ns}Property')), len(props))
        self.assertEqual(len(envelope.findall(f'.//{ns}Disk')), 2)
        text = ElementTree.tostring(envelope, encoding='unicode')
        self.assertIn('vmx-17', text)                                     # ESXi 7.0 et ultérieur
        self.assertNotIn('vm.role', text)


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


    def test_direct_plan_does_not_format_or_remove_anything(self):
        commands, fstab = self.choice.plan('ARP', None, direct=True)
        self.assertIsNone(fstab)
        self.assertFalse(any(c[0] in ('pvcreate', 'vgcreate', 'lvcreate', 'mkfs.xfs', 'mount', 'rm') for c in commands))
        self.assertIn(('systemctl', 'enable', 'arp-premier-demarrage.service'), commands)
        selected, fstab = self.choice.plan('ARP', '/dev/sdb', direct=True)
        self.assertEqual(selected[0], ('pvcreate', '/dev/sdb'))
        self.assertIn(('mkfs.xfs', '-q', '/dev/rpadmin/sauvegardes'), selected)
        self.assertFalse(any(c[0] == 'rm' for c in selected))
        self.assertIn('/var/backups/rpadmin', fstab)

    def test_direct_bootstrap_skips_ovf_network_and_asks_about_disks(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice.os, 'geteuid', return_value=0), \
                patch.object(self.choice, 'trust_configured', return_value=True), \
                patch.object(self.choice, 'check_direct_network'), \
                patch.object(self.choice, 'read_ovf') as ovf, \
                patch.object(self.choice, 'prepare_network') as network, \
                patch.object(self.choice, 'refresh_base') as refresh, \
                patch.object(self.choice, 'choose_web', return_value='ARP') as product, \
                patch.object(self.choice, 'bundled', return_value=True), \
                patch.object(self.choice.pwd, 'getpwnam', side_effect=KeyError), \
                patch.object(self.choice, 'data_disk') as disk, \
                patch.object(self.choice, 'available_recovery_volumes', return_value=[]), \
                patch.object(self.choice, 'choose_backup_disk', return_value=None) as choose, \
                patch.object(self.choice, 'apply', return_value=0) as apply, \
                patch('builtins.input', return_value='1'):
            args = ['--installation-directe', '--produit', 'ARP']
            self.assertEqual(self.choice.main(args), 0)
            ovf.assert_not_called()
            network.assert_not_called()
            disk.assert_not_called()
            choose.assert_called_once_with('ARP')
            refresh.assert_called_once_with(args)
            product.assert_called_once_with(True, True, 'ARP')
            apply.assert_called_once_with('ARP', None, direct=True)

    def test_direct_bootstrap_requires_trust_and_no_existing_account(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice.os, 'geteuid', return_value=0), \
                patch.object(self.choice, 'trust_configured', return_value=False), \
                patch.object(self.choice, 'choose_web') as product:
            with self.assertRaises(SystemExit):
                self.choice.main(['--installation-directe', '--produit', 'ARP'])
            product.assert_not_called()
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice.os, 'geteuid', return_value=0), \
                patch.object(self.choice, 'trust_configured', return_value=True), \
                patch.object(self.choice, 'check_direct_network'), \
                patch.object(self.choice.pwd, 'getpwnam', return_value=object()), \
                patch.object(self.choice, 'refresh_base'), \
                patch.object(self.choice, 'choose_web', return_value='ARP') as product:
            with self.assertRaises(SystemExit):
                self.choice.main(['--installation-directe', '--produit', 'ARP'])
            product.assert_called_once_with(True, True, 'ARP')

    def test_direct_no_fallback_to_unverified_kit(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice.os, 'geteuid', return_value=0), \
                patch.object(self.choice, 'trust_configured', return_value=True), \
                patch.object(self.choice, 'check_direct_network'), \
                patch.object(self.choice, 'refresh_base'), \
                patch.object(self.choice.pwd, 'getpwnam', side_effect=KeyError), \
                patch.object(self.choice, 'choose_web', side_effect=RuntimeError('Kit non vérifié')), \
                patch.object(self.choice, 'bundled', return_value=True), \
                patch.object(self.choice, 'apply') as apply:
            with self.assertRaises(RuntimeError):
                self.choice.main(['--installation-directe', '--produit', 'ARP'])
            apply.assert_not_called()

    def test_direct_network_rejects_ambiguous_topology(self):
        for result in ('ens192:ethernet:disconnected\n',
                       'ens192:ethernet:connected\nens224:ethernet:disconnected\n',
                       'ens192:ethernet:connected\nbr0:bridge:connected\n'):
            with patch.object(self.choice, 'capture', return_value=result):
                with self.assertRaises(RuntimeError):
                    self.choice.check_direct_network()
        with patch.object(self.choice, 'capture', return_value='ens192:ethernet:connected\nlo:loopback:connected (externally)\n'):
            self.choice.check_direct_network()

    def test_direct_serial_console_handoff(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice, 'plan', return_value=([], None)), \
                patch.object(self.choice, 'run') as command, \
                patch.object(self.choice, 'local_console', return_value=True), \
                patch.object(self.choice.subprocess, 'run') as launch:
            launch.return_value.returncode = 0
            self.assertEqual(self.choice.apply('ACM', None, direct=True), 0)
            command.assert_called_once_with(('systemctl', 'disable', 'akronym-premier-demarrage.service'))
            launch.assert_called_once_with(('/usr/local/sbin/acm-premier-demarrage',), env=self.choice.ENV)

    def test_console_detection_excludes_pseudo_terminals(self):
        for path, expected in (('/dev/tty1', True), ('/dev/ttyS0', True), ('/dev/hvc0', True), ('/dev/pts/2', False)):
            with patch.object(self.choice.os, 'ttyname', return_value=path), \
                    patch.dict(self.choice.os.environ, {'SUDO_TTY': ''}):
                self.assertEqual(self.choice.local_console(), expected, path)
        with patch.object(self.choice.os, 'ttyname', return_value='/dev/pts/2'):
            for origin, expected in (('/dev/ttyS0', True), ('/dev/pts/3', False)):
                with patch.dict(self.choice.os.environ, {'SUDO_TTY': origin}):
                    self.assertEqual(self.choice.local_console(), expected)



class BackupDisk(unittest.TestCase):
    def setUp(self):
        self.choice = load('choix-produit')
        self.empty = {'name': '/dev/sdb', 'type': 'disk', 'size': 20*1024**3, 'model': 'Virtual disk',
                      'serial': 'disk-b', 'wwn': None, 'maj:min': '8:16', 'ro': False, 'rm': False,
                      'fstype': None, 'pttype': None, 'mountpoints': [None], 'pkname': None, 'diskseq': '10'}

    def test_inventory_excludes_used_and_system_disks(self):
        variations = [{'name': '/dev/sda', 'children': [{'type': 'part', 'mountpoints': ['/']}]},
                      {'name': '/dev/sdc', 'fstype': 'xfs'}, {'name': '/dev/sdd', 'pttype': 'gpt'},
                      {'name': '/dev/sde', 'mountpoints': ['/boot']}, {'name': '/dev/sdf', 'mountpoints': ['[SWAP]']},
                      {'name': '/dev/sdg', 'fstype': 'LVM2_member'}, {'name': '/dev/sdh', 'ro': True},
                      {'name': '/dev/sdi', 'rm': True}, {'name': '/dev/loop0'}, {'name': '/dev/sdj', 'type': 'mpath'},
                      {'name': '/dev/sdk', 'pkname': '/dev/sda'}, {'name': '/dev/sdl', 'size': 0}]
        rows = [self.empty] + [dict(self.empty, **changes) for changes in variations]
        self.assertEqual(self.choice.empty_disk_rows(json.dumps({'blockdevices': rows})), [self.empty])

    def test_probe_errors_and_signatures_excluded(self):
        others = [dict(self.empty, name='/dev/sdc'), dict(self.empty, name='/dev/sdd')]
        with patch.object(self.choice, 'capture', side_effect=['', json.dumps({'blockdevices': [self.empty, *others]})]), \
                patch.object(self.choice, 'probe_empty_disk', side_effect=[self.empty, None, OSError('busy')]):
            self.assertEqual(self.choice.available_backup_disks(), [self.empty])

    def test_default_and_confirmation_are_explicit(self):
        with patch.object(self.choice, 'check_backup_target'), \
                patch.object(self.choice, 'available_backup_disks', return_value=[self.empty]):
            for answers in ([''], ['0'], ['1', 'OUI'], ['1', 'FORMATER /dev/sdc']):
                with patch('builtins.input', side_effect=answers):
                    self.assertIsNone(self.choice.choose_backup_disk('ARP'))
            with patch('builtins.input', side_effect=['99', '1', 'FORMATER /dev/sdb']):
                self.assertEqual(self.choice.choose_backup_disk('ARP'), self.empty)

    def test_recheck_refuses_changed_disk_or_existing_target(self):
        for current in ([], [dict(self.empty, serial='replacement')], [dict(self.empty, diskseq='11')]):
            with patch.object(self.choice, 'check_backup_target'), \
                    patch.object(self.choice, 'available_backup_disks', return_value=current), \
                    patch.object(self.choice, 'run') as command:
                with self.assertRaises(RuntimeError):
                    self.choice.apply('ARP', self.empty, direct=True)
                command.assert_not_called()
        with patch.object(self.choice, 'check_backup_target', side_effect=RuntimeError('VG exists')), \
                patch.object(self.choice, 'available_backup_disks') as scan:
            self.assertIsNone(self.choice.choose_backup_disk('ARP'))
            scan.assert_not_called()
        with patch.object(self.choice, 'check_backup_target'), \
                patch.object(self.choice, 'available_backup_disks', return_value=[self.empty]):
            self.assertEqual(self.choice.verify_backup_disk('ACM', self.empty), '/dev/sdb')
            with self.assertRaises(RuntimeError):
                self.choice.verify_backup_disk('ACM', '/dev/sdb')

    def test_target_existing_data_mount_and_group_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            mount = Path(folder) / 'backup'
            mount.mkdir()
            p = dict(self.choice.PRODUCTS['ARP'], mount=str(mount))
            with patch.dict(self.choice.PRODUCTS, {'ARP': p}), \
                    patch.object(self.choice.subprocess, 'run') as result, \
                    patch.object(self.choice, 'capture', return_value='  rpadmin\n'):
                (mount/'existing').write_text('data')
                with self.assertRaises(RuntimeError):
                    self.choice.check_backup_target('ARP')
                result.assert_not_called()
                (mount/'existing').unlink()
                result.return_value = subprocess.CompletedProcess(['findmnt'], 0, stdout='mounted', stderr='')
                with self.assertRaises(RuntimeError):
                    self.choice.check_backup_target('ARP')
                result.return_value = subprocess.CompletedProcess(['findmnt'], 1, stdout='', stderr='')
                with self.assertRaises(RuntimeError):
                    self.choice.check_backup_target('ARP')

    def test_confirmation_does_not_allow_automatic_pvcreate_yes(self):
        with patch.object(self.choice, 'verify_backup_disk', return_value='/dev/sdb') as check, \
                patch.object(self.choice, 'run', side_effect=RuntimeError('stop before real write')) as command:
            with self.assertRaises(RuntimeError):
                self.choice.apply('ARP', self.empty, direct=True)
            check.assert_called_once_with('ARP', self.empty)
            command.assert_called_once_with(('pvcreate', '/dev/sdb'), noninteractive=True)



class Recovery(unittest.TestCase):
    def setUp(self):
        self.choice = load('choix-produit')
        self.pv = {'name': '/dev/sdb', 'type': 'disk', 'size': 20*1024**3, 'model': 'Virtual disk',
                   'serial': 'backup-b', 'wwn': None, 'maj:min': '8:16', 'ro': False, 'rm': False,
                   'fstype': 'LVM2_member', 'pttype': None, 'mountpoints': [None], 'pkname': None}
        self.selected = {**self.pv, 'recovery': True, 'pv_device': '/dev/sdb', 'pv_number': '8:16',
                         'vg_name': 'rpadmin', 'vg_uuid': 'vg-uuid', 'pv_uuid': 'pv-uuid', 'lv_uuid': 'lv-uuid'}
        self.uuid = '12345678-1234-1234-1234-123456789abc'

    def inventory(self, *rows):
        return json.dumps({'blockdevices': list(rows)})

    def reports(self, name='rpadmin', pv_count='1'):
        return [[{'pv_name': '/dev/sdb', 'pv_uuid': 'pv-uuid', 'vg_name': name, 'vg_uuid': 'vg-uuid'}],
                [{'vg_name': name, 'vg_uuid': 'vg-uuid', 'pv_count': pv_count, 'lv_count': '1',
                  'vg_attr': 'wz--n-'}],
                [{'vg_name': name, 'vg_uuid': 'vg-uuid', 'lv_name': 'sauvegardes', 'lv_uuid': 'lv-uuid',
                  'lv_attr': '-wi-------', 'segtype': 'linear'}],
                [{'vg_name': name, 'vg_uuid': 'vg-uuid'}]]

    def test_inventory_recognizes_dedicated_pv_and_one_partition_but_not_system(self):
        part = dict(self.pv, name='/dev/sdc1', type='part', **{'maj:min': '8:33'}, pkname='/dev/sdc')
        parent = dict(self.pv, name='/dev/sdc', fstype=None, pttype='gpt', children=[part])
        system = dict(parent, name='/dev/sda', children=[part, {'type': 'part', 'mountpoints': ['/boot']}])
        mounted = dict(self.pv, children=[{'type': 'lvm', 'mountpoints': ['/']}])
        result = list(self.choice.recovery_disk_rows(self.inventory(self.pv, parent, system, mounted)))
        self.assertEqual([r['pv_device'] for r in result], ['/dev/sdb', '/dev/sdc1'])
        self.assertEqual(result[1]['pv_number'], '8:33')

    def test_scoped_reports_and_legacy_acm(self):
        for product, group in [('ARP', 'rpadmin'), ('ACM', 'vg_sauvegarde'), ('ACM', 'acm')]:
            with patch.object(self.choice, 'capture', side_effect=['', self.inventory(self.pv)]), \
                    patch.object(self.choice, 'lvm_report', side_effect=self.reports(group)) as report:
                result = self.choice.available_recovery_volumes(product)
                self.assertEqual(len(result), 1)
                self.assertEqual(result[0]['vg_name'], group)
                self.assertEqual(report.call_args_list[0].args[-1], '/dev/sdb')

    def test_wrong_product_incomplete_group_and_conflict(self):
        with patch.object(self.choice, 'capture', side_effect=['', self.inventory(self.pv)]), \
                patch.object(self.choice, 'lvm_report', side_effect=self.reports('vg_sauvegarde')):
            self.assertEqual(self.choice.available_recovery_volumes('ARP'), [])
        cases = [self.reports(pv_count='2'), [*self.reports()[:3], [{'vg_name': 'rpadmin', 'vg_uuid': 'other'}]]]
        for reports in cases:
            with patch.object(self.choice, 'capture', side_effect=['', self.inventory(self.pv)]), \
                    patch.object(self.choice, 'lvm_report', side_effect=reports):
                with self.assertRaises(RuntimeError):
                    self.choice.available_recovery_volumes('ARP')

    def test_duplicates_refused(self):
        with patch.object(self.choice, 'capture', side_effect=['', self.inventory(self.pv, dict(self.pv, name='/dev/sdc'))]), \
                patch.object(self.choice, 'lvm_report', side_effect=self.reports()[:3]*2):
            with self.assertRaises(RuntimeError):
                self.choice.available_recovery_volumes('ARP')

    def test_preview_only_regular_archives_for_product(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'rpadmin-20261219.rpbk').write_text('archive')
            (root/'rpadmin-symlink.rpbk').symlink_to('/etc/passwd')
            (root/'rpadmin-dir.rpbk').mkdir()
            (root/'archives').mkdir()
            (root/'archives'/'acm-lab-20261219-010000-auto.acmbk').write_text('archive')
            self.assertEqual([a[1] for a in self.choice.recovery_archives(root, 'ARP')], ['rpadmin-20261219.rpbk'])
            self.assertEqual([a[1] for a in self.choice.recovery_archives(root, 'ACM')], ['acm-lab-20261219-010000-auto.acmbk'])

    def test_preview_readonly_no_log_replay_unmounts(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)/'preview'
            tmp.mkdir()
            with patch.object(self.choice, 'activate_recovery', return_value=('/dev/rpadmin/sauvegardes', self.uuid)), \
                    patch.object(self.choice.tempfile, 'mkdtemp', return_value=str(tmp)), \
                    patch.object(self.choice, 'run') as command:
                self.assertEqual(self.choice.preview_recovery('ARP', self.selected), (self.uuid, []))
                self.assertEqual(command.call_args_list[0].args[0],
                                 ('mount', '-t', 'xfs', '-o', 'ro,norecovery,nosuid,nodev,noexec', '--',
                                  '/dev/rpadmin/sauvegardes', str(tmp)))
                self.assertEqual(command.call_args_list[1].args[0], ('umount', '--', str(tmp)))
                self.assertFalse(tmp.exists())

    def test_skip_or_confirm_recovery_never_offers_format(self):
        with patch.object(self.choice, 'available_recovery_volumes', return_value=[self.selected]), \
                patch.object(self.choice, 'check_backup_mount'), \
                patch.object(self.choice, 'choose_backup_disk') as fresh, \
                patch.object(self.choice.Path, 'is_file', return_value=True), \
                patch.object(self.choice, 'preview_recovery', return_value=(self.uuid, [(0, 'rpadmin-test.rpbk', 512)])) as preview:
            with patch('builtins.input', return_value='0'):
                self.assertIsNone(self.choice.choose_storage('ARP', False))
            preview.assert_not_called()
            for mode in [True, False]:
                with patch('builtins.input', side_effect=['1', '1', 'FORMATER /dev/sdb']):
                    with self.assertRaises(RuntimeError):
                        self.choice.choose_storage('ARP', mode)
                with patch('builtins.input', side_effect=['1', '1', 'MONTER /dev/rpadmin/sauvegardes']):
                    self.assertEqual(self.choice.choose_storage('ARP', mode),
                                     {**self.selected, 'fs_uuid': self.uuid, 'archive': 'rpadmin-test.rpbk', 'archive_size': 512})
            fresh.assert_not_called()

    def test_failed_or_empty_preview_never_falls_back_to_format(self):
        for result in (RuntimeError('XFS damaged'), (self.uuid, [])):
            with patch.object(self.choice, 'available_recovery_volumes', return_value=[self.selected]), \
                    patch.object(self.choice, 'check_backup_mount'), \
                    patch.object(self.choice, 'choose_backup_disk') as fresh, \
                    patch.object(self.choice, 'preview_recovery', side_effect=[result]), \
                    patch('builtins.input', return_value='1'):
                with self.assertRaises(RuntimeError):
                    self.choice.choose_storage('ARP', False)
                fresh.assert_not_called()

    def test_recovery_requires_compatible_kit(self):
        with patch.object(self.choice, 'available_recovery_volumes', return_value=[self.selected]), \
                patch.object(self.choice, 'check_backup_mount'), \
                patch.object(self.choice.Path, 'is_file', return_value=False), \
                patch.object(self.choice, 'preview_recovery', return_value=(self.uuid, [(0, 'rpadmin-test.rpbk', 512)])), \
                patch.object(self.choice, 'choose_backup_disk') as fresh, \
                patch('builtins.input', return_value='1'):
            with self.assertRaises(RuntimeError):
                self.choice.choose_storage('ARP', False)
            fresh.assert_not_called()

    def test_marker_contains_only_archive_and_volume(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'rpadmin-test.rpbk').write_bytes(b'archive')
            with patch.object(self.choice, 'DONE', root/'produit'), \
                    patch.dict(self.choice.PRODUCTS, {'ARP': dict(self.choice.PRODUCTS['ARP'], mount=str(root))}):
                self.choice.schedule_recovery('ARP', {'archive':'rpadmin-test.rpbk', 'archive_size':7, 'fs_uuid':self.uuid})
                marker = root/'restauration.json'
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(marker.read_text()), {'product':'ARP','name':'rpadmin-test.rpbk','size':7,'fs_uuid':self.uuid})

    def test_changed_identity_aborts_before_activation(self):
        with patch.object(self.choice, 'check_backup_mount'), \
                patch.object(self.choice, 'available_recovery_volumes', return_value=[dict(self.selected, pv_uuid='other')]), \
                patch.object(self.choice, 'run') as command:
            with self.assertRaises(RuntimeError):
                self.choice.activate_recovery('ARP', self.selected)
            command.assert_not_called()

    def test_final_mount_never_formats_and_checks_xfs_uuid(self):
        device = '/dev/rpadmin/sauvegardes'
        with patch.object(self.choice, 'activate_recovery', return_value=(device, self.uuid)), \
                patch.object(self.choice, 'verify_recovery'), \
                patch.object(self.choice, 'recovery_device', return_value=(device, self.uuid)), \
                patch.object(self.choice, 'capture', return_value='use_devicesfile=1'), \
                patch.object(self.choice, 'run') as command, \
                patch('builtins.open', unittest.mock.mock_open()) as fstab:
            with self.assertRaises(RuntimeError):
                self.choice.mount_recovery('ARP', dict(self.selected, fs_uuid='other'))
            command.assert_not_called()
            self.choice.mount_recovery('ARP', dict(self.selected, fs_uuid=self.uuid))
            self.assertEqual([c.args[0][0] for c in command.call_args_list], ['lvmdevices', 'install', 'mount'])
            fstab().write.assert_called_once_with(device + ' /var/backups/rpadmin xfs defaults,nofail,nosuid,nodev,noexec 0 0\n')

    def test_apply_recovery_does_not_run_formatting_plan(self):
        for direct in (True, False):
            with patch.object(self.choice, 'mount_recovery') as mount, \
                    patch.object(self.choice, 'schedule_recovery') as schedule, \
                    patch.object(self.choice, 'plan', side_effect=RuntimeError('stop after storage')) as plan, \
                    patch.object(self.choice, 'verify_backup_disk') as fresh:
                with self.assertRaises(RuntimeError):
                    self.choice.apply('ARP', self.selected, direct=direct)
                mount.assert_called_once_with('ARP', self.selected)
                schedule.assert_called_once_with('ARP', self.selected)
                plan.assert_called_once_with('ARP', None, direct=direct)
                fresh.assert_not_called()


class Upload(unittest.TestCase):
    def setUp(self):
        self.choice = load('choix-produit')

    def test_receive_both_products(self):
        for product, magic in [('ARP', b'RPBK1\n'), ('ACM', b'ACMBK2\n')]:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                payload = magic + b'example encrypted bytes'
                result = self.choice.receive_archive(io.BytesIO(payload), len(payload), product,
                                                     root, time.monotonic()+10, 1024)
                path = root / result['archive']
                self.assertEqual(path.read_bytes(), payload)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
                self.assertEqual(list(root.iterdir()), [path])

    def test_reject_incomplete_wrong_product_and_oversize(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for raw, size, limit in [(b'ACMBK2\nabc', 10, 1024), (b'RPBK1\nabc', 20, 1024),
                                     (b'RPBK1\nabc', 9, 8)]:
                with self.assertRaises(ValueError):
                    self.choice.receive_archive(io.BytesIO(raw), size, 'ARP', root, time.monotonic()+10, limit)
                self.assertEqual(list(root.iterdir()), [])

    def test_upload_mode_does_not_scan_old_volume(self):
        result = {'upload':True, 'archive':'rpadmin-import.rpbk'}
        with patch('builtins.input', return_value='2'), \
                patch.object(self.choice, 'upload_archive', return_value=result) as upload, \
                patch.object(self.choice, 'choose_storage') as old, \
                patch.object(self.choice, 'choose_backup_disk', return_value=None):
            self.assertEqual(self.choice.choose_install_storage('ARP', True), result)
            upload.assert_called_once_with('ARP')
            old.assert_not_called()

    def test_optional_source_cidr_and_firewall(self):
        choice=self.choice
        self.assertIsNone(choice.upload_source(''))
        self.assertTrue(choice.source_allowed(None,'203.0.113.8'))
        host=choice.upload_source('192.0.2.31')
        self.assertEqual(str(host),'192.0.2.31/32')
        self.assertTrue(choice.source_allowed(host,'192.0.2.31'))
        self.assertFalse(choice.source_allowed(host,'192.0.2.32'))
        net=choice.upload_source('192.0.2.31/24')
        self.assertEqual(str(net),'192.0.2.0/24')
        self.assertTrue(choice.source_allowed(net,'192.0.2.99'))
        self.assertFalse(choice.source_allowed(net,'192.0.3.1'))
        self.assertIn('source address="192.0.2.0/24"',choice.upload_firewall_rule(net,'10.0.0.5'))
        rule=choice.upload_firewall_rule(None,'10.0.0.5')
        self.assertNotIn('source address=',rule)
        self.assertIn('destination address="10.0.0.5/32"',rule)
        self.assertIn('port="9443"',rule)
        for value in ('::1','192.0.2.1/33','invalid'):
            with self.assertRaises(ValueError):
                choice.upload_source(value)

    def test_https_upload_code_and_product(self):
        import http.client
        from http.server import HTTPServer
        import ssl
        import threading
        import shutil
        if not shutil.which('openssl'):
            self.skipTest('openssl indisponible')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cert, key = root/'cert.pem', root/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                            '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
                            '-keyout',str(key),'-out',str(cert)], check=True,capture_output=True)
            data = {}
            handler = self.choice.upload_handler('ARP',None,'secret-code',1024,time.monotonic()+15,data)
            try:
                server = HTTPServer(('127.0.0.1',0),handler)
            except OSError as exc:
                self.skipTest(f'Loopback indisponible : {exc}')
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert,key)
            server.socket = ctx.wrap_socket(server.socket,server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client_context = ssl.create_default_context(cafile=str(cert))
            def post(code, payload):
                conn = http.client.HTTPSConnection('127.0.0.1',server.server_port,context=client_context,timeout=5)
                try:
                    conn.request('POST','/upload',body=payload,headers={'X-Recovery-Code':code,'Content-Type':'application/octet-stream'})
                    response = conn.getresponse()
                    response.read()
                    return response.status
                finally:
                    conn.close()
            try:
                with patch.object(self.choice,'UPLOADS',root):
                    self.assertEqual(post('wrong-code',b'RPBK1\nabc'),403)
                    self.assertFalse(data)
                    self.assertEqual(post('secret-code',b'ACMBK2\nabc'),400)
                    self.assertFalse(data)
                    self.assertEqual(post('secret-code',b'RPBK1\nabc'),201)
                    self.assertTrue(data['upload'])
                    self.assertEqual((root/data['archive']).read_bytes(),b'RPBK1\nabc')
                    self.assertEqual(post('secret-code',b'RPBK1\ndef'),400)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(5)

    def test_marker_contains_hash_not_secret(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(self.choice, 'DONE', Path(folder)/'produit'):
            self.choice.schedule_uploaded('ACM', {'archive':'acm-import.acmbk','archive_size':100,'sha256':'a'*64})
            marker = Path(folder)/'restauration.json'
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(marker.read_text()), {'product':'ACM','source':'upload','name':'acm-import.acmbk',
                                                             'size':100,'sha256':'a'*64})
            with self.assertRaises(FileExistsError):
                self.choice.schedule_uploaded('ACM', {'archive':'x','archive_size':0,'sha256':''})


class Online(unittest.TestCase):
    def setUp(self):
        self.choice = load('choix-produit')

    def test_channels_and_order(self):
        sample = ('abc\trefs/tags/v0.9.9\nabc\trefs/tags/v0.10.0\n'
                  'abc\trefs/tags/v0.10.0-beta.2\nabc\trefs/tags/v0.10.0-beta.12\n'
                  'abc\trefs/tags/v0.10.0^{}\nabc\trefs/tags/v0.10.0-bad\n'
                  'abc\trefs/heads/main\n')
        self.assertEqual(self.choice.release_tags(sample), ['v0.10.0', 'v0.9.9'])
        self.assertEqual(self.choice.release_tags(sample, True), ['v0.10.0-beta.12', 'v0.10.0-beta.2'])
        self.assertGreater(self.choice.version_key('v0.10.0'), self.choice.version_key('v0.10.0-beta.12'))

    def test_git_is_strict(self):
        env = self.choice.git_env(Path('/root/.ssh/arp_deploy'))
        ssh = env['GIT_SSH_COMMAND']
        for setting in ('StrictHostKeyChecking=yes', 'IdentitiesOnly=yes', 'BatchMode=yes',
                        'GlobalKnownHostsFile=/dev/null', 'HostKeyAlgorithms=ssh-ed25519', 'arp_deploy'):
            self.assertIn(setting, ssh)
        self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
        self.assertNotIn('GIT_SSH_COMMAND', self.choice.git_env())

    def test_release_signatures(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = root / 'repo'
            repo.mkdir()
            key = root / 'signing'
            other = root / 'untrusted'
            for path in (key, other):
                subprocess.run(('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)), check=True)
            signer = root / 'signers'
            # Même conversion publique que celle utilisée lors de la fabrication, pas de clé privée.
            builder = load('kickstart')
            signer.write_text(builder.signers(str(key.with_suffix('.pub'))))
            self.assertNotIn('PRIVATE KEY', signer.read_text())
            with self.assertRaises(ValueError):
                builder.signers(str(key))

            def git(*args):
                return subprocess.run(('git', '-C', str(repo), *args), check=True, capture_output=True, text=True)
            git('init', '-q')
            git('config', 'user.name', 'Test')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'gpg.format', 'ssh')
            git('config', 'user.signingkey', str(key))
            (repo / 'VERSION').write_text('0.6.1\n')
            (repo / 'catalogue').write_text('catalogue signé')
            git('add', '.')
            git('commit', '-qm', 'version')
            git('tag', '-s', '-m', 'release', 'v0.6.1')
            git('tag', '-a', '-m', 'unsigned', 'v0.6.2')
            git('tag', 'v0.6.4')
            # Même signature sur un autre nom de ref : refus.
            git('update-ref', 'refs/tags/v9.0.0', git('rev-parse', 'refs/tags/v0.6.1').stdout.strip())
            git('config', 'user.signingkey', str(other))
            git('tag', '-s', '-m', 'untrusted', 'v0.6.3')

            original = self.choice.git_env
            def env(key=None):
                return dict(original(key), GIT_ALLOW_PROTOCOL='file')
            with patch.object(self.choice, 'SIGNERS', signer), patch.object(self.choice, 'git_env', side_effect=env):
                verified = self.choice.clone_verified(repo.as_uri(), 'v0.6.1', root / 'valid')
                self.assertEqual((verified / 'catalogue').read_text(), 'catalogue signé')
                for i, tag in enumerate(('v0.6.2', 'v0.6.3', 'v0.6.4', 'v9.0.0')):
                    target = root / f'invalid{i}'
                    with self.assertRaises(RuntimeError, msg=tag):
                        self.choice.clone_verified(repo.as_uri(), tag, target)
                    self.assertFalse((target / 'catalogue').exists(), tag)

    def test_pilot_never_applies_to_the_public_base_or_acm_stable(self):
        for url in (self.choice.BASE_URL, 'git@github.com:AKRONYM-DEV/ACM.git',
                    'git@github.com:OTHER/REVERSE-PROXY.git'):
            with patch.object(self.choice, 'git') as git:
                with self.assertRaises(RuntimeError):
                    self.choice.clone_verified(url, 'v1.0.0', Path('/unused'), key=Path('/key'), pilot=True)
                git.assert_not_called()

    def test_pilot_confirmation_in_catalogue(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            with patch.object(self.choice, 'CONFIG', p), patch.object(self.choice, 'KNOWN_HOSTS', p/'known_hosts'), \
                    patch.object(self.choice, 'deploy_key', return_value=(p/'key', 'ssh-ed25519 test')), \
                    patch.object(self.choice, 'latest_tag', return_value='v0.3.3'):
                page = self.choice.catalogue_page(True, False)
                content, chosen = page({'action':'test','product':'AKROSOC','channel':'stable','pilot':'yes'}, 'code')
                self.assertIn('confirm_pilot', content)
                self.assertIsNone(chosen)
                with self.assertRaises(ValueError):
                    page({'action':'confirm-online','product':'AKROSOC'}, 'code')
                _, chosen = page({'action':'confirm-online','product':'AKROSOC','confirm_pilot':'yes'}, 'code')
                self.assertEqual(chosen, {'product':'AKROSOC','tag':'v0.3.3','pilot':True})

    def test_failed_base_lookup_keeps_embedded_catalogue(self):
        with tempfile.TemporaryDirectory() as folder:
            version = Path(folder, 'base.version')
            version.write_text('0.6.0')
            with patch.object(self.choice, 'BASE_VERSION', version), patch.object(self.choice, 'latest_tag',
                    side_effect=RuntimeError('GitHub inaccessible')), patch.object(self.choice, 'clone_verified') as clone:
                self.choice.refresh_base([])
                clone.assert_not_called()

    def test_network_offline(self):
        with patch.object(self.choice, 'configure_network', side_effect=RuntimeError('no DHCP')), \
                patch('builtins.input', return_value='N'):
            self.assertFalse(self.choice.prepare_network({}))

    def test_future_product_selection(self):
        steps, _ = self.choice.plan('AKROSOC', None)
        removals = [s for s in steps if s[0] == 'rm']
        self.assertEqual(len(removals), 2)
        self.assertTrue(any('/opt/arp-kit' in s for s in removals))
        self.assertTrue(any('/opt/akronym-cm-kit' in s for s in removals))
        with patch.object(self.choice, 'bundled', return_value=False):
            online = self.choice.catalogue_page(True, False)
            self.assertIn('AKROSOC', online({}, 'code')[0])
            self.assertNotIn('AKROSOC', self.choice.catalogue_page(False, False)({}, 'code')[0])
            with self.assertRaises(ValueError):
                online({'action':'confirm-online', 'product':'AKROSOC'}, 'code')
        with self.assertRaises(ValueError):
            self.choice.plan('AKROSOC', '/dev/sdb')
        self.assertIsNone(self.choice.choose_install_storage('AKROSOC', False))

    def test_legacy_ovf_role_never_bypasses_web(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(self.choice, 'DONE', Path(folder) / 'produit'), \
                patch.object(self.choice.os, 'geteuid', return_value=0), \
                patch.object(self.choice, 'trust_configured', return_value=True), \
                patch.object(self.choice, 'read_ovf', return_value=Choice.env(self, 'ACM')), \
                patch.object(self.choice, 'prepare_network', return_value=True), \
                patch.object(self.choice, 'refresh_base'), \
                patch.object(self.choice, 'choose_web', side_effect=RuntimeError('cancel')) as web, \
                patch.object(self.choice, 'apply') as apply:
            with self.assertRaises(RuntimeError):
                self.choice.main([])
            web.assert_called_once_with(True, False, 'ACM')
            apply.assert_not_called()

    def test_deployment_code_format(self):
        for _ in range(50):
            code = self.choice.deployment_code()
            self.assertRegex(code, r'^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$')
            self.assertEqual(self.choice.display_code(code), code[:4]+'-'+code[4:])

    def test_web_authentication_and_explicit_confirmation(self):
        import threading
        import http.client
        from urllib.parse import urlencode
        result = {}
        with patch.object(self.choice, 'bundled', side_effect=lambda n: n == 'ARP'):
            page = self.choice.catalogue_page(False, False)
            handler = self.choice.setup_handler('Catalogue', None, 'ABCD2345', time.monotonic()+60, page, result)
            with self.choice.HTTPServer(('127.0.0.1', 0), handler) as server:
                th = threading.Thread(target=server.serve_forever, daemon=True); th.start()
                try:
                    def request(form=None, path='/', cookie=''):
                        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                        headers = {'Cookie': cookie} if cookie else {}
                        if form is None:
                            conn.request('GET', path, headers=headers)
                        else:
                            headers['Content-Type'] = 'application/x-www-form-urlencoded'
                            conn.request('POST', path, urlencode(form), headers)
                        response = conn.getresponse(); out = (response.status, response.read().decode(), response.getheader('Set-Cookie')); conn.close(); return out
                    status, body, _ = request({'action':'confirm-offline','product':'ARP','code':'ABCD2345'})
                    self.assertEqual(status, 403); self.assertFalse(result)
                    status, body, _ = request({'code':'wrong'}, '/code')
                    self.assertEqual(status, 403)
                    status, body, cookie = request({'code':'abcd-2345'}, '/code')
                    self.assertEqual(status, 303)
                    for attr in ('Secure', 'HttpOnly', 'SameSite=Strict'):
                        self.assertIn(attr, cookie)
                    cookie = cookie.split(';', 1)[0]
                    self.assertNotIn('ABCD2345', cookie)
                    status, body, _ = request(cookie=cookie)
                    self.assertEqual(status, 200); self.assertIn('ARP', body); self.assertNotIn('AKROSOC', body)
                    self.assertNotIn('ABCD2345', body)
                    csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"', body).group(1)
                    status, _, _ = request({'code':'ABCD-2345'}, '/code')  # one-time code cannot replace session
                    self.assertEqual(status, 403)
                    status, _, _ = request({'action':'confirm-offline','product':'ARP','csrf':csrf})
                    self.assertEqual(status, 403); self.assertFalse(result)
                    status, _, _ = request({'action':'confirm-offline','product':'ARP','csrf':'forged'}, cookie=cookie)
                    self.assertEqual(status, 403); self.assertFalse(result)
                    status, body, _ = request({'action':'confirm-offline','product':'AKROSOC','csrf':csrf}, cookie=cookie)
                    self.assertEqual(status, 400); self.assertFalse(result)
                    status, body, _ = request({'action':'confirm-offline','product':'ARP','csrf':csrf}, cookie=cookie)
                    self.assertEqual(status, 200); self.assertEqual(result, {'product':'ARP'})
                finally:
                    server.shutdown(); th.join()

    def test_short_code_attempt_limit_is_global(self):
        import threading
        import http.client
        from urllib.parse import urlencode
        result = {}
        with patch.object(self.choice, 'catalogue_page') as callback:
            handler = self.choice.setup_handler('Catalogue', None, 'ABCD2345', time.monotonic()+60, callback, result)
            with self.choice.HTTPServer(('127.0.0.1', 0), handler) as server:
                th = threading.Thread(target=server.serve_forever, daemon=True); th.start()
                try:
                    def login(code):
                        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                        conn.request('POST', '/code', urlencode({'code':code}), {'Content-Type':'application/x-www-form-urlencoded'})
                        response=conn.getresponse(); out=(response.status,response.read().decode(),response.getheader('Set-Cookie'));conn.close();return out
                    self.assertEqual(self.choice.MAX_FAILURES, 20)
                    for _ in range(self.choice.MAX_FAILURES):
                        self.assertEqual(login('ZZZZ-ZZZZ')[0], 403)
                    status, body, cookie = login('ABCD-2345')
                    self.assertEqual(status, 403); self.assertIn('Trop de codes incorrects', body)
                    self.assertIsNone(cookie); self.assertFalse(result); callback.assert_not_called()
                finally:
                    server.shutdown(); th.join()

    def test_setup_https_request(self):
        import ssl
        import threading
        import http.client
        from urllib.parse import urlencode
        if not __import__('shutil').which('openssl'):
            self.skipTest('openssl absent')
        result = {}
        with tempfile.TemporaryDirectory() as folder, patch.object(self.choice, 'bundled', side_effect=lambda n: n == 'ARP'):
            cert, key = str(Path(folder)/'cert.pem'), str(Path(folder)/'key.pem')
            subprocess.run(('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',key,'-out',cert),
                           check=True, capture_output=True)
            page = self.choice.catalogue_page(False, False)
            handler = self.choice.setup_handler('Catalogue', None, 'ABCD2345', time.monotonic()+60, page, result)
            with self.choice.HTTPServer(('127.0.0.1',0), handler) as server:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                th = threading.Thread(target=server.serve_forever, daemon=True); th.start()
                try:
                    client = ssl.create_default_context(cafile=cert)
                    def request(method, path, form=None, cookie=''):
                        conn = http.client.HTTPSConnection('localhost',server.server_port,context=client,timeout=3)
                        headers = {'Cookie':cookie} if cookie else {}
                        if form is not None: headers['Content-Type'] = 'application/x-www-form-urlencoded'
                        conn.request(method,path, urlencode(form) if form is not None else None, headers)
                        response=conn.getresponse(); out=(response.status,response.read().decode(),dict(response.getheaders()));conn.close();return out
                    status, _, headers = request('POST','/code',{'code':'ABCD-2345'})
                    self.assertEqual(status,303);cookie=headers['Set-Cookie'].split(';',1)[0]
                    status, body, headers = request('GET','/',cookie=cookie)
                    self.assertEqual(status,200);csrf=re.search(r'name="csrf" value="([0-9a-f]{64})"',body).group(1)
                    status, _, headers=request('POST','/',{'csrf':csrf,'action':'confirm-offline','product':'ARP'},cookie)
                    self.assertEqual(status,200);self.assertEqual(headers['Cache-Control'],'no-store')
                    self.assertEqual(result, {'product':'ARP'})
                finally:
                    server.shutdown();th.join()

    def test_web_retry_after_failed_kit_keeps_session(self):
        import threading
        import http.client
        from urllib.parse import urlencode
        first = threading.Event()
        def catalogue(form, csrf):
            if form.get('action') == 'confirm-online':
                return '', {'product':'ARP','tag':'v1.0.0'}
            return self.choice.web_form(csrf, '<button>Confirmer</button>', 'confirm-online'), None
        def fail_then_succeed(*args, report):
            report('Vérification du tag signé')
            if not first.is_set():
                first.wait(3)
                raise RuntimeError('signature invalide')
            report('Kit vérifié')
        result = {}
        with patch.object(self.choice, 'catalogue_page', return_value=catalogue), \
                patch.object(self.choice, 'deploy_key', return_value=(Path('/tmp/key'), 'public')), \
                patch.object(self.choice, 'prepare_kit', side_effect=fail_then_succeed) as prepare:
            flow = self.choice.CatalogueDeployment(True, False)
            handler = self.choice.setup_handler('Catalogue', None, 'ABCD2345', time.monotonic()+60, flow, result)
            with self.choice.HTTPServer(('127.0.0.1', 0), handler) as server:
                th = threading.Thread(target=server.serve_forever, daemon=True); th.start()
                try:
                    def request(form=None, path='/', cookie=''):
                        conn = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                        headers = {'Cookie':cookie} if cookie else {}
                        if form is None: conn.request('GET',path,headers=headers)
                        else:
                            headers['Content-Type']='application/x-www-form-urlencoded'
                            conn.request('POST',path,urlencode(form),headers)
                        response=conn.getresponse(); out=(response.status,response.read().decode(),dict(response.getheaders()));conn.close();return out
                    status, _, headers = request({'code':'ABCD-2345'}, '/code'); self.assertEqual(status,303)
                    cookie = headers['Set-Cookie'].split(';')[0]
                    _, body, _ = request(cookie=cookie)
                    csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"',body).group(1)
                    status, body, headers = request({'csrf':csrf,'action':'confirm-online'},cookie=cookie)
                    self.assertIn('En cours',body); self.assertIn('Refresh',headers); self.assertFalse(result)
                    # Double submission does not start a second job.
                    request({'csrf':csrf,'action':'confirm-online'},cookie=cookie)
                    self.assertEqual(prepare.call_count,1)
                    first.set(); flow.job.thread.join(3)
                    _, body, _ = request(cookie=cookie)
                    self.assertIn('signature invalide',body); self.assertIn('Réessayer',body); self.assertFalse(result)
                    request({'csrf':csrf,'action':'retry-kit'},cookie=cookie); flow.job.thread.join(3)
                    _, body, _ = request(cookie=cookie); self.assertIn('Kit vérifié',body)
                    self.assertIn('Continuer',body); self.assertFalse(result)
                    request({'csrf':csrf,'action':'continue-kit'},cookie=cookie)
                    self.assertEqual(result, {'product':'ARP'}); self.assertEqual(prepare.call_count,2)
                finally:
                    first.set(); server.shutdown(); th.join()

    def test_akrosoc_configuration_and_installation_same_flow(self):
        from unittest.mock import Mock
        prepare=Mock()
        def form(values, csrf):
            if values.get('action')=='install': return '', {'fqdn':'soc.example.fr','app_password':'secret-test-password'}
            return 'Formulaire',None
        def installer(cfg, shared, iface, report):
            self.assertEqual(iface,'eth0'); self.assertEqual(cfg['fqdn'],'soc.example.fr')
            report('Installation testée')
        adapter={'callback_factory':lambda *_:form,'install_config':Mock(side_effect=installer),'can_retry':lambda:True}
        with patch.object(self.choice,'catalogue_page',return_value=lambda *_:('',{'product':'AKROSOC','tag':'v0.2.1'})), \
                patch.object(self.choice,'deploy_key',return_value=(Path('/tmp/key'),'public')), \
                patch.object(self.choice,'prepare_kit'), patch.object(self.choice.runpy,'run_path',return_value=adapter), \
                patch.object(self.choice.Path,'is_file',return_value=True), patch.object(self.choice.Path,'is_symlink',return_value=False), \
                patch.object(self.choice.CatalogueDeployment,'prepare_product',prepare):
            flow=self.choice.CatalogueDeployment(True,False);flow.set_interface('eth0')
            _, result=flow({'action':'confirm-online'},'csrf');self.assertIsNone(result)
            flow.job.thread.join(3)
            body,result=flow({'action':'configure-product'},'csrf');self.assertEqual(body,'Formulaire');self.assertIsNone(result)
            _,result=flow({'action':'install'},'csrf');self.assertIsNone(result)
            flow.product_flow.job.thread.join(3)
            body,result=flow({},'csrf');self.assertIn('https://soc.example.fr:8443/',body);self.assertIsNone(result)
            self.assertNotIn('secret-test-password',body)
            body,result=flow({'action':'finish-install'},'csrf');self.assertEqual(result,{'completed':True,'product':'AKROSOC'})
            self.assertTrue(flow.completed());prepare.assert_called_once();adapter['install_config'].assert_called_once()

    def test_partial_installation_is_not_retried(self):
        from unittest.mock import Mock
        retry = Mock(side_effect=[True,True,False,False])
        def install(*_): raise RuntimeError('Dépendance indisponible')
        adapter={'callback_factory':lambda *_:lambda *_:('',{'fqdn':'soc.example.fr'}),'can_retry':retry,'install_config':install}
        flow=self.choice.product_setup(adapter);flow.set_interface('eth0')
        flow({'action':'install'},'csrf');flow.job.thread.join(3)
        body, result=flow({'action':'retry-install'},'csrf')
        self.assertIn('Dépendance indisponible',body);self.assertIn('Aucune réinstallation',body);self.assertIsNone(result)
        self.assertEqual(flow.job.snapshot()[0],'error')

    def test_progress_command_excludes_secret_output(self):
        import sys
        events=[]
        script='import sys; s=sys.stdin.read(); print(s); print("AKROSOC_STEP: Dépendances Rocky"); print("AKROSOC_STEP: "+s)'
        self.choice.progress_command((sys.executable,'-c',script),events.append,input_data='secret-password-abc\n',sensitive=('secret-password-abc',),timeout=10)
        self.assertEqual(events,['Dépendances Rocky'])
        with self.assertRaises(RuntimeError):
            self.choice.progress_command((sys.executable,'-c','print("error text"); raise SystemExit(4)'),events.append,timeout=10)
        self.assertIn('error text',events)

    def test_deployment_window_keeps_running_job_alive(self):
        from unittest.mock import Mock
        callback=Mock();callback.active.return_value=False
        with patch.object(self.choice.time,'monotonic',return_value=100):
            window=self.choice.DeploymentWindow(callback)
        with patch.object(self.choice.time,'monotonic',return_value=2000):
            self.assertLess(window(),2000)
            callback.active.return_value=True;self.assertGreater(window(),2000)
            callback.active.return_value=False;self.assertGreater(window(),2000)

    def test_publish_signed_tag_without_overwriting_other_ref(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);remote=root/'remote.git';repo=root/'repo';key=root/'signing'
            subprocess.run(('git','init','--bare','-q',str(remote)),check=True)
            subprocess.run(('git','init','-q','-b','main',str(repo)),check=True)
            subprocess.run(('ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)),check=True)
            def git(*args): return subprocess.check_output(('git','-C',str(repo),*args),text=True).strip()
            git('config','user.name','Test');git('config','user.email','test@example.invalid')
            (repo/'VERSION').write_text('0.7.2\n');git('add','VERSION');git('commit','-qm','release');commit=git('rev-parse','HEAD')
            git('remote','add','origin',str(remote));git('push','-q','origin','main');git('tag','v0.7.2');git('push','-q','origin','v0.7.2')
            script=str(APPLIANCE/'publier-tag.sh')
            cmd=('bash',script,str(repo),'v0.7.2',commit,str(key))
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            subprocess.run((*cmd,'--replace-lightweight'),check=True,capture_output=True)
            self.assertEqual(git('cat-file','-t','refs/tags/v0.7.2'),'tag')
            self.assertNotEqual(subprocess.run((*cmd,'--replace-lightweight'),capture_output=True).returncode,0)

    def test_private_deploy_key_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            key = Path(folder) / '.ssh/arp_deploy'
            p = dict(self.choice.PRODUCTS['ARP'], key=str(key))
            original = self.choice.capture
            def capture(argv, **kwargs):
                if argv[0] == 'restorecon':
                    return ''
                return original(argv, **kwargs)
            with patch.dict(self.choice.PRODUCTS, {'ARP': p}), patch.object(self.choice, 'capture', side_effect=capture):
                first, public = self.choice.deploy_key('ARP')
                fingerprint = first.read_bytes()
                again, pub2 = self.choice.deploy_key('ARP')
                self.assertEqual(public, pub2)
                self.assertEqual(fingerprint, again.read_bytes())
                self.assertEqual(first.stat().st_mode & 0o777, 0o600)
                self.assertEqual(key.with_suffix('.pub').read_text().strip(), public)
                self.assertTrue(public.startswith('ssh-ed25519 '))

    def test_failed_kit_build_preserves_bundled_kit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            kit = root / 'arp-kit'
            kit.mkdir()
            (kit / 'original').write_text('offline')
            assistant = root / 'assistant'
            assistant.write_text('old')
            p = dict(self.choice.PRODUCTS['ARP'], kit=str(kit), files=(str(assistant),))
            def clone(url, tag, target, key):
                script = target / 'appliance/kit.sh'
                script.parent.mkdir(parents=True)
                script.write_text(f'echo new > "{assistant}"\nexit 1\n')
                return target
            original = subprocess.run
            def run(argv, **kwargs):
                if argv[0] == 'restorecon':
                    return subprocess.CompletedProcess(argv, 0)
                return original(argv, **kwargs)
            with patch.dict(self.choice.PRODUCTS, {'ARP': p}), \
                    patch.object(self.choice, 'clone_verified', side_effect=clone), \
                    patch.object(self.choice.subprocess, 'run', side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.choice.prepare_kit('ARP', 'dummy', 'v0.30.0', root / 'key')
            self.assertEqual((kit / 'original').read_text(), 'offline')
            self.assertEqual(assistant.read_text(), 'old')

    def test_base_upgrade_runs_verified_selector_only_once(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            current = root / 'version'
            current.write_text('0.6.0')
            # Exécuter un vrai processus Python, avec aucun accès réseau ni opération système.
            def clone(url, tag, target, **kwargs):
                script = target / 'appliance/choix-produit.py'
                script.parent.mkdir(parents=True)
                script.write_text('import sys\nassert sys.argv[1:] == ["--base-actualise", "--produit", "ARP"]\nsys.exit(42)\n')
                return target
            original = tempfile.TemporaryDirectory
            def tmp(*args, **kwargs):
                kwargs['dir'] = folder
                return original(*args, **kwargs)
            with patch.object(self.choice, 'BASE_VERSION', current), \
                    patch.object(self.choice, 'latest_tag', return_value='v0.7.0'), \
                    patch.object(self.choice, 'clone_verified', side_effect=clone), \
                    patch.object(self.choice.tempfile, 'TemporaryDirectory', side_effect=tmp):
                with self.assertRaises(SystemExit) as result:
                    self.choice.refresh_base(['--produit', 'ARP'])
                self.assertEqual(result.exception.code, 42)

    def test_invalid_key_cancel_and_offline(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            with patch.object(self.choice, 'CONFIG', p), patch.object(self.choice, 'KNOWN_HOSTS', p/'known_hosts'), \
                    patch.object(self.choice, 'deploy_key', return_value=(p/'key', 'ssh-ed25519 test')), \
                    patch.object(self.choice, 'latest_tag', side_effect=RuntimeError('Permission denied')), \
                    patch.object(self.choice, 'prepare_kit') as kit:
                page = self.choice.catalogue_page(True, False)
                content, chosen = page({'action':'test', 'product':'ARP','channel':'stable'}, 'code')
                self.assertIn('Accès impossible', content)
                self.assertIsNone(chosen)
                with self.assertRaises(ValueError):
                    page({'action':'confirm-online','product':'ARP'}, 'code')
                kit.assert_not_called()

    def test_successful_online_catalogue_selection(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            with patch.object(self.choice, 'CONFIG', p), patch.object(self.choice, 'KNOWN_HOSTS', p/'known_hosts'), \
                    patch.object(self.choice, 'deploy_key', return_value=(p/'key', 'ssh-ed25519 test')), \
                    patch.object(self.choice, 'latest_tag', return_value='v0.2.1') as latest:
                page = self.choice.catalogue_page(True, False)
                _, chosen = page({'action':'test','product':'AKROSOC','channel':'stable'}, 'code')
                self.assertIsNone(chosen)
                latest.assert_called_once_with('git@github.com:AKRONYM-DEV/AKROSOC.git', key=p/'key', beta=False)
                _, chosen = page({'action':'confirm-online','product':'AKROSOC'}, 'code')
                self.assertEqual(chosen, {'product':'AKROSOC','tag':'v0.2.1'})


if __name__ == '__main__':
    unittest.main()

import subprocess
import tempfile
import unittest
from pathlib import Path

from base_vm_admin import release_policy as policy


class Release(unittest.TestCase):
    def test_tag_commit_and_version(self):
        with tempfile.TemporaryDirectory() as folder:
            def git(*args):
                return subprocess.run(('git', '-C', folder, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                                       '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', *args),
                                      check=True, capture_output=True, text=True).stdout
            git('init', '-q')
            Path(folder, 'VERSION').write_text('1.2.3-beta.4\n')
            git('add', '.')
            git('commit', '-qm', 'v')
            head = git('rev-parse', 'HEAD').strip()
            git('tag', 'v1.2.3-beta.4')
            git('tag', 'v9.9.9')
            self.assertEqual(policy.verify_tag(git, 'v1.2.3-beta.4'), {'commit': head})
            git('tag', '-f', '-a', '-m', 'annotation', 'v1.2.3-beta.4')
            self.assertEqual(policy.verify_tag(git, 'v1.2.3-beta.4'), {'commit': head})
            for bad in ('v9.9.9', 'main', 'v1.2.3-beta.04', '--help', None):
                with self.assertRaises(policy.ReleaseError, msg=bad):
                    policy.verify_tag(git, bad)

    def test_only_official_repository(self):
        for url in (policy.official_url('ACM'), 'https://github.com/AKRONYM-DEV/ACM', 'https://x-access-token:abc@github.com/akronym-dev/acm.git',
                    'ssh://git@github.com/AKRONYM-DEV/ACM.git'):
            policy.check_source('ACM', url)
        for url in ('git@github.com:AUTRE/ACM.git', 'git@github.com:AKRONYM-DEV/REVERSE-PROXY.git', 'https://github.com.evil.fr/AKRONYM-DEV/ACM',
                    'https://evil.fr/@github.com/AKRONYM-DEV/ACM', 'http://github.com/AKRONYM-DEV/ACM', '/srv/ACM', None):
            with self.assertRaises(policy.ReleaseError, msg=url):
                policy.check_source('ACM', url)

    def test_pinned_ssh(self):
        with tempfile.TemporaryDirectory() as folder:
            key, hosts = Path(folder, 'key'), Path(folder, 'hosts')
            command = policy.pinned_ssh(key, hosts)
            self.assertNotIn(' -i ', command)
            self.assertEqual(hosts.read_text().strip(), policy.HOST_KEY)
            key.write_text('k')
            key.chmod(0o600)
            command = policy.pinned_ssh(key, hosts)
            self.assertIn('StrictHostKeyChecking=yes', command)
            self.assertIn(' -i ' + str(key), command)
            key.chmod(0o644)
            with self.assertRaises(policy.ReleaseError):
                policy.pinned_ssh(key, hosts)
            hosts.write_text('github.com ssh-ed25519 AUTRE\n')
            with self.assertRaises(policy.ReleaseError):
                policy.pinned_ssh(key, hosts)


class Versions(unittest.TestCase):
    def test_order_and_notes(self):
        key = policy.version_key
        self.assertEqual(sorted(["1.10.0", "v1.9.0", "1.10.0-beta.10", "1.10.0-beta.9"], key=key), ["v1.9.0", "1.10.0-beta.9", "1.10.0-beta.10", "1.10.0"])
        self.assertIsNone(key("main"))
        self.assertIsNone(key(None))
        notes = policy.changelog("# Journal\n\n## 1.1.0\n\n- a\n\n## 1.0.0 (2026)\n- b\n## Divers\n- c\n")
        self.assertEqual(notes, {"1.1.0": "- a", "1.0.0": "- b"})


if __name__ == '__main__':
    unittest.main()

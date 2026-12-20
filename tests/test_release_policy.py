import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from base_vm_admin import release_policy as policy


class Policy(unittest.TestCase):
    def test_explicit_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'policy'
            self.assertEqual(policy.mode(p), 'production')
            with self.assertRaises(policy.ReleaseError):
                policy.set_mode('pilot', path=p)
            policy.set_mode('pilot', confirmed=True, path=p)
            self.assertEqual(policy.mode(p), 'pilot')
            p.chmod(0o666)
            self.assertEqual(policy.mode(p), 'production')
            p.chmod(0o644)
            policy.set_mode('production', path=p)
            self.assertEqual(policy.mode(p), 'production')
            p.unlink()
            p.symlink_to('/dev/null')
            with self.assertRaises(policy.ReleaseError):
                policy.set_mode('pilot', confirmed=True, path=p)
            self.assertEqual(policy.mode(p), 'production')

    def test_pilot_source_and_channel(self):
        for product in policy.PRODUCTS:
            tag = 'v0.1.0-beta.1' if product == 'ACM' else 'v0.1.0'
            self.assertTrue(policy.pilot_allowed(product, policy.official_url(product), tag, 'pilot'))
            self.assertFalse(policy.pilot_allowed(product, policy.official_url(product), tag, 'production'))
            self.assertFalse(policy.pilot_allowed(product, 'https://github.com/AKRONYM-DEV/BASE_VM_ADMIN.git', tag, 'pilot'))
        self.assertFalse(policy.pilot_allowed('ACM', policy.official_url('ACM'), 'v1.0.0', 'pilot'))

    def test_strict_host_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            key, host = p/'key', p/'hosts'
            key.write_text('fixture')
            key.chmod(0o600)
            host.write_text(policy.HOST_KEY+'\n')
            cmd = policy.pinned_ssh(key, host)
            self.assertIn('StrictHostKeyChecking=yes', cmd)
            self.assertIn('GlobalKnownHostsFile=/dev/null', cmd)
            self.assertIn('IdentitiesOnly=yes', cmd)
            host.write_text('not a pinned host')
            with self.assertRaises(policy.ReleaseError):
                policy.pinned_ssh(key, host)

    def test_real_git_signature_and_version(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            repo = p/'repo'
            repo.mkdir()
            env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1')
            def git(*args):
                return subprocess.run(['git','-C',str(repo),*args],check=True,capture_output=True,
                                      text=True,env=env).stdout
            git('init','-q')
            git('config','user.name','test')
            git('config','user.email','test@example.test')
            git('config','gpg.format','ssh')
            for n in ('key','other'):
                subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(p/n)],check=True)
            signer = p/'signers'
            signer.write_text('akronym namespaces="git" '+(p/'key.pub').read_text())
            def release(v, kind, key='key'):
                (repo/'VERSION').write_text(v+'\n')
                git('add','VERSION')
                git('commit','-qm',v)
                if kind == 'signed':
                    git('-c','user.signingkey='+str(p/key),'tag','-s','-m',v,'v'+v)
                elif kind == 'annotated':
                    git('tag','-a','-m',v,'v'+v)
                else:
                    git('tag','v'+v)
            release('0.1.0','signed')
            release('0.1.1','lightweight')
            release('0.1.2','annotated')
            release('0.1.3','signed','other')
            git('tag','v0.1.4')  # wrong VERSION
            git('update-ref','refs/tags/v9.0.0',git('rev-parse','refs/tags/v0.1.0').strip())
            self.assertEqual(policy.verify_tag(git,'v0.1.0',signers=signer)['signature'],'signee')
            for tag in ('v0.1.1','v0.1.2'):
                with self.assertRaises(policy.ReleaseError):
                    policy.verify_tag(git,tag,signers=signer)
                self.assertEqual(policy.verify_tag(git,tag,signers=signer,unsigned=True)['signature'],'pilote')
            for tag in ('v0.1.3','v0.1.4','v9.0.0'):
                with self.assertRaises(policy.ReleaseError):
                    policy.verify_tag(git,tag,signers=signer,unsigned=True)
            self.assertEqual(policy.verify_tag(git,'v0.1.0',signers=signer,unsigned=True)['signature'],'signee')


if __name__ == '__main__':
    unittest.main()

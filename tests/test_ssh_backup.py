import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from base_vm_admin import ssh_backup as sshb

KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI julien"
PRIVATE="-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n"
HASH="$y$j9T$abcdefghij$ABCDEFGHIJKL"

class SshRestore(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.d=d=Path(tmp.name)
        (d/"ssh").mkdir(); (d/"machine-id").write_text("nouvelle\n"); self.users={"root":0,"julien":1000,"service":1001}; self.commands=[]; self.sshd_ok=True
        def run(argv,timeout=0,stdin=None):
            self.commands.append((argv,stdin))
            if argv[0]=="useradd": self.users[argv[-1]]=1002; self.admins.append(argv[-1])
            return (0 if argv[0]!="sshd" or self.sshd_ok else 1),""
        def getpwnam(name):
            if name not in self.users: raise KeyError(name)
            return SimpleNamespace(pw_name=name,pw_uid=self.users[name])
        self.admins=["julien"]; self.added=Mock(return_value={"ok":True}); self.harden=Mock(); self.engine=Mock()
        self.engine.status.return_value={"mode":"open","networks":[],"stamp":"s"}
        for p in (patch.object(sshb,"HOST_KEYS",d/"ssh"),patch.object(sshb,"MACHINE",d/"machine-id"),
                  patch.object(sshb,"run",run),patch.object(sshb.pwd,"getpwnam",getpwnam),patch.object(sshb,"administrators",lambda:[{"name":n} for n in self.admins]),
                  patch.object(sshb,"add_key",self.added),
                  patch.object(sshb.ssh_admin,"harden",self.harden),patch.object(sshb.ssh_admin,"ensure_access"),patch.object(sshb.firewall,"ssh_access",return_value=self.engine)):
            p.start(); self.addCleanup(p.stop)
        self.profile={"hardening":str(d/"hard.conf"),"deploy_key":str(d/"root/deploy"),"access":[str(d/"ssh-access.json"),"t"]}
        self.data={"machine":"ancienne","host":sshb.host(),"accounts":[{"name":"julien","password":HASH,"keys":[KEY]}],"hardened":True,"access":{"mode":"restricted","networks":["192.0.2.0/24"]},
                   "host_keys":{"ssh_host_ed25519_key":PRIVATE%"ancienne"},"host_public":{"ssh_host_ed25519_key.pub":"ssh-ed25519 AAAA\n"},"deploy_key":PRIVATE%"deploy"}
    def restore(self,**changes):
        return " | ".join(sshb.restore({**self.data,**changes},self.profile,"198.51.100.7"))

    def test_new_vm(self):
        (self.d/"ssh/ssh_host_ed25519_key").write_text(PRIVATE%"nouvelle")
        report=self.restore()
        for text in ("1 clé SSH restaurée pour julien","clé uniquement","Réseaux","Empreinte","déploiement"): self.assertIn(text,report)
        self.added.assert_called_once_with("julien",KEY)
        self.assertEqual(self.engine.change.call_args.args,("restricted","192.0.2.0/24\n198.51.100.7/32","198.51.100.7","s"))      # le poste qui restaure garde SSH
        self.assertIn("ancienne",(self.d/"ssh/ssh_host_ed25519_key").read_text())
        self.assertEqual((self.d/"root/deploy").stat().st_mode&0o777,0o600)
        self.assertFalse([c for c,_ in self.commands if c[0]=="useradd"])

    def test_same_vm_never_brings_back_removed_keys(self):
        self.assertIn("même VM",self.restore(machine=sshb.machine()))
        self.added.assert_not_called(); self.harden.assert_not_called(); self.assertEqual(self.commands,[])

    def test_missing_account_is_created_without_secret_in_arguments(self):
        report=self.restore(accounts=[{"name":"paul","password":HASH,"keys":[KEY]},{"name":"sans_cle","password":HASH,"keys":[]}])
        self.assertIn("Compte Linux paul recréé",report); self.assertNotIn("sans_cle",self.users)
        self.assertIn((["chpasswd","-e"],"paul:"+HASH+"\n"),self.commands)
        self.assertFalse([c for c,_ in self.commands if HASH in " ".join(c)])

    def test_hostile_or_unusable_accounts(self):
        for name in ("-o","a;b","../x"):
            self.assertIn("non restaurée",self.restore(accounts=[{"name":name,"keys":[KEY]}]))
        self.assertIn("non administrateur",self.restore(accounts=[{"name":"service","keys":[KEY]}]))
        self.assertIn("non restaurée",self.restore(accounts=[{"name":"julien","keys":[KEY+"\n"+KEY]}])); self.added.assert_not_called()

    def test_one_failure_does_not_stop_the_others(self):
        self.harden.side_effect=sshb.ssh_admin.SshError("aucune clé"); report=self.restore()
        self.assertIn("aucune clé",report); self.assertIn("Empreinte",report)

    def test_host_keys_refused_by_sshd(self):
        path=self.d/"ssh/ssh_host_ed25519_key"; path.write_text(PRIVATE%"nouvelle"); self.sshd_ok=False
        self.assertIn("refusée par sshd",self.restore()); self.assertIn("nouvelle",path.read_text()); self.assertFalse((self.d/"ssh/ssh_host_ed25519_key.pub").exists())
        self.assertIn("identité SSH invalide",self.restore(host_keys={"../../etc/x":PRIVATE%"x"}))

    def test_current_deploy_key_is_kept_aside(self):
        (self.d/"root").mkdir(); (self.d/"root/deploy").write_text(PRIVATE%"actuelle"); self.restore()
        self.assertIn("actuelle",(self.d/"root/deploy.avant-restauration").read_text()); self.assertIn("deploy",(self.d/"root/deploy").read_text())

    def test_archive_of_the_other_node(self):
        self.profile["cluster"]=True; report=self.restore(host="reverse02")
        self.assertIn("autre nœud",report); self.assertIn("clé SSH restaurée",report)
        self.assertFalse(list((self.d/"ssh").iterdir())); self.assertFalse((self.d/"root/deploy").exists())
        self.assertIn("Empreinte",self.restore())

    def test_older_archive(self):
        self.assertEqual(sshb.restore(None,self.profile),[])

if __name__=="__main__": unittest.main()

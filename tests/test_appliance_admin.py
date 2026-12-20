import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from base_vm_admin import appliance_access as access, appliance_network as network, appliance_identity as identity
from base_vm_admin.system import TaskError

class Identity(unittest.TestCase):
    def test_totp_and_replay(self):
        secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(identity.totp_code(secret,1),"287082")
        self.assertEqual(identity.totp_match(secret,"287082",now=59),1)
        self.assertIsNone(identity.totp_match(secret,"287082",last=1,now=59))
        self.assertIsNone(identity.totp_match(secret,"bad",now=59))
        self.assertFalse(identity.fresh(0,now=400))
        self.assertEqual(identity.username("Julien"),"julien")

class Access(unittest.TestCase):
    def test_policy_and_no_lockout(self):
        with tempfile.TemporaryDirectory() as tmp:
            a=access.Access(Path(tmp)/"policy.json","soc_test",8443)
            with self.assertRaises(TaskError):a.normalize("restricted","192.0.2.0/24","203.0.113.1")
            with self.assertRaises(TaskError):a.normalize("restricted","192.0.2.2/24","192.0.2.2")
            cfg=a.normalize("restricted","192.0.2.0/24 2001:db8::/64","192.0.2.2")
            script=a.program(cfg,True)
            self.assertIn("delete table inet soc_test",script)
            self.assertIn("ip6 saddr { 2001:db8::/64 } tcp dport 8443 return",script)
            self.assertIn("tcp dport 8443 drop",script)
            with patch.object(a,"apply") as apply:
                a.change("restricted","192.0.2.0/24","192.0.2.2",a.status()["stamp"])
                self.assertEqual(a.status()["networks"],["192.0.2.0/24"])
                apply.assert_called_once()
                with self.assertRaises(TaskError):a.change("open","","192.0.2.2","stale")

class Network(unittest.TestCase):
    def test_apply_confirm_and_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            n=network.Standalone(tmp)
            old={"uuid":"12345678-1234-1234-1234-123456789012","device":"eth0","fields":{"ipv4.method":"manual","ipv4.addresses":"192.0.2.10/24"},"chrony":"pool time.example.test iburst\n"}
            values={"node1_ip":"192.0.2.20","prefix":"24","gateway":"192.0.2.1","dns1":"192.0.2.53"}
            with patch.object(n,"snapshot",return_value=old),patch.object(n,"write_chrony") as chrony,patch.object(network,"run") as run:
                stamp=n.state()["stamp"]
                ident=n.prepare(values,stamp,now=10)
                with self.assertRaises(TaskError):n.confirm(ident,now=11)
                n.activate(ident)
                self.assertFalse(n.rollback(now=300))
                self.assertTrue(n.rollback(now=311))
                self.assertFalse(n.pending.exists())
                self.assertIn("192.0.2.10/24",str(run.call_args_list))
                ident=n.prepare(values,stamp,now=400);n.activate(ident);n.confirm(ident,now=401)
                self.assertFalse(n.pending.exists())
                self.assertFalse(n.rollback(now=1000))

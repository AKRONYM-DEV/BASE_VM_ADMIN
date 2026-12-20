import os
import tempfile
import unittest
from pathlib import Path
from base_vm_admin import backup_crypto as crypto, notifications
from base_vm_admin.system import TaskError

class Crypto(unittest.TestCase):
    def test_roundtrip_tamper_and_wrong_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); payload=os.urandom(crypto.CHUNK+67)
            (d/"plain").write_bytes(payload)
            public,key=crypto.generate()
            _,wrong=crypto.generate()
            crypto.encrypt_file(d/"plain",d/"enc",public,{"product":"AKROSOC","version":"0.4.0"})
            raw=(d/"enc").read_bytes()
            header,record=crypto.decrypt_file(d/"enc",d/"out",key,"AKROSOC",len(payload))
            self.assertEqual((d/"out").read_bytes(),payload)
            self.assertEqual(record,public)
            self.assertEqual(header["version"],"0.4.0")
            for k,product in ((wrong,"AKROSOC"),(key,"ARP")):
                with self.assertRaises(TaskError):
                    crypto.decrypt_file(d/"enc",d/"bad",k,product,len(payload))
                self.assertFalse((d/"bad").exists())
            for content in (raw[:-1],raw+b"x",raw[:-30]+bytes([raw[-30]^1])+raw[-29:]):
                (d/"badenc").write_bytes(content)
                with self.assertRaises(TaskError):
                    crypto.decrypt_file(d/"badenc",d/"bad",key,"AKROSOC",len(payload))
                self.assertFalse((d/"bad").exists())
            with self.assertRaises(FileExistsError):
                crypto.decrypt_file(d/"enc",d/"out",key,"AKROSOC",len(payload))
            self.assertEqual((d/"out").read_bytes(),payload)


class NotificationTests(unittest.TestCase):
    def test_smtp_identity_change_and_tls(self):
        values={"warn_days":"30","critical_days":"7","reminder_hours":"24","maintenance_hours":"4",
                "disk_warn":"85","disk_critical":"90","cpu_warn":"80","cpu_critical":"90",
                "memory_warn":"85","memory_critical":"90","resource_minutes":"10",
                "email_enabled":"on","smtp_host":"mail.example.test","smtp_port":"587","smtp_security":"starttls",
                "smtp_username":"soc","smtp_password":"secret","smtp_sender":"soc@example.test","smtp_recipients":"admin@example.test"}
        cfg=notifications.parse_form(values,{},"soc.example.test")
        self.assertEqual(cfg["secrets"]["smtp_password"],"secret")
        values.update(smtp_password="",smtp_host="other.example.test")
        with self.assertRaises(notifications.AlertError):
            notifications.parse_form(values,cfg,"soc.example.test")
        values.update(smtp_password="new",smtp_security="none")
        with self.assertRaises(notifications.AlertError):
            notifications.parse_form(values,cfg,"soc.example.test")

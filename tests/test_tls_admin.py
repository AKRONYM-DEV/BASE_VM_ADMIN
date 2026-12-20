import subprocess
import tempfile
import unittest
from pathlib import Path
from base_vm_admin import tls_admin
from base_vm_admin.system import TaskError

class TLS(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        for label in ("one", "two"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
                            "-subj", "/CN=soc.example.test", "-addext", "subjectAltName=DNS:soc.example.test",
                            "-keyout", str(self.path / (label+".key")), "-out", str(self.path / (label+".crt"))],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.cert = (self.path/"one.crt").read_text()
        self.key = (self.path/"one.key").read_text()

    def test_self_signed(self):
        self.assertEqual(tls_admin.validate(self.cert, self.key, "soc.example.test"), (self.cert, self.key))
        self.assertIn("sha256 fingerprint", tls_admin.describe(self.path/"one.crt")["details"].lower())

    def test_private_ca_chain(self):
        ca=self.path/"ca.pem"; ca_key=self.path/"ca.key"; csr=self.path/"leaf.csr"
        leaf=self.path/"leaf.pem"; leaf_key=self.path/"leaf.key"; ext=self.path/"ext.cnf"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:*.example.test\n")
        for args in (
            ["req","-x509","-newkey","rsa:2048","-nodes","-days","3","-subj","/CN=Test CA",
             "-addext","basicConstraints=critical,CA:TRUE","-keyout",str(ca_key),"-out",str(ca)],
            ["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=*.example.test","-keyout",str(leaf_key),"-out",str(csr)],
            ["x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(ca_key),"-CAcreateserial",
             "-days","3","-extfile",str(ext),"-out",str(leaf)],
        ):
            subprocess.run(["openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        chain=leaf.read_text()+ca.read_text(); key=leaf_key.read_text()
        self.assertEqual(tls_admin.validate(chain,key,"soc.example.test"),(chain,key))
        with self.assertRaises(TaskError):
            tls_admin.validate(leaf.read_text()+self.cert,key,"soc.example.test")

    def test_reject_invalid(self):
        for cert, key, host in ((self.cert, self.key, "other.example.test"),
                                (self.cert, (self.path/"two.key").read_text(), "soc.example.test"),
                                (self.cert+"junk", self.key, "soc.example.test"),
                                (self.cert, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAA\n-----END ENCRYPTED PRIVATE KEY-----", "soc.example.test")):
            with self.subTest(host=host), self.assertRaises(TaskError):
                tls_admin.validate(cert, key, host)

if __name__ == "__main__": unittest.main()

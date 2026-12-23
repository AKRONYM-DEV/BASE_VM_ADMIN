"""Module SSH : inventaire, constats, clés autorisées, durcissement sans blocage, clés PuTTY."""
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from base_vm_admin import ssh_admin as sa  # noqa: E402
from base_vm_admin import sshkeys  # noqa: E402

SSHD_T = """port 22
permitrootlogin yes
passwordauthentication yes
kbdinteractiveauthentication no
pubkeyauthentication yes
permitemptypasswords no
maxauthtries 6
x11forwarding yes
allowtcpforwarding yes
ciphers chacha20-poly1305@openssh.com,aes256-ctr,aes128-cbc
macs hmac-sha2-256-etm@openssh.com,hmac-sha1
kexalgorithms curve25519-sha256
"""


def keypair(kind="ed25519", bits=None, comment="test"):
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "k")
    cmd = ["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", comment, "-f", path] + (["-b", str(bits)] if bits else [])
    subprocess.run(cmd, check=True, capture_output=True)
    pub = Path(path + ".pub").read_text().strip()
    shutil.rmtree(folder)
    return pub


class Findings(unittest.TestCase):
    def test_sshd_parsing_and_findings(self):
        conf = sa.sshd_settings(SSHD_T)
        self.assertEqual(conf["permitrootlogin"], "yes")
        accts = [{"name": "root", "login": True, "password": "défini", "sudo": True, "keys": [{"type": "ssh-ed25519",
                  "bits": 256, "fingerprint": "x", "comment": "", "managed": False}]},
                 {"name": "admin", "login": True, "password": "vide", "sudo": True, "keys": []}]
        found = {f["title"]: f for f in sa.findings_for(conf, accts, {"x": {"failed": 500}}, None)}
        titles = " | ".join(found)
        for expected in ("Connexion directe de root autorisée", "Connexion par mot de passe", "aes128-cbc",
                         "hmac-sha1", "Compte admin sans mot de passe", "clé(s) autorisée(s) pour root",
                         "root a un mot de passe", "500 échecs", "Aucun compte d'administration (sudo) n'a de clé"):
            self.assertIn(expected, titles)
        self.assertEqual(next(f for t, f in found.items() if t.startswith("Connexion directe"))["level"], "crit")

    def test_hardened_configuration_is_clean(self):
        conf = sa.sshd_settings("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
                                "maxauthtries 3\nx11forwarding no\nallowtcpforwarding no\nallowgroups wheel\n")
        accts = [{"name": "admin", "login": True, "password": "défini", "sudo": True,
                  "keys": [{"type": "ssh-ed25519", "bits": 256, "fingerprint": "x", "comment": "bva:a", "managed": True}]}]
        self.assertEqual(sa.findings_for(conf, accts, {}, None), [])

    def test_parse_key(self):
        ed = sa.parse_key(keypair(comment="bva:admin@2026-12-18"))
        self.assertEqual((ed["type"], ed["bits"], ed["managed"]), ("ssh-ed25519", 256, True))
        self.assertTrue(ed["fingerprint"].startswith("SHA256:"))
        rsa = sa.parse_key('from="192.0.2.0/24" ' + keypair("rsa", 2048, "vieux"))
        self.assertEqual((rsa["type"], rsa["bits"], rsa["options"]), ("ssh-rsa", 2048, 'from="192.0.2.0/24"'))
        self.assertIsNone(sa.parse_key("# commentaire"))
        self.assertEqual(sa.parse_key("n'importe quoi")["type"], "?")
        weak = sa.findings_for(sa.sshd_settings("permitrootlogin no\n"),
                               [{"name": "admin", "login": True, "password": "défini", "sudo": True, "keys": [rsa]}], {}, None)
        self.assertTrue(any("RSA 2048 bits" in f["title"] for f in weak))


class Keys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        me = pwd.getpwuid(os.getuid())
        self.user = pwd.struct_passwd(("admin", "x", 1000 if os.getuid() == 0 else me.pw_uid,
                                       1000 if os.getuid() == 0 else me.pw_gid, "", "/home/admin", "/bin/bash"))
        for target, attr, value in ((sa, "PREFIX", self.tmp.name), (sa, "DEV", True)):
            p = mock.patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)
        for name, value in (("pwd.getpwnam", lambda u: self.user if u == "admin" else (_ for _ in ()).throw(KeyError(u))),
                            ("os.chown", lambda *a: None)):
            p = mock.patch("base_vm_admin.ssh_admin." + name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_add_list_remove(self):
        pub = keypair(comment="bva:admin@2026-12-18")
        res = sa.key_add("admin", pub)
        path = Path(self.tmp.name, "home/admin/.ssh/authorized_keys")
        self.assertEqual(path.read_text().strip(), pub)
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct(path.parent.stat().st_mode & 0o777), "0o700")
        self.assertTrue(sa.key_add("admin", pub)["already"])
        other = keypair(comment="autre")
        sa.key_add("admin", other)
        self.assertEqual(len(sa.authorized_keys("/home/admin")), 2)
        self.assertEqual(sa.key_remove("admin", res["fingerprint"])["removed"], 1)
        self.assertEqual(path.read_text().strip(), other)
        with self.assertRaises(sa.SshError):
            sa.key_remove("admin", res["fingerprint"])

    def test_service_key_is_protected(self):
        service = 'command="/usr/local/libexec/gate",from="192.0.2.2",restrict ' + keypair(comment="peer")
        path = Path(self.tmp.name, "home/admin/.ssh/authorized_keys")
        path.parent.mkdir(parents=True)
        path.write_text(service + "\n")
        k = sa.parse_key(service)
        self.assertTrue(k["forced"])
        self.assertFalse(sa.parse_key(keypair())["forced"])
        with self.assertRaises(sa.SshError) as e:
            sa.key_remove("admin", k["fingerprint"])
        self.assertIn("commande forcée", str(e.exception))
        self.assertEqual(path.read_text().strip(), service)

    def test_sudo_users_ignores_restricted_rules(self):
        sudoers = Path(self.tmp.name, "etc/sudoers.d")
        sudoers.mkdir(parents=True)
        (sudoers / "svc").write_text("rpadmin ALL=(root) NOPASSWD: /usr/local/sbin/rpadmin-helper *\n")
        (sudoers / "adm").write_text("julien ALL=(ALL) NOPASSWD: ALL\nbob ALL=(ALL:ALL) ALL\nDefaults env_reset\n")
        users = sa.sudo_users()
        self.assertIn("julien", users)
        self.assertIn("bob", users)
        self.assertNotIn("rpadmin", users)

    def test_refused(self):
        for user, key, msg in (("admin", "pas une clé", "invalide"), ("admin", keypair("rsa", 2048), "trop courte"),
                               ("inconnu", keypair(), "compte inconnu"), ("Bad;user", keypair(), "invalide")):
            with self.assertRaises(sa.SshError) as e:
                sa.key_add(user, key)
            self.assertIn(msg, str(e.exception))
        root = pwd.struct_passwd(("root", "x", 0, 0, "", "/root", "/bin/bash"))
        with mock.patch("base_vm_admin.ssh_admin.pwd.getpwnam", return_value=root), self.assertRaises(sa.SshError):
            sa.key_add("root", keypair())

    def test_harden_requires_admin_key_and_tested_login(self):
        f = "/etc/ssh/sshd_config.d/00-test-hardening.conf"
        target = Path(self.tmp.name, f.lstrip("/"))
        no_key = [{"name": "admin", "login": True, "sudo": True, "keys": [], "password": "défini"}]
        with_key = [dict(no_key[0], keys=[{"type": "ssh-ed25519", "fingerprint": "SHA256:x"}])]
        service_only = [dict(no_key[0], keys=[{"type": "ssh-ed25519", "fingerprint": "SHA256:x", "forced": True}])]
        with mock.patch.object(sa, "_dev_accounts", return_value=service_only), self.assertRaises(sa.SshError):
            sa.harden("on", f, force=True)
        with mock.patch.object(sa, "_dev_accounts", return_value=no_key), self.assertRaises(sa.SshError) as e:
            sa.harden("on", f)
        self.assertIn("aucun compte d'administration", str(e.exception))
        with mock.patch.object(sa, "_dev_accounts", return_value=with_key), self.assertRaises(sa.SshError) as e:
            sa.harden("on", f)
        self.assertIn("aucune connexion par clé", str(e.exception))
        self.assertFalse(target.exists())
        with mock.patch.object(sa, "_dev_accounts", return_value=with_key):
            self.assertTrue(sa.harden("on", f, force=True)["hardening"])
        self.assertIn("PasswordAuthentication no", target.read_text())
        self.assertFalse(sa.harden("off", f)["hardening"])
        with self.assertRaises(sa.SshError):
            sa.harden("on", "/etc/passwd")

    def test_best_practices_text(self):
        conf = sa.sshd_settings(SSHD_T)
        text = sa.hardening_text(conf, ["rpadmin", "wheel"])
        self.assertIn("\nMACs hmac-sha2-256-etm@openssh.com\n", text)
        self.assertIn("\nCiphers chacha20-poly1305@openssh.com,aes256-ctr\n", text)
        self.assertNotIn("KexAlgorithms", text)                       # rien de faible : politique du système conservée
        self.assertTrue(text.endswith("AllowGroups rpadmin wheel\n"))
        self.assertNotIn("AllowGroups", sa.hardening_text(dict(conf, allowusers="julien"), ["wheel"]))
        self.assertNotIn("AllowGroups", sa.hardening_text(conf, None))
        self.assertNotIn("MACs", sa.hardening_text({"macs": "hmac-sha1"}, None))        # jamais de liste vide

    def test_findings_are_marked_fixable(self):
        conf = sa.sshd_settings(SSHD_T)
        auto = [f["title"] for f in sa.findings_for(conf, [], {}, None) if f.get("auto")]
        self.assertEqual(len(auto), 3)                                 # ciphers, macs, AllowGroups
        manual = [f for f in sa.findings_for(conf, [], {}, None, restrict=False) if "AllowGroups" in f["title"]]
        self.assertNotIn("auto", manual[0])

    def test_access_groups_never_lock_out(self):
        svc = pwd.struct_passwd(("rpadmin", "x", 990, 990, "", "/var/lib/rpadmin", "/bin/bash"))
        people = {"admin": self.user, "rpadmin": svc, "ad.user": pwd.struct_passwd(("ad.user", "x", 5000, 5000, "", "/home/ad", "/bin/bash"))}
        names = {self.user.pw_gid: "admin", 990: "rpadmin", 5000: "ad.user"}
        group = lambda n: mock.Mock(gr_name=n)
        def getgrnam(n):
            if n not in ("wheel", "linux-admins", "domain admins"):
                raise KeyError(n)
            return group(n)
        path = Path(self.tmp.name, "var/lib/rpadmin/.ssh/authorized_keys")
        path.parent.mkdir(parents=True)
        path.write_text("")                                            # fichier vide : la clé du pair arrive plus tard
        sudoers = Path(self.tmp.name, "etc/sudoers.d")
        sudoers.mkdir(parents=True)
        (sudoers / "ad").write_text("%linux-admins ALL=(ALL) ALL\n")
        with mock.patch.object(sa.pwd, "getpwall", lambda: [self.user, svc]), mock.patch.object(sa.pwd, "getpwnam", lambda n: people[n]), \
                mock.patch.object(sa.grp, "getgrnam", getgrnam), mock.patch.object(sa.grp, "getgrgid", lambda g: group(names[g])):
            self.assertEqual(sa.access_groups({}, {"admin"}, {"ad.user": {"ok": 1}, "pirate": {"ok": 0, "failed": 9}}),
                             ["ad.user", "admin", "linux-admins", "rpadmin", "wheel"])
            self.assertIsNone(sa.access_groups({"authorizedkeyscommand": "/usr/bin/sss_ssh_authorizedkeys"}, {"admin"}, {}))
            (sudoers / "ad").write_text("%domain\\ admins ALL=(ALL) ALL\n")
            self.assertIsNone(sa.access_groups({}, {"admin"}, {}))

    def test_refused_configuration_restores_previous(self):
        target = Path(self.tmp.name, "x.conf")
        target.write_text("avant")
        with mock.patch.object(sa, "DEV", False), mock.patch.object(sa, "run", return_value=(255, "Bad option")), \
                self.assertRaises(sa.SshError):
            sa._apply(str(target), "apres", "avant")
        self.assertEqual(target.read_text(), "avant")


class Cli(unittest.TestCase):
    def test_inventory_and_errors_in_json(self):
        with tempfile.TemporaryDirectory() as root:
            out = subprocess.run([sys.executable, str(REPO / "base_vm_admin/ssh_admin.py"), "--root", root, "inventory"],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            inv = json.loads(out.stdout)
            self.assertIn("permitrootlogin", inv["sshd"])
            self.assertTrue(inv["findings"])
            bad = subprocess.run([sys.executable, str(REPO / "base_vm_admin/ssh_admin.py"), "--root", root, "key-remove",
                                  "admin", "pas-une-empreinte"], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 65)
            self.assertIn("empreinte invalide", json.loads(bad.stdout)["error"])


class Generate(unittest.TestCase):
    def test_keypair_and_ppk(self):
        k = sshkeys.generate("bva:admin@reverse01-20261218")
        self.assertTrue(k["public"].startswith("ssh-ed25519 "))
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", k["private_openssh"])
        self.assertTrue(k["ppk"].startswith("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n"))
        if shutil.which("puttygen"):
            with tempfile.TemporaryDirectory() as d:
                Path(d, "k.ppk").write_text(k["ppk"])
                out = subprocess.run(["puttygen", f"{d}/k.ppk", "-O", "public-openssh"], capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout.split()[:2], k["public"].split()[:2])
        with self.assertRaises(sshkeys.KeyError_):
            sshkeys.generate("commentaire; rm -rf /")


if __name__ == "__main__":
    unittest.main()

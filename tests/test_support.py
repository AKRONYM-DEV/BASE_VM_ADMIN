"""Support et diagnostic : stockage sûr, mode debug, capture PCAP bornée, archive et constats, profil du produit."""
import io
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from base_vm_admin import support  # noqa: E402


def pcap_header():
    return b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 96, 1)


def packet(data):
    return struct.pack("<IIII", 1, 0, len(data), len(data)) + data


def profile(**changes):
    values = dict(name="PRODUIT", version_file="/opt/produit/VERSION", root="/run/produit-support",
                  unit_prefix="produit-support", worker=["/usr/bin/python3", "-I", "/opt/produit/support.py"],
                  probes=(("produit", ["echo", "produit ok"]),), journals=(("produit", ["produit.service"]),),
                  logs=(("produit-log", "/var/log/produit.log"),), packages=("python3",),
                  optional={"tcpdump": "capture PCAP indisponible"}, services=("produit.service",))
    values.update(changes)
    return support.Profile(**values)


class Pcap(unittest.TestCase):
    def test_limits_and_complete_records(self):
        data = pcap_header() + packet(b"a" * 10) + packet(b"b" * 10)
        out = io.BytesIO()
        self.assertEqual(support.write_pcap(io.BytesIO(data), out, 50), "size-limit")
        self.assertEqual(out.getvalue(), pcap_header() + packet(b"a" * 10))
        out = io.BytesIO()
        self.assertEqual(support.write_pcap(io.BytesIO(pcap_header() + packet(b"a") + b"123"), out), "interrupted")
        for bad in (b"invalide", pcap_header() + struct.pack("<IIII", 0, 0, 999999, 999999)):
            with self.assertRaises(support.SupportError):
                support.write_pcap(io.BytesIO(bad), io.BytesIO())


class Analysis(unittest.TestCase):
    def test_redaction(self):
        text = ("ok\nauth_pass s3cr3t\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
                "GET /x?token=1\n" + "A" * 50 + "\nunseal key hvs.abcdefghijklmnop\nfin")
        self.assertEqual(support.redact(text), "ok\n" + "[ligne masquée]\n" * 7 + "fin\n")

    def test_common_findings(self):
        p = profile(services=("nginx.service", "keepalived.service"))
        f = support.common_findings
        self.assertIn("ALERTE SELinux", f("selinux", 0, "Permissive\n")[0])
        self.assertIn("refus AVC", f("selinux-refus", 0, "type=AVC avc:  denied { read }")[0])
        self.assertIn("ALERTE NTP", f("ntp", 0, "Leap status : Not synchronised")[0])
        df = ("Filesystem Type Size Used Avail Use% Mounted on\n/dev/sda1 xfs 10G 9.5G 0.5G 95% /\n"
              "/dev/sda2 xfs 10G 1G 9G 10% /var\n")
        self.assertEqual(f("disques", 0, df), ["ALERTE disque : occupation ≥ 90 % sur /."])
        services = "Id=nginx.service\nActiveState=active\n\nId=keepalived.service\nActiveState=failed\n"
        self.assertEqual(f("services", 0, services, p), ["ALERTE services : inactifs keepalived.service."])
        failed = "UNIT LOAD ACTIVE SUB DESCRIPTION\ndnf-makecache.service loaded failed failed dnf makecache\n"
        self.assertIn("dnf-makecache.service", f("services-en-echec", 0, failed)[0])
        self.assertEqual(f("services-en-echec", 0, "0 loaded units listed.\n"), [])
        rpm = "package tcpdump is not installed\npackage nginx is not installed\n"
        self.assertEqual(f("paquets", 1, rpm, profile()), ["ALERTE paquets : nginx absent(s).",
                                                           "Paquets facultatifs : tcpdump absent (capture PCAP indisponible)."])
        self.assertIn("vTPM absent", f("tpm", 2, "")[0])
        self.assertIn("code 3", f("autre", 3, "")[0])
        self.assertEqual(f("autre", 0, "x"), [])

    def test_read_env_allowlist(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write('A_IP=192.0.2.1\nA_SECRET=oops\nA_NAME="nœud;rm"\n')
        self.addCleanup(os.unlink, handle.name)
        self.assertEqual(support.read_env(handle.name, {"A_IP", "A_NAME"}), {"A_IP": "192.0.2.1"})


class Engine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.prefix = Path(self.tmp.name)
        self.calls = []

        def findings(label, code, out):
            return ["Produit : sonde lue."] if label == "produit" else None

        def extra(bundle):
            bundle.add_text("diagnostic/extra.txt", "secret=fuite\nvaleur utile")
            bundle.findings.append("Produit : extra.")
            self.calls.append(bundle.hours)

        self.engine = support.Support(profile(findings=findings, extra=extra,
                                              journal_findings=lambda label, out: [f"journal {label}"]),
                                      str(self.prefix))
        self.engine.ensure()

    def test_dev_paths_and_modes(self):
        self.assertEqual(self.engine.root, self.prefix / "run/produit-support")
        self.assertEqual(os.stat(self.engine.private()).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.engine.exports()).st_mode & 0o777, 0o700)
        self.assertEqual(self.engine.units["capture"], "produit-support-capture.service")

    def test_debug_is_time_bounded(self):
        self.engine.operate("debug", {"enabled": True})
        self.assertTrue(self.engine.debug_active())
        self.assertTrue(support.debug_active(self.engine.root))
        self.assertEqual(os.stat(self.engine.root / "debug.json").st_mode & 0o777, 0o644)
        (self.engine.root / "debug.json").write_text(json.dumps({"until": time.time() + 99999,
                                                                "monotonic_until": time.monotonic() + 99999}))
        self.assertFalse(self.engine.debug_active())
        (self.engine.root / "debug.json").write_text('{"monotonic_until": 1e12}')
        self.assertFalse(self.engine.debug_active())
        self.engine.operate("debug", {"enabled": False})
        self.assertFalse(self.engine.debug_active())

    def test_exports_are_safe(self):
        path = self.engine.exports() / "diagnostic.tar.gz"
        path.write_bytes(b"data")
        os.chmod(path, 0o600)
        stream, size = self.engine.open_export("bundle")
        stream.close()
        self.assertEqual(size, 4)
        os.chmod(path, 0o644)
        with self.assertRaises(support.SupportError):
            self.engine.open_export("bundle")
        os.chmod(path, 0o600)
        os.utime(path, (time.time() - 4000, time.time() - 4000))
        with self.assertRaises(support.SupportError):
            self.engine.open_export("bundle")
        self.engine.clean()
        self.assertFalse(path.exists())
        with self.assertRaises(support.SupportError):
            self.engine.open_export("../private/lock")
        (self.engine.exports() / "capture.pcap").symlink_to("/etc/passwd")
        with self.assertRaises(support.SupportError):
            self.engine.open_export("capture")

    def test_broker_allowlist(self):
        with mock.patch.object(self.engine, "launch", return_value={"started": "bundle"}) as launch:
            self.assertEqual(self.engine.operate("bundle", {"hours": 24}), {"started": "bundle"})
            launch.assert_called_once_with("bundle", {"hours": 24}, 420)
            for value in (0, 999, "24", True):
                with self.assertRaises(support.SupportError):
                    self.engine.operate("bundle", {"hours": value})
        for action, request in (("shell", {"command": "id"}), ("debug", {"enabled": "true"}),
                                ("delete", {"kind": "../x"})):
            with self.assertRaises(support.SupportError):
                self.engine.operate(action, request)

    def test_capture_validation(self):
        good = {"interface": "ens192", "duration": 60, "filter": "port 443", "full": False}
        with mock.patch.object(self.engine, "interfaces", return_value=["any", "ens192"]), \
                mock.patch.object(support.shutil, "which", return_value="/usr/sbin/tcpdump"), \
                mock.patch.object(self.engine, "command", return_value=(0, "")) as command, \
                mock.patch.object(self.engine, "launch", return_value={}) as launch:
            self.engine.operate("capture-start", good)
            self.assertEqual(command.call_args.args[0][-2:], ["--", "port 443"])
            launch.assert_called_once_with("capture", good, 75)
            for changes in ({"interface": "-w"}, {"interface": "eth9"}, {"duration": 86400}, {"duration": "60"},
                            {"filter": "-w /tmp/x"}, {"filter": "x\ny"}, {"full": "false"}, {"filter": "x" * 241}):
                with self.subTest(changes=changes), self.assertRaises(support.SupportError):
                    self.engine.capture_options(dict(good, **changes))
            command.return_value = (1, "bad")
            with self.assertRaises(support.SupportError):
                self.engine.operate("capture-start", good)
        self.assertIn("96", support.tcpdump_args(good))

    def test_bundle_with_profile_hooks(self):
        (self.prefix / "opt/produit").mkdir(parents=True)
        (self.prefix / "opt/produit/VERSION").write_text("1.2.3\n")
        (self.prefix / "var/log").mkdir(parents=True)
        (self.prefix / "var/log/produit.log").write_text("démarrage\ntoken=abc\n")
        self.engine.operate("bundle", {"hours": 1})
        self.engine.bundle_worker()
        self.assertEqual(self.calls, [1])
        stream, _ = self.engine.open_export("bundle")
        with stream, tarfile.open(fileobj=io.BytesIO(stream.read())) as archive:
            names = archive.getnames()
            for expected in ("manifest.txt", "rapport.txt", "diagnostic/systeme.txt", "diagnostic/produit.txt",
                             "diagnostic/paquets.txt", "diagnostic/services.txt", "diagnostic/extra.txt",
                             "journaux/produit.log", "journaux/noyau.log", "journaux/produit-log.log"):
                self.assertIn(expected, names)
            read = lambda name: archive.extractfile(name).read().decode()  # noqa: E731
            self.assertIn("PRODUIT 1.2.3", read("manifest.txt"))
            report = read("rapport.txt")
            for text in ("Constats", "Produit : sonde lue.", "Produit : extra.", "journal produit"):
                self.assertIn(text, report)
            self.assertNotIn("fuite", read("diagnostic/extra.txt"))
            self.assertIn("démarrage", read("journaux/produit-log.log"))
            self.assertNotIn("abc", read("journaux/produit-log.log"))
        self.assertEqual(self.engine.status()["bundle"]["result"], "ready")

    def test_cli(self):
        self.assertTrue(self.engine.cli(["debug", "on"])["debug"])
        self.assertIn("interfaces", self.engine.cli(["status"]))
        with self.assertRaises(support.SupportError):
            self.engine.cli(["rm", "-rf"])
        buffer = io.BytesIO()
        path = self.engine.exports() / "capture.pcap"
        path.write_bytes(pcap_header())
        os.chmod(path, 0o600)
        self.engine.stream_export("capture", buffer)
        self.assertEqual(buffer.getvalue(), pcap_header())


class SharedReader(unittest.TestCase):
    def test_group_readable_exports(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = support.Support(profile(reader_group="nogroup-inexistant"), folder)
            engine.ensure()
            self.assertEqual(os.stat(engine.exports()).st_mode & 0o777, 0o750)
            path = engine.exports() / "diagnostic.tar.gz"
            path.write_bytes(b"x")
            os.chmod(path, 0o640)
            engine.open_export("bundle")[0].close()
            os.chmod(path, 0o644)
            with self.assertRaises(support.SupportError):
                engine.open_export("bundle")


if __name__ == "__main__":
    unittest.main()

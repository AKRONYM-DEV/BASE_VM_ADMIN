"""Mises à jour Rocky Linux, agent Cortex XDR, outil DNS."""
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from base_vm_admin import cortex, dns_tool, os_updates, system  # noqa: E402

UPGRADES = "openssl|x86_64|1:3.2.2-6.el10_1|baseos\ntzdata|noarch|2026c-1.el10|baseos\nbruit\n"
UPDATEINFO = ("RLSA-2026:0001 Important/Sec. openssl-1:3.2.2-6.el10_1.x86_64\n"
              "RLBA-2026:0002 bugfix tzdata-2026c-1.el10.noarch\nLast metadata expiration check\n")


class OsUpdates(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = os.path.join(self.tmp.name, "lib/os-updates.json")

    def test_nevra(self):
        self.assertEqual(os_updates.nevra_name("openssl-1:3.2.2-6.el10_0.x86_64"), "openssl")
        self.assertEqual(os_updates.nevra_name("kernel-core-6.12.0-55.el10.x86_64"), "kernel-core")

    def fake_run(self, answers):
        calls = []

        def run(argv, timeout=300, stdin=None):
            calls.append(argv)
            for key, value in answers:
                if key in argv:
                    return value
            return 0, ""
        return run, calls

    def test_check_with_advisories(self):
        run, calls = self.fake_run([("makecache", (0, "")), ("repoquery", (0, UPGRADES)), ("updateinfo", (0, UPDATEINFO))])
        with mock.patch.object(os_updates, "run", run):
            res = os_updates.check(self.state)
        self.assertEqual((res["count"], res["security"], res["kernel"]), (2, 1, False))
        self.assertEqual(res["packages"][0]["name"], "openssl")       # sécurité en premier
        self.assertEqual(res["packages"][0]["advisory"], "RLSA-2026:0001")
        self.assertEqual(json.loads(Path(self.state).read_text())["count"], 2)
        self.assertEqual(oct(os.stat(self.state).st_mode & 0o777), "0o644")

    def test_check_retries_then_reports(self):
        run, calls = self.fake_run([("makecache", (1, "Cannot download repomd.xml\nCurl error (6)"))])
        with mock.patch.object(os_updates, "run", run), mock.patch.object(os_updates.time, "sleep") as sleep:
            res = os_updates.check(self.state, retries=3, retry_delay=5)
        self.assertEqual(sum("makecache" in c for c in calls), 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertIn("injoignables", res["error"])
        self.assertEqual(res["count"], 0)

    def test_check_without_advisories(self):
        run, _ = self.fake_run([("repoquery", (0, UPGRADES)), ("updateinfo", (1, "Error: no metadata"))])
        with mock.patch.object(os_updates, "run", run):
            res = os_updates.check(self.state)
        self.assertIsNone(res["security"])
        self.assertIn("updateinfo", res["security_error"])
        self.assertEqual(res["count"], 2)

    def test_dev_and_status(self):
        self.assertEqual(os_updates.check(self.state, dev=True)["security"], 1)
        log = os.path.join(self.tmp.name, "os.log")
        Path(log).write_text("a\nb\n")
        st = os_updates.status(self.state, log, "x-os-upgrade", dev=True)
        self.assertEqual((st["last"]["count"], st["running"], st["reboot"], st["log"]), (2, False, False, ["a", "b"]))

    def test_upgrade_script(self):
        script = os_updates.upgrade_script("securite", "/usr/local/sbin/outil os-check", ["echo avant"])
        self.assertIn("dnf -y --setopt=timeout=30 upgrade --security; rc=$?", script)
        self.assertLess(script.index("echo avant"), script.index("dnf -y"))
        self.assertIn("/usr/local/sbin/outil os-check >/dev/null 2>&1 || true", script)
        self.assertTrue(script.endswith("exit $rc"))
        self.assertNotIn("--security", os_updates.upgrade_script("tout", "x"))
        with self.assertRaises(system.TaskError):
            os_updates.upgrade_script("tout; rm -rf /", "x")

    def test_start_upgrade_refuses_when_busy(self):
        with mock.patch.object(os_updates, "unit_active", return_value=True), self.assertRaises(system.TaskError):
            os_updates.start_upgrade("tout", "x-os-upgrade", "/tmp/x.log", "true", busy_units=("x-upgrade.service",))
        with mock.patch.object(os_updates, "unit_active", return_value=False), \
                mock.patch.object(os_updates, "transient") as transient:
            self.assertEqual(os_updates.start_upgrade("tout", "x-os-upgrade", "/tmp/x.log", "true"), {"started": "tout"})
        self.assertEqual(transient.call_args.args[:2], ("x-os-upgrade", "/tmp/x.log"))


def make_archive(path, members):
    with tarfile.open(path, "w:gz") as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "lien":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
            else:
                info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if kind != "lien" else None)
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Cortex(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.archive = os.path.join(self.tmp.name, "envoi.tar.gz")
        self.work = os.path.join(self.tmp.name, "extrait")
        self.good = [("agent/cortex-8.8.0.rpm", b"rpm", ""), ("agent/cortex.conf", b"--id x\n", "")]

    def test_check_and_install_dev(self):
        sha = make_archive(self.archive, self.good)
        info = cortex.check(self.archive, sha, self.work, dev=True)
        self.assertEqual((info["rpm"], info["version"], info["sha256"]), ("cortex-8.8.0.rpm", "0.0.dev-1", sha))
        self.assertEqual(Path(self.work, "cortex.conf").read_bytes(), b"--id x\n")
        self.assertEqual(oct(os.stat(self.work).st_mode & 0o777), "0o700")
        self.assertEqual(cortex.prepared(self.work)["sha256"], sha)
        dev_file, log = os.path.join(self.tmp.name, "installe.json"), os.path.join(self.tmp.name, "c.log")
        self.assertEqual(cortex.start_install(self.work, "x-cortex", log, dev=True, dev_file=dev_file),
                         {"started": "cortex-8.8.0.rpm"})
        with self.assertRaises(cortex.CortexError) as error:
            cortex.start_install(self.work, "x-cortex", log, dev=True, dev_file=dev_file)
        self.assertIn("déjà installée", str(error.exception))
        st = cortex.status(self.work, "x-cortex", log, dev=True, dev_file=dev_file)
        self.assertEqual(st["installed"][0]["version"], "0.0.dev-1")
        self.assertIn("simulée", st["log"][-1])

    def test_archive_rules(self):
        sha = make_archive(self.archive, self.good)
        with self.assertRaises(cortex.CortexError) as error:
            cortex.check(self.archive, "0" * 64, self.work, dev=True)
        self.assertIn("altérée", str(error.exception))
        cases = {
            "Plusieurs paquets": self.good + [("b.rpm", b"x", "")],
            "lien": [self.good[0], ("cortex.conf", b"", "lien")],
            "doit contenir": [self.good[0]],
            "Chemin refusé": [("../../x.rpm", b"x", ""), self.good[1]],
            "vide": [self.good[0], ("cortex.conf", b"", "")],
            "Nom de paquet": [("a b;rm.rpm", b"x", ""), self.good[1]],
            "trop grande": self.good,
        }
        for expected, members in cases.items():
            sha = make_archive(self.archive, members)
            with self.subTest(expected=expected), self.assertRaises(cortex.CortexError) as error:
                cortex.check(self.archive, sha, self.work, max_size=5 if expected == "trop grande" else cortex.MAX_SIZE,
                             dev=True)
            self.assertIn(expected, str(error.exception))
        Path(self.archive).write_bytes(b"pas une archive")
        with self.assertRaises(cortex.CortexError):
            cortex.check(self.archive, hashlib.sha256(b"pas une archive").hexdigest(), self.work, dev=True)

    def test_install_script_and_incomplete_package(self):
        package = {"rpm": "cortex-8.8.0.rpm", "name": "cortex-agent"}
        script = cortex.install_script(package, "/var/lib/x")
        self.assertIn("install -m 640 -o root -g root /var/lib/x/cortex.conf /etc/panw/cortex.conf", script)
        self.assertIn("rpm -Uvh /var/lib/x/cortex-8.8.0.rpm", script)
        os.makedirs(self.work)
        Path(self.work, "paquet.json").write_text(json.dumps({"rpm": "x;rm.rpm", "name": "a", "version": "1"}))
        with self.assertRaises(cortex.CortexError):
            cortex.start_install(self.work, "x-cortex", "/dev/null", dev=True, dev_file=os.path.join(self.tmp.name, "i"))


class Dns(unittest.TestCase):
    def test_decoding(self):
        ident = 0x1234
        query = dns_tool.query_packet("www.example.fr", 1, ident, True)
        answer = (struct.pack(">HHHHHH", ident, 0x8180, 1, 2, 0, 0) + query[12:]
                  + b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 300, 6) + b"\x03web\xc0\x10"
                  + b"\xc0\x2c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([10, 0, 0, 5]))
        reply = dns_tool.parse_full(answer, ident)
        self.assertEqual(reply["rcode"], "NOERROR")
        self.assertEqual([x["value"] for x in reply["answer"]], ["web.example.fr.", "10.0.0.5"])
        for bad in (("a b", "A"), ("example.fr", "AXFR")):
            with self.assertRaises(dns_tool.DnsError):
                dns_tool.lookup(*bad)

    def test_lookup_against_local_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def serve():
            data, peer = server.recvfrom(512)
            ident = struct.unpack(">H", data[:2])[0]
            question = data[12:]
            server.sendto(struct.pack(">HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question
                          + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 7]), peer)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            res = dns_tool.lookup("app.example.test", "A", "127.0.0.1", port, "udp", False)
        finally:
            thread.join(5)
            server.close()
        self.assertEqual(res["answer"][0]["value"], "192.0.2.7")
        self.assertEqual(res["transport"], "udp")

    def test_system_resolvers(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
            handle.write("search x\nnameserver 127.0.0.53\nnameserver 10.0.0.2\nnameserver 10.0.0.2\n")
        self.addCleanup(os.unlink, handle.name)
        self.assertEqual(dns_tool.system_resolvers(handle.name), ["10.0.0.2"])


class System(unittest.TestCase):
    def test_tail_and_sha(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("\n".join(str(i) for i in range(300)))
        self.addCleanup(os.unlink, handle.name)
        self.assertEqual(system.tail_lines(handle.name, 3), ["297", "298", "299"])
        self.assertEqual(system.tail_lines("/inexistant"), [])
        self.assertEqual(len(system.sha256_file(handle.name)), 64)
        self.assertEqual(system.run(["/inexistant/outil"])[0], 127)


if __name__ == "__main__":
    unittest.main()

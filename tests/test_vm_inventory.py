"""Inventaire de VM : lecture RPM, validation et envoi HTTPS réel."""
import copy
import http.server
import json
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base_vm_admin import admin_operations, vm_inventory as v

RPM = """glibc-2.39-58.el10_1.7.src.rpm|0|Rocky Enterprise Software Foundation|glibc-common|2.39-58.el10_1.7
glibc-2.39-58.el10_1.7.src.rpm|0|Rocky Enterprise Software Foundation|glibc|2.39-58.el10_1.7
kernel-6.12.0-10.el10.src.rpm|0|Rocky Enterprise Software Foundation|kernel-core|6.12.0-10.el10
kernel-6.12.0-20.el10.src.rpm|0|Rocky Enterprise Software Foundation|kernel-core|6.12.0-20.el10
perl-libs-5.40-1.el10.src.rpm|4|Rocky Enterprise Software Foundation|perl-libs|5.40-1.el10
cortex-agent-9.0-1.src.rpm|0|Palo Alto Networks|cortex-agent|9.0-1
(none)|0|(none)|gpg-pubkey|abc-def
ligne cassée
"""
GOOD = {"schema_version": 1, "product": "ACM", "version": "0.27.0-beta.34", "node": "acm01", "os": {"id": "rocky", "version": "10.1"}, "kernel": "6.12", "reboot": False, "at": 1,
        "rpm": [["glibc", "0:2.39-58.el10_1.7"]], "other": [], "python": [["fastapi", "0.1"]]}
SETTINGS = {"url": "https://localhost", "link": "acm-01", "token": "jeton-de-test-1234", "ca": ""}


class Inventory(unittest.TestCase):
    def test_rpm(self):
        rocky, other = v.parse_rpm(RPM, "6.12.0-10.el10.x86_64")
        self.assertEqual(rocky, [["glibc", "0:2.39-58.el10_1.7"], ["kernel", "0:6.12.0-10.el10"], ["perl-libs", "4:5.40-1.el10"]])
        self.assertEqual(other, [["cortex-agent", "9.0-1"]])

    def test_collect(self):
        with tempfile.TemporaryDirectory() as folder:
            meta = Path(folder) / "lib/python3.12/site-packages/Ma_Lib-1.2.dist-info"
            meta.mkdir(parents=True)
            (meta / "METADATA").write_text("Metadata-Version: 2.1\nName: Ma_Lib\nVersion: 1.2\n")
            with patch.object(v.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, RPM, "")), patch.object(v.os_updates, "reboot_required", return_value=(True, "x")):
                data = v.collect("ARP", "0.32.0", folder, "arp01")
        self.assertEqual((data["python"], data["reboot"], data["node"], data["other"]), ([["ma-lib", "1.2"]], True, "arp01", [["cortex-agent", "9.0-1"]]))
        self.assertLess(set(data), set(GOOD) | {"x"})

    def test_check(self):
        self.assertEqual(v.check({**GOOD, "secret": "x"}), GOOD)
        for change in ({"product": "X"}, {"schema_version": 2}, {"rpm": [["a", "b c"]]}, {"rpm": [["a"]]}, {"rpm": "x"}, {"node": ""}, {"node": "a\nb"}, {"reboot": 1}, {"python": [["x", "1"]] * 501}, {"os": None}):
            with self.assertRaises(v.InventoryError):
                v.check({**copy.deepcopy(GOOD), **change})
        with self.assertRaises(v.InventoryError):
            v.check([])

    def test_link(self):
        self.assertEqual(v.link({**SETTINGS, "url": "https://soc.lab:8443/"})["url"], "https://soc.lab:8443")
        self.assertEqual(v.link({**SETTINGS, "token": ""}, SETTINGS)["token"], SETTINGS["token"])
        for change in ({"url": "http://soc"}, {"url": "https://soc/x"}, {"url": "https://a:b@soc"}, {"url": "https://soc:x"}, {"link": "a b"}, {"token": "court"}, {"ca": "x"}, {"token": "", "url": "https://autre"}):
            with self.assertRaises(v.InventoryError):
                v.link({**SETTINGS, **change}, SETTINGS)

    def test_screen(self):
        empty = admin_operations.link_body({}, {"csrf": "c"})
        self.assertIn("Non configurée", empty)
        self.assertNotIn("Couper la liaison", empty)
        body = admin_operations.link_body({"url": "https://soc<x>", "link": "a", "has_token": True, "has_ca": True}, {"csrf": "c"}, last=[("<acm>", 1, False, "<refusé>")])
        self.assertEqual(body.count('name="csrf"'), 3)
        for text in ("Envoyer maintenant", "Échec", "&lt;refusé&gt;", "&lt;acm&gt;", "Oublier le certificat"):
            self.assertIn(text, body)

    def test_send_over_https(self):
        seen, answer, content = [], [200], [b""]

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, self.headers["X-Appliance"], self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(answer[0])
                self.send_header("Location", "https://ailleurs.test/")
                self.send_header("Content-Length", str(len(content[0])))
                self.end_headers()
                self.wfile.write(content[0])

            def log_message(self, *args):
                pass
        with tempfile.TemporaryDirectory() as folder:
            cert, key = Path(folder) / "c.pem", Path(folder) / "k.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            settings = {**SETTINGS, "url": "https://localhost:%d" % server.server_port, "ca": cert.read_text()}
            v.send(settings, GOOD)
            self.assertEqual(seen, [("/api/v1/appliance/inventory", "acm-01", "Bearer jeton-de-test-1234", GOOD)])
            content[0] = b'{"ok":true}'
            self.assertEqual(v.exchange(settings, "/api/v1/autre", {"a": 1}), {"ok": True})
            self.assertEqual((seen[-1][0], seen[-1][3]), ("/api/v1/autre", {"a": 1}))
            with self.assertRaisesRegex(v.InventoryError, "volumineuse"):
                v.exchange(settings, "/api/v1/autre", {}, limit=5)
            content[0] = b"<html>"
            with self.assertRaisesRegex(v.InventoryError, "illisible"):
                v.exchange(settings, "/api/v1/autre", {})
            content[0] = b""
            for code, text in ((401, "refusé"), (404, "trop ancien"), (302, "HTTP 302"), (500, "HTTP 500")):
                answer[0] = code
                with self.assertRaises(v.InventoryError) as e:
                    v.send(settings, GOOD)
                self.assertIn(text, str(e.exception))
                self.assertNotIn(SETTINGS["token"], str(e.exception))
            with self.assertRaisesRegex(v.InventoryError, "non reconnu"):
                v.send({**settings, "ca": ""}, GOOD)
        with self.assertRaisesRegex(v.InventoryError, "injoignable"):
            v.send({**SETTINGS, "url": "https://127.0.0.1:1"}, GOOD)


if __name__ == "__main__":
    unittest.main()

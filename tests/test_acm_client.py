"""Abonnement ACM : fiches Web TLS et fiches ARP (plusieurs sources)."""
import json
import unittest
from unittest import mock

from base_vm_admin import acm_client as acm
from base_vm_admin.system import TaskError

ARP = "https://acm.example.test/api/arp/akronym/akrosoc"
FP = "ab" * 32


def source(ident, label, *sans, status="available"):
    return {"id": ident, "label": label, "sans": list(sans), "status": status, "reason": "" if status == "available" else "expiré"}


class Client(unittest.TestCase):
    def config(self, url=ARP, host=""):
        return acm.configuration({"url": url, "host": host, "token": "a" * 43, "enabled": True})

    def fetch(self, sources, reply, host="", known=None):
        asked = []

        def get(config, url, seen, agent):
            asked.append((url, seen))
            return {"status": "index", "sources": sources} if url == ARP else reply
        with mock.patch.object(acm, "_get", get), mock.patch.object(acm.tls_admin, "validate", side_effect=lambda c, k, h: (c, k)), \
                mock.patch.object(acm, "fingerprint", return_value=FP):
            return acm.fetch(self.config(host=host), "soc.example.fr", known), asked

    def test_both_kinds_of_url(self):
        self.assertEqual(self.config()["host"], "")
        self.assertEqual(self.config(host="Wild_Exemple")["host"], "wild_exemple")
        self.config("https://acm.example.test/api/web-tls/c/f", "*.example.fr")
        for url, host in (("https://acm.example.test/api/web-tls/c/f", ""), ("https://acm.example.test/api/arp/c", ""), (ARP + "/3", ""),
                          (ARP + "?x=1", ""), (ARP.replace("https", "http"), ""), (ARP, "a/b")):
            with self.assertRaises(TaskError):
                self.config(url, host)

    def test_source_covering_the_vm_is_used(self):
        reply = {"status": "available", "source": 7, "label": "Wild", "fingerprint": FP, "fullchain": "CERT", "key": "KEY"}
        result, asked = self.fetch([source(3, "autre", "www.autre.fr"), source(7, "Wild", "*.example.fr")], reply, known=FP)
        self.assertEqual(result, ("CERT", "KEY", FP))
        self.assertEqual(asked, [(ARP, None), (ARP + "/7", FP)])
        with self.assertRaises(TaskError):      # réponse d'une autre source
            self.fetch([source(7, "Wild", "*.example.fr")], dict(reply, source=3))
        self.assertIsNone(self.fetch([source(7, "Wild", "*.example.fr")], None, known=FP)[0])

    def test_choice_is_explicit(self):
        wild, exact = source(1, "wild", "*.example.fr"), source(2, "soc", "soc.example.fr")
        self.assertIs(acm.choose([wild, exact], "", "soc.example.fr"), exact)
        self.assertIs(acm.choose([wild, exact], "wild", "soc.example.fr"), wild)
        self.assertIs(acm.choose([wild, exact], "*.example.fr", "soc.example.fr"), wild)
        only = source(1, "WILDCARD-EXEMPLE-FR", "*.example.fr", "example.fr")
        for wanted in ("", "soc.example.fr", "wildcard-exemple-fr", "example.fr"):
            self.assertIs(acm.choose([only], wanted, "soc.example.fr"), only)
        for sources, wanted, text in (([], "", "Aucune source cochée"), ([wild], "absent", "Sources délivrées : wild"),
                                      ([source(1, "x", "*.autre.fr")], "", "ne couvre soc.example.fr"), ([wild, dict(wild, label="w2")], "", "Plusieurs sources"),
                                      ([source(1, "x", "*.example.fr", status="unavailable")], "", "indisponible : expiré")):
            with self.assertRaisesRegex(TaskError, text):
                acm.choose(sources, wanted, "soc.example.fr")
        self.assertFalse(acm.covers("*.example.fr", "a.b.example.fr"))

    def test_http_errors_are_explained(self):
        for code, text in ((404, "jeton révoqué"), (403, "Accès HTTPS"), (503, "coffre scellé")):
            with mock.patch.object(acm, "build_opener") as opener:
                opener.return_value.open.side_effect = acm.HTTPError(ARP, code, "", {}, None)
                with self.assertRaisesRegex(TaskError, text):
                    acm.fetch(self.config(), "soc.example.fr")
        with mock.patch.object(acm, "build_opener") as opener:
            opener.return_value.open.return_value.__enter__.return_value.read.return_value = json.dumps([1]).encode()
            with self.assertRaisesRegex(TaskError, "illisible"):
                acm.fetch(self.config(), "soc.example.fr")


if __name__ == "__main__":
    unittest.main()

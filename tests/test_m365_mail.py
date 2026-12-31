"""Envoi Microsoft 365 : faux serveur au niveau HTTP."""
import base64
import datetime
import email
import io
import json
import sys
import unittest
import urllib.error
import urllib.parse
from email import policy
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base_vm_admin import m365_mail as m

CONF = {"tenant": "lab.onmicrosoft.com", "app_id": "11111111-2222-3333-4444-555555555555", "secret": "tres~secret-valeur", "sender": "soc@lab.fr"}


class Cloud:
    def __init__(self, login=None, send=202, code="ErrorX"):
        self.login, self.answer, self.code, self.mails, self.tokens = login, send, code, [], 0

    def __call__(self, *handlers):
        return self

    def open(self, request, timeout):
        def reply(status, body):
            if status >= 400:
                raise urllib.error.HTTPError(request.full_url, status, "x", {}, io.BytesIO(json.dumps(body).encode()))
            out = io.BytesIO(json.dumps(body).encode())
            out.status = status
            return out
        if request.full_url.startswith(m.LOGIN):
            self.tokens += 1
            form = dict(urllib.parse.parse_qsl(request.data.decode()))
            assert request.full_url == m.LOGIN + "lab.onmicrosoft.com/oauth2/v2.0/token" and form["client_secret"] == CONF["secret"]
            return reply(401, {"error_codes": [self.login], "error_description": "fuite " + CONF["secret"]}) if self.login else reply(200, {"access_token": "jeton"})
        assert request.full_url == m.GRAPH + "soc@lab.fr/sendMail" and request.get_header("Authorization") == "Bearer jeton" and request.get_header("Content-type") == "text/plain"
        if self.answer != 202:
            return reply(self.answer, {"error": {"code": self.code, "message": "fuite jeton"}})
        self.mails.append(email.message_from_bytes(base64.b64decode(request.data, validate=True), policy=policy.default))
        return reply(202, {})


class Mail(unittest.TestCase):
    def cloud(self, **kw):
        c = Cloud(**kw)
        p = patch("base_vm_admin.m365_mail.urllib.request.build_opener", c)
        p.start()
        self.addCleanup(p.stop)
        return c

    def test_send(self):
        c = self.cloud()
        s = m.Session(CONF)
        for _ in range(2):
            s.send(["a@x.fr", "b@x.fr"], "Alerte élevée\r\nBcc: pirate@x.fr", "<p>é<img src='cid:logo'></p>", "é", [("logo", b"\x89PNG")], True)
        self.assertEqual((c.tokens, len(c.mails)), (1, 2))
        mail = c.mails[0]
        self.assertEqual((mail["To"], mail["Subject"], mail["Bcc"], mail["Importance"]), ("a@x.fr, b@x.fr", "Alerte élevée Bcc: pirate@x.fr", None, "high"))
        parts = [p for p in mail.walk() if not p.is_multipart()]
        self.assertEqual([p.get_content_type() for p in parts], ["text/plain", "text/html", "image/png"])
        self.assertEqual((parts[0].get_content().strip(), parts[2]["Content-ID"], parts[2].get_content()), ("é", "<logo>", b"\x89PNG"))
        self.assertIn("<p>é", parts[1].get_content())

    def test_errors_are_useful_and_never_leak(self):
        for kw, text, everything in (({"login": 7000215}, "« Valeur »", True), ({"login": 7000222}, "expiré", True), ({"login": 1}, "AADSTS1", True),
                                     ({"send": 403, "code": "ErrorAccessDenied"}, "ErrorAccessDenied", True), ({"send": 400}, "destinataire", False), ({"send": 503, "code": "a b"}, "HTTP 503).", True)):
            self.cloud(**kw)
            with self.assertRaises(m.MailError) as e:
                m.Session(CONF).send(["a@x.fr"], "s", "h", "t")
            self.assertIn(text, str(e.exception))
            self.assertEqual(e.exception.everything, everything)
            for secret in (CONF["secret"], "jeton ", "fuite"):
                self.assertNotIn(secret, str(e.exception).replace("jeton refusé", ""))

    def test_inputs(self):
        self.assertEqual(m.addresses("a@x.fr; A@x.fr,\nb@y.co.uk"), ["a@x.fr", "b@y.co.uk"])
        self.assertEqual(m.addresses(""), [])
        for bad in ("a@x", "a b@x.fr", "<a@x.fr>", "a@x.fr\x00", " ".join("u%d@x.fr" % i for i in range(21))):
            with self.assertRaises(m.MailError):
                m.addresses(bad)
        for k, bad in (("tenant", "a/b"), ("tenant", ""), ("app_id", "x"), ("secret", "court"), ("sender", "soc")):
            with self.assertRaises(m.MailError):
                m.config({**CONF, k: bad})

    def test_reply_headers_and_files(self):
        c = self.cloud()
        m.Session(CONF).send(["a@x.fr"], "s", "<p>x</p>", "x", reply_to="support@x.fr", headers={"Auto-Submitted": "auto-generated\r\nBcc: p@x.fr"}, files=[("rapport é.pdf", b"%PDF")])
        mail = c.mails[0]
        self.assertEqual((mail["Reply-To"], mail["Auto-Submitted"], mail["Bcc"]), ("support@x.fr", "auto-generated Bcc: p@x.fr", None))
        self.assertEqual([(a.get_filename(), a.get_content()) for a in mail.iter_attachments()], [("rapport é.pdf", b"%PDF")])


class Reading(unittest.TestCase):
    def session(self, replies):
        self.asked = []

        def call(url, data, headers, timeout, method="POST", limit=0):
            self.asked.append((method, url, headers))
            code, body = replies.pop(0)
            return code, body if isinstance(body, bytes) else json.dumps(body).encode()
        for name, value in (("call", call), ("token", lambda *a: "jeton")):
            p = patch("base_vm_admin.m365_mail." + name, value)
            p.start()
            self.addCleanup(p.stop)
        return m.Session(CONF)

    def test_inbox_pages(self):
        since = datetime.datetime(2026, 12, 31, 8, 0, tzinfo=datetime.timezone.utc)
        s = self.session([(200, {"value": [{"id": "1"}, "x", {}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/users/abc/mailFolders('inbox')/messages?$skip=10"}), (200, {"value": [{"id": "2"}]})])
        self.assertEqual([x["id"] for x in s.inbox(since)], ["1", "2"])
        method, url, headers = self.asked[0]
        self.assertTrue(method == "GET" and url.startswith(m.GRAPH + "soc@lab.fr/mailFolders/inbox/messages?") and "2026-12-31T08%3A00%3A00Z" in url)
        self.assertEqual((headers["Prefer"], headers["Authorization"]), ('outlook.body-content-type="text"', "Bearer jeton"))
        self.assertEqual(self.asked[1][1], m.GRAPH + "soc@lab.fr/mailFolders/inbox/messages?$skip=10")

    def test_token_never_leaves_graph(self):
        s = self.session([(200, {"value": [], "@odata.nextLink": "https://pirate.example/messages?x"})])
        with self.assertRaises(m.MailError):
            list(s.inbox(datetime.datetime.now(datetime.timezone.utc)))
        self.assertEqual(len(self.asked), 1)

    def test_attachments_and_errors(self):
        s = self.session([(200, {"value": [{"@odata.type": "#microsoft.graph.fileAttachment", "id": "a/b", "name": "x.pdf", "size": 3}, {"@odata.type": "#autre", "id": "r"}]}), (200, b"abc"),
                          (403, {"error": {"message": "fuite"}})])
        self.assertEqual([a["kind"] for a in s.attachments("m/1")], ["file", "reference"])
        self.assertEqual(s.attachment("m/1", "a/b", 10), b"abc")
        self.assertTrue(self.asked[1][1].endswith("/messages/m%2F1/attachments/a%2Fb/$value"))
        with self.assertRaises(m.MailError) as e:
            s.attachments("m")
        self.assertNotIn("fuite", str(e.exception))
        self.assertIn("droit de lire", str(e.exception))


if __name__ == "__main__":
    unittest.main()

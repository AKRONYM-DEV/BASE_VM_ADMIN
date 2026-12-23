"""Écrans Alertes, Certificat HTTPS et Version et mises à jour : contrat commun aux trois produits."""
import smtplib
import tempfile
import unittest
from pathlib import Path

from base_vm_admin import admin_operations as ops, admin_pages as pages, admin_system as system, notifications, screen_guard, tls_admin

S = {"csrf": "jeton<csrf>"}
BAD = "<script>x</script>"


class Alerts(unittest.TestCase):
    def body(self, **kw):
        config = notifications.merged({"secrets": {"smtp_password": "SECRET!"}, "email": {"host": BAD}})
        return ops.alerts_body(config, S, product="Test", **kw)

    def test_options_hide_blocks_and_secrets_never_leak(self):
        html = self.body(stored={"smtp_password": True}, active=[{"severity": "critical", "message": BAD, "since": "2026-12-23T07:00:00+00:00"}])
        self.assertNotIn("SECRET!", html)
        self.assertNotIn(BAD, html)
        self.assertIn("23/12/2026 07:00 UTC", html)
        self.assertIn("laisser vide pour le conserver", html)
        for name in ("maintenance_hours", "backend_checks", "resources_enabled", "disk_warn", "prtg_enabled"):
            self.assertNotIn(f'name="{name}"', html)
        self.assertNotIn('value="prtg"', html)
        html = self.body(features=ops.ALERT_FEATURES)
        for name in ("maintenance_hours", "backend_checks", "resources_enabled", "disk_warn", "cpu_warn", "prtg_enabled"):
            self.assertIn(f'name="{name}"', html)

    def test_readonly_and_unavailable_operations(self):
        self.assertNotIn("<form", self.body(readonly=True, api={"configured": True}))
        html = self.body(submit=lambda op: ("/x", "") if op == "save" else None, confirmation="<b>identité</b>")
        self.assertEqual(html.count("<form"), 1)
        self.assertIn("<b>identité</b>", html)

    def test_absent_fields_keep_their_value(self):
        values = {"warn_days": "30", "critical_days": "7", "reminder_hours": "24", "smtp_port": "587"}
        current = {"resources": {"disk_warn": 70, "enabled": False}, "maintenance_hours": 9, "snmp": {"base_oid": "1.3.6.1.4.1.5"}}
        config = notifications.parse_form(values, current, "vm")
        self.assertEqual((config["resources"]["disk_warn"], config["resources"]["enabled"], config["maintenance_hours"]), (70, False, 9))
        self.assertEqual(config["snmp"]["base_oid"], "1.3.6.1.4.1.5")
        with self.assertRaises(notifications.AlertError):
            notifications.parse_form(dict(values, disk_warn="95", disk_critical="90"), current, "vm")
        with self.assertRaises(notifications.AlertError):
            notifications.parse_form({k: v for k, v in values.items() if k != "warn_days"}, current, "vm")

    def test_errors_are_readable_without_secret(self):
        self.assertEqual(notifications.describe(notifications.AlertError("Communauté SNMP absente.")), "Communauté SNMP absente.")
        self.assertIn("535", notifications.describe(smtplib.SMTPAuthenticationError(535, b"mdp SECRET!")))
        for error in (smtplib.SMTPAuthenticationError(535, b"SECRET!"), ValueError("https://hote/SECRET!")):
            self.assertNotIn("SECRET!", notifications.describe(error))

    def test_context(self):
        ctx = notifications.context("ACM", "acm.example.test", "https://acm.example.test/admin/alerts")
        self.assertEqual(notifications.admin_url(ctx), "https://acm.example.test/admin/alerts")
        self.assertTrue(notifications.title(ctx, [("new", "k", "critical", "m")]).startswith("[ACM acm.example.test]"))


class Https(unittest.TestCase):
    def test_blocks_follow_product_capabilities(self):
        html = ops.https_body({"subject": BAD, "days": 5}, S, product="Test")
        self.assertNotIn(BAD, html)
        self.assertNotIn("<form", html)
        self.assertIn("tag crit", html)
        html = ops.https_body(None, S, product="Test", choices=[("a", "A")], pem=True, follow={"active": True})
        for name in ("certificate", "cert", "key", "confirm"):
            self.assertIn(f'name="{name}"', html)
        self.assertIn("Désactiver le renouvellement", html)

    def test_summary(self):
        found = tls_admin.summary("subject=CN=a\nissuer=CN=b\nnotAfter=Mar  1 12:00:00 2030 GMT\nsha256 Fingerprint=AA:BB")
        self.assertEqual((found["subject"], found["issuer"], found["fingerprint"]), ("CN=a", "CN=b", "AA:BB"))
        self.assertEqual(found["expires"], "2030-03-01T12:00:00+00:00")
        self.assertEqual(tls_admin.summary("PUBLIC"), {})


class Updates(unittest.TestCase):
    def body(self, action, nodes=1, **kw):
        names = ["vm%d" % n for n in range(1, nodes + 1)]
        systems = [{"name": n, "reboot": True, "last": {"count": 2, "security": 1, "packages": [{"name": BAD}]}} for n in names]
        kw.setdefault("releases", [{"tag": "v1.1.0", "notes": BAD}, {"tag": "v1.0.0", "error": "VERSION différente"}])
        return ops.updates_body([{"name": n, "version": "1.0.0", "log": BAD} for n in names], systems, S, product="Test", action=action, **kw)

    def test_nothing_is_offered_without_right(self):
        html = self.body(lambda op, node, tag: None, nodes=2, channel={"beta": True})
        self.assertNotIn("<form", html)
        self.assertNotIn(BAD, html)
        self.assertIn("version refusée", html)

    def test_operations_and_confirmations(self):
        calls = []

        def action(op, node, tag):
            calls.append((op, node, tag))
            return {"url": "/u", "hidden": ops.hidden("action", op) + ops.hidden("tag", tag), "follow": ("vm2", True)}
        html = self.body(action, nodes=2)
        self.assertIn(("install", "vm1", "v1.1.0"), calls)
        self.assertNotIn(("install", "vm2", "v1.1.0"), calls)       # le pair suit par la case ou par « align »
        self.assertNotIn(("install", "vm1", "v1.0.0"), calls)       # version refusée : jamais proposée
        self.assertIn('name="follow" value="1" checked> Puis mettre à jour vm2', html)
        self.assertEqual(html.count('name="csrf"'), html.count("<form"))
        self.assertIn("Je confirme le redémarrage de vm2", html)
        self.assertIn("<b>mdp</b>", self.body(action, confirmation="<b>mdp</b>"))
        self.assertIn("Je confirme le redémarrage", self.body(action, confirmation="<b>mdp</b>"))

    def test_same_words_for_every_product(self):
        def show(*nodes, **kw):
            return ops.updates_body(list(nodes), [], S, product="Test", action=lambda *a: None, **kw)
        done = {"at": "2026-12-23T07:00:00+00:00", "result": ("réussie", "ok")}
        html = show({"name": "a", "version": "1.0.0", "history": [done]}, {"name": "b", "version": "v0.9.0"},
                    releases=[{"tag": "v1.1.0"}, {"tag": "v1.0.0"}, {"tag": "v0.9.0"}, {"tag": "v0.8.0"}])
        for text in ("Dernière opération réussie", "Au repos", "en retard", "Version plus récente", "Nouvelle version", "Installée sur a",
                     "Installée sur b", "Antérieure", "Ce nœud", "Pair"):
            self.assertIn(text, html)
        self.assertNotIn("data-autorefresh", html)
        html = show({"name": "a", "version": "1.0.0", "history": [dict(done, result=("échec", "crit"))]}, releases=[{"tag": "v1.0.0"}], running=True)
        for text in ("Dernière opération en échec", "Actualisation automatique", "data-autorefresh", ">Installée<"):
            self.assertIn(text, html)
        html = show({"name": "a", "version": "1.0.0"}, {"name": "b", "version": "1.0.0", "unavailable": True}, releases=None)
        self.assertNotIn("Même version", html)

    def test_running_system_offers_no_package_action(self):
        html = ops.updates_body([], [{"name": "vm", "running": True, "last": {"count": 1}}], S, product="Test", releases=None,
                                action=lambda op, node, tag: {"url": "/u"} if op.startswith("os-") else None)
        self.assertNotIn("<form", html)
        self.assertIn("Lancer une recherche", html)


class Identity(unittest.TestCase):
    def test_password_field_names_the_account(self):
        self.assertIn("Mot de passe de votre compte « julien »", pages.reauth_field("julien"))
        self.assertNotIn(BAD, pages.reauth_field(BAD))
        self.assertIn('autocomplete="current-password"', pages.reauth_field())

    def test_button_waits_for_the_sso_confirmation(self):
        wait = pages.sso_confirmation("/admin/confirm-sso?next=/admin/acm")
        self.assertIn("<button class=\"btn primary\" disabled>Enregistrer", system.acm_body([], S, product="X", vm="cette VM", confirmation=wait))
        self.assertNotIn(" disabled", system.acm_body([], S, product="X", vm="cette VM"))
        self.assertIn(" disabled>Ok", pages.screen_form(S, "/x", "", "", "Ok", confirmation=wait))
        self.assertNotIn(" disabled", pages.screen_form(S, "/x", "", "", "Ok", confirmation=pages.reauth_field()))


class Guard(unittest.TestCase):
    def test_local_copy_is_reported(self):
        with tempfile.TemporaryDirectory() as root:
            for name in ("base_vm_admin", "app"):
                Path(root, name).mkdir()
                Path(root, name, "x.html").write_text('<input name="smtp_host">', encoding="utf-8")
            Path(root, "app", "y.py").write_text("a = 'Installer la s\\xe9curit\\xe9'", encoding="ascii")
            found = {(screen, Path(path).name) for screen, path, _ in screen_guard.violations(root)}
            self.assertEqual(found, {("Alertes", "x.html"), ("Version et mises à jour", "y.py")})


if __name__ == "__main__":
    unittest.main()

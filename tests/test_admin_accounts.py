"""Écrans Comptes locaux et Mon compte communs, d'après ARP."""
import unittest

from base_vm_admin import admin_accounts as accounts, common_ui

S = {"csrf": "c"}
BAD = "<script>x</script>"


class Users(unittest.TestCase):
    def test_table_and_actions(self):
        rows = [{"name": "admin", "role": "admin", "mfa": True, "last_login": 1766470000, "denied": ("delete", "disable")},
                {"name": BAD, "role": "lecteur", "disabled": True}, {"name": "neuf", "role": "admin", "must_change": True}]
        html = accounts.users_body(rows, S, current="admin")
        self.assertNotIn(BAD, html)
        for text in ("(vous)", "TOTP", "désactivé", "mot de passe à changer", "Passer admin", "Réactiver", "Créer un compte", "data-ask"):
            self.assertIn(text, html)
        first = html[html.index("<strong>admin"):html.index("&lt;script")]
        self.assertNotIn('value="delete"', first)
        self.assertIn('value="reset_totp"', first)
        self.assertEqual(html.count('name="csrf"'), html.count("<form"))

    def test_mfa_can_be_required_per_account(self):
        rows = [{"name": "a", "mfa_required": False}, {"name": "b", "mfa_required": True}, {"name": "c", "mfa": True, "mfa_required": True}]
        html = accounts.users_body(rows, S, current="", mfa_choice=True)
        a, b, c = html.split("<strong>")[1:4]
        self.assertIn('value="require_totp">Exiger la 2FA', a)
        self.assertIn("exigée, à activer", b)
        self.assertIn('value="release_totp"', b)
        self.assertNotIn("exigée, à activer", c)
        self.assertIn('type="checkbox" name="require_totp"', html)
        old = accounts.users_body([{"name": "a"}], S, current="")           # produit qui ne sait pas l'exiger
        self.assertNotIn("require_totp", old)
        self.assertNotIn("release_totp", old)

    def test_single_role_and_single_account(self):
        html = accounts.users_body([{"name": "a"}], S, current="", roles=("admin",))
        self.assertNotIn("promote", html)
        self.assertNotIn("<select name=\"role\"", html)
        self.assertNotIn("<form", accounts.users_body([{"name": "admin"}], S, current="admin", manage=False))
        self.assertIn(b"data-ask", common_ui.asset("admin-refresh.js")[0])


class ThreeRoles(unittest.TestCase):
    def test_roles_are_explicit(self):
        roles = ("admin", "technicien", "lecteur")
        html = accounts.users_body([{"name": "a", "role": "technicien"}, {"name": "b", "role": "lecteur", "denied": ("role",)}], S, current="", roles=roles, name_field=True,
                                   confirmation=accounts.IDENTITY_REQUIRED)
        a, b = html.split("<strong>")[1:3]
        self.assertIn('value="role:admin">Passer admin', a)
        self.assertNotIn("role:technicien", a)
        self.assertNotIn("role:", b)
        self.assertNotIn("promote", html)
        self.assertIn('name="display_name"', html)
        self.assertEqual(html.count(" disabled>"), 3)      # deux actions et la création, tant que l'identité n'est pas confirmée


class Account(unittest.TestCase):
    def body(self, user=None, **kw):
        return accounts.account_body({"name": "a", "role": "admin", **(user or {})}, S, submit=lambda op: ("/" + op, "", "<b>" + op + "</b>"), **kw)

    def test_states(self):
        self.assertNotIn("<form", self.body({"sso": True}))
        html = self.body(forced=True)
        self.assertIn("nouveau mot de passe avant de continuer", html)
        self.assertIn('action="/totp-setup"', html)
        self.assertIn("obligatoire", self.body(required=True))
        self.assertNotIn('action="/totp-disable"', self.body({"mfa": True}, required=True))
        self.assertIn('action="/totp-disable"', self.body({"mfa": True}))
        uri = accounts.totp_uri("ABC", "a b", "Test")
        self.assertTrue(not accounts.qr_svg(uri) or "viewBox" in accounts.qr_svg(uri))      # sinon le code est rogné par la mise en page
        html = self.body(setup={"secret": "ABC", "uri": uri, "qr": "<svg></svg>"}, identity="<i>sso</i>")
        self.assertIn("<svg></svg>", html)
        self.assertIn('name="code"', html)
        self.assertIn("otpauth://totp/Test:a%20b", html)
        self.assertNotIn('name="current"', html)


if __name__ == "__main__":
    unittest.main()

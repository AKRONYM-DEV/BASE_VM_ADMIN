"""Menu groupé par domaine et écran SSH unique des trois produits."""
import re
import unittest
from base_vm_admin import admin_catalog as catalog, admin_pages as pages, common_ui

FP = "SHA256:" + "A" * 43
SERVICE_FP = "SHA256:" + "B" * 43
S = {"csrf": 'csrf"token'}
INVENTORY = {
    "sshd": {"permitrootlogin": "yes"}, "error": None, "hardening": False, "score": 40,
    "findings": [{"level": "crit", "title": "Connexion <root>", "fix": "Clé uniquement"}, {"level": "autre", "title": "x"}],
    "accounts": [
        {"name": "root", "uid": 0, "login": True, "password": "défini", "sudo": True, "logins": {},
         "keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:" + "C" * 43}]},
        {"name": "svc", "uid": 1500, "login": True, "password": "verrouillé", "sudo": False, "logins": {},
         "keys": [{"type": "ssh-ed25519", "fingerprint": SERVICE_FP, "forced": True}]},
        {"name": "anne", "uid": 1001, "login": True, "password": "défini", "sudo": False, "logins": {}, "keys": []},
        {"name": "julien", "uid": 1000, "login": True, "password": "défini", "sudo": True,
         "keys": [{"type": "ssh-ed25519", "bits": 256, "fingerprint": FP, "comment": "<poste>", "managed": True}],
         "logins": {"last_ok": "2026-12-18T10:00:00+0100", "method": "publickey", "source": "10.0.0.5", "failed": 2}}]}


def render(nodes=None, **options):
    options.setdefault("service_accounts", ("root", "svc"))
    return pages.ssh_body(nodes or [("<vm>", INVENTORY)], S, product="ACM", config_file="/etc/x.conf", **options)


class GroupedMenu(unittest.TestCase):
    def test_groups_are_alphabetical_and_complete(self):
        for product in catalog.PRODUCTS:
            for cluster in (False, True):
                groups = catalog.grouped(product, cluster=cluster)
                titles = [title for title, _ in groups]
                self.assertEqual(titles, sorted(titles, key=catalog.sort_key))
                keys = []
                for _, found in groups:
                    labels = [entry.item.label for entry in found]
                    self.assertEqual(labels, sorted(labels, key=catalog.sort_key))
                    keys += [entry.item.key for entry in found]
                self.assertEqual(sorted(keys), sorted(catalog.route_map(product, cluster=cluster)))

    def test_same_order_everywhere_and_no_empty_group(self):
        common = set.intersection(*(set(catalog.route_map(p)) for p in catalog.PRODUCTS))
        orders = {tuple(e.item.key for _, found in catalog.grouped(p) for e in found if e.item.key in common)
                  for p in catalog.PRODUCTS}
        self.assertEqual(len(orders), 1)
        self.assertNotIn("Haute disponibilité", common_ui.product_admin_tiles("ACM"))
        self.assertIn("<h2>Haute disponibilité</h2>", common_ui.product_admin_tiles("ACM", cluster=True))
        self.assertEqual(catalog.sort_key("État"), "etat")


class SshScreen(unittest.TestCase):
    def test_blocks_escaping_and_eligible_accounts(self):
        body = render()
        titles = ("Constats", "Comptes autorisés à se connecter", "1. Clé de connexion d’un administrateur",
                  "2. Clé uniquement et bonnes pratiques")
        self.assertEqual(sorted(body.index(t) for t in titles), [body.index(t) for t in titles])
        for raw in ("<vm>", "<root>", "<poste>", 'csrf"token'):
            self.assertNotIn(raw, body)
        self.assertIn('value="' + FP, body)
        self.assertNotIn('value="' + SERVICE_FP, body)
        self.assertNotIn('value="SHA256:' + "C" * 43, body)
        self.assertIn('<option value="julien" selected>', body)
        self.assertIn('<option value="anne" ', body)
        self.assertNotIn('<option value="svc"', body)
        self.assertNotIn('<option value="anne"', render(sudo_only=True))

    def test_every_form_has_csrf_and_confirmation(self):
        body = render(confirmation="<i>identite</i>", peer="acm02", submit=lambda a: ("/admin/ssh/" + a, ""))
        forms = re.findall(r"<form.*?</form>", body)
        self.assertEqual({re.search(r'action="/admin/ssh/([a-z-]+)"', f).group(1) for f in forms}, set(pages.SSH_ACTIONS))
        for form in forms:
            self.assertIn('name="csrf" value="csrf&quot;token"', form)
            self.assertIn("<i>identite</i>", form)
            self.assertIn('name="peer"', form)

    def test_two_nodes_error_and_hardening(self):
        body = render([("a", {**INVENTORY, "hardening": True}), ("b", {"error": "<panne>"})])
        self.assertIn('class="cols"', body)
        self.assertIn("&lt;panne&gt;", body)
        self.assertNotIn('value="harden-on"', body)
        self.assertIn('value="harden-off"', body)
        # Nœud local durci, pair d'état inconnu : l'activation sur le pair reste possible.
        self.assertIn('value="harden-on"', render([("a", {**INVENTORY, "hardening": True})], peer="acm02"))
        mixed = render([("a", {**INVENTORY, "hardening": True}), ("b", INVENTORY)])
        self.assertIn('value="harden-on"', mixed)
        self.assertIn('value="harden-off"', mixed)

    def test_best_practices_on_hardened_node(self):
        weak = {**INVENTORY, "hardening": True, "fixable": True,
                "findings": [{"level": "warn", "title": "Algorithmes faibles", "fix": "x", "auto": True}]}
        body = render([("a", weak)])
        self.assertIn("Appliquer les bonnes pratiques", body)
        self.assertIn('<a href="#ssh-fix">Corriger</a>', body)
        self.assertIn('id="ssh-fix"', body)
        self.assertEqual(body.count('value="harden-on"'), 1)
        self.assertNotIn("Appliquer les bonnes pratiques</button>", render([("a", {**INVENTORY, "hardening": True})]))
        self.assertNotIn('href="#ssh-fix"', render([("a", weak)], readonly=True))

    def test_pending_key_and_readonly(self):
        pending = {"user": "julien", "fingerprint": FP, "formats": ["ppk"]}
        body = render(pending=pending)
        self.assertIn('name="format" value="ppk"', body)
        self.assertNotIn('value="openssh"', body)
        self.assertIn('/admin/ssh/download?format=ppk', render(pending=pending, download_get=True))
        locked = render(pending=pending, readonly=True, readonly_note="Depuis le primaire")
        self.assertNotIn("<form", locked)
        self.assertIn("Depuis le primaire", locked)


if __name__ == "__main__":
    unittest.main()

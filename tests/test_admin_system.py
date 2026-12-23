"""Écrans Réseau, Accès HTTPS, Sauvegardes, Certificats depuis ACM, Sécurité et Historique : contrat commun."""
import re
import unittest

from base_vm_admin import admin_system as ui, network

S = {"csrf": "jeton<csrf>"}
BAD = "<script>x</script>"
STATE = {"device": "eth0", "stamp": "v1", "ntp": ["ntp.exemple.fr"], "pending": None, "fields": {
    "ipv4.method": "manual", "ipv4.addresses": "192.0.2.10/24", "ipv4.gateway": "192.0.2.1", "ipv4.dns": "192.0.2.53,192.0.2.54",
    "ipv6.method": "disabled"}}


class Safe(unittest.TestCase):
    def check(self, html):
        self.assertNotIn(BAD, html)
        self.assertNotIn("jeton<csrf>", html)
        for tag in ("form", "section", "details", "table", "div", "ul", "ol"):
            self.assertEqual(len(re.findall("<" + tag + r"[\s>]", html)), html.count("</" + tag + ">"), tag)


class Network(Safe):
    def test_changes_are_shown_before_apply(self):
        form = ui.network_form(STATE)
        self.assertEqual((form["node1_ip"], form["prefix"], form["dns2"], form["ntp1"]), ("192.0.2.10", "24", "192.0.2.54", "ntp.exemple.fr"))
        self.assertEqual(ui.network_changes(form, network.validate(form, False)), [])
        diff = ui.network_changes(form, network.validate({**form, "node1_ip": "192.0.2.20", "dns2": ""}, False))
        self.assertEqual(diff, [("Adresse IPv4", "192.0.2.10", "192.0.2.20"), ("DNS", "192.0.2.53 192.0.2.54", "192.0.2.53")])
        first = ui.network_body(S, form, names=["soc"], stamp="v1")
        self.assertNotIn('value="apply"', first)
        self.assertNotIn('name="vip"', first)
        second = ui.network_body(S, form, names=["soc"], preview=diff, confirmation='<input name="current">')
        self.assertIn('value="apply"', second)
        self.assertIn('name="understood"', second)
        self.check(first)
        self.check(second)

    def test_ipv6_change(self):
        form = ui.network_form(STATE)
        wanted = network.validate({**form, "ipv6": "static", "node1_ip6": "2001:db8::10", "gateway6": "fe80::1"}, False)
        self.assertEqual([x[0] for x in ui.network_changes(form, wanted)], ["IPv6", "Adresse IPv6", "Préfixe IPv6", "Passerelle IPv6"])

    def test_two_nodes_pending_and_locked(self):
        html = ui.network_body(S, {"node1_ip": BAD}, names=["arp01", "arp02"], pending={"id": "n1", "remaining": 200, "nodes": [("arp01", BAD)]},
                               locked=("node1_ip",), live=[("arp01", {"error": BAD}), ("arp02", {"addresses": BAD})], notices=[(BAD, "crit")],
                               rolled_back=[("arp02", BAD)], preview=[("VIP", BAD, "")])
        self.check(html)
        self.assertIn('data-countdown="200"', html)
        self.assertIn('name="vip6"', html)
        self.assertIn('readonly="readonly"', html)
        self.assertIn('value="apply" disabled', html)          # une seule modification à la fois
        self.check(ui.network_applied_body("n1", [("VIP", "a", BAD)], ["https://192.0.2.1/" + BAD], 300))


class Access(Safe):
    def test_policy_never_opens_by_mistake(self):
        self.assertEqual(ui.access_policy(""), ("restricted", ""))
        self.assertEqual(ui.access_policy("192.0.2.0/24, 10.0.0.0/8"), ("restricted", "192.0.2.0/24\n10.0.0.0/8"))
        self.assertEqual(ui.access_policy("10.0.0.0/8\n0.0.0.0/0"), ("open", ""))
        self.assertEqual(ui.access_text({"mode": "open", "networks": []}), "0.0.0.0/0")

    def test_lists(self):
        one = ui.access_body(S, {"admin": BAD}, client="192.0.2.9", port=8443, stamp="<v>", confirmation='<input name="code">')
        self.check(one)
        self.assertNotIn("client_networks", one)
        self.assertIn('name="stamp" value="&lt;v&gt;"', one)
        self.assertIn('name="code"', one)
        three = ui.access_body(S, {"admin": "", "client": "", "internal": ""}, client="", port=8443, force=True, cluster=True)
        for name in ("admin_networks", "client_networks", "internal_networks", "force"):
            self.assertIn('name="' + name + '"', three)
        self.assertIn("sur les deux nœuds", three)


class Backups(Safe):
    NODE = {"key_id": "k1", "ok_at": 1766470000, "free_pct": 40, "archives": [{"name": "a" + BAD, "kind": "auto", "at": 1766470000, "size": 2048,
                                                                               "key_id": "k1", "version": "v0.5"}]}

    def body(self, nodes, action=lambda op, node, name: ("/x", ""), **kw):
        return ui.backups_body(nodes, S, contents="configuration", directory="/var/backups", key_hint="AKBK1-…", action=action, **kw)

    def test_operations(self):
        html = self.body([("soc", self.NODE)], download=lambda node, name: "/d/" + name, confirmation='<input name="current">')
        self.check(html)
        for text in ("Télécharger", "Restaurer…", "Supprimer…", "Changer de clé…", "Planifiée", "2,0 Kio"):
            self.assertIn(text, html)
        self.assertEqual(html.count('name="current"'), 2)       # clé et restauration, pas la suppression
        limited = self.body([("soc", self.NODE)], action=lambda op, node, name: None)
        self.assertNotIn("<form", limited)
        self.assertNotIn("Télécharger", limited)

    def test_no_key_and_private_key_once(self):
        html = self.body([("arp01", {}), ("arp02", {"error": BAD})], new_key={"key_id": "k", "private": "RPBK1-secret", "node": "arp01"})
        self.check(html)
        self.assertIn("aucune : sauvegardes inactives", html)
        self.assertNotIn("Sauvegarder maintenant", html)
        self.assertEqual(html.count("RPBK1-secret"), 1)
        self.check(ui.import_form(S, "/i", nodes=["a", "b"], extension=".rpbk", key_hint="RPBK1-…"))


class Acm(Safe):
    def test_single_and_many(self):
        sub = {"id": "s1", "label": BAD, "enabled": True, "url": "https://acm/api/arp/c/f", "token": "JETON-SECRET", "last": {"ok": False, "message": BAD},
               "targets": ["interface d’administration"]}
        html = ui.acm_body([sub], S, product="AkroSOC", vm="cette VM", cur=sub, host_field="facultatif")
        self.check(html)
        self.assertNotIn("JETON-SECRET", html)
        for absent in ('value="delete"', 'value="force"', 'name="label"', 'name="service_ca"'):
            self.assertNotIn(absent, html)
        multi = dict(sub, kind="sources", catalog=[{"id": 4, "label": "WILDCARD", "sans": ["*.a", "a", "b", "c"], "fingerprint": "ab" * 32}],
                     sources={"4": {"snippets": ["ssl.conf"], "admin": True}}, source_last={"4": {"ok": True, "status": "à jour"}})
        html = ui.acm_body([multi], S, product="ARP", vm="les deux nœuds", targets=["ssl.conf", BAD], cur=multi, many=True, force=True, legacy=True,
                           clashes={"ssl.conf": ["a", BAD]})
        self.check(html)
        self.assertIn('name="src_4_snippets" value="ssl.conf" checked', html)
        self.assertIn('name="src_4_admin" value="on" checked', html)
        self.assertNotIn("<form", ui.acm_body([multi], S, product="ARP", vm="x", many=True, readonly=True))


class Security(Safe):
    def test_blocks(self):
        html = ui.security_body(S, secrets={"files": ["users.json"], "intro": "…", "nodes": [("a", {"tpm2": True, "states": {"users.json": "tpm2"}, "level": "ok"}),
                                                                                    ("b", {"error": BAD})]},
                                mfa={"required": True, "without": [BAD], "account_url": "/account"}, ssh=[("a", {"key_only": True, "users": ["x"]}), ("b", {"error": BAD})],
                                restrict=False, checks=[("a", {"checks": [{"label": BAD, "state": "ok", "detail": ""}]})], submit=lambda op: True)
        self.check(html)
        for value in ("reencrypt", "totp", "ssh_restrict", "ssh_key_only_on"):
            self.assertIn('value="' + value + '"', html)
        quiet = ui.security_body(S, mfa={"required": None, "without": [], "account_url": "/a"}, ssh=[("a", {"users": []})], checks=[("a", {"checks": []})])
        self.assertNotIn("<form", quiet)


class History(Safe):
    def test_history_and_details(self):
        rows = [{"at": 1766470000, "user": BAD, "ip": "192.0.2.1", "action": BAD, "target": BAD, "ok": False, "url": "/history/1"}]
        versions = [{"name": "Version 2", "url": "/v/2", "current": True, "restore": ("/r", "", "?")}, {"name": "Version 1", "url": "/v/1", "at": 1766470000, "restore": ("/r", "", BAD)}]
        html = ui.history_body(S, rows, versions, q=BAD, action=BAD)
        self.check(html)
        self.assertEqual(html.count("Restaurer…"), 1)           # jamais sur la version actuelle
        entry = ui.entry_body({"at": 1766470000, "user": "x", "action": "y", "details": {"diff": BAD, "k": {"v": BAD}, "deploy": {"batch": "b", "steps": [
            {"node": "a", "action": "nginx -t", "ok": False, "output": BAD}], "error": BAD}}})
        self.check(entry)
        self.check(ui.version_body(S, BAD, [("a", BAD), ("b", [("x", BAD, "")]), ("c", [])], restore=("/r", "", "Sûr ?", BAD)))


if __name__ == "__main__":
    unittest.main()

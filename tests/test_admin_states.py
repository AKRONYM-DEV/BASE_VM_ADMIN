"""Couleurs du menu Administration : une seule règle pour les trois produits."""
import unittest

from base_vm_admin import admin_states as st, common_ui

NOW = 1_800_000_000
DAY = 86400


class Rules(unittest.TestCase):
    def kind(self, state):
        self.assertTrue(state[1])
        return state[0]

    def test_colours(self):
        for expected, state in (
                ("ok", st.https("soc", NOW + 90 * DAY, now=NOW)), ("todo", st.https("soc", NOW + 20 * DAY, now=NOW)),
                ("err", st.https("soc", NOW + 3 * DAY, now=NOW)), ("err", st.https("soc", NOW - DAY, now=NOW)), ("err", st.https()),
                ("todo", st.https("soc", NOW + 900 * DAY, self_signed=True, now=NOW)), ("ok", st.https("soc")),
                ("ok", st.feature(True)), ("info", st.feature(False)), ("err", st.acm(2, 1)), ("ok", st.acm(1)), ("info", st.acm(0)),
                ("todo", st.access(3, opened=True)), ("todo", st.access(0)), ("ok", st.access(2)),
                ("todo", st.network("x", pending=True)), ("ok", st.network("192.0.2.1")),
                ("todo", st.users(2, ["admin"])), ("ok", st.users(2, [])),
                ("ok", st.security(True, ["a"])), ("todo", st.security(False, ["a"])), ("ok", st.security(False, [])),
                ("err", st.security(True, [], ("err", "x"))), ("ok", st.security(True, [], ("ok", "x"))),
                ("ok", st.ssh(True)), ("todo", st.ssh(False)),
                ("ok", st.alerts(["Teams"])), ("todo", st.alerts([])), ("todo", st.alerts(["Teams"], ["warning"])),
                ("err", st.alerts(["Teams"], ["warning", "critical"])),
                ("todo", st.backups(None)), ("todo", st.backups("k")), ("err", st.backups("k", NOW, failed=True, now=NOW)),
                ("ok", st.backups("k", NOW - DAY, now=NOW)), ("todo", st.backups("k", NOW - 9 * DAY, now=NOW)),
                ("ok", st.updates("1.0")), ("todo", st.updates("1.0", available="v1.1")), ("todo", st.updates("1.0", reboot=True)),
                ("todo", st.updates("1.0", security=2)), ("todo", st.updates("1.0", checked=False)), ("err", st.updates("1.0", failed=True)),
                ("info", st.cortex()), ("ok", st.cortex("cortex 9")), ("err", st.cortex("cortex 9", failed=True)),
                ("ok", st.vault(False, automatic=True)), ("err", st.vault(True)), ("err", st.vault(False, reachable=False))):
            self.assertEqual(self.kind(state), expected, state)
        self.assertEqual(st.updates("v1.0", available="v1.1")[1], "Version 1.1 disponible")
        self.assertEqual(st.backups("k", "2027-01-15T08:00:00+00:00", now=NOW)[0], "ok")

    def test_unreadable_is_never_green(self):
        states = st.collect({"https": lambda: {}["x"], "ssh": lambda: st.ssh(True), "dns": lambda: None})
        self.assertEqual(states, {"https": st.UNREADABLE, "ssh": ("ok", "Clé uniquement")})

    def test_same_legend_and_colours_in_every_product(self):
        for product in ("ACM", "ARP", "AKROSOC"):
            page = common_ui.product_admin_tiles(product, states={"ssh": st.ssh(False)})
            self.assertEqual(page.count('class="muted small state-legend"'), 1)
            self.assertIn('<span class="state todo">Mot de passe accepté</span>', page)
        self.assertNotIn("state-legend", common_ui.product_admin_tiles("ACM", cluster=True, passive=True))
        css = common_ui.asset("common.css")[0].decode()
        neutral = css.split(".admin-screen .tag {", 1)[1].split("}", 1)[0]
        self.assertNotIn("wine", neutral)                     # neutre = gris, jamais pris pour un problème


if __name__ == "__main__":
    unittest.main()

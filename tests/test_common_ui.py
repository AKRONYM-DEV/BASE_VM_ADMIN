import hashlib
import unittest
from base_vm_admin import common_ui as ui


class CommonUI(unittest.TestCase):
    def test_reference_assets(self):
        for name, digest in (
            ("style.css", "dce91b29fb776862841abb6fdb11a7fa46500456742f2e014287c1aad5c88ec8"),
            ("akronym.svg", "ef81a05ac5fbacf3d5fa7da88eb3bc49059e1d06a15dbd3bd8852fb97d515621"),
        ):
            content, _ = ui.asset(name)
            self.assertEqual(hashlib.sha256(content).hexdigest(), digest)
        for name in ("../common_ui.py", "arbitrary.js", "/etc/passwd"):
            with self.assertRaises(ValueError):
                ui.asset(name)

    def test_shared_document_and_login(self):
        kwargs=dict(product="Test",name="AKRONYM <Test>",subtitle="Nœud unique",version="1",
                    node="<node>",sections=(("admin","/admin","Administration"),),active="admin")
        page=ui.document("Administration","<p>Contenu</p>",csrf='x"y',user="<admin>",**kwargs)
        for item in ('class="topbar"','src="/static/akronym.svg"','href="/static/style.css"',
                     'href="/admin" aria-current="page"','class="version"','value="x&quot;y"',
                     '&lt;admin&gt;','&lt;node&gt;', 'action="/logout"'):
            self.assertIn(item,page)
        self.assertNotIn("<admin>",page)
        login=ui.document("Connexion",'<form class="login"></form>',**kwargs)
        self.assertIn('class="login-body"',login)
        self.assertNotIn('class="app-tabs"',login)
        self.assertNotIn('action="/logout"',login)

    def test_admin_order_and_disabled(self):
        grid=ui.admin_tiles({"https":"/admin/https","updates":"/admin/updates"},
                            descriptions={"https":"<unsafe>"})
        self.assertIn('href="/admin/https"',grid)
        self.assertIn('href="/admin/updates"',grid)
        self.assertEqual(grid.count('href='),2)
        self.assertEqual(grid.count('aria-disabled="true"'),len(ui.ADMIN_ITEMS)-2)
        self.assertIn("Non intégré",grid)
        self.assertIn("&lt;unsafe&gt;",grid)
        self.assertLess(grid.index("Réseau"),grid.index("Connexion SSO"))
        self.assertLess(grid.index("SSH"),grid.index("Version et mises à jour"))
        for bad in ("//other.example","https://other.example","/\\other.example"):
            with self.assertRaises(ValueError):
                ui.admin_tiles({"https":bad})

    def test_components_for_other_products(self):
        header=ui.chrome_header("ACP","Nom <test>","Description",badge='<span id="node">nœud</span>')
        self.assertIn("Nom &lt;test&gt;",header)
        self.assertIn('id="node"',header)
        grid=ui.admin_tiles({"https":"/admin/https","acm":"/admin/acm"},hidden=("acm",),
                            annotations={"https":'<span class="scope-badge">Local</span>'},show_unavailable=False)
        self.assertIn('class="tiles admin-grid"',grid)
        self.assertIn("scope-badge",grid)
        self.assertNotIn("/admin/acm",grid)
        self.assertNotIn("Non intégré",grid)
        self.assertIn(".topbar {",ui.shell_css())
        self.assertIn(".admin-grid",ui.shell_css())
        self.assertNotIn(".traffic-kpis",ui.shell_css())

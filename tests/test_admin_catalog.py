import re
import unittest
from base_vm_admin import admin_catalog as catalog, common_ui, admin_pages as pages, access_policy, network, oidc
from base_vm_admin import admin_operations as operations, notifications


class Catalog(unittest.TestCase):
    def test_matrix(self):
        for p in catalog.PRODUCTS:
            routes=catalog.route_map(p)
            for key in ("ssh","dns","cortex","alerts","backups","updates","network","https","support","security","users"):
                self.assertIn(key,routes,(p,key))
        arp=catalog.route_map("ARP")
        acm=catalog.route_map("ACM")
        soc=catalog.route_map("AKROSOC")
        self.assertEqual(len(arp),19)
        self.assertEqual(len(acm),20)
        self.assertEqual(len(soc),17)
        self.assertIn("edl",arp);self.assertIn("akrosoc",arp)
        for profile in (acm,soc):
            self.assertNotIn("edl",profile);self.assertNotIn("akrosoc",profile)
        for key in ("pki_admins","acme_authorities","vault","audit"):
            self.assertIn(key,acm)
            self.assertNotIn(key,arp);self.assertNotIn(key,soc)
        self.assertNotIn("acm",acm)
        self.assertIn("acm",arp);self.assertIn("acm",soc)
        self.assertNotIn("sync",acm);self.assertNotIn("ha",acm)
        cluster=catalog.route_map("ACM",cluster=True)
        self.assertEqual(set(cluster)-set(acm),{"sync","ha"})
        self.assertEqual(catalog.route_map("AKROSOC",cluster=True),soc)
        self.assertIn("sso",soc)
        self.assertIn("sso",[e.item.key for e in catalog.entries("AKROSOC",include_missing=True)])
        self.assertNotIn("edl",[e.item.key for e in catalog.entries("AKROSOC",include_missing=True)])

    def test_roles_and_only_real_routes(self):
        reader=catalog.route_map("ARP",role="reader")
        self.assertEqual(set(reader),{"acm","alerts","history","security","cortex","dns","edl"})
        self.assertEqual(catalog.route_map("ACM",role="reader"),{})
        self.assertEqual(catalog.route_map("AKROSOC",role="reader"),{})
        self.assertEqual(catalog.route_map("ARP",role="administrator"),{})
        with self.assertRaises(ValueError): catalog.route_map("unknown")
        for p in catalog.PRODUCTS:
            for c in (False,True):
                body=common_ui.product_admin_tiles(p,cluster=c)
                self.assertEqual(set(re.findall(r'href="([^"]+)"',body)),set(catalog.route_map(p,cluster=c).values()))
                self.assertNotIn("Non intégré",body)
        self.assertIn("Versions et audit",common_ui.product_admin_tiles("AKROSOC"))
        self.assertNotIn("Non intégré",common_ui.product_admin_tiles("AKROSOC",include_missing=True))
        self.assertNotIn("EDL",common_ui.product_admin_tiles("AKROSOC",include_missing=True))
        self.assertNotIn("/admin/ssh",common_ui.product_admin_tiles("ARP",role="reader"))
        passive=common_ui.product_admin_tiles("ACM",cluster=True,passive=True)
        self.assertIn("Disponible ici",passive)
        self.assertIn("Via primaire",passive)
        self.assertIn("/admin/synchronisation",passive)
        with self.assertRaises(ValueError): common_ui.product_admin_tiles("ACM",passive=True)

    def test_state_and_badge(self):
        body=common_ui.product_admin_tiles("ARP",route_states={"/admin/https":("ok","<valid>")},
                                           annotations={"https":'<span class="scope-badge">Local</span>'})
        self.assertIn("&lt;valid&gt;",body)
        self.assertIn("scope-badge",body)


class CommonPages(unittest.TestCase):
    s={"csrf":'abc"<'}
    def test_dns_fields_and_escaping(self):
        html=pages.dns_body(self.s,{"name":"<bad>","port":"5353","node":"pair","recursive":"0","type":"AAAA"},
                           {"answer":[{"name":"<a>","type":"A","ttl":10,"value":"<script>"}]},nodes=("local","pair"))
        for token in ('name="node"','name="recursive"','name="port"','value="5353"','value="pair" selected',
                      '&lt;script&gt;','&lt;bad&gt;','abc&quot;&lt;'):
            self.assertIn(token,html)
        self.assertNotIn("<script>",html)
        self.assertNotIn('name="node"',pages.dns_body(self.s))

    def test_sso_and_access_contract(self):
        config={"enabled":True,"issuer":"https://idp.example.test","client_id":"test",
                "secret":"PRIVATE","client_secret":"PRIVATE","allowed_groups":["<group>"],"reader_groups":["read"]}
        html=pages.sso_body(self.s,config,redirect_uri="https://app.example.test/login/sso/callback",has_secret=True,readers=True)
        self.assertNotIn("PRIVATE",html)
        self.assertIn("name=\"reader_groups\"",html)
        self.assertIn("&lt;group&gt;",html)
        form=pages.sso_body(self.s,config,redirect_uri="https://app.example.test/login/sso/callback",has_secret=True,
                            confirmation='<input name="current">')
        self.assertNotIn('name="reader_users"',form)
        self.assertIn('name="current"',form)
        access=pages.access_body(self.s,{"mode":"restricted","stamp":"<stamp>","networks":["192.0.2.0/24"]},client="192.0.2.1",
                                 confirmation='<input name="code">')
        self.assertIn('name="stamp" value="&lt;stamp&gt;"',access)
        self.assertIn('name="code"',access)
        self.assertIn('192.0.2.0/24',access)
        proxy=pages.proxy_access_body(self.s,{"access":{"admin_networks":["192.0.2.0/24"]},"ports":[80,443,8443]},client="192.0.2.2",port=8443)
        for name in ("admin_networks","client_networks","internal_networks","force"):
            self.assertIn(f'name="{name}"',proxy)
        self.assertEqual(access_policy.parse_networks("192.0.2.0/24 192.0.2.0/24"),["192.0.2.0/24"])
        with self.assertRaises(ValueError): access_policy.parse_networks("192.0.2.3/24")

    def test_network_shared_validation_and_commands(self):
        cfg=network.validate({"node1_ip":"192.0.2.10","prefix":"24","gateway":"192.0.2.1","dns1":"192.0.2.53"},False)
        cmd=network.nm_commands("test",cfg,1)[0]
        self.assertIn("192.0.2.10/24",cmd)
        self.assertIn("192.0.2.53",cmd)
        with self.assertRaises(network.NetError):
            network.validate({"node1_ip":"192.0.2.10","prefix":"24","gateway":"198.51.100.1","dns1":"192.0.2.53"},False)

    def test_secret_free_html_and_asset(self):
        cfg={"email":{"username":"login","host":"mail.example.test"},"secrets":{"smtp_password":"SECRET!","teams_url":"SECRET!"}}
        html=operations.alerts_body(notifications.merged(cfg),self.s,product="Test",features=("push",),stored={"smtp_password":True})
        self.assertNotIn("SECRET!",html)
        self.assertIn('name="smtp_password"',html)
        self.assertIn('name="teams_url"',html)
        self.assertIn(b"form.admin-upload",common_ui.asset("admin-upload.js")[0])

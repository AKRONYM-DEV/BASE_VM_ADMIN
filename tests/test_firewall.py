import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from base_vm_admin import admin_system as screens, firewall

ROUTE = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nens18\t0000A8C0\t0\t1\t0\t0\t100\t00FFFFFF\nens18\t00000000\t0100A8C0\t3\t0\t0\t100\t00000000\n"
RULE = 'rule family="ipv4" source address="%s" port port="8443" protocol="tcp" accept'


class Firewalld:
    """firewall-cmd simulé : une zone, état immédiat et permanent."""
    def __init__(self, ports="", rules="", target="default", running=True, policy=""):
        self.ports = {False: ports.split(), True: ports.split()}
        self.rules, self.target, self.on, self.policy, self.asked = rules, target, running, policy, []

    def __call__(self, argv, timeout=0, stdin=None):
        if argv[0] == "sshd":
            return 0, "permitrootlogin no\nport 2222\n"
        args, last, keep = argv[1:], argv[-1], "--permanent" in argv
        self.asked.append(args)
        if last == "--state":
            return (0, "running") if self.on else (252, "not running")
        if last.startswith("--get-zone-of-interface="):
            return (0, "public\n") if last.endswith("ens18") else (2, "no zone")
        if last.startswith("--add-port="):
            self.ports[keep].append(last.split("=")[1])
            return 0, "success"
        if last == "--list-rich-rules":
            return 0, self.policy if "--policy=acm-https" in args else self.rules
        return {"--get-default-zone": (0, "home"), "--get-target": (0, self.target), "--list-ports": (0, " ".join(self.ports[keep])),
                "--list-services": (0, "cockpit ssh"), "--get-policies": (0, "acm-https allow-host-ipv6")}.get(last, (1, "?"))


class Engine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.route = Path(folder.name) / "route"
        self.route.write_text(ROUTE)
        p = patch.object(firewall, "ROUTES", self.route)
        p.start()
        self.addCleanup(p.stop)

    def test_states(self):
        for wall, expected in ((Firewalld(), "closed"), (Firewalld(rules=RULE % "192.0.2.9"), "rules"), (Firewalld("8443/tcp"), "open"),
                               (Firewalld("8000-9000/tcp"), "open"), (Firewalld("8443/udp"), "closed"), (Firewalld(target="ACCEPT"), "open")):
            with patch.object(firewall, "run", wall):
                self.assertEqual(firewall.status(8443)["state"], expected)
        with patch.object(firewall, "run", Firewalld(running=False)):
            self.assertEqual(firewall.status(8443), {"running": False})
            self.assertFalse(firewall.open_port(8443))

    def test_product_policy_is_read(self):
        with patch.object(firewall, "run", Firewalld(policy=RULE % "192.0.2.9")):
            state = firewall.status()
        self.assertEqual(len(state["rules"]), 1)
        self.assertNotIn("state", state)

    def test_default_zone_and_unreadable(self):
        self.route.unlink()
        with patch.object(firewall, "run", Firewalld()):
            self.assertEqual(firewall.zone(), "home")
        with patch.object(firewall, "running", return_value=True), patch.object(firewall, "run", return_value=(1, "")):
            self.assertIn("firewalld", firewall.snapshot()["error"])

    def test_open_now_and_after_reboot(self):
        wall = Firewalld()
        with patch.object(firewall, "run", wall):
            self.assertTrue(firewall.open_port(8443))
            self.assertTrue(firewall.status(8443)["kept"])
        self.assertEqual(wall.ports, {False: ["8443/tcp"], True: ["8443/tcp"]})

    def test_ssh(self):
        with patch.object(firewall, "run", Firewalld()):
            ssh = firewall.ssh_access("/nowhere", "akronym_x_ssh")
        self.assertEqual((ssh.port, ssh.table, ssh.get()["mode"]), (2222, "akronym_x_ssh", "open"))


class Screen(unittest.TestCase):
    WALL = {"running": True, "zone": "public", "port": 8443, "state": "open", "kept": True, "services": ["ssh"], "ports": ["80/tcp"], "rules": []}

    def test_rules_in_plain_words(self):
        rules = [RULE % "192.0.2.0/24", RULE % "198.51.100.7", 'rule family="ipv4" priority="10" port port="443" protocol="tcp" reject',
                 'rule family="ipv4" source address="192.0.2.3" protocol value="vrrp" accept', 'rule family="ipv4" source NOT address="192.0.2.3" service name="ssh" drop',
                 'rule family="ipv4" destination address="192.0.2.1" port port="443" protocol="tcp" accept']
        self.assertEqual(screens.firewall_rules(rules), [
            ("8443/tcp", "autorisé", ["192.0.2.0/24", "198.51.100.7"]), ("443/tcp", "bloqué", ["toutes les adresses IPv4"]),
            ("vrrp", "autorisé", ["192.0.2.3"]), ("SSH (22)", "bloqué", ["sauf 192.0.2.3"]), (rules[5], "", [])])

    def body(self, **wall):
        return screens.firewall_body([("vm", {**self.WALL, **wall})], console="Console", advice={"closed": "Conseil fermé", "kept": "Conseil perdu"})

    def test_states(self):
        self.assertIn("filtré par les réseaux autorisés", self.body())
        self.assertIn("Conseil fermé", self.body(state="closed"))
        self.assertIn("Conseil perdu", self.body(kept=False))
        self.assertIn("firewalld arrêté", self.body(running=False))
        self.assertIn("État illisible", self.body(error="<b>"))
        self.assertIn("&lt;b&gt;", self.body(rules=["<b>"]))
        self.assertIn("laisse tout passer", self.body(everything=True))
        self.assertIn("3 autres règles", self.body(hidden=3))
        self.assertIn("Ouvert à tous les réseaux", screens.firewall_body([("vm", self.WALL)], filtered=False))
        both = screens.firewall_body([("a", self.WALL), ("b", {"error": "panne"})])
        self.assertIn("Pare-feu de la VM – a", both)
        self.assertIn("panne", both)

    def test_ssh(self):
        body = screens.ssh_access_body({"csrf": "x"}, {"mode": "open", "networks": [], "stamp": "abc", "port": 22}, client="192.0.2.4")
        for text in ('name="ssh_networks"', "0.0.0.0/0", 'value="abc"', "192.0.2.4"):
            self.assertIn(text, body)


if __name__ == "__main__":
    unittest.main()

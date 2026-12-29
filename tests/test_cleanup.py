import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from base_vm_admin import admin_states, admin_system as screens, cleanup
from base_vm_admin.system import TaskError


class Rpm:
    """Base de paquets simulée : dépendances, raison d'installation et éditeur."""
    def __init__(self, packages):
        # nom -> (dépendances, raison, éditeur)
        self.packages = {n: (set(v[0]), v[1] if len(v) > 1 else "group", v[2] if len(v) > 2 else "Rocky Enterprise") for n, v in packages.items()}
        self.commands, self.services, self.stops = [], {"nginx.service"}, set()
        self.vm, self.profile = True, ["local", "with-fingerprint", "with-silent-lastlog"]

    def remove(self, names, clean):
        gone = set(names)
        while True:
            more = {n for n, (needs, _, _) in self.packages.items() if n not in gone and needs & gone}
            if clean and not more:
                needed = {d for n, (needs, _, _) in self.packages.items() if n not in gone for d in needs}
                more = {n for n, (_, why, _) in self.packages.items() if n not in gone and why == "dep" and n not in needed}
            if not more:
                return gone
            gone |= more

    def __call__(self, argv, timeout=0, stdin=None):
        self.commands.append(argv)
        if argv[0] == "rpm":
            return 0, "\n".join(self.packages)
        if argv[0] == "systemd-detect-virt":
            return (0 if self.vm else 1), ""
        if argv[0] == "authselect":
            if argv[1] == "disable-feature":
                self.profile.remove(argv[2])
            return 0, " ".join(self.profile)
        if argv[0] == cleanup.PYTHON and argv[3] == cleanup.GRAPH:
            return 0, json.dumps([[n, {"dep": "dependency"}.get(why, why), who, sorted(needs)] for n, (needs, why, who) in self.packages.items()])
        if argv[0] == cleanup.PYTHON:
            return 0, json.dumps([{"remove": [{"name": n, "size": 10, "user": self.packages[n][1] == "user", "vendor": self.packages[n][2]}
                                              for n in sorted(self.remove(names, clean))]} for names, clean in json.loads(stdin)])
        if argv[0] == "dnf":
            for name in argv[argv.index("remove") + 1:]:
                self.packages.pop(name)
            self.services -= self.stops
        if argv[:2] == ["systemctl", "start"]:
            self.services.add(argv[2])
        return 0, ""


BASE = {"cockpit": (["cockpit-ws", "cockpit-bridge"],), "cockpit-ws": (["libweb"],), "cockpit-bridge": ([],), "libweb": ([], "dep"),
        "bash": ([],), "openssh-server": ([],), "nginx": (["libssl"], "user"), "libssl": ([], "dep")}


class Plan(unittest.TestCase):
    def use(self, packages, busy=False):
        rpm = Rpm(packages)
        for p in (patch.object(cleanup, "run", rpm), patch.object(cleanup, "in_use", return_value=busy),
                  patch.object(cleanup, "unit_active", side_effect=lambda u: u in rpm.services), patch.object(cleanup.firewall, "running", return_value=False),
                  patch.object(cleanup, "directory_used", return_value=""), patch.object(cleanup, "pending_tasks", return_value=False),
                  patch.object(cleanup, "stamp", return_value=[]), patch.object(cleanup, "COUNT_CACHE", Path("/proc/absent/x"))):
            p.start()
            self.addCleanup(p.stop)
        return rpm

    def test_targets_and_useless_dependencies(self):
        self.use(BASE)
        plan = cleanup.plan()
        self.assertEqual(plan["remove"], ["cockpit", "cockpit-bridge", "cockpit-ws", "libweb"])
        self.assertEqual((plan["extra"], plan["size"], len(plan["digest"])), (["libweb"], 40, 64))
        self.assertEqual(cleanup.count(), 1)

    def test_clean_vm(self):
        self.use({"bash": ([],), "avahi-libs": ([],), "cups-libs": ([],), "libX11": ([],), "NetworkManager": ([],), "open-vm-tools": ([],)})
        self.assertEqual((cleanup.plan()["components"], cleanup.plan()["digest"], cleanup.count()), ([], "", 0))

    def test_protected_dependency_is_kept_not_blocking(self):
        self.use({**BASE, "cockpit-ws": (["libweb", "polkit"],), "polkit": ([], "dep")})
        plan = cleanup.plan()
        self.assertNotIn("polkit", plan["remove"])
        self.assertIn("libweb", plan["remove"])
        self.assertFalse(plan["components"][0]["blocked"])

    def test_package_needed_by_something_kept_is_not_listed(self):
        """Paquet protégé, choisi, d'un autre éditeur ou hors liste : ce dont il a besoin, même indirectement, reste sans ligne « Conservé »."""
        for needed in ({"nginx": (["bluez"], "user")}, {"agent": (["bluez"], "group", "Palo Alto Networks")}, {"outil": (["bluez"], "user")},
                       {"NetworkManager": (["bluez"],)}, {"tuned": (["lib"],), "lib": (["bluez"], "dep")}, {"agent": (["bluez"], "dep", "Autre")}):
            self.use({**BASE, "bluez": ([],), "iw": ([],), **needed})
            plan = cleanup.plan()
            self.assertEqual({row["key"]: row["packages"] for row in plan["components"] if row["key"] == "radio"}, {"radio": ["iw"]})
            self.assertNotIn("bluez", plan["remove"])
            self.assertIn("cockpit", plan["remove"])
        self.use({**BASE, "tuned": (["iw"],), "iw": ([],)})
        self.assertEqual([row["key"] for row in cleanup.plan()["components"]], ["cockpit"])

    def test_fonts_needed_by_nginx_module_stay(self):
        self.use({**BASE, "gd-devel": (["fontconfig"], "user"), "fontconfig": (["default-fonts-core-sans"], "dep"),
                  "default-fonts-core-sans": (["google-noto-sans-vf-fonts"], "dep"), "google-noto-sans-vf-fonts": ([], "dep"), "dejavu-sans-fonts": ([],)})
        self.assertEqual([r["packages"] for r in cleanup.plan()["components"] if r["key"] == "desktop"], [["dejavu-sans-fonts"]])

    def test_directory(self):
        self.use({**BASE, "sssd": (["sssd-common"],), "sssd-common": (["samba-client-libs"],), "sudo": ([],), "samba-client-libs": ([], "dep")})
        self.assertTrue({"sssd", "sssd-common", "samba-client-libs"} <= set(cleanup.plan()["remove"]))
        with patch.object(cleanup, "directory_used", return_value="membre"):
            plan = cleanup.plan()
            self.assertEqual([r["blocked"] for r in plan["components"] if r["key"] == "directory"], ["membre"])
            self.assertNotIn("sssd", plan["remove"])

    def test_directory_used(self):
        with patch.object(cleanup, "authselect", return_value=["sssd", "with-sudo"]):
            self.assertIn("sssd", cleanup.directory_used())
        for profile in ([], ["local"]):
            with patch.object(cleanup, "authselect", return_value=profile), patch.object(Path, "exists", return_value=False):
                self.assertEqual(cleanup.directory_used(), "")
        with patch.object(Path, "exists", return_value=True):
            self.assertIn("domaine", cleanup.directory_used())
        with patch.object(Path, "exists", return_value=False), patch.object(Path, "read_text", return_value="[sssd]\ndomains = corp.fr\n"):
            self.assertIn("annuaire", cleanup.directory_used())

    def test_physical_machine_keeps_hardware_tools(self):
        rpm = self.use({**BASE, "smartmontools": ([],), "nvidia-gpu-firmware": ([],)})
        self.assertTrue({"smartmontools", "nvidia-gpu-firmware"} <= set(cleanup.plan()["remove"]))
        rpm.vm = False
        self.assertEqual([r["key"] for r in cleanup.plan()["components"]], ["cockpit"])

    def test_fingerprint_disabled_in_pam_first(self):
        rpm = self.use({**BASE, "fprintd-pam": ([],)})
        code, state = self.apply(cleanup.plan()["digest"])
        self.assertEqual((code, rpm.profile), (0, ["local", "with-silent-lastlog"]))
        order = [c[:2] for c in rpm.commands]
        self.assertLess(order.index(["authselect", "disable-feature"]), order.index(["dnf", "-y"]))

    def test_openings(self):
        """Cockpit déjà retiré à la main : sa règle est proposée seule, puis fermée tout de suite et après redémarrage."""
        self.use({"bash": ([],), "openssh-server": ([],)})
        opened = {"ssh", "cockpit", "dhcpv6-client"}
        zones = {False: set(opened), True: set(opened)}

        def call(*args):
            services = zones["--permanent" in args]
            if args[-1].startswith("--remove-service="):
                services.remove(args[-1].split("=")[1])
            return " ".join(sorted(services))
        with patch.object(cleanup.firewall, "running", return_value=True), patch.object(cleanup.firewall, "zone", return_value="public"), \
                patch.object(cleanup.firewall, "call", side_effect=call), patch.object(cleanup, "dhcpv6", return_value=False) as lease:
            plan = cleanup.plan()
            self.assertEqual(([o["service"] for o in plan["openings"]], plan["remove"], len(plan["digest"]), cleanup.count()),
                             (["cockpit", "dhcpv6-client"], [], 64, 1))
            lease.return_value = True                               # adresse reçue en DHCPv6 : règle gardée, l'empreinte change
            self.assertNotEqual(cleanup.plan()["digest"], plan["digest"])
            code, state = self.apply(cleanup.plan()["digest"])
        self.assertEqual((code, state["closed"], state["removed"]), (0, ["Cockpit (9090)"], []))
        self.assertEqual(zones, {False: {"ssh", "dhcpv6-client"}, True: {"ssh", "dhcpv6-client"}})

    def test_count_cached_until_packages_change(self):
        rpm = self.use(BASE)
        with tempfile.TemporaryDirectory() as folder, patch.object(cleanup, "COUNT_CACHE", Path(folder) / "c.json"), \
                patch.object(cleanup, "stamp", return_value=[1, 1]) as stamp:
            self.assertEqual((cleanup.count(), cleanup.count()), (1, 1))
            graphs = lambda: len([c for c in rpm.commands if c[0] == cleanup.PYTHON and c[3] == cleanup.GRAPH])
            self.assertEqual(graphs(), 1)
            stamp.return_value = [2, 2]
            cleanup.count()
            self.assertEqual(graphs(), 2)

    def test_containers_in_use(self):
        self.use({**BASE, "podman": ([],)}, busy=True)
        plan = cleanup.plan()
        self.assertIn("conteneurs existent", [r for r in plan["components"] if r["key"] == "containers"][0]["blocked"])
        self.assertNotIn("podman", plan["remove"])
        self.assertEqual(cleanup.count(), 1)

    def apply(self, digest):
        with tempfile.TemporaryDirectory() as folder, patch("builtins.print"):
            code = cleanup.apply(digest, folder + "/state.json", ["nginx.service", "absent.service"])
            return code, cleanup.read(folder + "/state.json")

    def test_apply_exactly_what_was_shown(self):
        rpm = self.use({**BASE, "gdm": ([],)})
        rpm.stops = {"nginx.service"}                       # un service arrêté par le retrait est relancé
        code, state = self.apply(cleanup.plan()["digest"])
        self.assertEqual((code, state["error"], state["removed"]), (0, "", ["cockpit", "cockpit-bridge", "cockpit-ws", "gdm", "libweb"]))
        self.assertIn(["systemctl", "set-default", "multi-user.target"], rpm.commands)
        self.assertIn(["systemctl", "start", "nginx.service"], rpm.commands)
        self.assertEqual(sorted(rpm.packages), ["bash", "libssl", "nginx", "openssh-server"])

    def test_change_since_display_is_refused(self):
        rpm = self.use(BASE)
        digest = cleanup.plan()["digest"]
        rpm.packages["bluez"] = (set(), "group", "Rocky")
        code, state = self.apply(digest)
        self.assertEqual((code, state["removed"]), (1, []))
        self.assertIn("ont changé", state["error"])
        self.assertFalse([c for c in rpm.commands if c[0] == "dnf"])

    def test_start_checks_digest_and_busy(self):
        self.use(BASE)
        options = {"state": "/s", "unit": "u", "log": "/l", "services": ["nginx.service"]}
        with patch.object(cleanup, "transient") as launch:
            for bad in ("", None, "x; reboot", "a" * 63):
                with self.assertRaises(TaskError):
                    cleanup.start(bad, **options)
            with self.assertRaises(TaskError):
                cleanup.start("a" * 64, busy_units=("nginx.service",), **options)
            launch.assert_not_called()
            cleanup.start("a" * 64, **options)
            self.assertIn("run " + "a" * 64 + " /s nginx.service", launch.call_args.args[2])

    def test_never_listed(self):
        """Aucun motif de la liste ne vise un paquet protégé ou une bibliothèque partagée courante."""
        for name in ("open-vm-tools", "NetworkManager", "NetworkManager-libnm", "linux-firmware", "microcode_ctl", "sudo", "openssh-server", "gcc", "openssl-devel", "nginx",
                     "keepalived", "postgresql-server", "libX11", "cups-libs", "avahi-libs", "glib2", "gnupg2", "python3", "polkit", "nfs-utils",
                     "bluez-libs", "qemu-guest-agent", "traps", "chrony", "git-core", "setroubleshoot-server", "device-mapper-multipath"):
            self.assertEqual(cleanup.matching([name]), {}, name)
        for name in ("systemd-udev", "openssh", "NetworkManager", "kernel-core", "open-vm-tools", "openssl-devel", "make", "tpm2-tss", "linux-firmware"):
            self.assertTrue(cleanup.PROTECTED.fullmatch(name), name)

    def test_unreadable(self):
        with patch.object(cleanup, "run", return_value=(1, "")), patch.object(cleanup, "unit_active", return_value=False):
            self.assertIn("impossible", cleanup.status("/absent", "u")["error"])


class Screen(unittest.TestCase):
    PLAN = {"components": [{"key": "cockpit", "label": "Cockpit", "reason": "r", "packages": ["cockpit"], "blocked": ""}],
            "remove": ["cockpit", "libweb"], "extra": ["libweb"], "size": 2 * 1048576, "digest": "a" * 64}

    def body(self, **state):
        return screens.cleanup_body([("vm", {"running": False, "last": {}, **state})], {"csrf": "x"}, submit=lambda n: ("/go", ""))

    def test_states(self):
        page = self.body(plan=self.PLAN)
        for text in ('value="' + "a" * 64, "2 paquets", "2,0 Mio", "libweb", "Retirer ces composants", 'action="/go"'):
            self.assertIn(text, page)
        self.assertIn("Aucun composant inutile", self.body(plan={**self.PLAN, "components": [], "remove": []}))
        self.assertIn("Nettoyage en cours", self.body(running=True))
        self.assertIn("panne", self.body(error="panne"))
        blocked = {**self.PLAN, "remove": [], "components": [{**self.PLAN["components"][0], "blocked": "<b>"}]}
        self.assertIn("&lt;b&gt;", self.body(plan=blocked))
        self.assertNotIn("Retirer ces composants", self.body(plan=blocked))
        done = self.body(plan=self.PLAN, last={"at": 1, "removed": ["cockpit"], "size": 5, "error": ""})
        self.assertIn("dnf install cockpit", done)
        self.assertIn("en échec", self.body(plan=self.PLAN, last={"at": 1, "removed": [], "error": "dnf"}))

    def test_menu(self):
        self.assertEqual([admin_states.cleanup(*a, **k)[0] for a, k in (((0,), {}), ((2,), {}), ((0,), {"failed": True}), ((0,), {"running": True}))],
                         ["ok", "todo", "err", "info"])


@unittest.skipUnless(os.environ.get("BVA_REAL_DNF") == "1" and os.geteuid() == 0, "VM ou conteneur Rocky jetable requis")
class Real(unittest.TestCase):
    """Avec le vrai dnf : Cockpit et PackageKit sont simulés puis retirés, le reste est intact."""
    def test_real_removal(self):
        subprocess.run(["dnf", "-y", "-q", "install", "cockpit", "PackageKit", "bluez", "openssh-server", "tuned", "sssd"], check=True)
        before = set(cleanup.installed())
        plan = cleanup.plan()
        print(json.dumps({k: plan[k] for k in ("components", "remove", "extra")}, ensure_ascii=False))
        self.assertTrue({"cockpit", "cockpit-ws", "PackageKit", "bluez", "sssd"} <= set(plan["remove"]))
        with tempfile.TemporaryDirectory() as folder:
            script = [cleanup.PYTHON, "-I", cleanup.__file__, "run", plan["digest"], folder + "/state.json", "absent.service"]
            subprocess.run(script, check=True)
            state = cleanup.read(folder + "/state.json")
        self.assertEqual(sorted(before - set(cleanup.installed())), sorted(plan["remove"]))
        self.assertEqual((state["error"], sorted(state["removed"])), ("", sorted(plan["remove"])))
        self.assertEqual(cleanup.plan()["components"], [])


if __name__ == "__main__":
    unittest.main()

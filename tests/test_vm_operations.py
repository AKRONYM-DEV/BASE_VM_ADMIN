import unittest
from unittest import mock

from base_vm_admin import notifications as channels, ssh_actions, vm_inventory
from base_vm_admin.system import TaskError


class Cycle(unittest.TestCase):
    def setUp(self):
        self.config = channels.merged({"email": {"enabled": True}, "teams": {"enabled": True}, "reminder_hours": 24})
        self.ctx, self.sent, self.down = channels.context("X", "vm", "https://x"), [], set()

        def send(name):
            def go(ctx, config, events):
                if name in self.down:
                    raise channels.AlertError("panne")
                self.sent.append((name, [(e[0], e[1]) for e in events]))
            return go
        patch = mock.patch.dict(channels.CHANNELS, {n: send(n) for n in channels.CHANNELS}, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def run_once(self, found, state, now, **more):
        self.sent.clear()
        results, state = channels.cycle(self.ctx, self.config, found, state, now=now, **more)
        return results, state

    def test_each_channel_keeps_its_own_deliveries(self):
        disk = {"disk": ("warning", "Disque")}
        self.down = {"teams"}
        results, state = self.run_once(disk, None, 1000)
        self.assertEqual((results["email"], results["teams"]), ("ok", "panne"))
        self.down = set()
        _, state = self.run_once(disk, state, 1300)
        self.assertEqual(self.sent, [("teams", [("new", "disk")])])             # seul l'envoi raté est refait
        _, state = self.run_once({"disk": ("critical", "Disque")}, state, 1600)
        self.assertEqual({e for _, x in self.sent for e in x}, {("raised", "disk")})
        self.assertEqual(self.run_once({"disk": ("critical", "Disque")}, state, 2000)[0], {})
        _, state = self.run_once({"disk": ("critical", "Disque")}, state, 1600 + 24 * 3600)
        self.assertEqual({e for _, x in self.sent for e in x}, {("reminder", "disk")})
        self.assertEqual(state["since"], {"disk": 1000})
        _, state = self.run_once({}, state, 100000)
        self.assertEqual({e for _, x in self.sent for e in x}, {("resolved", "disk")})
        self.assertEqual(self.run_once({}, state, 100300)[0], {})

    def test_channel_test_and_prtg(self):
        state = {"sent": {"email": {}}}
        self.assertEqual(self.run_once({}, state, 1, only="email"), ({"email": "ok"}, state))
        for name in ("snmp", "inconnu"):
            with self.assertRaises(channels.AlertError):
                self.run_once({}, state, 1, only=name)
        self.config["prtg"].update(enabled=True, interval=5)
        self.config["teams"]["enabled"] = self.config["email"]["enabled"] = False
        with mock.patch.object(channels, "send_push", return_value="ok") as push:
            _, state = self.run_once({"a": ("critical", "A"), "b": ("warning", "B")}, {}, 1000)
            self.run_once({}, state, 1100)                                      # avant l'intervalle : rien
            self.assertEqual(push.call_count, 1)
            self.assertEqual([r["value"] for r in push.call_args[0][1]["prtg"]["result"]], [1, 1])
            push.side_effect = OSError("x")
            self.assertNotEqual(self.run_once({}, state, 2000)[0]["prtg"], "ok")


class SshActions(unittest.TestCase):
    def perform(self, request, accounts=None, hardening=False):
        accounts = accounts or [{"name": "paul", "uid": 1000, "login": True, "sudo": True, "keys": [{"fingerprint": "SHA256:" + "a" * 43}]},
                                {"name": "root", "uid": 0, "login": True, "sudo": True, "keys": []}, {"name": "svc", "uid": 990, "login": True, "sudo": True, "keys": []},
                                {"name": "luc", "uid": 1001, "login": True, "sudo": False, "keys": []}]
        with mock.patch.object(ssh_actions.ssh_admin, "inventory", return_value={"accounts": accounts, "hardening": hardening}), \
                mock.patch.object(ssh_actions, "write_key", side_effect=lambda u, o, v: {"ok": True, "did": (u, o)}) as self.write, \
                mock.patch.object(ssh_actions.ssh_admin, "ensure_access"), mock.patch.object(ssh_actions.ssh_admin, "harden", return_value={"ok": True}) as self.harden:
            return ssh_actions.perform(request, "/etc/ssh/sshd_config.d/00-x.conf", "X")

    def test_only_named_administrators(self):
        for user in ("root", "svc", "luc", "absent", None):
            with self.assertRaises(TaskError):
                self.perform({"operation": "add", "user": user, "public_key": "ssh-ed25519 AAAA"})
        self.assertEqual(self.perform({"operation": "add", "user": "paul", "public_key": "ssh-ed25519 AAAA"})["did"], ("paul", "add"))
        for value in ("a\nb", "-----BEGIN PRIVATE KEY-----", None, "x" * 9000):
            with self.assertRaises(TaskError):
                self.perform({"operation": "add", "user": "paul", "public_key": value})

    def test_never_locks_out(self):
        last = {"operation": "remove", "user": "paul", "fingerprint": "SHA256:" + "a" * 43}
        with self.assertRaises(TaskError):
            self.perform(last, hardening=True)
        self.perform(last)
        with self.assertRaises(TaskError):
            self.perform({"operation": "harden-on"})
        self.perform({"operation": "harden-on", "tested": True})
        self.harden.assert_called_once_with("on", "/etc/ssh/sshd_config.d/00-x.conf")
        with self.assertRaises(TaskError):
            self.perform({"operation": "shell"})


class Inventory(unittest.TestCase):
    def test_akroket_is_known(self):
        self.assertIn("AKROKET", vm_inventory.PRODUCTS)


if __name__ == "__main__":
    unittest.main()

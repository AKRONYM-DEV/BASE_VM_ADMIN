from contextlib import nullcontext
import unittest
from unittest.mock import Mock
from base_vm_admin import diagnostics
from base_vm_admin.system import TaskError

class Diagnostics(unittest.TestCase):
    def test_fixed_probes_and_redaction(self):
        engine=Mock()
        engine.lock.return_value=nullcontext()
        engine.command.return_value=(0,"password=private-value\n")
        rows=diagnostics.snapshot(engine,"network")
        self.assertEqual(len(rows),5)
        self.assertTrue(all("private-value" not in r["detail"] for r in rows))
        self.assertEqual([x.args[0] for x in engine.command.call_args_list],[list(a) for _,a in diagnostics.NETWORK])
        with self.assertRaises(TaskError):
            diagnostics.snapshot(engine,"shell")
    def test_failed_checks_are_not_green(self):
        engine=Mock()
        engine.lock.return_value=nullcontext()
        engine.command.return_value=(127,"")
        rows=diagnostics.snapshot(engine,"verify",services=("test.service",))
        self.assertTrue(all(r["state"]=="unknown" for r in rows))
        engine.command.side_effect=[(0,"Enforcing\n"),(0,"not running"),(0,"active"),(0,"disk"),(0,"time")]
        rows=diagnostics.snapshot(engine,"verify",services=("test.service",))
        self.assertEqual([r["state"] for r in rows],["ok","warn","ok","info","info"])

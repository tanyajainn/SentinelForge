import tempfile
import unittest
from pathlib import Path
from sentinelforge.profiles import deployment_plan, save_plan
from sentinelforge.channels import next_steps
from sentinelforge.advanced import RULE_META

class ProfileTests(unittest.TestCase):
    def test_personal(self):
        self.assertFalse(deployment_plan('personal')['central_upload'])
    def test_enterprise(self):
        plan = deployment_plan('enterprise', 'lab-01')
        self.assertTrue(plan['central_enrollment_required'])
        self.assertFalse(plan['central_upload'])
    def test_invalid(self):
        for mode, alias in [('enterprise', None), ('enterprise', '../x'), ('personal', 'x'), ('unknown', None)]:
            with self.assertRaises(ValueError):
                deployment_plan(mode, alias)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'profile.json'
            save_plan(path, 'personal')
            with self.assertRaises(FileExistsError):
                save_plan(path, 'enterprise', 'lab-01')
    def test_advanced_guidance(self):
        for rule in RULE_META:
            self.assertIn('Do not assume compromise', next_steps(rule)[1])

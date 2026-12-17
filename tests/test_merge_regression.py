"""Guard the combined endpoint implementations following the broken merge."""
import json
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinelforge.campus import render
from sentinelforge.core import Detector, Event, Store
from sentinelforge.windows import EventBatch, fetch


class MergeRegressionTests(unittest.TestCase):
    def test_no_conflict_artifacts_in_package_sources(self):
        root = Path(__file__).resolve().parents[1]
        for package in ("sentinelforge", "agentshield/agentshield"):
            for path in (root / package).rglob("*.py"):
                for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
                    stripped = line.strip()
                    self.assertFalse(
                        stripped.startswith(("<"*7, ">"*7)) or
                        stripped in {"="*7, "feature/unified-security-platform", "main"},
                        f"Conflict artifact: {path}:{number}")

    def test_endpoint_demo_runs_as_cli(self):
        result = subprocess.run(
            [sys.executable, "-m", "sentinelforge", "demo"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("rule", json.loads(result.stdout))

    def test_event_constructor_has_both_parent_fields(self):
        event = Event("Security", 1, 4688, "2026-11-20T12:00:00Z",
                      "Synthetic", "", process_name="example.exe",
                      workstation_name="Desk-A", target_sid="S-1-5-21-1-2-3-1000")
        self.assertEqual(event.process_name, "example.exe")
        self.assertEqual(event.workstation_name, "Desk-A")
        self.assertEqual(event.target_sid, "S-1-5-21-1-2-3-1000")

    def test_windows_keeps_bounds_and_both_xml_field_sets(self):
        row = dict(channel="Security", record_id=10, event_id=4624,
                   timestamp="2026-11-20T12:00:00Z", provider="Test",
                   message="", workstation_name="Desk-A", target_username="Alice",
                   source_ip="8.8.8.8", target_sid="S-1-5-21-1-2-3-1000",
                   process_name="example.exe")
        response = SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(
            {"oldest": 1, "newest": 12, "events": [row]}))
        with patch("sentinelforge.windows.subprocess.run", return_value=response) as call:
            batch = fetch("Security", 0)
        self.assertIsInstance(batch, EventBatch)
        self.assertEqual((batch.oldest, batch.newest), (1, 12))
        self.assertEqual(batch[0].workstation_name, "Desk-A")
        self.assertEqual(batch[0].process_name, "example.exe")
        script = call.call_args.args[0][-1]
        for field in ("NewProcessName", "ScriptBlockText", "WorkstationName",
                      "MemberSid", "TargetSid", "oldestId", "newestId"):
            self.assertIn(field, script)
        for line in script.splitlines():
            self.assertNotIn(line.strip(), {"feature/unified-security-platform", "main", "======="})

    def test_log_reset_clears_both_correlation_generations(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp) / "events.db"))
            try:
                event = Event("Security", 100, 4625, "2026-11-20T12:00:00Z",
                              "Test", "", source_ip="8.8.8.8", target_username="Alice")
                store.ingest_batch("Security", [event], Detector(threshold=3))
                self.assertGreater(store.db.execute(
                    "SELECT count(*) FROM correlation_evidence").fetchone()[0], 0)
                self.assertGreater(store.db.execute(
                    "SELECT count(*) FROM sf_adv_failures").fetchone()[0], 0)
                self.assertEqual(store.reconcile_log_bounds("Security", 100, 1, 2), "reset")
                for table in ("correlation_evidence", "correlation_emissions",
                              "sf_adv_failures", "sf_adv_emission"):
                    self.assertEqual(store.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
            finally:
                store.db.close()

    def test_campus_preserves_dashboard_security_and_absolute_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for alias, timestamp, label in [
                ("one", "2026-11-20T11:00:00+02:00", "OLDER-FINDING"),
                ("two", "2026-11-20T10:00:00+00:00", "NEWER-FINDING")]:
                folder = root / alias
                folder.mkdir()
                (folder / "batch-1.json").write_text(
                    json.dumps([[1, timestamp, "high", label]]), encoding="utf-8")
            html = render(root, ["one", "two"])
            self.assertLess(html.index("NEWER-FINDING"), html.index("OLDER-FINDING"))
            self.assertIn("Security overview", html)
            self.assertIn("base-uri 'none'", html)
            self.assertIn("form-action 'none'", html)

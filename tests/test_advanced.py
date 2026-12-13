"""Regression tests for advanced detection, persistence and SIEM export."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from sentinelforge.core import Detector, Event, Store
from sentinelforge.export_jsonl import export

START = datetime(2026, 12, 13, 14, 0, tzinfo=timezone.utc)


def event(n, eid, channel='Security', seconds=None, **kw):
    return Event(channel, n, eid, (START + timedelta(seconds=n*5 if seconds is None else seconds)).isoformat(),
                 'TestProvider', 'Synthetic event, not a real intrusion', **kw)


def has_rule(alert, rule):
    return alert.rule == rule or any(c["rule"] == rule for c in alert.evidence[0].get("correlations", []))


class AdvancedTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=str(Path(self.temp.name)/'events.sqlite3')
        self.store=Store(self.path)
        self.detector=Detector(threshold=5)

    def tearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    def ingest(self, *events):
        channel=events[0].channel
        return self.store.ingest_batch(channel, list(events), self.detector)

    def test_account_burst(self):
        alerts=[]
        for n in range(1,6):
            alerts += self.ingest(event(n,4625, source_ip='8.8.8.8', target_username='Alice', target_domain='LAB'))
        self.assertEqual(sum(has_rule(a, 'correlation-account-failures') for a in alerts), 1)
        self.assertEqual(sum(has_rule(a, 'correlation-password-spray') for a in alerts), 0)

    def test_spray_five_distinct_users(self):
        alerts=[]
        for n in range(1,6):
            alerts += self.ingest(event(n,4625, source_ip='8.8.8.8', target_username=f'User{n}'))
        self.assertEqual(sum(has_rule(a, 'correlation-password-spray') for a in alerts),1)
        self.assertFalse(any(has_rule(a, 'correlation-account-failures') for a in alerts))

    def test_different_ips_do_not_mix(self):
        alerts=[]
        for n in range(1,6):
            alerts += self.ingest(event(n,4625, source_ip='8.8.8.8' if n%2 else '1.1.1.1',
                                               target_username=f'User{n}'))
        self.assertFalse(any(a.rule.startswith('correlation-') for a in alerts))

    def test_unattributed_and_private_ips_not_correlated(self):
        alerts=[]
        for n in range(1,6):
            alerts += self.ingest(event(n,4625, source_ip='10.0.0.1',target_username=f'User{n}'))
        self.assertFalse(any(a.rule in ('correlation-account-failures','correlation-password-spray') for a in alerts))

    def test_spray_state_survives_restart_and_replay(self):
        for n in range(1,4):
            self.ingest(event(n,4625,source_ip='8.8.8.8',target_username=f'User{n}'))
        self.store.db.close()
        self.store=Store(self.path)
        self.detector=Detector(threshold=5)
        alerts=self.ingest(*[event(n,4625,source_ip='8.8.8.8',target_username=f'User{n}') for n in range(3,6)])
        self.assertEqual(sum(has_rule(a, 'correlation-password-spray') for a in alerts), 1)
        self.assertEqual(self.ingest(event(5,4625,source_ip='8.8.8.8',target_username='User5')),[])

    def test_window_expiry(self):
        self.ingest(*[event(n,4625,source_ip='8.8.8.8',target_username=f'User{n}') for n in range(1,5)])
        result=self.ingest(event(5,4625,seconds=3600,source_ip='8.8.8.8',target_username='User5'))
        self.assertFalse(any(has_rule(a, 'correlation-password-spray') for a in result))

    def test_process_and_powershell_rules(self):
        a=self.ingest(event(1,4688,parent_process=r'C:\Program Files\Microsoft Office\winword.exe',
                            process_name=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'))
        self.assertTrue(any(x.rule=='process-suspicious-parent' for x in a))
        b=self.ingest(event(2,4688,command_line='vssadmin.exe delete shadows /all /quiet'))
        self.assertTrue(any(x.rule=='process-shadow-deletion' for x in b))
        c=self.ingest(event(1,4104,'Microsoft-Windows-PowerShell/Operational',
                            script_block='(New-Object Net.WebClient).DownloadString($url) | IEX'))
        self.assertTrue(any(x.rule=='powershell-download-execute' for x in c))
        d=self.ingest(event(2,4104,'Microsoft-Windows-PowerShell/Operational',script_block='Write-Host hello'))
        self.assertFalse(d)

    def test_defender_exclusion(self):
        a=self.ingest(event(1,5007,'Microsoft-Windows-Windows Defender/Operational',
                            seconds=10))
        self.assertFalse(any(x.rule=='defender-exclusion-change' for x in a))
        v=event(2,5007,'Microsoft-Windows-Windows Defender/Operational')
        v.message=r'Modified registry value HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp'
        b=self.ingest(v)
        self.assertEqual(sum(x.rule=='defender-exclusion-change' for x in b),1)

    def test_jsonl_export_preserves_history(self):
        self.ingest(event(1,1102))
        out,count=export(self.path,Path(self.temp.name)/'alerts.jsonl')
        rows=[json.loads(x) for x in out.read_text().splitlines()]
        self.assertEqual(count,1)
        self.assertEqual(rows[0]['attack'],['T1070.001'])
        self.assertEqual(rows[0]['rule'],'event-1102')
        with self.assertRaises(ValueError): export(self.path,self.path)

# Extra checks are included in a second class for easy regression selection.
class RepeatAndBackoffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=Store(str(Path(self.temp.name)/'test.sqlite3'))
        self.detector=Detector(threshold=5)

    def tearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    def test_repeats_do_not_count_as_new_spray_accounts(self):
        for n in range(1,6):
            self.store.ingest_batch('Security', [event(n,4625,source_ip='8.8.8.8',target_username=f'U{n}')],self.detector)
        total=[]
        for n in range(6,11):
            total += self.store.ingest_batch('Security', [event(n,4625,source_ip='8.8.8.8',target_username='U1')],self.detector)
        self.assertFalse(any(has_rule(a, 'correlation-password-spray') for a in total))


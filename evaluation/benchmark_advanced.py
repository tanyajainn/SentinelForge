"""Reproducible *synthetic* regression benchmark for advanced logon correlations.

Run from the checkout: python -m evaluation.benchmark_advanced
This is not an Atomic Red Team or production false-positive study.
"""
import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinelforge.core import Event, Store, Detector

START=datetime(2026,12,13,14,0,tzinfo=timezone.utc)


def generate(kind):
    events=[]
    def add(n, seconds, user, ip):
        events.append(Event('Security',n,4625,(START+timedelta(seconds=seconds)).isoformat(),
                            'SyntheticBenchmark','Generated authentication failure',
                            target_username=user,source_ip=ip))
    if kind=='bruteforce':
        for n in range(1,6): add(n,n*6,'Alice','8.8.8.8')
    elif kind=='spray':
        for n in range(1,6): add(n,n*6,'User'+str(n),'8.8.8.8')
    elif kind=='benign':
        for n in range(1,5): add(n,n*6,'Alice','8.8.8.8')
    elif kind=='separated':
        for n in range(1,6): add(n,n*6,'User'+str(n),'8.8.8.8' if n%2 else '1.1.1.1')
    elif kind=='expired':
        for n in range(1,5): add(n,n*6,'Alice','8.8.8.8')
        add(5,3600,'Alice','8.8.8.8')
    elif kind=='private':
        for n in range(1,6): add(n,n*6,'User'+str(n),'10.1.1.1')
    return events


def evaluate():
    scenarios={
        'bruteforce':{'correlation-account-failures'},
        'spray':{'correlation-password-spray'},
        'benign':set(),
        'separated':set(),
        'expired':set(),
        'private':set(),
    }
    rows=[]
    with tempfile.TemporaryDirectory() as folder:
        for label,expected in scenarios.items():
            path=str(Path(folder)/(label+'.sqlite3'))
            store=Store(path)
            try:
                alerts=store.ingest_batch('Security',generate(label),Detector(threshold=5))
                rules={r for a in alerts for r in [a.rule]+[c['rule'] for c in a.evidence[0].get('correlations', [])] if r in ('correlation-account-failures','correlation-password-spray')}
                rows.append({'scenario':label,'expected':sorted(expected),'observed':sorted(rules),
                             'pass':rules==expected})
            finally:
                store.db.close()
    return {'dataset':'synthetic','scenarios':len(rows),'passed':sum(r['pass'] for r in rows),
            'failed':sum(not r['pass'] for r in rows),'cases':rows}


if __name__=='__main__':
    result=evaluate()
    print(json.dumps(result,indent=2))
    if result['failed']:
        raise SystemExit(1)

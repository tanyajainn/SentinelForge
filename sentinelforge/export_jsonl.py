"""Read-only JSON Lines export for SIEM ingestion; no schema migrations."""
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from .advanced import RULE_META

# Small curated mapping; unmapped rules are explicitly left unmapped.
LEGACY_ATTACK = {
    'event-1102': 'T1070.001', 'event-4719': 'T1562.002',
    'event-4697': 'T1543.003', 'event-7045': 'T1543.003',
    'event-4720': 'T1136.001', 'event-4732': 'T1098',
    'event-4728': 'T1098', 'event-4698': 'T1053.005',
    'event-5001': 'T1562.001', 'event-5007': 'T1562.001',
    'correlation-logon-success': 'T1110',
    'correlation-new-privileged-account': 'T1098',
    'event-4625-source': 'T1110', 'event-4625': 'T1110',
}


def export(db_path, output_path=None):
    source = Path(db_path).resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if output_path is None:
        directory = source.parent / 'exports'
        output_path = directory / ('SentinelForge-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f') + '.jsonl')
    output = Path(output_path).resolve()
    if output in {source, Path(str(source) + '-wal'), Path(str(source) + '-shm'), Path(str(source) + '-journal')}:
        raise ValueError('Output destination conflicts with SQLite database')
    output.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)
    db.execute('PRAGMA query_only=ON')
    count = 0
    temp = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=output.parent, delete=False) as stream:
            temp = Path(stream.name)
            for alert_id, timestamp, severity, rule, payload in db.execute(
                    'SELECT id,timestamp,severity,rule,payload FROM alerts ORDER BY id'):
                obj = json.loads(payload)
                evidence = obj.get('evidence') or []
                ev = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
                technique = RULE_META.get(rule, (None, LEGACY_ATTACK.get(rule), None))[1]
                item = {
                    'schema': 'sentinelforge.alert.v1', 'alert_id': alert_id,
                    'timestamp': timestamp, 'severity': severity, 'rule': rule,
                    'rule_id': RULE_META.get(rule, (None,))[0], 'attack': sorted(set(([technique] if technique else []) + [c['attack_id'] for c in ev.get('correlations', [])])),
                    'title': obj.get('title'), 'host': ev.get('host') or ev.get('workstation_name'),
                    'user': ev.get('target_username'), 'src_ip': ev.get('source_ip'),
                    'event_id': ev.get('event_id'), 'channel': ev.get('channel'),
                    'record_id': ev.get('record_id'), 'evidence': evidence,
                }
                stream.write(json.dumps(item, ensure_ascii=False, separators=(',', ':')) + '\n')
                count += 1
        os.replace(temp, output)
    finally:
        db.close()
        if temp is not None:
            temp.unlink(missing_ok=True)
    return output, count

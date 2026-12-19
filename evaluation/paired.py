"""Offline developer fixtures, one labelled positive and one benign episode per rule."""
import json
from dataclasses import replace, asdict
from xml.etree import ElementTree as ET
from pathlib import Path
from time import perf_counter
import tracemalloc
from .detection_coverage_v2 import Case, cases, ev, run_events, RULE_META, LEGACY_ATTACK
from sentinelforge.policy import load
from sentinelforge.core import Event, Store, Detector


def extra():
    for name,num,attrs,note in [
        ('rdp',4624,dict(logon_type=10),'Approved remote support'),
        ('special',4672,dict(subject_sid='S-1-5-21-10-11-12-1001'),'Authorized administrator'),
        ('session',21,dict(remote_address='192.0.2.1'),'Session reconnect'),
        ('runkey',4657,dict(object_name=r'\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run'),'Software installer'),
        ('wmi',5861,{},'Management tooling'),
        ('encoded',4103,dict(payload='FromBase64String('),'Data conversion'),
        ('binary',4688,dict(process_name='mshta.exe',command_line='https://example.invalid'),'Approved legacy workflow'),
        ('burst',4625,dict(target_username='demo',workstation_name='pc',status='0xc000006d',sub_status='0xc000006a',logon_type=3),'Stale credentials')]:
        pos=tuple(ev(num,n,**attrs) for n in range(1,6 if name=='burst' else 2))
        neg=(ev(5857),) if name=='wmi' else (ev(num),)
        yield Case('context-'+name,str(num),'Synthetic indicator',note,pos,neg)


def xml_roundtrip(event):
    root=ET.Element('Event',xmlns='http://schemas.microsoft.com/win/2004/08/events/event')
    system=ET.SubElement(root,'System')
    fields=asdict(event)
    for key,tag in [('event_id','EventID'),('record_id','EventRecordID'),('channel','Channel')]:
        ET.SubElement(system,tag).text=str(fields.pop(key))
    ET.SubElement(system,'TimeCreated',SystemTime=fields.pop('timestamp'))
    ET.SubElement(system,'Provider',Name=fields.pop('provider'))
    data=ET.SubElement(root,'EventData')
    for k,v in fields.items():
        if v is not None:
            ET.SubElement(data,'Data',Name=k).text=str(v)
    tree=ET.fromstring(ET.tostring(root))
    values={x.get('Name'):x.text or '' for x in tree.findall('{*}EventData/{*}Data')}
    sys=tree.find('{*}System')
    return Event(sys.findtext('{*}Channel'),int(sys.findtext('{*}EventRecordID')),int(sys.findtext('{*}EventID')),sys.find('{*}TimeCreated').get('SystemTime'),sys.find('{*}Provider').get('Name'),**values)


def matrix():
    mapping={**LEGACY_ATTACK,**{k:v[1] for k,v in RULE_META.items()},**{r['id']:r['attack'] for r in load()}}
    lines=['# Synthetic Windows coverage','','One positive and one benign episode per row. Precision and recall apply only to this deliberately small paired set. A benign advisory counts as a false positive for this decision task. ATT&CK associations are provisional.','',
           '|Rule|ATT&CK|TP|FP|FN|TN|Precision|Recall|Benign example or noise source|','|---|---|---|---|---|---|---|---|---|']
    hits=noise=total=0
    for row in [*cases(),*extra()]:
        p,b=[row.rule in run_events([xml_roundtrip(e) for e in episode],True) for episode in (row.positive,row.benign)]
        hits+=p
        noise+=b
        total+=len(row.benign)
        precision=f'{p/(p+b):.2f}' if p+b else 'undefined'
        lines.append(f'|{row.rule}|{mapping.get(row.rule) or "unassigned"}|{int(p)}|{int(b)}|{int(not p)}|{int(not b)}|{precision}|{int(p)}|{row.benign_label}|')
    lines.extend(['',f'{hits} positive hits. {noise} target-rule false positives across {total} benign input records ({noise*1000/total:.2f} per 1,000). Overlapping non-target alerts excluded.','',
                  '## What we do not detect','','No guarantee for unseen variants, missing audit channels, suppressed events, kernel activity or compromised hosts. AI, health, fleet and macOS are outside this matrix. Native per-rule precision and recall remain unmeasured.'])
    return '\n'.join(lines)+'\n'


def bench(n=10000):
    store=Store(':memory:')
    detector=Detector()
    tracemalloc.start()
    start=perf_counter()
    times=[]
    try:
        for i in range(0,n,500):
            mark=perf_counter()
            store.ingest_batch('Security',[ev(4624,j) for j in range(i+1,min(i+500,n)+1)],detector)
            times.append(perf_counter()-mark)
        return dict(events=n,events_per_second=round(n/(perf_counter()-start)),peak_python_bytes=tracemalloc.get_traced_memory()[1],worst_batch_ms=round(max(times)*1000,2),native_lag='unmeasured')
    finally:
        tracemalloc.stop()
        store.db.close()


if __name__=='__main__':
    Path('docs/COVERAGE.md').write_text(matrix(),encoding='utf8')
    result=bench()
    print(json.dumps(result))
    if result['events_per_second']<500 or result['peak_python_bytes']>64000000:
        raise SystemExit('synthetic regression budget exceeded')

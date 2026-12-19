"""Read Windows Event Log via built-in PowerShell (no third-party dependencies)."""
from __future__ import annotations
import json
import os
import subprocess
from .core import Event


class EventBatch(list):
    """Events and unfiltered Windows log bounds captured in the same poll."""
    def __init__(self, events=(), *, oldest=None, newest=None):
        super().__init__(events)
        self.oldest = oldest
        self.newest = newest


CHANNELS = {
    'Security': [4625, 4624, 4720, 4728, 4732, 4697, 1102, 4719, 4698, 4722, 4726, 4740, 4688, 4657, 4672],
    'System': [7045],
    'Microsoft-Windows-PowerShell/Operational': [4104, 4103],
    'Microsoft-Windows-WMI-Activity/Operational': [5857,5858,5859,5860,5861],
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational': [21,25],
    'Microsoft-Windows-Windows Defender/Operational': [1116, 1117, 1118, 5001, 5007, 5013],
}

def fetch(channel: str, after_id: int, max_events: int = 500) -> list[Event]:
    if type(max_events) is not int or not 1 <= max_events <= 10000 or type(after_id) is not int or after_id < 0:
        raise ValueError('Invalid event bounds')
    if channel not in CHANNELS:
        raise ValueError('Unsupported event channel')
    # Filtering by RecordId must happen *inside* the event-log query.
    # Otherwise -MaxEvents may discard relevant new records before Python sees them.
    # Read oldest first so a cap of max_events never skips an unread event.
    ids = ' or '.join(f'EventID={int(event_id)}' for event_id in CHANNELS[channel])
    xpath = f"*[System[({ids}) and (EventRecordID > {int(after_id)})]]"
    ps = f'''$ErrorActionPreference='Stop'
# Query unfiltered bounds; filtered event IDs alone cannot detect log resets.
try {{
$first = Get-WinEvent -LogName '{channel}' -Oldest -MaxEvents 1 -ErrorAction Stop
$last = Get-WinEvent -LogName '{channel}' -MaxEvents 1 -ErrorAction Stop
$oldestId = [long]$first.RecordId
$newestId = [long]$last.RecordId
}} catch {{
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {{
        $oldestId = $null; $newestId = $null
    }} else {{ throw }}
}}
try {{
$events = @(Get-WinEvent -LogName '{channel}' -FilterXPath '{xpath}' -Oldest -MaxEvents {int(max_events)} -ErrorAction Stop)
}} catch {{
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {{ $events = @() }} else {{
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }}
}}
$records = @($events | ForEach-Object {{
$fields = @{{}}
if ($_.Id -in 4624,4625,4720,4728,4732,1116,1117,1118,4688,4104,4103,4657,4672,21,25) {{
    foreach ($node in ([xml]$_.ToXml()).Event.EventData.Data) {{
        $fields[$node.GetAttribute('Name')] = $node.InnerText
    }}
}}
if ($_.Id -in 21,25) {{ $fields['Address'] = ([xml]$_.ToXml()).Event.UserData.EventXML.Address }}
[pscustomobject]@{{status=$fields['Status'];sub_status=$fields['SubStatus'];subject_sid=$fields['SubjectUserSid'];object_name=$fields['ObjectName'];remote_address=$fields['Address'];payload=$fields['Payload'];workstation_name=$fields['WorkstationName'];target_sid=$fields['TargetSid'];member_sid=$fields['MemberSid'];target_domain=$fields['TargetDomainName'];process_name=$fields['NewProcessName'];parent_process=$fields['ParentProcessName'];command_line=$fields['CommandLine'];script_block=$fields['ScriptBlockText'];source_ip=$fields['IpAddress'];target_username=$fields['TargetUserName'];logon_type=$fields['LogonType'];detection_id=$fields['Detection ID'];action_name=$fields['Action Name'];channel=$_.LogName;record_id=[long]$_.RecordId;event_id=[int]$_.Id;timestamp=$_.TimeCreated.ToUniversalTime().ToString('o');provider=$_.ProviderName;message=($_.Message | Out-String).Trim()}} }})
[pscustomobject]@{{oldest=$oldestId;newest=$newestId;events=$records}} | ConvertTo-Json -Depth 5 -Compress
'''
    child_env = {key: value for key, value in os.environ.items()
                 if key.upper() not in ('SENTINELFORGE_GMAIL_APP_PASSWORD', 'SENTINELFORGE_GMAIL_FROM')}
    p = subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',ps],
                       env=child_env, capture_output=True, text=True, timeout=90,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if p.returncode != 0:
        raise RuntimeError(f'Unable to read {channel}: {p.stderr.strip()[:400]}')
    raw = p.stdout.strip()
    if not raw or raw == 'null':
        return EventBatch()
    data = json.loads(raw)
    # Keep parsing old-shaped responses for mocked collectors and compatibility.
    if isinstance(data, dict) and 'events' in data:
        oldest, newest = data.get('oldest'), data.get('newest')
        rows = data['events'] or []
    else:
        oldest = newest = None
        rows = [data] if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError('Unexpected Windows event response shape')
    if oldest is not None and (type(oldest) is not int or oldest < 0):
        raise ValueError('Invalid oldest RecordID')
    if newest is not None and (type(newest) is not int or newest < 0):
        raise ValueError('Invalid newest RecordID')
    from .attribution import safe_source_ip, safe_logon_type
    from .advanced import internal_source, ipv6_source
    if len(rows)>max_events:
        raise ValueError('Unexpected batch size')
    for r in rows:
        if not isinstance(r,dict) or r.get('channel')!=channel or type(r.get('record_id')) is not int or type(r.get('event_id')) is not int:
            raise ValueError('Invalid event metadata')
        for key,value in r.items():
            if isinstance(value,str):
                r[key]=value[:32768 if key in ('message','script_block','payload','command_line') else 512]
        if r['event_id'] in (4624, 4625):
            # Public IPv4 is still the only response-eligible attribution.
            # Preserve valid internal/IPv6 sources for advisory detection.
            candidate = r.get('source_ip')
            candidate = candidate.strip() if isinstance(candidate, str) and len(candidate) <= 128 else None
            r['source_ip'] = (safe_source_ip(candidate) or internal_source(candidate)
                              or ipv6_source(candidate))
            r['logon_type'] = safe_logon_type(r.get('logon_type'))
            if not r.get('target_username'):
                r['target_username'] = None
        for key in ('workstation_name', 'target_username', 'target_domain', 'target_sid', 'member_sid'):
            if r.get(key):
                r[key] = str(r[key])[:128]
    return EventBatch((Event(**r) for r in rows), oldest=oldest, newest=newest)

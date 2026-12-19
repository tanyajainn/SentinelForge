"""Read-only diagnostics. Never send mail or change host auditing."""
import json
import os
import shutil
import subprocess
from .policy import DEFAULT, load
from .windows import CHANNELS


def validate(config, rules=None):
    load(rules or DEFAULT)
    if config is not None:
        if not isinstance(config,dict) or config.get('mode')!='email' or not isinstance(config.get('email_to'),str) or '@' not in config['email_to'] or not config['email_to'].isprintable():
            raise ValueError('invalid email settings')
        if any(any(word in key.lower() for word in ('password','token','secret')) for key in config):
            raise ValueError('plaintext credentials prohibited')


def check(path):
    issues=[]
    if shutil.disk_usage(path if path.exists() else path.parent).free < 256*1024**2:
        issues.append('low disk space')
    if os.name!='nt':
        issues.append('Windows diagnostics unavailable')
    else:
        for channel in CHANNELS:
            try:
                result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                    "$ErrorActionPreference='Stop'; $l=Get-WinEvent -ListLog $env:SF_LOG; "
                    "if (!$l.IsEnabled -or $l.MaximumSizeInBytes -lt 1048576) {exit 2}; "
                    "if ($l.RecordCount -gt 0) {Get-WinEvent -LogName $env:SF_LOG -MaxEvents 1 | Out-Null}"],
                    env={'SystemRoot':os.environ['SystemRoot'],'SF_LOG':channel,'PATH':os.environ['PATH']},
                    capture_output=True,timeout=20)
                if result.returncode:
                    issues.append('disabled, small or inaccessible log: '+channel)
            except (OSError,subprocess.TimeoutExpired,KeyError):
                issues.append('probe unavailable: '+channel)
        try:
            result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                "$ErrorActionPreference='Stop'; if ((Get-Service EventLog).Status -ne 'Running') {exit 2}; "
                "if ((Get-ScheduledTask -TaskName 'SentinelForge Security Monitor').State -eq 'Disabled') {exit 3}"],
                capture_output=True,timeout=20,env={k:v for k,v in os.environ.items() if k.upper() in ('PATH','SYSTEMROOT','WINDIR','PSMODULEPATH')})
            if result.returncode:
                issues.append('verify EventLog service and scheduled task')
        except (OSError,subprocess.TimeoutExpired):
            issues.append('service probe unavailable')
    return {'healthy':not issues,'issues':issues,'manual':['audit policy','SMTP and webhook reachability','effective ACLs']}

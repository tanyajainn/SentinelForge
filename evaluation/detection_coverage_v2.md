# Windows endpoint detection coverage v2

Synthetic developer-designed fixtures; no commands are executed, no real attacks are simulated, and no live Windows collection is measured.
ATT&CK IDs are candidate associations taken from the repository mappings, not independent ATT&CK certification. Blank mappings intentionally remain unassigned. Benign alerts are not automatically defects for explicitly advisory rules.

Each result is a rule-specific observation; overlapping rules can emit other alerts. Collector path uses mocked PowerShell JSON followed by the real Windows parser and ingestion pipeline, not native Windows acquisition. Malicious contexts are hypothetical.

| Rule | Event ID(s) | ATT&CK (repo mapping) | Malicious-context fixture | Benign fixture | Detector-only | Mock collector → store | VM evidence |
|---|---|---|---|---|---|---|---|
| event-1116 | 1116 | — | Defender flags a threat | Defender flags a harmless test sample or false positive | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-1117 | 1117 | — | Defender remediates a threat | Defender successfully handles an approved test sample | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-1118 | 1118 | — | Threat remediation fails | Remediation of an approved test sample fails | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-5001 | 5001 | T1562.001 | Unauthorized real-time protection disable | Approved maintenance disables protection | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-5013 | 5013 | — | Tampering attempt blocked | Approved administrator setting change blocked | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-5007 | 5007 | T1562.001 | Unexpected protection configuration change | Approved Defender configuration change | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4698 | 4698 | T1053.005 | Unexpected scheduled task | Approved scheduled task | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4722 | 4722 | — | Unauthorized account enablement | Helpdesk enables employee account | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4726 | 4726 | — | Unauthorized account deletion | Approved employee offboarding | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4740 | 4740 | — | Account lockout during attack | Employee forgets password | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4720 | 4720 | T1136.001 | Unauthorized new account | Approved account provisioning | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4728 | 4728 | T1098 | Unauthorized privileged group addition | Approved global group change | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4732 | 4732 | T1098 | Unauthorized privileged group addition | Approved local group change | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4697 | 4697 | T1543.003 | Unexpected service installation | Approved service installation | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-7045 | 7045 | T1543.003 | Unexpected service installation | Approved software update installs a service | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-1102 | 1102 | T1070.001 | Unexpected security log clear | Authorized lab log maintenance | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4719 | 4719 | T1562.002 | Unauthorized audit-policy change | Approved audit-policy maintenance | HIT / benign alert (advisory) | HIT / benign alert (advisory) | Pending |
| event-4625 | 4625 | T1110 | Repeated authentication failures | Single mistyped password | HIT / benign quiet | HIT / benign quiet | Pending |
| event-4625-source | 4625 | T1110 | Repeated authentication failures | Single mistyped password | HIT / benign quiet | HIT / benign quiet | Pending |
| correlation-account-failures | 4625 | T1110.001 | Repeated authentication failures | Single mistyped password | HIT / benign quiet | HIT / benign quiet | Pending |
| internal-account-failures | 4625 | T1110.001 | Repeated authentication failures | Single mistyped password | HIT / benign quiet | MISS / benign quiet | Pending |
| ipv6-account-failures | 4625 | T1110.001 | Repeated authentication failures | Single mistyped password | HIT / benign quiet | MISS / benign quiet | Pending |
| correlation-password-spray | 4625 | T1110.003 | Five distinct accounts fail from same source | Repeated errors by only one account | HIT / benign quiet | HIT / benign quiet | Pending |
| internal-password-spray | 4625 | T1110.003 | Five distinct accounts fail from same source | Repeated errors by only one account | HIT / benign quiet | MISS / benign quiet | Pending |
| ipv6-password-spray | 4625 | T1110.003 | Five distinct accounts fail from same source | Repeated errors by only one account | HIT / benign quiet | MISS / benign quiet | Pending |
| distributed-account-failures | 4625 | T1110.001 | Repeated failures across three sources | Same source only | HIT / benign quiet | HIT / benign quiet | Pending |
| slow-account-failures | 4625 | T1110.001 | Prolonged repeated failures | Isolated failures over time | HIT / benign quiet | HIT / benign quiet | Pending |
| correlation-logon-success | 4625+4624 | T1110 | Failure burst then same account/source success | Success by different account | HIT / benign quiet | HIT / benign quiet | Pending |
| correlation-new-privileged-account | 4720+4728/4732 | T1098 | New account then privileged membership | New account then ordinary membership | HIT / benign quiet | HIT / benign quiet | Pending |
| process-suspicious-parent | 4688 | T1059.001 | Office starts script shell | Office starts ordinary viewer | HIT / benign quiet | HIT / benign quiet | Pending |
| process-shadow-deletion | 4688 | T1490 | Synthetic recovery-deletion indicator | Ordinary process text | HIT / benign quiet | HIT / benign quiet | Pending |
| powershell-obfuscated | 4104 | T1027 | Synthetic encoded-script indicator | Plain script text | HIT / benign quiet | HIT / benign quiet | Pending |
| powershell-download-execute | 4104 | T1059.001 | Inert download and expression keywords | Download keyword alone | HIT / benign quiet | HIT / benign quiet | Pending |
| defender-exclusion-change | 5007 | T1562.001 | Synthetic exclusion change indicator | Ordinary setting change | HIT / benign quiet | HIT / benign quiet | Pending |

## Operational health and contextual events (not included in attack-rule totals)
- 4624 by itself is intentionally quiet; tested as part of logon-success correlation.
- monitor-outage, monitor-recovery and monitor-log-discontinuity are operational signals; see existing collection recovery and log discontinuity tests.
- macOS preview, AI gateway, and synthetic self-test alerts are outside this Windows detection study.

## Evidence gap backlog
- Preserve valid private IPv4 and IPv6 source data through the collector for advisory correlation without widening firewall-response eligibility.
- Evaluate high-noise advisory categories against labelled normal use before attempting suppression.
- Acquire independently labelled, de-identified Windows VM event traces in an authorized lab, keeping raw artifacts private.
- Report results by rule and scenario; do not infer population accuracy, real-world false-positive rates, or ATT&CK coverage from these paired development fixtures.
- Existing coverage files remain unchanged; this is a separate, reproducible snapshot.

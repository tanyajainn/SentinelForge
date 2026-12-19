# Synthetic Windows coverage

One positive and one benign episode per row. Precision and recall apply only to this deliberately small paired set. A benign advisory counts as a false positive for this decision task. ATT&CK associations are provisional.

|Rule|ATT&CK|TP|FP|FN|TN|Precision|Recall|Benign example or noise source|
|---|---|---|---|---|---|---|---|---|
|event-1116|unassigned|1|1|0|0|0.50|1|Defender flags a harmless test sample or false positive|
|event-1117|unassigned|1|1|0|0|0.50|1|Defender successfully handles an approved test sample|
|event-1118|unassigned|1|1|0|0|0.50|1|Remediation of an approved test sample fails|
|event-5001|T1562.001|1|1|0|0|0.50|1|Approved maintenance disables protection|
|event-5013|unassigned|1|1|0|0|0.50|1|Approved administrator setting change blocked|
|event-5007|T1562.001|1|1|0|0|0.50|1|Approved Defender configuration change|
|event-4698|T1053.005|1|1|0|0|0.50|1|Approved scheduled task|
|event-4722|unassigned|1|1|0|0|0.50|1|Helpdesk enables employee account|
|event-4726|unassigned|1|1|0|0|0.50|1|Approved employee offboarding|
|event-4740|unassigned|1|1|0|0|0.50|1|Employee forgets password|
|event-4720|T1136.001|1|1|0|0|0.50|1|Approved account provisioning|
|event-4728|T1098|1|1|0|0|0.50|1|Approved global group change|
|event-4732|T1098|1|1|0|0|0.50|1|Approved local group change|
|event-4697|T1543.003|1|1|0|0|0.50|1|Approved service installation|
|event-7045|T1543.003|1|1|0|0|0.50|1|Approved software update installs a service|
|event-1102|T1070.001|1|1|0|0|0.50|1|Authorized lab log maintenance|
|event-4719|T1562.002|1|1|0|0|0.50|1|Approved audit-policy maintenance|
|event-4625|T1110|1|0|0|1|1.00|1|Single mistyped password|
|event-4625-source|T1110|1|0|0|1|1.00|1|Single mistyped password|
|correlation-account-failures|T1110.001|1|0|0|1|1.00|1|Single mistyped password|
|internal-account-failures|T1110.001|1|0|0|1|1.00|1|Single mistyped password|
|ipv6-account-failures|T1110.001|1|0|0|1|1.00|1|Single mistyped password|
|correlation-password-spray|T1110.003|1|0|0|1|1.00|1|Repeated errors by only one account|
|internal-password-spray|T1110.003|1|0|0|1|1.00|1|Repeated errors by only one account|
|ipv6-password-spray|T1110.003|1|0|0|1|1.00|1|Repeated errors by only one account|
|distributed-account-failures|T1110.001|1|0|0|1|1.00|1|Same source only|
|slow-account-failures|T1110.001|1|0|0|1|1.00|1|Isolated failures over time|
|correlation-logon-success|T1110|1|0|0|1|1.00|1|Success by different account|
|correlation-new-privileged-account|T1098|1|0|0|1|1.00|1|New account then ordinary membership|
|process-suspicious-parent|T1059.001|1|0|0|1|1.00|1|Office starts ordinary viewer|
|process-shadow-deletion|T1490|1|0|0|1|1.00|1|Ordinary process text|
|powershell-obfuscated|T1027|1|0|0|1|1.00|1|Plain script text|
|powershell-download-execute|T1059.001|1|0|0|1|1.00|1|Download keyword alone|
|defender-exclusion-change|T1562.001|1|0|0|1|1.00|1|Ordinary setting change|
|context-rdp|T1021.001|1|0|0|1|1.00|1|Approved remote support|
|context-special|T1078|1|0|0|1|1.00|1|Authorized administrator|
|context-session|T1021.001|1|0|0|1|1.00|1|Session reconnect|
|context-runkey|T1547.001|1|0|0|1|1.00|1|Software installer|
|context-wmi|T1546.003|1|0|0|1|1.00|1|Management tooling|
|context-encoded|T1059.001|1|0|0|1|1.00|1|Data conversion|
|context-binary|T1218|1|0|0|1|1.00|1|Approved legacy workflow|
|context-burst|T1110.001|1|0|0|1|1.00|1|Stale credentials|

42 positive hits. 17 target-rule false positives across 65 benign input records (261.54 per 1,000). Overlapping non-target alerts excluded.

## What we do not detect

No guarantee for unseen variants, missing audit channels, suppressed events, kernel activity or compromised hosts. AI, health, fleet and macOS are outside this matrix. Native per-rule precision and recall remain unmeasured.

# Authoring and testing rules

Copy sentinelforge/rules.json outside the checkout. Use a unique context-prefixed ID, printable title, severity low through critical, provisional ATT&CK ID, a fixed logic selector, threshold (1–1000), suppression seconds (0–86400), and a list of case-insensitive account names. Domain-qualified identities must match exactly. The key uses account, IP or workstation, logon type, status, substatus and remote address. A threshold consumes matching events for the same key within the detector window. Suppression affects this rule only. Rules may overlap with older alerts.

Run python -m sentinelforge config validate --rules PATH then use --rules PATH on scan or watch in an authorized lab. The task uses the bundled policy. Legacy Python rules are separate. Editing a rule ID's logic requires a fresh ID to avoid reusing old state. No arbitrary expressions are evaluated.

Add a matched and unmatched example in evaluation/paired.py, an expected benign explanation, and tests for invalid fields and restart behavior. Review generated COVERAGE.md before merging. WMI 5861 is an advisory subscription signal. Other WMI IDs in the query are contextual. Registry 4657 requires auditing and appropriate SACLs. A type 10 sign-in can be ordinary remote support.

# Baseline audit at a870041

The source snapshot contains 168 Git blobs. All hashes were compared to the upstream tree. Automated text and Python syntax inventory covered the tree. Manual review concentrated on the collection, database, alerting, packaging and evaluation paths. This was a targeted engineering review, not a line-by-line certification.

## Existing path and exposure

- windows.fetch filters named channels by ID and RecordID, reads unfiltered bounds, converts XML event fields to JSON and excludes Gmail environment variables from the PowerShell child. Its event schema lacks Status and SubStatus. The query uses fixed channel names and integer conversions. Rendered messages can vary by language. A capped result count does not limit individual strings.
- Store.ingest_batch uses BEGIN IMMEDIATE, cursor checks and parameterized event values. advanced.detect constructs aggregate fragments from internal choices. The legacy burst fallback shares channel state. Advanced correlations already distinguish private IPv4, IPv6, distributed failures, spraying and slow failures. Success correlation uses a public IP or workstation. Process creation, PowerShell indicators, Defender, service, audit and account changes are covered by the 34-case inventory in evaluation/detection_coverage_v2.py.
- SQLite stores raw alert evidence in the user profile. A user with write access can alter it. Outbox leases reduce simultaneous sends but cannot rule out duplicate SMTP delivery after a crash. channels.py builds mail from alert fields, including dynamic titles. The user context can access credentials. Protect reports and backups as sensitive. The agent appends monitor.log and records exception traces.
- campus.publish writes JSON summaries and heartbeats on a share. ACLs alone do not authenticate those files. enterprise_transport.py already has a separate HTTPS receiver and uploader. AI tool policy depends on trusted host mediation.
- PyInstaller specs collect modules and keyring. build-windows.ps1 installs unpinned packages and makes a portable ZIP. Existing package CI checks multiple operating systems but baseline root unit CI runs on Ubuntu. Windows installation, channel policies, clean upgrade and real mail need separate validation.

## Baseline and priorities

Linux Python 3.12 ran 189 root and 67 nested AgentShield tests successfully. Statement coverage across imported endpoint modules was 70% (core 93%, advanced 98%, windows 90%, CLI 44%). No native collection ran. First isolate identities and expand paired fixtures. Then measure noise, protect evidence, harden delivery, add deployment checks, authenticate fleet data and record unresolved gates.

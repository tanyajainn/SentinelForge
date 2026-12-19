# Release gate for Windows lab operators

Use disposable machines and approved test recipients. Store exact commit, host build, Python, audit configuration, timestamp, outcome and private evidence reference in each row. All rows start pending. Stop rollout on any failure.

|Check|Expected result|Machine / date / result / evidence|
|---|---|---|
|Clean Windows 11 and Server 2022 build|Both EXEs include rules.json, help and demos work, no macOS preview in bundle|Pending|
|Isolated interactive install and silent install|Protected Program Files path, intended limited account, correct PATH, one scanner at next logon|Pending|
|Setup and least privilege|Verify Event Log Readers rights and channel-specific ACLs. Protect profile, DB, logs, configuration and backup directory from other users|Pending|
|Independent event acquisition|Capture each fixture equivalent using authorized benign activity. Verify XML field names, localized hosts, timestamps, audit settings and per-rule triage|Pending|
|Blind spots|Check disabled auditing separately. Denied channel, stopped service, missing task and retention loss must be visible|Pending|
|Load|Measure live event timestamp to ingestion lag, peak RSS, disk usage and backlog under approved workload|Pending|
|Notification|Baseline existing history, use a controlled recipient, verify inbox separately, deny redirects and test expired credentials, rate limits and outage recovery|Pending|
|Recovery|Verify reboot, locked desktop, crash, interrupted upgrade, rollback, uninstall, preserved state and restore from private backup|Pending|
|Fleet|Test signed per-device snapshots, revoked keys, skew, stale cache, replay and share outages on actual SMB|Pending|
|Signing and distribution|Inspect SBOM, check artifact hashes, validate trusted publisher signatures and provenance before distribution|Pending|

Do not run an elevated upgrade against a preexisting user-writable task. Export task XML and preserve a supported SQLite backup before any migration. The installer candidate assumes a dedicated interactive account. Never use it for SYSTEM deployment or as proof of unattended rollout.

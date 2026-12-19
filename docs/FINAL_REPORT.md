# SentinelForge review candidate

**Decision: hold deployment.** This is a local engineering pass based on upstream a870041. Windows acceptance, provider delivery and external review remain open. No changes were pushed upstream. The baseline commit in the patch series is a reconstructed local tree whose 168 file contents matched the upstream Git blob hashes. The initial audit used a whole-tree automated inventory and targeted manual review. A full manual source audit remains incomplete.

## Phase scorecard

|Phase|Changes and actual evidence|Outstanding risk|
|---|---|---|
|0. Audit|189 root and 67 AgentShield tests passed on Linux before edits. Imported endpoint modules had 70% statement coverage.|Native behavior unavailable. See AUDIT.md.|
|1. Detection|Eight JSON-configured context rules, normalized fields, six channel selections, additive schema v1, diagnostic probes and suppression. After resolving one duplicate regression, 194 root tests passed including paired test code.|Legacy fallback can still group unknown sources. Existing rules remain Python. Exact logon context supplements legacy rules. WMI 5861 and RDP fields need native testing. Automatic audit-policy verification, DB/config tamper checks and independent agent heartbeat monitoring are incomplete.|
|2. Evaluation|42/42 positive target hits. 17 benign target hits over 65 benign input records. Linux replay benchmark repeated at 11,664 events/s, 225,148 peak traced bytes and 48.57 ms worst batch for 10,000 synthetic successes.|Constructed normalized XML and mocked collector. Native XML, live lag, representative benign traffic and independent effectiveness unmeasured. Some ATT&CK mappings remain unassigned.|
|3. Reliability|195 root tests passed after rotation, opt-in checked snapshots, SMTP error minimization and stop handling. Existing leases and transactional cursors retained.|No native service implementation, enforced profile ACLs, alert-chain integrity, live DB retention or verified watchdog recovery. Legacy export and credential paths still need privacy review.|
|4. Alerting|198 root tests passed after secondary route work. Mocked TLS SMTP, OAuth rejection, webhook signing, route filtering and retry status. Existing digest, desktop preview and JSONL retained.|No provider acceptance, OAuth renewal, dedicated toast integration, syslog/CEF, global rate budget or generalized deduplication. Secondary routes use one claim per cycle. External delivery can duplicate.|
|5. Packaging|Staged Inno Setup source, task registration, Windows x64 wheel hashes, audit-policy script, Windows matrix and static review workflows. Linux isolated package installation and both demos passed. Doctor reported Windows unavailable on Linux.|No compiled installer, Windows CI result, production signing, verified upgrade/uninstall, per-user purge, unattended SYSTEM support, release attestation or tag publication. No Python 3.10 matrix because upstream requires 3.11+. Review mypy, CodeQL, SBOM and build jobs on GitHub.|
|6. Fleet|199 root tests passed after signed snapshot tests. Altered, wrong-key, stale, future and replayed snapshots rejected. Windows builds request macOS exclusion.|Optional signed mode is separate from legacy unsigned publishing. Latest 100 rows only. Cache rollback and key management need controls. No real SMB test. macOS source remains in its original package for compatibility.|
|7. Documentation and final verification|201 root + 67 AgentShield tests passed. Policy validation and both installed demos passed. Updated operations, architecture, threat model, privacy, templates and coverage.|No live dashboard screenshots. No representative Windows run. Source candidate retains upstream package version, so identify it by patch series and checkout, never by version alone.|

## Coverage gate

Statement coverage on Linux was 941/1,045 (90%) across core, advanced, windows, policy, health, channels, maintenance, routes and signed_campus. This is an aggregate selection. The signed campus module reached only 56%. Across all endpoint modules imported by tests the result was 2,022/2,805 (72%). The 85% aggregate gate therefore holds only for the selected modules. Coverage of all repository code has not been established.

## Reproduction

Run from a disposable checkout using Python 3.12 and coverage.py. The root and nested suites use different discovery roots. Expected failure messages from negative tests can appear alongside a successful unittest exit.

```shell
python -m coverage run -m unittest discover -s tests -q
python -m coverage report --include="*/core.py,*/windows.py,*/advanced.py,*/policy.py,*/health.py,*/maintenance.py,*/routes.py,*/channels.py,*/signed_campus.py" --fail-under=85
python -m coverage report --include="sentinelforge/*"
python -m evaluation.paired
python -m sentinelforge config validate
python -m sentinelforge demo
python -m sentinelforge.unified_demo
cd agentshield
python -m unittest discover -s tests -q
```

No separate performance runs were made for phases 0, 1 or 3–7. The paired benchmark was repeated after implementation. Review VALIDATION.md before any use outside an isolated test environment. Code-signing requires an approved publisher certificate held outside the checkout. Sign both executables before compiling the installer, then sign the installer, timestamp signatures, verify the trust chain and regenerate hashes. Do not publish unsigned review artifacts as trusted releases.

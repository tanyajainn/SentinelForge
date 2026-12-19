# Operating SentinelForge

For setup and migration of the Windows installation, see [HARDENING.md](../HARDENING.md) and the [upgrade preflight](UPGRADE_PREFLIGHT.md). Python 3.11+ is required. The Windows installation must be explicitly configured; extracting an archive alone does not add commands to PATH.

## Windows command reference

| Command | Behavior |
|---|---|
| `sentinelforge status` | Shows installed status and email outbox counts |
| `sentinelforge scan --local-only` | Collects selected native events once, without endpoint email |
| `sentinelforge self-test` | Queues a synthetic test alert; the configured background agent must process it; confirm inbox arrival separately |
| `sentinelforge demo` | Synthetic failed-logon detection without email |
| `sentinelforge start` / `stop` | Manage the scheduled task |
| `sentinelforge uninstall` | Removes the scheduled task; preserves history and saved credentials |

On a test Windows machine, check task startup at logon, read permissions for every configured channel, a benign native event expected to fire a rule, and the self-test email in the approved recipient inbox. Self-test does not prove native collection.

Event evidence is stored locally under `%USERPROFILE%\SentinelForgeData` by default. Credential Manager stores configured Gmail credentials; email necessarily sends notification contents to the SMTP provider and recipient. Avoid publishing local evidence, config files, credentials, or personal identifiers.

## Reports and campus pilot

Use `python -m sentinelforge pilot-report --from-date YYYY-MM-DD --to-date YYYY-MM-DD` with your dates. See [Campus review](CAMPUS_REVIEW.md) for combining endpoint snapshots.

The campus live view assumes an IT-controlled authenticated, encrypted share, with one write-restricted directory and identity per endpoint. For a lab pilot, use a local test folder instead. Never reuse an endpoint alias for a replacement database.

```powershell
python -m sentinelforge watch --local-only
# In a separate terminal, use the actual provisioned path:
python -m sentinelforge.campus publish "\\IT-SERVER\SentinelForge\LAB-01" --desktop
# On the IT workstation, include the complete roster:
python -m sentinelforge.campus view "\\IT-SERVER\SentinelForge" LAB-01 LAB-02 --out campus-live.html
```

Open the HTML locally. Publisher check-in, collection health and alerts are separate. A reporting device is not necessarily healthy or safe. Retain endpoint databases for missed-alert catch-up.

## macOS preview

From the checkout on a Mac, `python3 -m sentinelforge.macos watch` runs the preview in the foreground. `python3 -m sentinelforge.macos install` from a logged-in GUI session installs the per-user launchd job; maintain the original checkout and interpreter paths. It baselines readable launch configuration files and records changes, not general malware detection. Native deployment requires separate validation.

## AgentShield

From the checkout, run `python -m sentinelforge.unified_demo`. See [AgentShield's README](../agentshield/README.md), [AI trust boundaries](AI_TRUST_BOUNDARIES.md), and [AI classification](AI_CONTENT_CLASSIFICATION.md) for design and limitations. Screening is advisory and does not grant execution authority.

## Review candidate

Use Python 3.11+ for source tests. For the executable build use a clean Windows x64 CPython 3.12 environment. Review build-windows.ps1 and requirements-windows.lock. Run the build, then compile installer/SentinelForge.iss with Inno Setup 6. Test SentinelForge-Setup.exe /VERYSILENT /NORESTART in a disposable VM only. The script uses the installer identity and declines SYSTEM. Test /SAVEINF and /LOADINF with no secrets. Check installer logs and task state even if setup returns success. The legacy setup command can repoint a task to a profile path. Do not combine it with this installer.

Start with doctor and config validate. A failed doctor means inspect the reported channels, log capacity and task. Windows audit policy, effective ACLs and remote delivery remain manual. scripts/AuditPolicy.ps1 defaults to Inspect. Enable requires a new protected backup path and changes Logon and Process Creation auditing. Restore replaces the entire local policy from that backup. Review domain policy first. Neither enables all required channels or registry SACLs.

Use a private copy for recovery. With SF_DAILY_BACKUP=1 the running agent makes a compact checked copy at startup and after each 24 hours of uptime, retaining three. Monitor logs rotate at 2 MiB between cycles, with three archives. Stop the task before restoring. Preserve current DB, WAL and SHM together, test quick_check on the backup, restore into a fresh private directory and verify the cursor and outbox before switching. Keep task XML and configuration separately.

### Secondary routes

After a reviewed notification baseline, the agent can read SF_ROUTES as a comma-separated list of smtp,webhook,slack,teams. Each route claims at most one item per cycle. SF_WEBHOOK_URL and SF_WEBHOOK_KEY (at least 32 random bytes represented as text) configure HTTPS delivery. Verify HMAC-SHA256 over ASCII X-SF-Time, a period and the exact body. Check age and deduplicate event.id per endpoint. SF_SLACK_URL and SF_TEAMS_URL expect compatible HTTPS text webhooks. SF_SMTP_HOST, SF_SMTP_USER, SF_SMTP_TO and SF_SMTP_PORT select TLS submission on 465 or 587. Inject SF_SMTP_PASSWORD or an externally refreshed SF_SMTP_OAUTH token via a trusted secret provider. Never commit actual values. SF_WEBHOOK_LEVELS and equivalent route variables default to high,critical. Lower levels become grouped. Check status for exhausted rows. A newly enabled route may process all post-baseline history. Test with synthetic data only.

### Authenticated campus pilot

Use a new protected share root with one directory per alias and a separate private viewer cache with matching folders. Provision independent random 32-byte keys through SF_CAMPUS_ALIAS (replace ALIAS with each exact device name, hex-encoded value). Run python -m sentinelforge.signed_campus publish SHARE LAB --db DATABASE on LAB and python -m sentinelforge.signed_campus view SHARE LAB --cache PRIVATE on the viewer. One viewer per cache. Read PRIVATE/dashboard.html. Version 1 sends the newest 100 summaries every 15 seconds. It rejects ages above 90 seconds, timestamps over 30 seconds ahead and non-increasing timestamps. Protect the viewer cache from rollback. Never fall back to the unsigned campus reader for this workflow. No lossless archival delivery is claimed.

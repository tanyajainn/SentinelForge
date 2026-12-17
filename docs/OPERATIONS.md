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

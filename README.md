# SentinelForge

**Endpoint event monitoring and scoped AI tool security — portfolio research prototype (2.0 RC4).**

SentinelForge collects selected Windows security events, correlates configured patterns, and persists alerts in SQLite. An experimental AgentShield gateway validates tool calls against explicit permissions and records decisions. It is not an antivirus, production EDR, or complete prompt-injection defense.

## Architecture

```mermaid
flowchart TD
    W[Windows event logs] --> C[Cursor-aware collector]
    C --> R[Rules and correlations]
    R --> S[(Local SQLite alerts)]
    S --> N[Notification outbox]
    N --> E[Gmail SMTP]
    S --> D[Reports and campus pilot]
    A[AI tool request] --> G[Scoped authorization and screening]
    G --> T[Approved tool or denial]
    G --> I[Audit and integrated security alerts]
    I --> S
```

## Quickstart

Python 3.11 or newer. In a source checkout:

```powershell
python -m pip install .
sentinelforge --help
sentinelforge demo
sentinelforge-demo
```

Both demos use synthetic data; neither proves native Windows collection or real-world detection coverage. To deploy the Windows collector and configure Gmail credentials, follow [Windows setup and migration](HARDENING.md). Use [the Windows upgrade checklist](docs/UPGRADE_PREFLIGHT.md) before replacing an existing installation.

## Validation

Local release-candidate validation:

- Windows: 256 tests executed, 255 passed, one skipped, zero failures.
- Synthetic Windows detection evaluation: 34 rules covered. Positive fixture detection through the mocked collector improved from 30/34 to 34/34. Real-world detection rates remain unmeasured.
- [Baseline evaluation](evaluation/detection_coverage_v2.md) | [Post-fix evaluation](evaluation/detection_coverage_v2_after.md).
- Unified demo passed from the checkout and from an installed package.
- The 16-case synthetic AI screening benchmark classified 15/16 correctly (93.75% accuracy; one false positive). This is a development benchmark, not an independent evaluation.

These are **local repair-candidate results**. Native Windows collection succeeded across all four configured channels. A clean Python virtual-environment installation and both installed-package demos passed. GitHub Actions for this candidate, real SMTP delivery and deployment on another computer remain unverified. Check [Actions](https://github.com/tanyajainn/SentinelForge/actions) for committed results.

Reproduce the checks:

```powershell
python -m compileall -q sentinelforge agentshield/agentshield
python -m unittest discover -s tests -v
Push-Location agentshield
python -m unittest discover -s tests -v
python -m evaluation.benchmark
Pop-Location
```

## Limits and documentation

- Event rules depend on auditing, permissions and log retention. Zero alerts does not mean the machine is clean.
- AgentShield's pattern screening can miss adversarial inputs. Authorization must remain separate from content classification.
- Campus reporting and macOS launch-configuration collection are previews. Containment is advisory/dry-run by default; do not treat findings as authorization to block traffic.
- Never publish local event databases, credentials, or raw evidence.

[Operations](docs/OPERATIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [AI threat model](agentshield/docs/THREAT_MODEL.md) · [Evaluation limits](docs/EVALUATION_LIMITS.md) · [Release checklist](docs/RELEASE_CHECKLIST.md)

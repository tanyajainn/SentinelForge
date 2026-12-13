# AgentShield

A lightweight, framework-independent security gateway for AI agents.

AgentShield mediates structured tool calls through explicit authorization
policies, sensitive data screening, approval checks and security auditing.

## Features

- Default-deny tool authorization
- Argument schema validation
- Prompt injection screening
- Sensitive data detection
- HTTPS destination allowlisting
- Expiring, single-use approval tokens
- Untrusted tool-output screening
- Persistent SQLite security auditing
- Optional HMAC-SHA256 chained audit records
- Framework-independent structured tool-call adapter
- Reproducible synthetic security evaluation

## Quick start

Requires Python 3.11 or newer.

    python -m examples.demo
    python -m unittest discover -s tests -v
    python -m evaluation.benchmark

## Architecture

AI Agent -> Structured Adapter -> Protected Gateway
-> Policy Checks -> Approval -> Audit -> Tool Execution
-> Output Screening -> Untrusted Result

## Initial evaluation

Synthetic development dataset: 16 samples.

| Metric | Result |
|---|---:|
| Accuracy | 87.5% |
| Precision | 87.5% |
| Recall | 87.5% |
| F1 | 0.875 |
| False positive rate | 12.5% |

These results are from a small hand-crafted dataset and are not
representative of real-world attack detection performance.

## Security limitations

AgentShield is an experimental security prototype, not a sandbox.
All sensitive tool execution must pass through the gateway.

Pattern-based detection is incomplete. Destination policies do not
independently prevent DNS rebinding or unsafe HTTP redirects.
Approval issuance and audit keys must remain inaccessible to agents.
Audit chain truncation requires external checkpoints to detect.
Output screening cannot reverse completed tool side effects.

The adapter is framework-independent; native vendor integrations
and independent adversarial evaluation remain future work.

## Author

Tanya Jain

Cybersecurity student, RIT Dubai.

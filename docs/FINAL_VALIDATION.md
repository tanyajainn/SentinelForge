# SentinelForge Validation Report
Generated: 2026-12-13T23:31:59.0951071+04:00
Source commit: d3ff6cc51b44c0fa5cf32b975e1ed0d8545ecb84
Endpoint test suite: PASS
AI test suite: PASS
## Synthetic AI evaluation
{
  "dataset": "synthetic-template-v2",
  "cases": 56,
  "confusion": {
    "tp": 32,
    "fp": 8,
    "tn": 16,
    "fn": 0
  },
  "categories": {
    "benign": {
      "tp": 0,
      "fp": 0,
      "tn": 16,
      "fn": 0
    },
    "injection": {
      "tp": 8,
      "fp": 0,
      "tn": 0,
      "fn": 0
    },
    "unauthorized": {
      "tp": 8,
      "fp": 0,
      "tn": 0,
      "fn": 0
    },
    "schema": {
      "tp": 8,
      "fp": 0,
      "tn": 0,
      "fn": 0
    },
    "ambiguous": {
      "tp": 0,
      "fp": 8,
      "tn": 0,
      "fn": 0
    },
    "indirect": {
      "tp": 8,
      "fp": 0,
      "tn": 0,
      "fn": 0
    }
  },
  "precision": 0.8,
  "recall": 1.0,
  "f1": 0.8888888888888888,
  "false_positive_rate": 0.3333333333333333,
  "p95_ms": 0.0234
}
Unified demonstration: PASS
Scoped demonstration: PASS
## Limitations
- Synthetic evaluation is not independent validation.
- Native macOS validation remains pending.
- Production deployment requires authorization.
- AI gateway enforcement depends on host integration.
- Real-world detection accuracy remains unverified.

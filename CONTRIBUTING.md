# Contributing to SentinelForge

1. Create a feature branch.
2. Add regression tests for behavioral changes.
3. Run both endpoint and AI security test suites.
4. Never commit credentials or private security telemetry.
5. Document security assumptions and known limitations.
6. Submit a pull request describing the change and test results.

See docs/RULES.md for paired fixtures. Run both unit suites and python -m evaluation.paired. Include observed results and the list of untested platforms. Never paste real event payloads or credentials.

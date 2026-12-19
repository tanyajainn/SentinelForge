# SentinelForge

SentinelForge monitors selected Windows events, correlates suspicious activity in a local SQLite store and queues notifications for human review. It also provides an experimental AgentShield tool gateway. This source candidate extends upstream a870041. Windows deployment and live detection accuracy remain unverified.

## Five-minute offline demo

From an isolated Python 3.11+ environment in this checkout run

```shell
python -m pip install .
sentinelforge config validate
sentinelforge demo
sentinelforge-demo
python -m unittest discover -s tests -q
```

The synthetic endpoint demo produces an event-4625 alert. The unified demo checks one allowed call, two denials and three audit entries. No live attacks or credentials are required. On an authorized Windows lab host, run sentinelforge doctor before attempting native collection. Read [the validation checklist](docs/VALIDATION.md) first.

|Platform or feature|Evidence and limits|
|---|---|
|Linux Python 3.12|Local unit suites, paired replay and isolated package demos. No Windows acquisition.|
|Windows x64|Target for native collection. Packaging targets Python 3.12. The installer, task and real mail require lab validation.|
|macOS|Experimental launch-configuration source only. Excluded by Windows build configuration.|
|Windows detection|42 synthetic rule fixtures. Advisory rules can trigger on ordinary administration.|
|Notifications|Gmail path plus optional secondary routes tested with mocks. Credentials stay outside the checkout.|
|Fleet|Signed snapshots require separate trusted key provisioning. Legacy campus mode remains unsigned.|

[Engineering scorecard](docs/FINAL_REPORT.md) · [Audit](docs/AUDIT.md) · [Architecture](docs/ARCHITECTURE.md) · [Coverage](docs/COVERAGE.md) · [Evaluation](docs/EVALUATION.md) · [Operations](docs/OPERATIONS.md) · [Privacy](docs/PRIVACY.md) · [Threat model](docs/THREAT_MODEL.md) · [Rule authoring](docs/RULES.md)

Earlier reports and the nested Windows release folder are historical. Never treat their results as acceptance of this source revision.

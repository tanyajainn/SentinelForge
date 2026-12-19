# Reproducing the development study

Run python -m evaluation.paired from the checkout. It regenerates COVERAGE.md. Each named rule gets one constructed positive and one benign episode in an isolated store. Inert XML uses Windows-style System and EventData containers with normalized field names. It goes through a mocked PowerShell JSON boundary and real Python collector and ingestion. It cannot validate the native XML query, localized hosts or live EVTX acquisition. The WMI negative uses another event ID. Most new negative examples omit an indicator, which understates realistic benign overlap.

The first Linux Python 3.12 run returned 42 target hits and 17 benign target alerts across 65 benign records. This is an intentionally advisory-heavy mix. Each positive hit is a regression check. The false alert rate here cannot predict a deployment rate. Use an independently labeled holdout before tuning.

The in-memory benchmark builds and processes 10,000 synthetic 4624 events in batches of 500. First run measured 10,294 events/s, 224,898 peak traced Python bytes and 56.96 ms worst batch. The budget of 500 events/s and 64 MB is a coarse smoke gate. It excludes native collection, SQLite disk sync, SMTP, process RSS and live lag. Measure wall-clock lag separately on Windows. Keep generated coverage and benchmark outputs separate from historical results.

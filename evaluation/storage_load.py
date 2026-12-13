"""Local synthetic storage workload; no real endpoint data or network calls."""
import json
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from sentinelforge.core import Store, Alert

def run(n=1000):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)/"load.db"
        store = Store(str(path))
        samples = []
        try:
            start = time.perf_counter()
            for i in range(n):
                t = time.perf_counter_ns()
                store.save_alert(Alert(rule="synthetic-load", severity="low", title="Synthetic load", timestamp=datetime.now(timezone.utc).isoformat(), evidence=[]))
                samples.append((time.perf_counter_ns()-t)/1e6)
            elapsed = time.perf_counter()-start
            assert store.counts()[0] == n
        finally:
            store.db.close()
        reopened = Store(str(path))
        try:
            assert reopened.counts()[0] == n
        finally:
            reopened.db.close()
        return dict(records=n, seconds=elapsed, records_per_second=n/max(elapsed,1e-9), p95_write_ms=sorted(samples)[int(.95*(n-1))], database_bytes=path.stat().st_size, restart_persistence=True)

if __name__ == "__main__":
    print(json.dumps(run(), indent=2))

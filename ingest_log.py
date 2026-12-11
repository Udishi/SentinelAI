"""Import a Linux auth.log: python ingest_log.py samples/auth.log"""
import hashlib, sys
from pathlib import Path

from sentinelai.incidents import IncidentManager
from sentinelai.pipeline import Pipeline
from sentinelai.rules import BruteForceDetector
from sentinelai.storage import Storage
from sentinelai.threat_intel import Enricher, ThreatIntel
from sentinelai.tuning import apply


def import_log(path, storage):
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    storage.conn.execute("CREATE TABLE IF NOT EXISTS imports (digest TEXT PRIMARY KEY)")
    if storage.conn.execute("SELECT 1 FROM imports WHERE digest = ?", (digest,)).fetchone():
        raise ValueError("this exact file was already imported")
    feed = Path(__file__).with_name("sentinelai") / "threat_feed.json"
    pipeline = Pipeline(storage, detectors=[BruteForceDetector(threshold=5, window_seconds=300)],
                        incidents=IncidentManager(storage),
                        enricher=Enricher(ThreatIntel.from_file(str(feed))))
    apply(pipeline)
    counts = pipeline.ingest_file(path, "syslog")
    with storage.conn:
        storage.conn.execute("INSERT INTO imports VALUES (?)", (digest,))
    return counts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    try:
        print(import_log(sys.argv[1], Storage("sentinelai.db")))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Import failed: {exc}")

"""Slow password spraying: one try every 10 minutes, a new username each time."""
import json, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

key = json.loads(Path("users.json").read_text())["api_key"]
for n in range(12):
    event = {"source": "demo", "event_type": "auth_failure", "src_ip": "192.0.2.50", "user": f"user{n}",
             "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=10 * (12 - n))).isoformat()}
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8000/api/events", json.dumps(event).encode(),
                           {"Content-Type": "application/json", "X-API-Key": key}), timeout=10).close()
print("Sent 12 slow attempts from 192.0.2.50")

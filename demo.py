"""Simulate a brute-force attack against a running local SentinelAI server."""
import json
from pathlib import Path
import urllib.request

event = {"source": "demo", "event_type": "auth_failure", "user": "alice",
         "src_ip": "203.0.113.9", "message": "Failed password for alice"}
for attempt in range(1, 6):
    request = urllib.request.Request("http://127.0.0.1:8000/api/events",
                                     data=json.dumps(event).encode(),
                                     headers={"Content-Type": "application/json",
                                              "X-API-Key": json.loads(Path("users.json").read_text())["api_key"]})
    with urllib.request.urlopen(request, timeout=10) as response:
        print(attempt, json.load(response))

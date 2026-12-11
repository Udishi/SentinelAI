"""Dashboard actions: a safe attack simulation and human incident response."""
from .incidents import IncidentError

SCENARIO = [("auth_failure", "Failed password for admin")] * 5 + [
    ("auth_success", "Accepted password for admin"),
    ("process", "mimikatz.exe sekurlsa::logonpasswords"),
    ("process", "powershell.exe -enc SQBFAFgA"),
    ("file", "read access to /etc/shadow"),
]


def simulate(pipeline):
    """Feeds made-up events into the pipeline. Nothing is executed or sent anywhere."""
    alerts = []
    for kind, message in SCENARIO:
        alerts += pipeline.ingest({"source": "simulation", "event_type": kind, "message": message,
                                   "src_ip": "203.0.113.9", "user": "admin"})
    return {"events": len(SCENARIO), "alerts": len(alerts)}


def respond(manager, incident_id, action, value, actor):
    actions = {"status": manager.set_status, "disposition": manager.set_disposition, "note": manager.add_note}
    if action not in actions:
        raise IncidentError("unknown action")
    actions[action](int(incident_id), str(value), actor)
    return {"ok": True}

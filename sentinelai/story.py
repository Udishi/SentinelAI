"""Relationship graph and storyline from stored events. Observed facts and inferences stay separate."""
import json
from datetime import datetime, timezone

from .governance import require_human_actor


def _load(storage):
    with storage.lock:
        rows = storage.conn.execute("SELECT id, at, event_json FROM events ORDER BY id DESC LIMIT 2000").fetchall()
    events = [{**json.loads(r["event_json"]), "id": r["id"], "at": r["at"]} for r in rows]
    return sorted(events, key=lambda e: (datetime.fromisoformat(e["at"]), e["id"]))


def _entities(e):
    pairs = (("ip", e.get("src_ip")), ("user", e.get("user")), ("device", e.get("source")))
    return {kind: f"{kind}:{value}" for kind, value in pairs if value}


def graph(storage):
    nodes, edges, failures, targets = {}, {}, {}, {}

    def link(a, b, label, kind, ids):
        key = f"{a}|{label}|{b}"
        edge = edges.setdefault(key, {"key": key, "from": a, "to": b, "label": label, "kind": kind,
                                      "count": 0, "events": [], "review": None})
        edge["count"] += 1
        edge["events"] = (edge["events"] + [i for i in ids if i not in edge["events"]])[-10:]

    for e in _load(storage):
        found = _entities(e)
        for name in found.values():
            nodes[name] = nodes.get(name, 0) + 1
        ip, user, device = found.get("ip"), found.get("user"), found.get("device")
        if ip and user:
            link(ip, user, "acted as", "observed", [e["id"]])
        if user and device:
            link(user, device, "seen on", "observed", [e["id"]])
        if ip and user and e["event_type"] == "auth_failure":
            failures.setdefault((ip, user), []).append(e["id"])
            targets.setdefault(user, {}).setdefault(ip, e["id"])
        if ip and user and e["event_type"] == "auth_success" and len(failures.get((ip, user), [])) >= 3:
            link(ip, user, "possible compromise", "inferred", failures[(ip, user)][-5:] + [e["id"]])
    for user, sources in targets.items():
        ips = sorted(sources)
        for other in ips[1:6]:
            link(ips[0], other, "possibly coordinated", "inferred", [sources[ips[0]], sources[other]])
    with storage.lock:
        for r in storage.conn.execute("SELECT edge_key, verdict FROM relation_reviews ORDER BY id"):
            if r["edge_key"] in edges:
                edges[r["edge_key"]]["review"] = r["verdict"]
    return {"nodes": [{"id": n, "count": c} for n, c in sorted(nodes.items(), key=lambda x: -x[1])],
            "edges": list(edges.values())}


def storyline(storage, entity):
    techniques = {}
    for alert in storage.list_alerts(500):
        mitre = alert.triage.get("mitre")
        for event_id in alert.triage.get("evidence_event_ids", []):
            if mitre:
                techniques.setdefault(event_id, set()).add(f"{mitre['id']} {mitre['name']}")
    steps, progression = [], []
    for e in _load(storage):
        if entity not in _entities(e).values():
            continue
        found = sorted(techniques.get(e["id"], []))
        progression += [t for t in found if t not in progression]
        same = (e["event_type"], e.get("src_ip"), e.get("user"), e.get("message", ""))
        if steps and steps[-1]["same"] == same:
            step = steps[-1]
            step["count"] += 1
        else:
            step = {"same": same, "at": e["at"], "count": 1, "type": e["event_type"], "events": [],
                    "message": e.get("message", "")[:160], "techniques": []}
            steps.append(step)
        step["events"] = (step["events"] + [e["id"]])[-10:]
        step["techniques"] = sorted(set(step["techniques"] + found))
    return {"entity": entity, "steps": steps[-100:], "progression": progression}


def review(storage, key, verdict, who):
    require_human_actor(who)
    if verdict not in ("confirmed", "rejected") or key not in {e["key"] for e in graph(storage)["edges"]}:
        raise ValueError("unknown relationship or verdict")
    with storage.lock, storage.conn:
        storage.conn.execute("INSERT INTO relation_reviews (edge_key, verdict, analyst, at) VALUES (?, ?, ?, ?)",
                             (key, verdict, who, datetime.now(timezone.utc).isoformat()))
    return {"ok": True}

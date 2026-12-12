"""Website Guardian: authorised assets, ownership verification and tenant isolation."""
import http.client, ipaddress, re, secrets, socket, sqlite3, ssl
from datetime import datetime, timedelta, timezone

from .scanner import public_ip

VERIFY_PATH = "/.well-known/sentinelai-verification.txt"
VERIFY_DAYS, MAX_TRIES = 30, 10
ROLES = {"owner": 3, "analyst": 2, "viewer": 1}
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_PRIVATE_TLDS = {"localhost", "local", "internal", "localdomain", "lan", "home", "corp", "intranet", "arpa"}


class GuardianError(ValueError):
    """A problem the user can fix. Messages never include internal details."""


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.isoformat()


def normalize_domain(text):
    if not isinstance(text, str) or not text.strip():
        raise GuardianError("enter a domain such as example.com")
    host = text.strip().lower().rstrip(".")
    if re.search(r"[/:@?#\s\\]", host):
        raise GuardianError("enter the domain only, without http://, paths, ports or spaces")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise GuardianError("IP addresses are not allowed")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise GuardianError("that is not a valid domain name")
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels)
            or labels[-1].isdigit() or labels[-1] in _PRIVATE_TLDS):
        raise GuardianError("that is not a valid public domain name")
    return host


def create_org(storage, name, owner):
    with storage.lock, storage.conn:
        org = storage.conn.execute("INSERT INTO organizations (name, created_at) VALUES (?, ?)",
                                   (name, _iso(_now()))).lastrowid
        storage.conn.execute("INSERT INTO memberships VALUES (?, ?, 'owner')", (org, owner))
    return org


def org_for(storage, username):
    """The signed-in person's organisation. Never taken from client input."""
    with storage.lock:
        row = storage.conn.execute("SELECT organization_id FROM memberships WHERE username = ?"
                                   " ORDER BY organization_id LIMIT 1", (username,)).fetchone()
        any_org = storage.conn.execute("SELECT 1 FROM organizations LIMIT 1").fetchone()
    if row:
        return row[0]
    if any_org:
        raise GuardianError("you do not belong to an organisation")
    return create_org(storage, "Default organisation", username)


def _need(storage, org, username, role):
    with storage.lock:
        row = storage.conn.execute("SELECT role FROM memberships WHERE organization_id = ? AND username = ?",
                                   (org, username)).fetchone()
    if not row or ROLES[row[0]] < ROLES[role]:
        raise GuardianError("you do not have permission for this action")


def _audit(conn, org, actor, action, target):
    conn.execute("INSERT INTO audit_logs (organization_id, actor, action, target, at) VALUES (?, ?, ?, ?, ?)",
                 (org, actor, action, target, _iso(_now())))


def _asset(storage, org, asset_id):
    with storage.lock:
        row = storage.conn.execute("SELECT * FROM assets WHERE id = ? AND organization_id = ?",
                                   (int(asset_id), org)).fetchone()
    if row is None:
        raise GuardianError("asset not found")
    return row


def _public(row):
    verified = row["verification_status"] == "verified" and (row["verified_until"] or "") > _iso(_now())
    status = "verified" if verified else ("expired" if row["verification_status"] == "verified" else "pending")
    keys = ("id", "domain", "display_name", "description", "verification_method", "verified_until",
            "scan_frequency_minutes", "created_at", "last_scanned_at")
    out = {k: row[k] for k in keys}
    out.update(verification_status=status, monitoring_enabled=bool(row["monitoring_enabled"]) and verified)
    if not verified:
        out["verification"] = {"url": f"https://{row['domain']}{VERIFY_PATH}",
                               "content": f"sentinelai-verification={row['verification_token']}"}
    return out


def register_asset(storage, org, actor, domain, name=""):
    _need(storage, org, actor, "analyst")
    host, now = normalize_domain(domain), _iso(_now())
    try:
        with storage.lock, storage.conn:
            asset = storage.conn.execute(
                "INSERT INTO assets (organization_id, domain, display_name, verification_status, verification_method,"
                " verification_token, created_at, updated_at) VALUES (?, ?, ?, 'pending', 'well_known_file', ?, ?, ?)",
                (org, host, (name or host)[:100], secrets.token_urlsafe(24), now, now)).lastrowid
            _audit(storage.conn, org, actor, "asset_registered", f"asset:{asset}")
    except sqlite3.IntegrityError:
        raise GuardianError("this domain is already registered")
    return _public(_asset(storage, org, asset))


def list_assets(storage, org, actor):
    _need(storage, org, actor, "viewer")
    with storage.lock:
        rows = storage.conn.execute("SELECT * FROM assets WHERE organization_id = ? ORDER BY domain", (org,)).fetchall()
    return [_public(r) for r in rows]


def fetch_verification(domain, path):
    """HTTPS GET to a checked public IP: no redirects, small read, strict timeout."""
    sock = socket.create_connection((public_ip(domain), 443), timeout=8)
    try:
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=domain)
        conn = http.client.HTTPSConnection(domain, timeout=8)
        conn.sock = sock
        conn.request("GET", path, headers={"User-Agent": "SentinelAI-guardian"})
        reply = conn.getresponse()
        return reply.status, reply.read(2048).decode("utf-8", "replace")
    finally:
        sock.close()


def verify_asset(storage, org, actor, asset_id, fetch=fetch_verification):
    _need(storage, org, actor, "analyst")
    row = _asset(storage, org, asset_id)
    target = f"asset:{row['id']}"
    with storage.lock:
        tries = storage.conn.execute("SELECT COUNT(*) FROM audit_logs WHERE organization_id = ? AND target = ?"
                                     " AND action LIKE 'verify%' AND at > ?",
                                     (org, target, _iso(_now() - timedelta(hours=1)))).fetchone()[0]
    if tries >= MAX_TRIES:
        raise GuardianError("too many verification attempts; try again later")
    try:
        status, body = fetch(row["domain"], VERIFY_PATH)
        ok = status == 200 and f"sentinelai-verification={row['verification_token']}" in [x.strip() for x in body.splitlines()]
    except (ValueError, OSError, http.client.HTTPException):
        ok = False
    now = _now()
    with storage.lock, storage.conn:
        if ok:
            storage.conn.execute("UPDATE assets SET verification_status = 'verified', verified_until = ?, updated_at = ?"
                                 " WHERE id = ? AND organization_id = ?",
                                 (_iso(now + timedelta(days=VERIFY_DAYS)), _iso(now), row["id"], org))
        _audit(storage.conn, org, actor, "verify_ok" if ok else "verify_failed", target)
    if not ok:
        raise GuardianError("verification failed: the file was not found with the expected content")
    return _public(_asset(storage, org, row["id"]))


def set_monitoring(storage, org, actor, asset_id, enabled, minutes=1440):
    _need(storage, org, actor, "analyst")
    row = _asset(storage, org, asset_id)
    if not isinstance(enabled, bool) or not isinstance(minutes, int) or not 15 <= minutes <= 10080:
        raise GuardianError("enabled must be true or false and the interval 15 to 10080 minutes")
    if enabled and _public(row)["verification_status"] != "verified":
        raise GuardianError("verify ownership before enabling monitoring")
    with storage.lock, storage.conn:
        storage.conn.execute("UPDATE assets SET monitoring_enabled = ?, scan_frequency_minutes = ?, updated_at = ?"
                             " WHERE id = ? AND organization_id = ?", (int(enabled), minutes, _iso(_now()), row["id"], org))
        _audit(storage.conn, org, actor, "monitoring_on" if enabled else "monitoring_off", f"asset:{row['id']}")
    return _public(_asset(storage, org, row["id"]))


# ---- Manual scans and history (the scheduler is a later milestone) ----
import json as _json
import threading as _threading

from .scanner import scan as _scan

_running, _running_lock = set(), _threading.Lock()


def _run(storage, org, run_id, detail=False):
    with storage.lock:
        r = storage.conn.execute("SELECT r.*, a.domain FROM scan_runs r JOIN assets a ON a.id = r.asset_id"
                                 " WHERE r.id = ? AND r.organization_id = ?", (int(run_id), org)).fetchone()
    if r is None:
        raise GuardianError("scan not found")
    result = _json.loads(r["result_json"]) if r["result_json"] else None
    seconds = (datetime.fromisoformat(r["finished_at"]) - datetime.fromisoformat(r["started_at"])).total_seconds() if r["finished_at"] else None
    out = {"id": r["id"], "asset_id": r["asset_id"], "domain": r["domain"], "status": r["status"], "started_at": r["started_at"],
           "seconds": None if seconds is None else round(seconds, 1), "error": r["error"], "score": r["score"],
           "grade": result and result["grade"], "findings": result and len(result["findings"])}
    if detail:
        out["result"] = result
    return out


def scan_asset(storage, org, actor, asset_id, scanner=None, min_gap=60):
    """Passive scan of a VERIFIED asset only. Runs once at a time per asset with a minimum gap."""
    _need(storage, org, actor, "analyst")
    row = _asset(storage, org, asset_id)
    if _public(row)["verification_status"] != "verified":
        raise GuardianError("verify ownership before scanning")
    with _running_lock:
        if row["id"] in _running:
            raise GuardianError("a scan is already running for this website")
        _running.add(row["id"])
    try:
        with storage.lock:
            last = storage.conn.execute("SELECT started_at FROM scan_runs WHERE asset_id = ? ORDER BY id DESC LIMIT 1", (row["id"],)).fetchone()
        if last and (_now() - datetime.fromisoformat(last[0])).total_seconds() < min_gap:
            raise GuardianError("please wait a minute between scans of the same website")
        started, result, error = _now(), None, None
        try:
            result = (scanner or _scan)(row["domain"])
        except ValueError as exc:
            error = str(exc)[:200]
        except Exception:
            error = "unexpected scan error"
        with storage.lock, storage.conn:
            run = storage.conn.execute(
                "INSERT INTO scan_runs (organization_id, asset_id, status, started_at, finished_at, error, score, result_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (org, row["id"], "completed" if result else "failed", _iso(started), _iso(_now()), error,
                                                      result and result["score"], result and _json.dumps(result))).lastrowid
            if result:
                storage.conn.execute("UPDATE assets SET last_scanned_at = ? WHERE id = ? AND organization_id = ?", (_iso(_now()), row["id"], org))
            _audit(storage.conn, org, actor, "scan_completed" if result else "scan_failed", f"asset:{row['id']}")
        return _run(storage, org, run)
    finally:
        with _running_lock:
            _running.discard(row["id"])


def scan_history(storage, org, actor, limit=100):
    _need(storage, org, actor, "viewer")
    with storage.lock:
        ids = [r[0] for r in storage.conn.execute("SELECT id FROM scan_runs WHERE organization_id = ? ORDER BY id DESC LIMIT ?", (org, int(limit)))]
    return [_run(storage, org, i) for i in ids]


def scan_detail(storage, org, actor, run_id):
    _need(storage, org, actor, "viewer")
    return _run(storage, org, run_id, detail=True)

"""Passive website check: ordinary GET requests only, no attack traffic."""
import http.client, ipaddress, re, socket, ssl, time
from urllib.parse import urljoin, urlsplit

COST = {"critical": 60, "high": 20, "medium": 10, "low": 5}


def finding(level, title, why, fix):
    return {"level": level, "title": title, "why": why, "fix": fix}


def parse_target(url):
    parts = urlsplit(url.strip() if "://" in url else "https://" + url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
        raise ValueError("enter a website address such as example.com")
    if parts.port not in (None, 80, 443):
        raise ValueError("only the standard web ports are scanned")
    return parts.hostname, parts.path or "/"


def public_ip(host):
    """Block internal addresses (SSRF) and return the one checked IP to connect to."""
    try:
        found = [i[4][0] for i in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise ValueError("that domain could not be found")
    for text in found:
        ip = ipaddress.ip_address(text.split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast:
            raise ValueError("internal and private addresses are not allowed")
    return found[0]


def check_headers(headers, cookies):
    h = {k.lower(): v for k, v in headers}
    rules = [
        ("strict-transport-security", "medium", "No HSTS", "A visitor's first request can be downgraded to HTTP.", "Strict-Transport-Security: max-age=31536000"),
        ("content-security-policy", "medium", "No Content-Security-Policy", "Injected scripts are easier to run.", "Content-Security-Policy: default-src 'self' (test before enforcing)"),
        ("x-content-type-options", "low", "MIME sniffing allowed", "Browsers may guess a file's type wrongly.", "X-Content-Type-Options: nosniff"),
        ("referrer-policy", "low", "No Referrer-Policy", "Page addresses may leak to other sites.", "Referrer-Policy: strict-origin-when-cross-origin"),
    ]
    found = [finding(level, title, why, fix) for name, level, title, why, fix in rules if name not in h]
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        found.append(finding("medium", "Page can be framed", "Allows clickjacking.", "X-Frame-Options: DENY"))
    if re.search(r"\d", h.get("server", "")) or "x-powered-by" in h:
        found.append(finding("low", "Software details exposed", "Helps attackers match known flaws.", "Remove version numbers and X-Powered-By"))
    for cookie in cookies:
        name, flags = cookie.split("=")[0], [p.strip().lower().split("=")[0] for p in cookie.split(";")[1:]]
        for flag, level in (("secure", "high"), ("httponly", "medium"), ("samesite", "low")):
            if flag not in flags:
                found.append(finding(level, f"Cookie {name[:40]} lacks {flag}", "Weakens cookie protection.", f"Add {flag} if the site's scripts and flows allow it"))
    return found


def grade(findings):
    score = max(0, 100 - sum(COST[f["level"]] for f in findings))
    letter = next(g for g, low in (("A", 90), ("B", 75), ("C", 60), ("D", 45), ("F", 0)) if score >= low)
    return score, letter


def _get(host, path, secure):
    sock = socket.create_connection((public_ip(host), 443 if secure else 80), timeout=8)
    try:
        info = {}
        if secure:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert()
            info = {"protocol": sock.version(), "cipher": sock.cipher()[0],
                    "days_left": int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)}
        kind = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        conn = kind(host, timeout=8)
        conn.sock = sock
        conn.request("GET", path, headers={"User-Agent": "SentinelAI-scanner"})
        reply = conn.getresponse()
        return reply.status, reply.getheaders(), reply.headers.get_all("Set-Cookie") or [], info
    finally:
        sock.close()


def scan(url):
    host, path = parse_target(url)
    found, encryption = [], {}
    try:
        for _ in range(4):  # follow redirects, re-checking every hop
            status, headers, cookies, encryption = _get(host, path, True)
            where = dict((k.lower(), v) for k, v in headers).get("location", "")
            target = urljoin(f"https://{host}{path}", where)
            if not (300 <= status < 400 and where and target.startswith("https://")):
                break
            host, path = parse_target(target)
        found = check_headers(headers, cookies)
        if encryption["days_left"] < 21:
            found.append(finding("medium", "Certificate expires soon", "Visitors will see warnings after expiry.", "Renew it and automate renewal"))
    except ssl.SSLError as exc:
        found.append(finding("critical", "HTTPS is broken or untrusted", str(exc)[:200], "Install a valid certificate and enable TLS 1.2 or newer"))
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError(f"could not reach the site over HTTPS: {exc}")
    try:
        status, headers, _, _ = _get(host, "/", False)
        where = dict((k.lower(), v) for k, v in headers).get("location", "")
        if not (300 <= status < 400 and where.startswith("https://")):
            found.append(finding("high", "HTTP is not redirected to HTTPS", "Traffic can travel unencrypted.", "Redirect all HTTP requests to HTTPS (301)"))
    except (OSError, ValueError, http.client.HTTPException):
        pass  # no plain HTTP service
    found.sort(key=lambda f: -COST[f["level"]])
    score, letter = grade(found)
    return {"host": host, "score": score, "grade": letter, "encryption": encryption, "findings": found}

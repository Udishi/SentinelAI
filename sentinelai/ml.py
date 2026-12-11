"""Isolation Forest, from scratch. Trained on SYNTHETIC normal login behaviour."""
import math, random
from datetime import datetime
from functools import lru_cache
from statistics import median

NAMES = ("failed logins", "different usernames", "most failures in 5 minutes")


def features(attempts):
    times = sorted(t for t, _ in attempts)
    burst = max(sum(1 for u in times if 0 <= u - t <= 300) for t in times)
    return (len(times), len({u for _, u in attempts}), burst)


def _average(n):
    return 0 if n <= 1 else 1 if n == 2 else 2 * (math.log(n - 1) + 0.5772) - 2 * (n - 1) / n


def _tree(rows, depth, rng):
    usable = [i for i in range(len(NAMES)) if len({r[i] for r in rows}) > 1]
    if depth >= 8 or not usable:
        return len(rows)
    i = rng.choice(usable)
    cut = rng.uniform(min(r[i] for r in rows), max(r[i] for r in rows))
    return (i, cut, _tree([r for r in rows if r[i] < cut], depth + 1, rng),
            _tree([r for r in rows if r[i] >= cut], depth + 1, rng))


def _normal_source(rng):
    """A person mistyping: a few failures, usually one username."""
    count, now, attempts = rng.choice([1, 1, 1, 1, 2, 2, 2, 3, 3, 4]), 0, []
    for _ in range(count):
        now += rng.choice([rng.randint(5, 90), rng.randint(600, 40000)])
        attempts.append((now, "a" if rng.random() < 0.97 else "b"))
    return features(attempts)


@lru_cache(maxsize=1)
def model():
    rng = random.Random(7)  # fixed seed: same model and results every run
    rows = [_normal_source(rng) for _ in range(1000)]
    trees = [_tree(rng.sample(rows, 256), 0, rng) for _ in range(100)]
    limits = [max(r[i] for r in rows) for i in range(len(NAMES))]
    threshold = sorted(score(trees, r) for r in rows)[989]  # top 1% of normal
    return trees, threshold, limits


def score(trees, row):
    total = 0
    for node in trees:
        while isinstance(node, tuple):
            i, cut, low, high = node
            node, total = (low if row[i] < cut else high), total + 1
        total += _average(node)
    return 2 ** (-total / len(trees) / _average(256))


def analyse(alerts):
    sources = {}
    for a in alerts:
        ip = a.event.get("src_ip")
        if a.rule_id == "R-AUTH-001" and ip:
            when = datetime.fromisoformat(a.event["timestamp"].replace("Z", "+00:00")).timestamp()
            sources.setdefault(ip, []).append((when, a.event.get("user")))
    trees, threshold, limits = model()
    results = []
    for ip, attempts in sources.items():
        row = features(attempts)
        value = score(trees, row)
        reasons = [f"{row[i]} {NAMES[i]} (normal training data: up to {limits[i]})"
                   for i in range(len(NAMES)) if row[i] > limits[i]]
        results.append({"ip": ip, "score": round(value, 2), "unusual": value > threshold and bool(reasons),
                        "reasons": reasons})
    return sorted(results, key=lambda r: (not r["unusual"], -r["score"]))

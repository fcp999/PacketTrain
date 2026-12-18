"""Descriptive reference populations. No shared clock or sequence space needed."""
from math import ceil
from statistics import median


def population(rows, server, port, size, exclude=None):
    matched = []
    for r in rows:
        if r["id"] == exclude or r["server_port"] != port or r["duration_ms"] < 0:
            continue
        if server and r["server"] != server:
            continue
        if size is not None and not size / 2 <= r["bytes"] <= size * 2:
            continue
        matched.append(r)
    if not matched:
        return {"count": 0, "examples": [], "stats": {}}
    stats = {}
    for field in ("duration_ms", "bytes", "packets"):
        values = sorted(r[field] for r in matched)
        stats[field] = {"median": median(values),
                        "p95": values[ceil(.95 * len(values))-1] if len(values) >= 20 else None}
    # Offer real flows near the median and tails, with stable ties.
    matched.sort(key=lambda r: (r["duration_ms"], r["id"]))
    examples = []
    used = set()
    for label, fraction in (("Median rank", .5), ("95th percentile", .95),
                            ("Shortest", 0), ("Longest", 1)):
        if fraction == .95 and len(matched) < 20:
            continue
        r = matched[max(0, ceil(len(matched)*fraction)-1)]
        if r["id"] not in used:
            examples.append(dict(r, label=label))
            used.add(r["id"])
    return {"count": len(matched), "stats": stats, "examples": examples}

"""Overlap between TCP lifetimes and one interval in a selected stream."""
from collections import defaultdict


def waterfall(rows, stream, start_ms, end_ms, scope="server", limit=100):
    root = next((r for r in rows if r["id"] == stream), None)
    if root is None:
        raise KeyError(stream)
    origin = root["first_ts"]
    duration = round((root["last_ts"] - origin) * 1000, 3)
    if end_ms is None:
        end_ms = duration
    if not 0 <= start_ms < end_ms <= duration + 0.001:
        raise ValueError("Select a positive interval inside the captured stream.")
    if scope not in ("server", "client", "both"):
        raise ValueError("Unknown endpoint scope.")
    candidates = []
    changes = defaultdict(int)
    for row in rows:
        if row["id"] == stream:
            continue
        if row["client"] == root["server"]:
            kind = "server"
        elif row["client"] == root["client"]:
            kind = "client"
        else:
            continue
        if scope not in ("both", kind):
            continue
        first = round((row["first_ts"] - origin) * 1000, 3)
        last = round((row["last_ts"] - origin) * 1000, 3)
        left, right = max(first, start_ms), min(last, end_ms)
        if right < left or first >= end_ms or last < start_ms:
            continue
        changes[left] += 1
        changes[right] -= 1
        candidates.append(dict(id=row["id"], kind=kind, server=row["server"],
                               port=row["server_port"], packets=row["packets"],
                               bytes=row["bytes"], first_ms=first, last_ms=last,
                               overlap_ms=round(right-left, 3)))

    # Count each interval once even if many connections overlap. Point records
    # have no duration and must not split an otherwise continuous gap.
    changes[end_ms] += 0
    previous = start_ms
    active = peak = 0
    covered = parallel = 0
    longest = (start_ms, start_ms)
    for t, delta in sorted(changes.items()):
        if not delta and t != end_ms:
            continue
        if active:
            covered += t - previous
            if active > 1:
                parallel += t - previous
        elif t - previous > longest[1] - longest[0]:
            longest = (previous, t)
        active += delta
        peak = max(peak, active)
        previous = t

    # Preserve new connections before long-lived ones even for busy servers.
    candidates.sort(key=lambda r: (r["first_ms"] < start_ms, -r["overlap_ms"], r["id"]))
    shown = sorted(candidates[:limit], key=lambda r: (r["first_ms"], r["id"]))
    return dict(stream=stream, start_ms=start_ms, end_ms=end_ms,
                total=len(candidates), flows=shown, peak=peak,
                covered_ms=round(covered, 3), parallel_ms=round(parallel, 3),
                longest_gap_ms=round(longest[1]-longest[0], 3),
                gap_start_ms=longest[0], gap_end_ms=longest[1])

"""Elapsed time and directional transport evidence for a single TCP stream."""
from collections import Counter
from statistics import median


def _timeline(packets, episodes):
    """Partition the timeline at observed boundaries using integer microseconds."""
    times = [round(p["time_ms"] * 1000) for p in packets]
    if any(a > b for a, b in zip(times, times[1:])):
        return {"duration_ms": None, "rows": [], "reason": "Timestamps run backwards."}
    if not times or times[-1] == times[0]:
        return {"duration_ms": 0, "rows": [], "reason": "No elapsed time observed."}

    # Each layer consists of non-overlapping intervals except for simultaneous
    # zero windows. A counter keeps those closed until both endpoints reopen.
    changes = []

    def span(rank, label, start, end):
        start, end = max(start, times[0]), min(end, times[-1])
        if start < end:
            changes.append((start, rank, label, 1))
            changes.append((end, rank, label, -1))

    span(9, "Unclassified", times[0], times[-1])
    for ep in episodes:
        if ep.get("duration_ms") is not None:
            start = round(ep["start_ms"] * 1000)
            span(0, "Zero window advertised", start, start + round(ep["duration_ms"] * 1000))

    syn = synack = hello = previous = None
    established = False
    for p, t in zip(packets, times):
        outbound = p["direction"] == "out"
        if not established:
            if p["syn"] and outbound and not p["ack_flag"] and syn is None:
                syn = t
            elif syn is not None and p["syn"] and not outbound and p["ack_flag"]:
                synack = p
            elif (synack and outbound and p["ack_flag"] and not p["syn"] and not p.get("rst")
                  and p["ack"] == (synack["seq"] + 1 + synack["length"]) % (1 << 32)):
                span(1, "TCP setup", syn, t)
                established = True

        codes = str(p.get("tls_handshake", "")).replace(";", ",").split(",")
        if outbound and "1" in codes:
            hello = t
        if not outbound and "2" in codes and hello is not None:
            span(2, "ClientHello to ServerHello", hello, t)
            hello = None
        if not p["length"]:
            continue
        if previous:
            last, start = previous
            if p.get("retrans") or last.get("retrans"):
                previous = p, t
                continue
            if p["direction"] != last["direction"]:
                label = "Server to client turn" if outbound else "Client to server turn"
                span(3, label, start, t)
            elif t - start <= 200_000:
                span(4, "Same-direction payload", start, t)
        previous = p, t

    active = Counter()
    totals = {}
    run_start = cursor = times[0]
    last_label = None
    for t, rank, label, delta in sorted(changes):
        if t > cursor:
            kind = min(active)[1]
            row = totals.setdefault(kind, {"label": kind, "us": 0, "count": 0, "longest": 0})
            if last_label != kind:
                row["count"] += 1
                run_start = cursor
            row["us"] += t - cursor
            if t - run_start > row["longest"]:
                row.update(longest=t-run_start, start_ms=run_start/1000, end_ms=t/1000)
            last_label, cursor = kind, t
        key = rank, label
        active[key] += delta
        if not active[key]:
            del active[key]

    duration = times[-1] - times[0]
    rows = sorted(totals.values(), key=lambda r: -r["us"])
    for row in rows:
        row["share"] = round(row["us"] * 100 / duration, 3)
        row["duration_ms"] = row.pop("us") / 1000
        row["longest_ms"] = row.pop("longest") / 1000
    return {"duration_ms": duration / 1000, "rows": rows}


def _directions(packets, unique, duration):
    syns = {}
    for p in packets:
        if p["syn"]:
            syns.setdefault(p["direction"], p)
    known = (len(syns) == 2 and not syns["out"]["ack_flag"] and syns["in"]["ack_flag"]
             and not any(p.get("sliced") for p in syns.values()))
    if known and any(p.get("wscale", -1) > 14 for p in syns.values()):
        known = False
    negotiated = known and all(p.get("wscale", -1) >= 0 for p in syns.values())
    result = []
    for direction, peer, sender in (("out", "in", "client"), ("in", "out", "server")):
        data = [p for p in packets if p["direction"] == direction and p["length"]]
        if not data:
            continue
        first, last = data[0]["time_ms"], data[-1]["time_ms"]
        shift = syns[peer]["wscale"] if negotiated else 0
        windows = [p["window"] << shift for p in packets
                   if duration and known and p["direction"] == peer and p["ack_flag"] and not p["syn"]
                   and not p.get("rst") and p.get("window_present")
                   and first <= p["time_ms"] <= last]
        evidence = {}
        for flag in ("window_full", "retrans", "previous_segment_not_captured"):
            frames = [p["frame"] for p in data if p.get(flag)]
            evidence[flag] = {"count": len(frames), "frame": frames[0] if frames else None}
        result.append({"direction": direction, "unique_bytes": unique[sender],
                       "goodput_mbps": unique[sender] * 0.008 / duration if duration else None,
                       "median_window": median(windows) if windows else None,
                       "window_samples": len(windows), "evidence": evidence})
    return result


def analyze(packets, accounting, window):
    timing = _timeline(packets, window.get("episodes", []))
    return {"timing": timing, "directions": _directions(
        packets, accounting["unique_payload_bytes"], timing["duration_ms"])}

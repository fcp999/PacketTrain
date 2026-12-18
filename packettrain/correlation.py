"""Conservative TCP correlation. The two capture clocks are independent."""
from collections import defaultdict
from heapq import nlargest
from statistics import median

from .accounting_tcp import _payload_events, initial_sequence


def shortlist(source, summaries, limit=5):
    """Bound the number of extracted B streams, even for huge indexes."""
    def score(row):
        # Relative size and duration survive many address translations.
        def similarity(a, b):
            return min(a, b) / max(a, b) if a and b else 0
        endpoints = max(
            sum(weight for key, alt, weight in (
                ("client", "server", 2), ("server", "client", 2),
                ("client_port", "server_port", 3), ("server_port", "client_port", 2))
                if source[key] == row[alt if swap else key])
            for swap in (False, True))
        volume = similarity(source["bytes"], row["bytes"])
        duration = similarity(source["duration_ms"], row["duration_ms"])
        return (endpoints + 6*volume + 3*duration, -row["id"])
    return nlargest(limit, summaries, key=score)


def _syns(packets):
    return {(p["direction"], bool(p.get("ack_flag"))): p["seq"]
            for p in packets if p.get("syn")}


def _syns_for_display(packets):
    syns = _syns(packets)
    return {"syn": syns.get(("out", False)), "synack": syns.get(("in", True))}


def compatibility(a, b, pairs):
    hand_a, hand_b = _syns(a), _syns(b)
    shared = hand_a.keys() & hand_b.keys()
    conflict = any(hand_a[k] != hand_b[k] for k in shared)
    both = len({p["direction"] for p, _ in pairs}) == 2
    if conflict:
        return "different sequence spaces"
    stamps = [(p["tsval"], q["tsval"]) for p, q in pairs
              if p.get("tsval") is not None and q.get("tsval") is not None]
    if len(stamps) >= 3 and all(x != y for x, y in stamps):
        return "conflicting TCP timestamps"
    if both and len(pairs) >= 3 and any(p.get("ack") or p.get("syn") for p, _ in pairs):
        return "correlated"
    if len(shared) >= 2 and both:
        return "correlated"
    return "insufficient evidence"


def behavior(packets):
    duration = (max(p["ts"] for p in packets) - min(p["ts"] for p in packets))*1000
    return {"duration_ms": round(duration, 3), "records": len(packets),
            "out_bytes": sum(p["length"] for p in packets if p["direction"] == "out"),
            "in_bytes": sum(p["length"] for p in packets if p["direction"] == "in"),
            "retries": sum(bool(p.get("retrans")) for p in packets),
            "sliced": sum(bool(p.get("sliced")) for p in packets),
            "sni": next((p["tls_sni"] for p in packets if p.get("tls_sni")), None),
            "first_epoch": packets[0]["ts"]}


def _clock(pairs, offset, near):
    """Bound B-A by causality. Midpoint assumes symmetric minimum path times."""
    origin = pairs[0][0]["ts"]
    points = [(p["ts"]-origin, (q["ts"]-p["ts"])*1000, p["direction"] == near)
              for p, q in pairs]
    slopes = []
    for direction in (True, False):
        series = [(t, y) for t, y, forward in points if forward == direction]
        if len(series) < 12:
            continue
        size = len(series)//4
        first, last = series[:size], series[-size:]
        span = median(t for t, _ in last) - median(t for t, _ in first)
        if span >= 10:
            slopes.append((median(y for _, y in last)-median(y for _, y in first))*1000/span)
    ppm = None
    if len(slopes) == 2 and abs(slopes[0]-slopes[1]) <= 20 and max(map(abs, slopes)) <= 500:
        ppm = median(slopes)
    # Manual offset is a constant. Do not modify it using an inferred trend.
    slope = (ppm or 0)/1000 if offset is None else 0
    upper = min(y-t*slope for t, y, forward in points if forward)
    lower = max(y-t*slope for t, y, forward in points if not forward)
    stable = lower <= upper
    if offset is not None:
        method = "manual"
    elif stable and min(sum(f == d for _, _, f in points) for d in (True, False)) >= 3:
        offset, method = (lower + upper)/2, "estimated"
    else:
        method = "raw"
    report = {"method": method, "offset_ms": offset, "drift_ppm": ppm,
              "lower_ms": lower, "upper_ms": upper, "consistent": stable,
              "negative_samples": 0}
    samples = []
    # Decimate each direction independently. Global stride sampling can
    # suppress all reverse ACKs on an alternating packet stream.
    sizes = {flag: sum(f == flag for _, _, f in points) for flag in (True, False)}
    strides = {flag: max(1, (size+749)//750) for flag, size in sizes.items()}
    seen = {True: 0, False: 0}
    for (p, q), (t, y, forward) in zip(pairs, points):
        value = y if offset is None else (y-offset-t*slope) * (1 if forward else -1)
        if offset is not None and value < -0.001:
            report["negative_samples"] += 1
        seen[forward] += 1
        if (seen[forward]-1) % strides[forward] == 0 or seen[forward] == sizes[forward]:
            samples.append({"frame_a": p["frame"], "frame_b": q["frame"],
                            "direction": p["direction"], "time_ms": round(t*1000, 3),
                            "value_ms": round(value, 4), "delta_ms": round(y, 4),
                            "seq": p["seq"], "ack": p["ack"], "length": p["length"],
                            "flags": p.get("flags_raw")})
    return report, samples


def _intervals(packets, direction):
    base = initial_sequence(packets, direction == "out")
    if base is None:
        return [], {}
    intervals = []
    by_frame = {}
    for p, start, end in _payload_events(packets, direction, base):
        if start is not None:
            intervals.append((start+base, end+base, p["frame"]))
            by_frame[p["frame"]] = start + base
    return sorted(intervals), by_frame


def _merge(intervals):
    merged = []
    for start, end, _ in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def _difference(segments, peer):
    """Subtract merged peer byte ranges, keeping a source frame for each hole."""
    index = count = total = 0
    examples = []
    frontier = None
    for start, end, frame in segments:
        cursor = start if frontier is None else max(frontier, start)
        if cursor >= end:
            continue
        frontier = end
        while cursor < end:
            while index < len(peer) and peer[index][1] <= cursor:
                index += 1
            if index < len(peer) and peer[index][0] <= cursor:
                cursor = peer[index][1]
                continue
            stop = min(end, peer[index][0]) if index < len(peer) else end
            total += stop-cursor
            count += 1
            if len(examples) < 20:
                examples.append({"frame": frame, "seq": cursor % 2**32, "bytes": stop-cursor})
            cursor = stop
    return {"bytes": total, "pieces": count, "examples": examples}


def _coverage(a, b, direction, pairs):
    left, la = _intervals(a, direction)
    right, rb = _intervals(b, direction)
    shifts = {la[p["frame"]]-rb[q["frame"]] for p, q in pairs
              if p["direction"] == direction and p["length"]}
    if left and right and not shifts:
        # A direction with different segmentation may have no exact data match.
        # Choose the nearest sequence epoch for short ranges only.
        diff = left[0][0]-right[0][0]
        shifts = {round(diff/2**32)*2**32}
        if max(left[-1][0]-left[0][0], right[-1][0]-right[0][0]) >= 2**31:
            return None
    if len(shifts) > 1:
        return None
    shift = next(iter(shifts), 0)
    aligned = [(start+shift, end+shift, frame) for start, end, frame in right]
    only_a = _difference(left, _merge(aligned))
    only_b = _difference(aligned, _merge(left))
    shared = sum(y-x for x, y in _merge(left))-only_a["bytes"]
    return {"shared": shared, "only_a": only_a, "only_b": only_b,
            "data_records_a": len(left), "data_records_b": len(right)}


def _retries(a, b, pairs, near):
    """Compare repeated raw ranges without guessing which identical copy arrived."""
    groups = defaultdict(lambda: [[], []])
    for side, packets in enumerate((a, b)):
        for p in packets:
            if p["length"]:
                groups[p["direction"], p["seq"], p["length"]][side].append(p)
    paired = {p["frame"]: q["frame"] for p, q in pairs}
    events = []
    for (direction, seq, size), (left, right) in groups.items():
        if max(len(left), len(right)) < 2 and not any(p.get("retrans") for p in left+right):
            continue
        # TCP timestamps can distinguish copies, but never match a reused value.
        stamps = [defaultdict(list), defaultdict(list)]
        for bucket, packets in zip(stamps, (left, right)):
            for p in packets:
                if p.get("tsval") is not None:
                    bucket[p["tsval"]].append(p["frame"])
        links = []
        for p in left:
            stamp = p.get("tsval")
            if p["frame"] in paired:
                links.append([p["frame"], paired[p["frame"]], "signature"])
            elif stamp is not None and len(stamps[0][stamp]) == len(stamps[1][stamp]) == 1:
                links.append([p["frame"], stamps[1][stamp][0], "TSval"])
        source, downstream, pos = (left, right, 0) if direction == near else (right, left, 1)
        observation = "Copies ambiguous"
        if links:
            observation = "Copy evidence available"
        if len(source) > len(downstream):
            observation = "Fewer downstream copies"
            matched = {link[pos] for link in links}
            if (downstream and source[0]["frame"] not in matched and
                    any(p["frame"] in matched and p.get("retrans") for p in source[1:])):
                observation = "Retry matched downstream, first copy unmatched"
        elif len(source) < len(downstream):
            observation = "More downstream copies"
        events.append({"direction": direction, "seq": seq, "length": size,
                       "observation": observation,
                       "a": [p["frame"] for p in left[:8]], "b": [p["frame"] for p in right[:8]],
                       "count_a": len(left), "count_b": len(right), "links": links[:8]})
    return {"total": len(events), "rows": sorted(events, key=lambda r:
            -abs(r["count_a"]-r["count_b"]))[:100]}


def correlate(a, b, pairs, offset, near):
    status = compatibility(a, b, pairs)
    result = {"compatibility": status, "behavior": [behavior(a), behavior(b)]}
    if status == "different sequence spaces":
        left, right = result["behavior"]
        result["separate_sessions"] = {
            "same_sni": bool(left["sni"] and left["sni"] == right["sni"]),
            "handshakes": [_syns_for_display(a), _syns_for_display(b)]}
    if status == "correlated":
        result["clock"], result["samples"] = _clock(pairs, offset, near)
        result["coverage"] = {d: _coverage(a, b, d, pairs) for d in ("out", "in")}
        result["retries"] = _retries(a, b, pairs, near)
    return result

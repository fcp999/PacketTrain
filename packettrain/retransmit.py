"""Retransmission analysis: repeated sequence ranges, reordering, artifacts.

TShark already labels a frame as a retransmission when it re-sends sequence
space that was previously sent in the same direction. That label answers "was
this a repeat" but not the three questions that matter for diagnosis:

1. How much *unique* data was carried versus repeated? A flow can show forty
   retransmission records and be perfectly healthy if they cover two packets.
2. Was the repeat a genuine retransmission, or did the network deliver packets
   out of order and the sender's fast-retransmit logic duplicate them? The
   difference is loss versus reordering, and they have opposite fixes.
3. Did the capture see both sides? A retransmission observed in only one
   direction is frequently the capture point missing the first transmission,
   not the network losing it.

Sequence space is handled relative to each direction's initial sequence number,
so 32-bit wraparound does not corrupt the comparisons.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict

from .accounting_tcp import SEQ_SPACE, initial_sequence, _payload_events

# Fewer repeated segments than this and the "analysis" is describing noise.
MIN_MEANINGFUL_RETRANS = 1


def _payload_by_direction(packets):
    """Group payload-bearing packets by direction, keeping arrival order."""
    return {
        "client": [p for p in packets if p["direction"] == "out" and p["length"] > 0],
        "server": [p for p in packets if p["direction"] == "in" and p["length"] > 0],
    }


def _segments(packets, from_client):
    """Assign each payload packet its relative sequence range and repeat status."""
    base = initial_sequence(packets, from_client)
    # Use the capture clock directly. stream_detail adds ``time_ms``, but the
    # analysis must not depend on a caller having done so.
    origins = [p["ts"] for p in packets if p.get("ts") is not None]
    origin = min(origins) if origins else None
    segments = []
    for p, start, end in _payload_events(packets, "out" if from_client else "in", base):
        if start is None:
            continue
        ts = p.get("ts")
        segments.append({
            "frame": p["frame"],
            "time_ms": p.get("time_ms") if p.get("time_ms") is not None else (round((ts - origin) * 1000.0, 3)
                        if ts is not None and origin is not None else None),
            "start": start,
            "end": start + p["length"],
            "length": p["length"],
            "repeat": bool(p.get("retrans")),
            "retransmission": bool(p.get("retransmission")),
            "fast_retransmission": bool(p.get("fast_retransmission")),
            "spurious_retransmission": bool(p.get("spurious_retransmission")),
            "out_of_order": bool(p.get("out_of_order")),
            "previous_segment_not_captured": bool(p.get("previous_segment_not_captured")),
            "sack": bool(p.get("sack")),
            "seq": p["seq"] % SEQ_SPACE,
        })
    return segments


def _overlap(first, second):
    """Bytes covered by both sequence ranges."""
    return max(0, min(first["end"], second["end"]) - max(first["start"], second["start"]))


def _merge_range(covered, start, end):
    """Add one interval to a sorted, non-overlapping interval list."""
    if not covered or start > covered[-1][1]:
        covered.append((start, end))
        return covered
    index = bisect_left(covered, (start,))
    if index and covered[index - 1][1] >= start:
        index -= 1
    stop = index
    left, right = start, end
    while stop < len(covered) and covered[stop][0] <= right:
        left = min(left, covered[stop][0])
        right = max(right, covered[stop][1])
        stop += 1
    covered[index:stop] = [(left, right)]
    return covered


def _covered_bytes(covered, start, end):
    index = bisect_left(covered, (start,))
    if index and covered[index - 1][1] > start:
        index -= 1
    total = 0
    while index < len(covered) and covered[index][0] < end:
        left, right = covered[index]
        total += max(0, min(end, right) - max(start, left))
        index += 1
    return total


def _first_transmissions(segments):
    """Split segments into first transmissions and repeats.

    A segment counts as a repeat when an earlier segment in the same direction
    already covered any of its sequence space. This deliberately uses sequence
    overlap rather than the TShark label: a partial retransmission carries some
    new data, and the label cannot say how much.
    """
    covered = []
    pages = defaultdict(list)
    firsts = []
    repeats = []
    for segment in segments:
        duplicate_bytes = _covered_bytes(covered, segment["start"], segment["end"])
        # Index only segments that introduced bytes. A burst of retries
        # must not cause a fresh scan of the entire conversation.
        keys = range(segment["start"] // 4096, (segment["end"] - 1) // 4096 + 1)
        # A dissector-labelled retransmission with no captured original is
        # important evidence of a capture gap. It must not silently become a
        # first transmission merely because the earlier bytes are absent.
        if duplicate_bytes or segment["repeat"]:
            overlapping = (prior for key in keys for prior in pages[key]
                           if _overlap(segment, prior))
            original = max(overlapping, key=lambda prior: _overlap(segment, prior),
                           default=None)
            repeats.append({**segment,
                            "repeat_bytes": duplicate_bytes,
                            "new_bytes": segment["length"] - duplicate_bytes,
                            "original_frame": original["frame"] if original else None,
                            "original_time_ms": original["time_ms"] if original else None})
        else:
            firsts.append({**segment, "repeat_bytes": 0, "new_bytes": segment["length"]})
        covered = _merge_range(covered, segment["start"], segment["end"])
        if duplicate_bytes < segment["length"]:
            for key in keys:
                pages[key].append(segment)
    return firsts, repeats


def _classify(repeat, duplicate_acks):
    """Classify only as specifically as the capture evidence permits."""
    if repeat["spurious_retransmission"]:
        return "spurious_retransmission", (
            "TShark marked this repeat spurious (sequence space was already acknowledged)")
    if repeat["out_of_order"]:
        return "out_of_order", "TShark marked this segment out of order"
    if repeat["original_frame"] is None:
        return "capture_gap", (
            "TShark marked a retransmission but the earlier transmission is absent "
            "from this capture")

    gap_ms = (repeat["time_ms"] - repeat["original_time_ms"]) if (
        repeat["time_ms"] is not None and repeat["original_time_ms"] is not None) else None
    if repeat["fast_retransmission"]:
        return "retransmission", "TShark marked a fast retransmission"
    if repeat["retransmission"] or repeat["repeat"]:
        return "retransmission", (
            f"TShark marked a retransmission {gap_ms:.1f} ms after the captured original"
            if gap_ms is not None else "TShark marked a retransmission")
    return "duplicate_sequence", (
        f"sequence bytes repeated {gap_ms:.1f} ms after the original without a "
        f"TShark retransmission classification ({duplicate_acks} duplicate ACKs captured)"
        if gap_ms is not None else
        "sequence bytes repeated without enough evidence to distinguish retransmission, "
        "SPAN duplication, or another capture artifact")


def retransmission_analysis(group):
    """Classify repeats, quantify unique data, and flag capture artifacts.

    ``group`` is one stream's packet list, already carrying ``direction``.
    """
    payload = _payload_by_direction(group)
    packet_counts = {
        "client": sum(p.get("direction") == "out" for p in group),
        "server": sum(p.get("direction") == "in" for p in group),
    }
    visibility = {
        "packet_counts": packet_counts,
        "one_direction_only": bool(packet_counts["client"] == 0) ^ bool(packet_counts["server"] == 0),
        "missing_direction": ("client" if packet_counts["client"] == 0 else
                              "server" if packet_counts["server"] == 0 else None),
        "limitation": ("One observed direction can result from capture placement, "
                       "asymmetric routing, filtering, capture loss, or a genuinely "
                       "one-way/incomplete exchange; it does not identify which cause."),
    }
    by_direction = {
        "client": _segments(payload["client"], True),
        "server": _segments(payload["server"], False),
    }

    totals = {}
    verdicts = {name: 0 for name in (
        "retransmission", "spurious_retransmission", "out_of_order",
        "duplicate_sequence", "capture_gap", "sequence_gap")}
    captured_frames = []
    capture_gap_sides = []
    duplicate_acks = sum(1 for packet in group if packet.get("dup_ack"))
    events = []
    for direction, segments in by_direction.items():
        firsts, repeats = _first_transmissions(segments)
        sent_bytes = sum(s["new_bytes"] for s in [*firsts, *repeats])
        repeated_bytes = sum(r["repeat_bytes"] for r in repeats)
        for repeat in repeats:
            verdict, reason = _classify(repeat, duplicate_acks)
            verdicts[verdict] += 1
            if verdict == "capture_gap":
                capture_gap_sides.append(direction)
            repeat["verdict"] = verdict
            repeat["reason"] = reason
            if len(captured_frames) < 20:
                captured_frames.append({
                    "frame": repeat["frame"],
                    "direction": direction,
                    "verdict": verdict,
                    "reason": reason,
                    "repeat_bytes": repeat["repeat_bytes"],
                    "new_bytes": repeat["new_bytes"],
                })
        if repeats:
            events.extend(_recovery_events(group, payload[direction], direction, repeats))
        # Out-of-order and gap indicators often occur on first-seen sequence
        # ranges rather than repeats. Preserve them as sequence-analysis events
        # without inflating retransmission byte counts.
        recorded = {item["frame"] for item in captured_frames}
        for segment in segments:
            if segment["frame"] in recorded:
                continue
            if segment["out_of_order"]:
                verdict, reason = "out_of_order", "TShark marked this segment out of order"
            elif segment["previous_segment_not_captured"]:
                verdict, reason = "sequence_gap", (
                    "TShark observed higher sequence space before the preceding range; "
                    "later packets may distinguish reordering from an unobserved segment")
            else:
                continue
            verdicts[verdict] += 1
            if len(captured_frames) < 20:
                captured_frames.append({
                    "frame": segment["frame"], "direction": direction,
                    "verdict": verdict, "reason": reason,
                    "repeat_bytes": 0, "new_bytes": segment["length"],
                })
        totals[direction] = {
            "records": len(segments),
            "first_transmissions": len(firsts),
            "repeats": len(repeats),
            # Unique payload this direction actually contributed.
            "unique_bytes": sent_bytes,
            "repeated_bytes": repeated_bytes,
            "repeat_fraction": (round(repeated_bytes / (sent_bytes + repeated_bytes), 4)
                                if sent_bytes + repeated_bytes else 0.0),
            "repeated_percent": (round(100.0 * repeated_bytes / (sent_bytes + repeated_bytes), 2)
                                 if sent_bytes + repeated_bytes else 0.0),
        }

    client_repeats = totals["client"]["repeats"]
    server_repeats = totals["server"]["repeats"]
    artifact = None
    if capture_gap_sides:
        artifact = {
            "suspected": True,
            "side": capture_gap_sides[0],
            "detail": (f"{len(capture_gap_sides)} dissector-labelled retransmission(s) "
                       "have no captured original; capture start, asymmetry, or packet "
                       "loss at the capture point are alternatives"),
        }

    repeated_total = totals["client"]["repeated_bytes"] + totals["server"]["repeated_bytes"]
    unique_total = totals["client"]["unique_bytes"] + totals["server"]["unique_bytes"]
    return {
        "basis": "sequence-range overlap on captured TCP payload",
        "by_direction": totals,
        "verdicts": verdicts,
        "repeated_bytes": repeated_total,
        "unique_bytes": unique_total,
        "repeated_percent": (round(100.0 * repeated_total / (unique_total + repeated_total), 2)
                             if unique_total + repeated_total else 0.0),
        "repeats": captured_frames,
        "recovery_count": len(events),
        "recovery": sorted(events, key=lambda e: (-(e["elapsed_ms"] or 0), e["first_frame"]))[:100],
        "visibility": visibility,
        "capture_artifact": artifact,
        "meaningful": ((client_repeats + server_repeats) >= MIN_MEANINGFUL_RETRANS
                       or any(verdicts[name] for name in ("out_of_order", "sequence_gap"))),
        "does_not_prove": (
            "A repeat shows sequence space was sent twice. Whether the cause was "
            "loss, reordering or the capture point is stated per repeat only when "
            "explicit evidence supports it; otherwise the result remains ambiguous."),
    }


def _recovery_events(group, data, direction, repeats):
    """Group identical retry ranges until cumulative ACK, with capture evidence."""
    side = "out" if direction == "client" else "in"
    base = initial_sequence(data, side == "out")
    records = {p["frame"]: p for p in group}
    acks, frames = [], []
    evidence = {key: [] for key in ("dup_ack", "sack", "dsack")}
    for p, start, value in _payload_events(group, side, base):
        if start is not None or p.get("rst"):
            continue
        if not acks or value > acks[-1]:
            acks.append(value)
            frames.append(p["frame"])
        for key, seen in evidence.items():
            if p.get(key):
                seen.append(p["frame"])

    def elapsed(left, right):
        if left is None or right is None:
            return None
        a, b = records[left], records[right]
        for field, factor in (("time_ms", 1), ("ts", 1000)):
            if a.get(field) is not None and b.get(field) is not None:
                delta = (b[field] - a[field]) * factor
                return round(delta, 3) if delta >= 0 else None
        return None

    groups = {}
    for repeat in repeats:
        idx = bisect_left(acks, repeat["end"])
        ack = frames[idx] if idx < len(frames) else None
        frame = repeat["frame"]
        original = repeat["original_frame"]
        preacked = ack is not None and ack < frame
        key = (repeat["start"], repeat["end"], preacked)
        if key not in groups:
            event = {"direction": direction, "seq": repeat["seq"], "length": repeat["length"],
                     "original_frame": original, "first_frame": frame, "ack_frame": ack,
                     "status": "already acknowledged" if preacked else
                               "ACK observed" if ack is not None else "ACK unseen",
                     "attempts": 0, "retry_frames": [], "signals": [],
                     "before_retry_ms": elapsed(original, frame),
                     "after_retry_ms": None if preacked else elapsed(frame, ack),
                     "elapsed_ms": None if preacked else elapsed(original, ack),
                     "context": {}}
            if original is not None:
                for name, seen in evidence.items():
                    lo = bisect_right(seen, original)
                    hi = bisect_left(seen, frame)
                    if hi > lo:
                        event["context"][name] = {"count": hi-lo, "frame": seen[lo]}
            groups[key] = event
        event = groups[key]
        event["attempts"] += 1
        if len(event["retry_frames"]) < 8:
            event["retry_frames"].append(frame)
        signal = ("Spurious" if repeat["spurious_retransmission"] else
                  "Fast retransmit" if repeat["fast_retransmission"] else
                  "Possible timeout" if records[frame].get("rto_s") else
                  repeat["verdict"].replace("_", " ").capitalize())
        if signal not in event["signals"]:
            event["signals"].append(signal)
        event["last_frame"] = frame
    return groups.values()

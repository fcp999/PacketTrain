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

from bisect import bisect_left

from .accounting_tcp import SEQ_SPACE, initial_sequence, relative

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
    for p in packets:
        start = relative(p["seq"], base)
        ts = p.get("ts")
        segments.append({
            "frame": p["frame"],
            "time_ms": (round((ts - origin) * 1000.0, 3)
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
    prior_segments = []
    firsts = []
    repeats = []
    for segment in segments:
        duplicate_bytes = _covered_bytes(covered, segment["start"], segment["end"])
        overlapping = [prior for prior in prior_segments if _overlap(segment, prior)]
        # A dissector-labelled retransmission with no captured original is
        # important evidence of a capture gap. It must not silently become a
        # first transmission merely because the earlier bytes are absent.
        if duplicate_bytes or segment["repeat"]:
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
        prior_segments.append(segment)
    return firsts, repeats


def _classify(repeat, ordered):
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
    duplicate_acks = sum(1 for packet in ordered if packet.get("dup_ack"))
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
    for direction, segments in by_direction.items():
        firsts, repeats = _first_transmissions(segments)
        sent_bytes = sum(s["new_bytes"] for s in [*firsts, *repeats])
        repeated_bytes = sum(r["repeat_bytes"] for r in repeats)
        for repeat in repeats:
            verdict, reason = _classify(repeat, group)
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
        "visibility": visibility,
        "capture_artifact": artifact,
        "meaningful": ((client_repeats + server_repeats) >= MIN_MEANINGFUL_RETRANS
                       or any(verdicts[name] for name in ("out_of_order", "sequence_gap"))),
        "does_not_prove": (
            "A repeat shows sequence space was sent twice. Whether the cause was "
            "loss, reordering or the capture point is stated per repeat only when "
            "explicit evidence supports it; otherwise the result remains ambiguous."),
    }

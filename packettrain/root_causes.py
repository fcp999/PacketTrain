"""Rank investigation leads for one stream. Do not assign fault probabilities."""

from bisect import bisect_left

BASIS = ("One lead per area. Capture blockers come first, then observed constraints, "
         "corroborated signals and possible causes. Longer intervals break ties. "
         "Intervals can overlap and do not measure time lost to a cause.")


def rank_causes(flow):
    packets = flow["packets"]
    integrity = flow["integrity"]
    issues = {i["kind"]: i for i in integrity["issues"]}
    leads = {}
    levels = ("Capture blocker", "Observed", "Supported", "Possible", "Caution")

    def offer(area, tier, kind, evidence, caveat, check, frames, interval=None):
        duration = interval[1] - interval[0] if interval else 0
        key = (tier, -duration)
        if area not in leads or key < leads[area][0]:
            leads[area] = (key, dict(area=area, strength=levels[tier], kind=kind,
                                     evidence=evidence, caveat=caveat, check=check,
                                     frames=list(dict.fromkeys(f for f in frames if f))[:8],
                                     interval=interval))

    for kind, check in (
        ("Timestamp reversals", "Verify capture clocks and merge order before interpreting delays."),
        ("One direction visible", "Check the capture filter, mirror configuration and return path."),
        ("Sequence gaps", "Compare both capture points and inspect capture drop counters."),
        ("Truncated frames", "Repeat the capture with enough bytes per record for decoding."),
        ("Payload exceeds peer MSS", "Compare with a wire capture or check host offload settings."),
        ("Missing initial SYN", "Capture from connection setup to confirm roles and scaling."),
        ("Missing SYN-ACK", "Check handshake visibility at both endpoints."),
    ):
        if kind in issues:
            blocker = kind in ("Timestamp reversals", "One direction visible")
            offer("Capture quality", 0 if blocker else 4, kind, issues[kind]["evidence"],
                  "This limits interpretation and may be unrelated to the reported symptom.",
                  check, issues[kind]["frames"])
    if "Timestamp reversals" in issues or "One direction visible" in issues:
        return {"basis": BASIS + " Timing attribution withheld.", "leads": [leads["Capture quality"][1]]}

    tentative = integrity["role_basis"] == "first sender"
    # Keep only the longest episode per advertising endpoint. A reset's zero
    # field is not an instruction to stop sending.
    episodes = flow["receiver_window"]["episodes"]
    starts = {e["frames"][0] for e in episodes if e["frames"]}
    recovery = flow["retransmissions"]["recovery"]
    wanted = starts.union(event["original_frame"] for event in recovery)
    evidence = {p["frame"]: p for p in packets if p["frame"] in wanted} if wanted else {}
    for ep in episodes:
        p = evidence.get(ep["frames"][0]) if ep["frames"] else None
        if not p or not p["ack_flag"] or p["rst"] or p["fin"] or p["syn"]:
            continue
        area = ep["direction"].capitalize()
        start, duration = ep["start_ms"], ep["duration_ms"]
        end = start + duration if duration is not None else None
        span = [start, round(end, 3)] if end is not None else None
        status = f"Reopened after {duration:g} ms." if ep["recovered"] else "Reopening was not observed."
        offer(area, 1, "Receive window closed",
              f"The {area.lower()} advertised zero receive space. {status}",
              ("Endpoint roles are tentative. " if tentative else "") +
              "The sender may have had no data pending.",
              f"Check {area.lower()} socket reads, receive buffers and CPU during this interval.",
              ep["frames"], span)

    for event in recovery:
        signals = event["context"]
        if (event["status"] == "already acknowledged" or "dsack" in signals
                or "Spurious" in event["signals"]):
            continue
        supported = bool(signals) and event["ack_frame"] and "Sequence gaps" not in issues
        duration = event["elapsed_ms"]
        original = evidence.get(event["original_frame"])
        span = None
        if original and duration is not None:
            start = original["time_ms"]
            span = [start, round(start + duration, 3)]
        frames = [event["original_frame"], *(s["frame"] for s in signals.values()),
                  event["first_frame"], event["ack_frame"]]
        offer("Network", 2 if supported else 3, "TCP recovery",
              f"{event['length']} bytes repeated. " +
              ("Duplicate ACK or SACK evidence precedes the repeat. " if signals else "") +
              (f"Original to ACK took {duration:g} ms." if duration is not None else event["status"] + "."),
              "Reordering, delayed ACKs or capture gaps can mimic loss. The loss location is unknown.",
              "Compare the original, repeat and ACK at both capture points.", frames, span)
    spread = flow["rtt_distribution"]
    if spread and not spread.get("insufficient"):
        med, tail = spread.get("median_ms"), spread.get("p95_ms")
        if med and tail and tail >= max(3*med, med+20):
            high = next((p for p in packets if not p.get("sliced") and not p.get("retrans")
                         and round(p.get("ack_rtt_ms") or 0, 3) == spread["max_ms"]), None)
            offer("Network", 3, "Variable ACK timing",
                  f"Median ACK RTT {med:g} ms, P95 {tail:g} ms.",
                  "Delayed acknowledgments and capture placement can inflate ACK RTT.",
                  "Compare ACK timing near each endpoint and check queue occupancy.",
                  [high["frame"]] if high else [])

    # Require both actual payload boundaries. Exclude turns split by transport
    # evidence, and do not infer application roles from the first sender alone.
    if not tentative and not {"Sequence gaps", "Truncated frames"}.intersection(issues):
        threshold = max(250, 4 * (flow["rtt_ms"] or 0))
        packet_times = [p["time_ms"] for p in packets]
        for row in flow["triage"]["timing"]["rows"]:
            area = {"Client to server turn": "Server", "Server to client turn": "Client"}.get(row["label"])
            if not area or row["longest_ms"] < threshold:
                continue
            a, b = row["start_ms"], row["end_ms"]
            sender = "out" if area == "Server" else "in"
            first = last = None
            begin = bisect_left(packet_times, a)
            for index in range(begin, len(packets)):
                p = packets[index]
                if p["time_ms"] > b:
                    break
                if (p["retrans"] or p["sack"] or p["dup_ack"] or p["rst"] or
                        (p["window_present"] and p["window"] == 0)):
                    break
                if p["length"]:
                    if p["time_ms"] == a and p["direction"] == sender:
                        first = p["frame"]
                    if p["time_ms"] == b and p["direction"] != sender:
                        last = p["frame"]
                        break
            if first and last:
                near = flow["capture_side"] == area.lower()
                offer(area, 3, "Long payload turn",
                      f"{row['longest_ms']:g} ms until the next {area.lower()} payload. " +
                      ("Capture appears near this endpoint." if near else "This interval may include path delay."),
                      "User think time, TLS negotiation and multiplexing can also explain this gap.",
                      ("Compare server logs and downstream calls with these frames." if area == "Server" else
                       "Check client scheduling, application logs and expected user pauses."),
                      [first, last], [a, b])
    return {"basis": BASIS, "leads": [r for _, r in sorted(leads.values(), key=lambda pair: pair[0])]}

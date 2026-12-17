"""First-pass triage using the same header observations for both readers."""
from collections import defaultdict
from heapq import nsmallest


def packet_counts(packets):
    counts = defaultdict(lambda: [0, 0, 0, 0, 0])
    frontier = {}
    for p in packets:
        row = counts[p["stream"]]
        if p["syn"]:
            row[4 if p["ack_flag"] else 3] += 1
        elif p["ack_flag"] and p.get("window_present") and p["window"] == 0:
            row[0] += 1
        row[1] |= int(p.get("rst", False))
        if p["length"]:
            key = p["stream"], p["src"], p["sport"]
            start = (p["seq"] + int(p["syn"])) % 2**32
            end = (start + p["length"]) % 2**32
            high = frontier.get(key)
            if high is not None and (start - high) % 2**32 >= 2**31:
                row[2] += 1
            if high is None or 0 < (end - high) % 2**32 < 2**31:
                frontier[key] = end
    return counts


def rank_streams(summaries, counts):
    """Cap each component so a single chatty connection cannot dominate."""
    def candidates():
        for stream in summaries:
            zeros, reset, behind, syn, synack = counts[stream["id"]]
            reasons = []

            def add(points, evidence):
                if points:
                    reasons.append({"points": points, "evidence": evidence})

            if syn and not synack and not stream["bytes"]:
                add(5, "SYN without observed SYN-ACK or data")
            add(3 * min(3, max(0, syn-1)), f"{syn} initiating SYNs")
            add(2 * min(3, max(0, synack-1)), f"{synack} SYN-ACKs")
            add(4 * min(3, zeros), f"Zero-window advertisements × {zeros}")
            add(2 * min(5, behind), f"Payload starts below prior high-water mark × {behind}")
            add(2 if reset else 0, "Reset observed")
            if reasons:
                yield {"id": stream["id"], "score": sum(r["points"] for r in reasons),
                       "reasons": reasons}
    return nsmallest(10, candidates(), key=lambda r: (-r["score"], r["id"]))

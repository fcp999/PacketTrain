"""Conservative evidence for delayed-ACK/Nagle-compatible timing patterns.

A capture can show timing compatible with the interaction, but it cannot prove
socket options or an application's write schedule.  Keep the result at the
evidence layer and preserve the alternatives.
"""


MIN_DELAY_MS = 40
MAX_DELAY_MS = 500
RELEASE_WINDOW_MS = 10


def delayed_ack_nagle_analysis(packets, mss=1460):
    """Return small-write/ACK timing candidates without assigning causation."""
    candidates = []
    ordered = sorted(packets, key=lambda packet: (packet["time_ms"], packet["frame"]))
    for index, first in enumerate(ordered):
        if first.get("length", 0) <= 0 or first["length"] >= mss:
            continue
        end_seq = first["seq"] + first["length"]
        ack_index = None
        for candidate_index in range(index + 1, len(ordered)):
            candidate = ordered[candidate_index]
            if candidate["direction"] == first["direction"]:
                if candidate.get("length", 0) > 0:
                    break
                continue
            if candidate.get("ack_flag") and candidate.get("ack", 0) >= end_seq:
                ack_index = candidate_index
                break
        if ack_index is None:
            continue
        ack = ordered[ack_index]
        delay = ack["time_ms"] - first["time_ms"]
        if not MIN_DELAY_MS <= delay <= MAX_DELAY_MS:
            continue
        released = next((candidate for candidate in ordered[ack_index + 1:]
                         if candidate["direction"] == first["direction"]
                         and candidate.get("length", 0) > 0), None)
        if released is None or released["length"] >= mss:
            continue
        release_delay = released["time_ms"] - ack["time_ms"]
        if not 0 <= release_delay <= RELEASE_WINDOW_MS:
            continue
        candidates.append({
            "first_data_frame": first["frame"],
            "ack_frame": ack["frame"],
            "released_data_frame": released["frame"],
            "ack_delay_ms": round(delay, 3),
            "release_delay_ms": round(release_delay, 3),
            "direction": first["direction"],
            "first_bytes": first["length"],
            "released_bytes": released["length"],
        })
    return {
        "possible": bool(candidates),
        "candidates": candidates,
        "basis": ("Small data remained unacknowledged for 40-500 ms and another "
                  "small write followed its ACK within 10 ms."),
        "limitations": ("Compatible with delayed ACK releasing a Nagle-held write, "
                        "but application pacing, scheduler delay, ACK thinning, and "
                        "capture timing are alternatives; socket options are not visible."),
    }

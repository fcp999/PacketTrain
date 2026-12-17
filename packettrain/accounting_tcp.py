"""TCP accounting: sequence ranges, window scaling, outstanding data, bursts.

Every result reports its accounting basis and limitations. "Unknown" is
distinct from zero throughout: a measurement that cannot be taken returns None
rather than a misleading 0.
"""

from bisect import bisect_left


# A burst is consecutive same-direction payload records no more than this far
# apart. Disclosed with the result because the number is a choice, not a fact.
BURST_GAP_S = 0.2

SEQ_SPACE = 1 << 32


def initial_sequence(packets, from_client):
    """The initial sequence number a direction opened with, or None.

    Sequence numbers on the wire are absolute 32-bit values, so every
    comparison has to be made relative to the ISN rather than to zero.
    """
    wanted = "out" if from_client else "in"
    for p in packets:
        if p.get("syn") and p["direction"] == wanted:
            return p["seq"] % SEQ_SPACE
    # No SYN captured: fall back to the first payload record of that direction so
    # a mid-stream capture still produces a consistent relative view.
    first = next((p for p in packets
                  if p["direction"] == wanted and p["length"] > 0), None)
    return first["seq"] % SEQ_SPACE if first else None


def relative(value, base):
    """Express an absolute sequence number relative to an initial one.

    Wraps correctly when the value sits below the base in absolute terms.
    """
    if base is None:
        return value % SEQ_SPACE
    return (value - base) % SEQ_SPACE


def _extend(raw, base, frontier):
    """Choose the epoch nearest the send frontier (requires gaps below 2**31)."""
    half = SEQ_SPACE // 2
    return frontier + (raw - base - frontier + half) % SEQ_SPACE - half


def _payload_events(packets, direction, base):
    if base is None:
        return
    frontier = 0
    for p in packets:
        if p["direction"] == direction and p["length"] > 0:
            start = _extend(p["seq"], base, frontier) + int(bool(p.get("syn")))
            end = start + p["length"]
            frontier = max(frontier, end)
            yield p, start, end
        elif (p["direction"] != direction and p.get("ack") is not None
              and p.get("ack_flag", p["ack"] != 0)):
            yield p, None, _extend(p["ack"], base, frontier)


def _seq_ranges(packets, from_client):
    base = initial_sequence(packets, from_client)
    direction = "out" if from_client else "in"
    return [(start, end) for _, start, end in
            _payload_events(packets, direction, base) if start is not None]


def unique_payload(ranges):
    """Total bytes covered by a set of ranges, counting overlap once.

    Partial retransmission overlap is common, so a plain sum overstates the
    data actually sent.
    """
    if not ranges:
        return 0
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return sum(end - start for start, end in merged)


def window_scale(packets, from_client):
    """Negotiated window scale shift for one direction.

    Three cases, which the caller must be able to tell apart:

    * The SYN carries a window scale option: return its shift.
    * The SYN is present but the option is absent: return 0. Per RFC 7323 an
      absent option means no scaling is in use, so the advertised window is the
      real window. This is the common case for older or minimal stacks and is
      not "unknown".
    * No SYN for this direction was captured at all: return None, because the
      shift cannot be known. None is not the same as shift 0.
    """
    wanted = "out" if from_client else "in"
    syn_seen = False
    for p in packets:
        if p.get("syn") and p["direction"] == wanted:
            syn_seen = True
            if p.get("wscale", -1) >= 0:
                return p["wscale"]
    # A SYN without the option means shift 0; no SYN means genuinely unknown.
    return 0 if syn_seen else None


def scaled_window(packets):
    """Receive-window history with the negotiated scale applied.

    Returns None for the scale when it was never advertised, and flags each
    point so a caller can tell a truly unscaled window from an unknown one.
    """
    out_scale = window_scale(packets, True)
    in_scale = window_scale(packets, False)
    history = []
    for p in packets:
        if not p.get("window"):
            continue
        scale = out_scale if p["direction"] == "out" else in_scale
        # A SYN's window is not scaled even when it carries the option.
        applied = scale if (scale is not None and not p.get("syn")) else None
        history.append({
            "time_ms": p.get("time_ms"),
            "direction": p["direction"],
            "raw": p["window"],
            "scale_shift": scale,
            "scaled": p["window"] << applied if applied is not None else None,
            "counting_basis": ("scaled by the advertised shift" if applied is not None
                               else "unscaled: no scale advertised, or this is a SYN"),
        })
    return {"history": history, "client_scale_shift": out_scale,
            "server_scale_shift": in_scale,
            "limitation": ("Window scale is taken from the SYN options. If the SYN is "
                           "absent or sliced, the scale is unknown and windows are "
                           "reported unscaled rather than guessed.")}


def _timestamp(packet):
    """Seconds for ordering, accepting either wire form.

    Stream accounting runs on packets that keep "ts"; the /api/flow response
    drops it in favour of "time_ms". Both are valid inputs here.
    """
    if packet.get("ts") is not None:
        return packet["ts"]
    ms = packet.get("time_ms")
    return (ms / 1000.0) if ms is not None else 0.0


class _Flight:
    """Disjoint outstanding intervals. Retire acknowledged prefixes once."""

    def __init__(self):
        self.ranges = []
        self.head = self.total = 0
        self.acked = None

    def send(self, start, end):
        if self.acked is not None:
            start = max(start, self.acked)
        if start >= end:
            return
        ranges = self.ranges
        i = bisect_left(ranges, (start,), self.head)
        if i > self.head and ranges[i-1][1] >= start:
            i -= 1
        j = i
        while j < len(ranges) and ranges[j][0] <= end:
            left, right = ranges[j]
            self.total -= right - left
            start, end = min(start, left), max(end, right)
            j += 1
        ranges[i:j] = [(start, end)]
        self.total += end - start

    def acknowledge(self, ack):
        if self.acked is not None and ack <= self.acked:
            return
        self.acked = ack
        while self.head < len(self.ranges):
            start, end = self.ranges[self.head]
            if start >= ack:
                break
            self.total -= min(end, ack) - start
            if end > ack:
                self.ranges[self.head] = (ack, end)
                break
            self.head += 1
        if self.head and self.head * 2 >= len(self.ranges):
            del self.ranges[:self.head]
            self.head = 0


def outstanding_bytes(packets):
    """Sample captured payload still outstanding at each cumulative ACK."""
    ordered = sorted(packets, key=_timestamp)  # stable for equal timestamps
    series = []
    for from_client, label in ((True, "out"), (False, "in")):
        if not any(p["direction"] == label and p["length"] > 0 for p in ordered):
            continue
        base = initial_sequence(ordered, from_client)
        flight = _Flight()
        sent = 0
        for packet, start, end in _payload_events(ordered, label, base):
            if start is not None:
                flight.send(start, end)
                sent += 1
                continue
            flight.acknowledge(end)
            series.append({"time_ms": packet.get("time_ms"), "direction": label,
                           "outstanding": flight.total, "cumulative_ack": flight.acked,
                           "sent_records_counted": sent})
    series.sort(key=lambda pt: pt["time_ms"] or 0)
    return {"series": series,
            "limitation": ("Observed payload awaiting cumulative ACK, not cwnd. "
                           "SACK does not drain this count. Gaps of 2^31 bytes or "
                           "more can make sequence unwrapping ambiguous.")}


def largest_burst(packets, gap_s=BURST_GAP_S):
    """Largest consecutive same-direction payload run, with threshold sensitivity."""
    def bursts_at(gap):
        found = []
        current = None
        for p in sorted(packets, key=lambda q: q["ts"]):
            if p["length"] <= 0:
                continue
            if current and current["direction"] == p["direction"] and p["ts"] - current["end"] <= gap:
                current.update(end=p["ts"], bytes=current["bytes"] + p["length"],
                               records=current["records"] + 1)
            else:
                if current:
                    found.append(current)
                current = {"direction": p["direction"], "start": p["ts"], "end": p["ts"],
                           "bytes": p["length"], "records": 1}
        if current:
            found.append(current)
        return found

    found = bursts_at(gap_s)
    if not found:
        return {"largest": None, "threshold_s": gap_s, "sensitivity": [], "limitation": None}
    largest = max(found, key=lambda b: b["bytes"])
    return {
        "largest": {"bytes": largest["bytes"], "records": largest["records"],
                    "span_ms": round((largest["end"] - largest["start"]) * 1000, 3),
                    "direction": largest["direction"]},
        "threshold_s": gap_s,
        # The number depends on the threshold, so show nearby thresholds too.
        "sensitivity": [{"threshold_s": g,
                         "largest_bytes": max((b["bytes"] for b in bursts_at(g)), default=0)}
                        for g in (gap_s / 2, gap_s, gap_s * 2, gap_s * 5)],
        "limitation": ("Burst grouping uses a disclosed gap threshold; a different "
                       "threshold gives a different largest burst. Burst size is not a "
                       "congestion-window measurement."),
    }


def tcp_accounting(packets):
    """All accounting for one stream."""
    client_ranges = _seq_ranges(packets, True)
    server_ranges = _seq_ranges(packets, False)
    return {
        "unique_payload_bytes": {"client": unique_payload(client_ranges),
                                 "server": unique_payload(server_ranges)},
        "window": scaled_window(packets),
        "outstanding": outstanding_bytes(packets),
        "bursts": largest_burst(packets),
    }

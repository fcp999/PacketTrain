"""Stream orientation and capture limits supported by decoded packet evidence."""


def endpoints(group):
    """Return client, server and the evidence used to orient this stream."""
    def pair(p, reverse, evidence):
        src, dst = (p["src"], p["sport"]), (p["dst"], p["dport"])
        return (dst, src, evidence) if reverse else (src, dst, evidence)

    for p in group:
        if p["syn"] and not p["ack_flag"]:
            return pair(p, False, "SYN")
    for p in group:
        if p["syn"] and p["ack_flag"]:
            return pair(p, True, "SYN-ACK")
    for p in group:
        for code in str(p.get("tls_handshake", "")).replace(";", ",").split(","):
            if code.strip() in ("1", "2"):
                return pair(p, code.strip() == "2", "TLS hello")
    return pair(group[0], False, "first sender")


def capture_integrity(group, role_basis):
    issues = []

    def add(kind, evidence, frames):
        issues.append({"kind": kind, "evidence": evidence, "frames": frames[:8]})

    if role_basis != "SYN":
        note = ("Client and server labels are tentative." if role_basis == "first sender"
                else "The initial handshake RTT is unavailable.")
        add("Missing initial SYN", f"Roles use the {role_basis}. {note}", [group[0]["frame"]])
    elif not any(p["syn"] and p["ack_flag"] and p["direction"] == "in" for p in group):
        add("Missing SYN-ACK", "Handshake timing is incomplete.", [group[0]["frame"]])
    if len({p["direction"] for p in group}) == 1:
        add("One direction visible", "Return traffic may be absent or uncaptured. "
            "Round trips cannot be verified.", [group[0]["frame"]])
    for field, title, message in (
        ("sliced", "Truncated frames", "Payload decoding and recovery may be incomplete."),
        ("previous_segment_not_captured", "Sequence gaps",
         "Missing records, packet loss and reordering can all produce gaps."),
    ):
        frames = [p["frame"] for p in group if p.get(field)]
        if frames:
            add(title, f"{len(frames)} flagged. {message}", frames)
    backwards = [b["frame"] for a, b in zip(group, group[1:]) if b["ts"] < a["ts"]]
    if backwards:
        add("Timestamp reversals", f"{len(backwards)} backwards steps. "
            "Interval and delay attribution are unreliable.", backwards)
    mss = {p["direction"]: p["mss"] for p in group if p["syn"] and p.get("mss")}
    oversized = [p["frame"] for p in group
                 if p["length"] > mss.get("in" if p["direction"] == "out" else "out", float("inf"))]
    if oversized:
        add("Payload exceeds peer MSS", f"{len(oversized)} records. Offload or aggregation "
            "may distort packet counts and burst timing.", oversized)
    return {"role_basis": role_basis, "issues": issues}

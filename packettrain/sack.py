"""SACK scoreboard: reported ranges, DSACK, and apparent reneging.

RFC 2018 defines the SACK option and RFC 6675 the conservative sender response.
This module reports what the receiver *said* it held, in sequence space, and
flags only the patterns that a single capture can support:

* **DSACK** — a block below the cumulative ACK, or a block duplicating one
  already reported, which is evidence the receiver got duplicate bytes.
* **Renege candidate** — a block previously reported as received that later
  disappears while the cumulative ACK still sits below it. A receiver is allowed
  to discard SACK state under buffer pressure, so this is a candidate, not proof.

Nothing here claims the sender's internal scoreboard, and nothing equates a
reported gap with physical loss.
"""
from .accounting_tcp import SEQ_SPACE


def _relative(value, base):
    return (value - base) % SEQ_SPACE if base is not None else value % SEQ_SPACE


def sack_analysis(group):
    """Summarise SACK blocks for one stream.

    ``group`` packets carry ``direction``, ``ack`` and ``sack_blocks``.
    """
    ordered = sorted(group, key=lambda p: (p.get("time_ms", 0), p["frame"]))
    blocks_reported = 0
    packets_with_sack = 0
    dsack_frames = []
    per_direction = {"out": 0, "in": 0}
    # Best-known received ranges per ACK sender, relative to the peer's first
    # captured sequence number.
    bases = {}
    reported = {"out": set(), "in": set()}
    reneged = []
    gaps = set()

    for packet in ordered:
        blocks = packet.get("sack_blocks") or []
        if not blocks:
            continue
        sender = packet.get("direction")
        if sender not in reported:
            continue
        packets_with_sack += 1
        per_direction[sender] += 1
        # The ACK number refers to the peer's sequence space.
        cumulative = packet.get("ack")
        base = bases.get(sender)
        if base is None and cumulative:
            base = cumulative
            bases[sender] = base
        for block in blocks:
            blocks_reported += 1
            left = _relative(block["left"], base)
            right = _relative(block["right"], base)
            if right < left:
                continue
            if packet.get("dsack") or (cumulative and block["right"] <= cumulative):
                dsack_frames.append(packet["frame"])
                continue
            gaps.add((left, right))
        current = {(_relative(b["left"], base), _relative(b["right"], base))
                   for b in blocks}
        if cumulative:
            cum_rel = _relative(cumulative, base)
            for left, right in sorted(reported[sender]):
                if right <= cum_rel:
                    continue
                if any(cl <= left and cr >= right for cl, cr in current):
                    continue
                if any(cl <= left < cr or cl < right <= cr for cl, cr in current):
                    continue
                reneged.append({
                    "frame": packet["frame"], "direction": sender,
                    "range": [left, right], "cumulative_ack": cum_rel,
                })
                reported[sender].discard((left, right))
        for left, right in current:
            reported[sender].add((left, right))
    return {
        "available": packets_with_sack > 0,
        "packets_with_sack": packets_with_sack,
        "blocks_reported": blocks_reported,
        "by_direction": per_direction,
        "dsack_frames": dsack_frames[:20],
        "dsack_count": len(dsack_frames),
        "distinct_gaps": len(gaps),
        "reneging_candidates": reneged[:20],
        "reneging_count": len(reneged),
        "basis": ("SACK left/right edges relative to the ACK sender's first "
                  "cumulative ACK."),
        "limitation": ("A SACK block proves the receiver held that range, not "
                       "where the rest went. A missing block can mean loss, "
                       "reordering, receiver buffer pressure (reneging), or a "
                       "capture gap. Reneging candidates require endpoint "
                       "corroboration before being called reneging."),
    }

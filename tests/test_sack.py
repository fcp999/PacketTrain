import app
from packettrain import sack

packettrain = app


def ack(frame, time_ms, direction, ack, blocks=(), dsack=False):
    return {
        "frame": frame, "time_ms": time_ms, "direction": direction,
        "ack": ack, "sack_blocks": [{"left": l, "right": r, "bytes": r - l} for l, r in blocks],
        "dsack": dsack,
    }


def test_no_sack_is_reported_unavailable():
    result = sack.sack_analysis([ack(1, 0, "in", 1000)])
    assert result["available"] is False
    assert result["packets_with_sack"] == 0


def test_blocks_are_counted_and_gaps_are_not_loss_claims():
    result = sack.sack_analysis([
        ack(1, 0, "in", 1000, [(2000, 2500)]),
        ack(2, 10, "in", 1000, [(2000, 2500), (3000, 3500)]),
    ])
    assert result["available"] is True
    assert result["packets_with_sack"] == 2
    assert result["blocks_reported"] == 3
    assert result["distinct_gaps"] == 2
    assert "not where the rest went" in result["limitation"]


def test_dsack_below_cumulative_ack_is_flagged():
    result = sack.sack_analysis([
        ack(1, 0, "in", 5000, [(1000, 1500)]),
    ])
    assert result["dsack_count"] == 1
    assert result["dsack_frames"] == [1]


def test_explicit_dsack_flag_is_flagged():
    result = sack.sack_analysis([
        ack(7, 0, "in", 5000, [(5000, 5500)], dsack=True),
    ])
    assert result["dsack_count"] == 1
    assert result["distinct_gaps"] == 0


def test_range_that_disappears_is_a_candidate_not_proof():
    result = sack.sack_analysis([
        ack(1, 0, "in", 1000, [(2000, 2500)]),
        ack(2, 10, "in", 1000, [(4000, 4500)]),
    ])
    assert result["reneging_count"] == 1
    candidate = result["reneging_candidates"][0]
    assert candidate["frame"] == 2
    assert "reneging" in result["limitation"]


def test_covered_range_is_not_a_renege_candidate():
    result = sack.sack_analysis([
        ack(1, 0, "in", 1000, [(2000, 2500)]),
        ack(2, 10, "in", 1000, [(2000, 2500), (4000, 4500)]),
    ])
    assert result["reneging_count"] == 0


def test_range_below_new_cumulative_ack_is_not_reneging():
    result = sack.sack_analysis([
        ack(1, 0, "in", 1000, [(2000, 2500)]),
        ack(2, 10, "in", 2600, [(4000, 4500)]),
    ])
    assert result["reneging_count"] == 0


def test_new_range_is_not_reported_as_its_own_renege():
    # A SACK packet cannot have "dropped" a range it is itself announcing.
    result = sack.sack_analysis([
        ack(1, 0, "in", 1000, [(2000, 2500), (3000, 3500)]),
    ])
    assert result["reneging_count"] == 0

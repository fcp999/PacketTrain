
from packettrain import idle
from packettrain.ranking import rank_streams, packet_counts
from packettrain.retransmit import retransmission_analysis


def segment(frame, time, seq=100, length=100, **flags):
    return dict(frame=frame, time_ms=time, seq=seq, length=length,
                direction="out", stream=0, src="a", sport=123, syn=False,
                ack_flag=False, **flags)


def ack(frame, time, value, **flags):
    return dict(frame=frame, time_ms=time, seq=200, length=0, ack=value,
                direction="in", stream=0, src="b", sport=443, syn=False,
                ack_flag=True, **flags)


def events(*packets):
    return retransmission_analysis(packets)["recovery"]


def test_repeated_attempts_and_ack_evidence():
    result = events(segment(9, 0), ack(12, 12, 100, dup_ack=True, sack=True),
                    segment(15, 20, retrans=True, fast_retransmission=True),
                    segment(30, 220, retrans=True, rto_s=0.2),
                    ack(31, 225, 199), ack(33, 240, 200))
    assert len(result) == 1
    event = result[0]
    assert event["retry_frames"] == [15, 30]
    assert event["signals"] == ["Fast retransmit", "Possible timeout"]
    assert event["original_frame"] == 9 and event["ack_frame"] == 33
    assert event["before_retry_ms"] == 20
    assert event["after_retry_ms"] == 220
    assert event["elapsed_ms"] == 240
    assert event["context"]["sack"] == {"count": 1, "frame": 12}


def test_unseen_or_early_ack_cannot_be_charged_as_loss():
    p = segment(1, 0)
    retry = segment(3, 250, retrans=True, spurious_retransmission=True)
    for group in [(p, retry), (p, ack(2, 10, 200), retry), (retry, ack(4, 300, 200))]:
        assert events(*group)[0]["elapsed_ms"] is None
    assert events(p, ack(2, 10, 200), retry)[0]["status"] == "already acknowledged"


def test_partial_overlap_through_wrap():
    base = 2**32-100
    event = events(segment(1, 0, base), segment(2, 100, base+50, 50), ack(3, 123, 0))[0]
    assert event["elapsed_ms"] == 123
    assert event["ack_frame"] == 3


def test_rankings_cap_ties_and_omit_clean_streams():
    streams = [{"id": i, "bytes": 0} for i in reversed(range(15))]
    counts = {i: (0, 0, 0, 0, 0) for i in range(15)}
    assert not rank_streams(streams, counts)
    counts.update({i: (0, 1, 0, 0, 0) for i in range(14)})
    counts[12] = (0, 0, 0, 3, 0)
    counts[13] = (25, 0, 0, 0, 0)
    ranked = rank_streams(streams, counts)
    assert [r["id"] for r in ranked] == [13, 12, *range(8)]
    assert ranked[0]["score"] == 12


def test_directional_frontier_does_not_count_wrap_or_reverse_data():
    base = 2**32-100
    records = [segment(1, 0, base), segment(2, 1, 0),
               dict(segment(3, 2, 0), src="b", sport=443), segment(4, 3, 0)]
    assert packet_counts(records)[0][2] == 1


def test_idle_boundary_index_keeps_tied_evidence_and_clock_scale():
    a, b = segment(1, 0), segment(2, 100, seq=200)
    result = idle.analyze_gaps([a, b])
    assert result["gaps"][0]["playback_s"] == 3
    assert result["compressed_count"] == 1
    assert idle.analyze_gaps([a, b], speed=2)["compressed_count"] == 0
    assert idle.analyze_gaps([a, b], speed=0.0001)["gaps"][0]["playback_s"] == 30000
    tied = ack(3, 100, 200, window_present=True, window=0)
    assert idle.analyze_gaps([a, b, tied])["gaps"][0]["reason"] == "zero_window"

import pytest

from packettrain.triage import analyze


def packet(t, direction="out", size=0, **fields):
    return dict(time_ms=t, frame=t+1, length=size, direction=direction,
                **{"syn": False, "ack_flag": True, "seq": 100, "ack": 101, **fields})


def setup():
    return [packet(0, syn=True, ack_flag=False, wscale=2),
            packet(20, "in", syn=True, wscale=3), packet(21)]


def report(group, episodes=()):
    return analyze(group, {"unique_payload_bytes": {"client": 100, "server": 1000}},
                   {"episodes": episodes})


def test_overlapping_stalls_split_turn_without_double_counting():
    group = setup() + [packet(25, size=100), packet(28, "in"),
                       packet(2025, "in", 500), packet(2030, "in", 500)]
    result = report(group, [{"start_ms": 30, "duration_ms": 20},
                            {"start_ms": 40, "duration_ms": 20}])["timing"]
    rows = {r["label"]: r for r in result["rows"]}
    assert sum(r["duration_ms"] for r in result["rows"]) == result["duration_ms"] == 2030
    assert rows["TCP setup"]["duration_ms"] == 21
    assert rows["Zero window advertised"]["duration_ms"] == 30
    assert rows["Unclassified"]["duration_ms"] == 4
    assert rows["Same-direction payload"]["duration_ms"] == 5
    turn = rows["Client to server turn"]
    assert (turn["duration_ms"], turn["count"], turn["start_ms"], turn["end_ms"]) == (1970, 2, 60, 2025)


def test_hello_priority_and_retransmission_gap():
    group = [packet(0, size=100, tls_handshake="1"),
             packet(25, "in", 500, tls_handshake="2,11"),
             packet(30, "in", 500, retrans=True)]
    rows = report(group)["timing"]["rows"]
    assert [(r["label"], r["duration_ms"]) for r in rows] == [
        ("ClientHello to ServerHello", 25), ("Unclassified", 5)]


@pytest.mark.parametrize("times", [(0, 0), (1, 0)])
def test_invalid_clock_withholds_rates(times):
    result = report([packet(t, size=100) for t in times])
    assert result["timing"]["reason"]
    assert result["directions"][0]["goodput_mbps"] is None


def test_peer_scaling_requires_negotiation_and_matches_sender():
    group = setup() + [packet(30, "in", 500, window_full=True),
                       packet(36, window=1024, window_present=True), packet(40, "in", 500)]
    row = report(group)["directions"][0]
    assert row["goodput_mbps"] == pytest.approx(0.2)
    assert row["median_window"] == 4096
    assert row["evidence"]["window_full"] == {"count": 1, "frame": 31}
    group[1]["wscale"] = -1
    assert report(group)["directions"][0]["median_window"] == 1024
    assert report(group[1:])["directions"][0]["median_window"] is None

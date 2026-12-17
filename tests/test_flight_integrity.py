from random import Random

from packettrain.accounting_tcp import (SEQ_SPACE, _Flight, _seq_ranges,
                                        outstanding_bytes, unique_payload)
from packettrain.integrity import capture_integrity, endpoints


def data(seq, size):
    return dict(direction="out", length=size, seq=seq, ts=1)


def ack(value, flag=True):
    return dict(direction="in", length=0, ack=value, ack_flag=flag, ts=1)


def test_zero_ack_and_frame_order():
    packets = [data(SEQ_SPACE-100, 100), ack(0, False), ack(0), data(0, 50),
               ack(25), ack(10), data(10, 25), ack(50)]
    points = outstanding_bytes(packets)["series"]
    assert [p["outstanding"] for p in points] == [0, 25, 25, 0]
    assert points[0]["sent_records_counted"] == 1
    assert points[-1]["cumulative_ack"] == 150


def test_repeated_sequence_epochs_and_syn_data():
    chunk = 1 << 30
    packets = [data((i*chunk) % SEQ_SPACE, chunk) for i in range(9)]
    packets.append(ack(chunk))
    assert unique_payload(_seq_ranges(packets, True)) == 9*chunk
    last = outstanding_bytes(packets)["series"][-1]
    assert last["outstanding"] == 0
    assert last["cumulative_ack"] == 9*chunk
    assert _seq_ranges([dict(data(100, 20), syn=True)], True) == [(1, 21)]


def test_scoreboard_matches_byte_set_with_gaps_overlaps_and_stale_acks():
    rng = Random(47)
    flight = _Flight()
    expected = set()
    edge = 0
    for i in range(3000):
        if rng.randrange(4):
            start = rng.randrange(max(0, i-100), i+400)
            end = start + rng.randrange(1, 40)
            flight.send(start, end)
            expected.update(range(max(start, edge), end))
        else:
            value = i - rng.randrange(70)
            edge = max(value, edge)
            flight.acknowledge(value)
            expected = {b for b in expected if b >= edge}
        assert flight.total == len(expected)


def test_synack_and_tls_role_evidence():
    p = dict(src="s", dst="c", sport=443, dport=5001, syn=True, ack_flag=True)
    assert endpoints([p]) == (("c", 5001), ("s", 443), "SYN-ACK")
    p.update(syn=False, tls_handshake="2;11")
    assert endpoints([p]) == (("c", 5001), ("s", 443), "TLS hello")
    p.update(tls_handshake="11")
    assert endpoints([p])[2] == "first sender"


def test_integrity_preserves_original_evidence_frames():
    syn = dict(direction="out", frame=21, ts=2, syn=True, ack_flag=False, mss=1400, length=0)
    reply = dict(direction="in", frame=92, ts=1, syn=False, length=3000,
                 sliced=True, previous_segment_not_captured=True)
    issues = capture_integrity([syn, reply], "SYN")["issues"]
    by_kind = {item["kind"]: item["frames"] for item in issues}
    assert by_kind["Missing SYN-ACK"] == [21]
    for name in ("Truncated frames", "Sequence gaps", "Timestamp reversals",
                 "Payload exceeds peer MSS"):
        assert by_kind[name] == [92]

import app
import pytest
from test_app import row


def conversation():
    def rec(frame, time, reverse, seq, ack, length, syn=False):
        fields = {"tcp.flags.ack": "1" if ack else "0",
                  "tcp.flags.syn": "1" if syn else "0",
                  "tcp.ack_raw": str(ack), "tcp.window_size_value": "65535"}
        if reverse:
            fields.update({"ip.src": "198.51.100.2", "ip.dst": "192.0.2.1",
                           "tcp.srcport": "443", "tcp.dstport": "50000"})
        return row(frame, time, 0, seq, length, fields)
    return app.parse_rows([
        rec(1, 10, False, 100, 0, 0, True),
        rec(2, 10.020, True, 500, 101, 0, True),
        rec(3, 10.021, False, 101, 501, 0),
        rec(4, 10.022, False, 101, 501, 100),
        rec(5, 10.042, True, 501, 201, 0),
        rec(6, 12.022, True, 501, 201, 100),
        rec(7, 12.023, False, 201, 601, 0),
        rec(8, 12.024, False, 201, 601, 100),
    ])


def leads(packets):
    return app.stream_detail(packets, 0)["diagnosis"]["ranking"]["leads"]


def test_long_turn_and_clean_stream():
    packets = conversation()
    lead, = leads(packets)
    assert (lead["area"], lead["strength"]) == ("Server", "Possible")
    assert lead["frames"] == [4, 6]
    assert lead["interval"] == [22, 2022]
    assert not leads(packets[:5])
    packets[-1]["ts"] += 3
    assert [r["area"] for r in leads(packets)] == ["Client", "Server"]


@pytest.mark.parametrize("index,area", [(4, "Server"), (2, "Client")])
def test_advertising_receiver(index, area):
    packets = conversation()
    packets[index]["window"] = 0
    if index == 2:
        packets[3]["window"] = 0
    lead = leads(packets)[0]
    assert lead["area"] == area
    assert lead["strength"] == "Observed"
    assert lead["frames"][0] == index+1


def test_capture_blockers_and_tentative_roles():
    packets = conversation()
    assert leads(packets[3:])[0]["area"] == "Capture quality"
    assert leads(packets[:1])[0]["kind"] == "One direction visible"
    packets[-1]["ts"] = 10.1
    item, = leads(packets)
    assert item["kind"] == "Timestamp reversals"


def test_reset_does_not_imply_receiver_pressure():
    packets = conversation()
    packets[4].update(rst=True, window=0)
    assert not leads(packets)


def test_recovery_requires_corroboration():
    packets = conversation()
    packets[4].update(ack=101, dup_ack=True)
    packets.insert(5, dict(packets[3], frame=6, ts=10.5, retrans=True))
    for i, packet in enumerate(packets, 1):
        packet["frame"] = i
    lead = leads(packets)[0]
    assert (lead["area"], lead["strength"]) == ("Network", "Supported")
    assert lead["frames"] == [4, 5, 6, 7]
    assert lead["interval"] == [22, 2022]
    packets[4]["dup_ack"] = False
    assert leads(packets)[0]["strength"] == "Possible"
    packets[4]["ack"] = 201
    assert all(r["area"] != "Network" for r in leads(packets))


def test_timing_attribution_requires_good_visibility():
    packets = conversation()
    packets[4]["previous_segment_not_captured"] = True
    assert [r["area"] for r in leads(packets)] == ["Capture quality"]
    packets[4].update(previous_segment_not_captured=False, sliced=True)
    assert [r["area"] for r in leads(packets)] == ["Capture quality"]


def test_variable_ack_timing_excludes_invalid_sample():
    packets = conversation()[:5]
    for p, ms in zip(packets, (0, 10, 10, 10, 200)):
        p["ack_rtt_ms"] = ms
    item, = leads(packets)
    assert item["kind"] == "Variable ACK timing"
    assert item["frames"] == [5]
    packets[-1]["sliced"] = True
    assert all(r["area"] != "Network" for r in leads(packets))

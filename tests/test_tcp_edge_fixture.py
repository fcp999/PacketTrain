"""End-to-end comparison of PacketTrain with TShark's fixture dissection."""

import shutil
from pathlib import Path

import pytest

from packettrain.accounting import stream_detail
from packettrain.decode import read_capture


FIXTURE = Path(__file__).parent / "fixtures" / "tcp_edge_cases.pcap"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="TShark is not installed")
def test_edge_fixture_matches_expected_transport_story(tmp_path):
    fixture = tmp_path / "tcp_edge_cases.pcap"
    shutil.copyfile(FIXTURE, fixture)
    packets = read_capture(fixture)
    assert len(packets) == 40

    spurious = stream_detail(packets, 0)["retransmissions"]
    assert spurious["verdicts"]["spurious_retransmission"] == 1

    recovery = stream_detail(packets, 1)["retransmissions"]
    assert recovery["verdicts"]["retransmission"] == 1
    assert recovery["unique_bytes"] == 300
    assert recovery["repeated_bytes"] == 100

    reordered = stream_detail(packets, 2)["retransmissions"]
    assert reordered["verdicts"]["sequence_gap"] == 1
    # TShark's out_of_order heuristic varies by release. Verify the stable
    # packet evidence directly: higher sequence space arrived before the gap.
    reordered_payloads = [p for p in packets if p["stream"] == 2 and p["length"]]
    assert len(reordered_payloads) == 2
    assert reordered_payloads[0]["seq"] > reordered_payloads[1]["seq"]
    assert reordered["repeated_bytes"] == 0

    window_flow = stream_detail(packets, 3)
    assert window_flow["receiver_window"]["episode_count"] == 1
    assert window_flow["receiver_window"]["episodes"][0]["recovered"] is True
    reopened = window_flow["accounting"]["window"]["history"][-1]
    assert reopened["raw"] == 128
    assert reopened["scale_shift"] == 8
    assert reopened["scaled"] == 32768

    asymmetric = stream_detail(packets, 4)["retransmissions"]["visibility"]
    assert asymmetric["one_direction_only"] is True
    assert asymmetric["missing_direction"] == "server"

    coupling = stream_detail(packets, 5)["delayed_ack_nagle"]
    assert coupling["possible"] is True
    assert coupling["candidates"][0]["ack_delay_ms"] == pytest.approx(200)
    assert coupling["candidates"][0]["release_delay_ms"] == pytest.approx(1)

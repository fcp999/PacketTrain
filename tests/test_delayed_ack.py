from packettrain.delayed_ack import delayed_ack_nagle_analysis


def packet(frame, time_ms, direction, *, seq=1, ack=0, length=0, ack_flag=True):
    return {"frame": frame, "time_ms": time_ms, "direction": direction,
            "seq": seq, "ack": ack, "length": length, "ack_flag": ack_flag}


def test_reports_compatible_timing_without_claiming_causation():
    result = delayed_ack_nagle_analysis([
        packet(1, 0, "out", seq=100, length=1),
        packet(2, 200, "in", ack=101),
        packet(3, 201, "out", seq=101, length=1),
    ])
    assert result["possible"] is True
    assert result["candidates"][0]["ack_delay_ms"] == 200
    assert "application pacing" in result["limitations"]


def test_normal_quick_ack_is_not_reported():
    result = delayed_ack_nagle_analysis([
        packet(1, 0, "out", seq=100, length=1),
        packet(2, 5, "in", ack=101),
        packet(3, 6, "out", seq=101, length=1),
    ])
    assert result["possible"] is False

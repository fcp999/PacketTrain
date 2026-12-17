import pytest

import app
from packettrain import config as ptconfig

packettrain = app


def row(frame, ts, stream, seq, length, flags=None):
    flags = flags or {}
    d = {k: "" for k in packettrain.FIELDS}
    d.update({"frame.number": str(frame), "frame.time_epoch": str(ts),
              "ip.src": "192.0.2.1", "ip.dst": "198.51.100.2",
              "tcp.srcport": "50000", "tcp.dstport": "443",
              "tcp.stream": str(stream), "tcp.seq_raw": str(seq),
              "tcp.len": str(length), "frame.len": "1514"})
    d.update(flags)
    return "\t".join(d[k] for k in packettrain.FIELDS)


def test_parse_flags_and_timing():
    lines = [row(1, 100.0, 7, 100, 0, {"tcp.flags.syn": "1"}),
             row(2, 100.2, 7, 101, 1460, {"tcp.flags.push": "1",
                 "tcp.analysis.fast_retransmission": "1", "tcp.options.sack_le": "100"})]
    packets = packettrain.parse_rows(lines)
    assert len(packets) == 2
    assert packets[1]["psh"] and packets[1]["retrans"] and packets[1]["sack"]
    assert packets[1]["fast_retransmission"] is True
    assert packets[1]["spurious_retransmission"] is False
    detail = packettrain.stream_detail(packets, 7)
    assert detail["packets"][1]["time_ms"] == pytest.approx(200)


def test_https_handshake_timing_and_encrypted_shape():
    lines = [
        row(1, 10.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 10.10, 1, 2, 300, {"tls.handshake.type": "1", "tls.record.content_type": "22",
                                   "tls.handshake.extensions_server_name": "example.test",
                                   "tls.handshake.extensions_alpn_str": "h2"}),
        row(3, 10.35, 1, 3, 120, {"tls.handshake.type": "2", "tls.record.content_type": "22"}),
        row(4, 10.36, 1, 4, 900, {"tls.record.content_type": "23"}),
        row(5, 10.50, 1, 5, 80, {"tls.record.content_type": "23"}),
        row(6, 10.75, 1, 6, 600, {"tls.record.content_type": "23"}),
    ]
    packets = packettrain.parse_rows(lines)
    for p in (packets[2], packets[3], packets[5]):
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["client_hello_to_server_hello_ms"] == pytest.approx(250)
    assert tls["server_hello_to_first_server_cipher_ms"] == pytest.approx(10)
    assert tls["sni"] == "example.test" and tls["alpn_offered"] == "h2"
    assert tls["behavior"]["metrics"]["server_bytes"] == 600
    assert tls["behavior"]["metrics"]["client_bytes"] == 0
    assert packettrain.stream_detail(packets, 1)["https"]["detected"]


def test_https_needs_visible_hello():
    packets = packettrain.parse_rows([row(1, 0, 1, 1, 120)])
    assert packettrain.analyze_https(packets, ("192.0.2.1", 50000)) is None


def test_https_cipher_version_group_and_rating():
    lines = [
        row(1, 10.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 10.10, 1, 2, 300, {
            "tls.handshake.type": "1", "tls.record.content_type": "22",
            "tls.handshake.version": "0x0303",
            "tls.handshake.extensions.supported_version": "0x0304,0x0303",
            "tls.handshake.ciphersuite": "0x1302,0x1301,0x0005",
            "tls.handshake.extensions_supported_group": "0x001d,0x0017",
            "tls.handshake.sig_hash_alg": "0x0403,0x0201",
            "tls.handshake.extensions_server_name": "example.test",
            "tls.handshake.extensions_alpn_str": "h2,http/1.1"}),
        row(3, 10.35, 1, 3, 120, {
            "tls.handshake.type": "2", "tls.record.content_type": "22",
            "tls.handshake.version": "0x0303",
            "tls.handshake.extensions.supported_version": "0x0304",
            "tls.handshake.ciphersuite": "0x1302",
            "tls.handshake.extensions_key_share_group": "0x001d"}),
        row(4, 10.36, 1, 4, 900, {"tls.record.content_type": "23"}),
    ]
    packets = packettrain.parse_rows(lines)
    for p in (packets[2], packets[3]):
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["tls_version_negotiated"] == {"hex": "0x0304", "name": "TLS 1.3"}
    assert tls["cipher_suite_selected"] == {"hex": "0x1302", "name": "TLS_AES_256_GCM_SHA384"}
    assert [item["hex"] for item in tls["cipher_suites_offered"]] == ["0x1302", "0x1301", "0x0005"]
    assert tls["cipher_selected_was_offered"] is True
    assert tls["key_exchange_group_selected"] == {"hex": "0x001d", "name": "x25519"}
    assert tls["weak_signature_algorithms"] == ["0x0201"]
    assert tls["crypto_rating"] == "Excellent"
    assert any("deprecated/weak" in reason for reason in tls["crypto_reasons"])


def test_https_certificate_expiry_self_signed_and_alert():
    lines = [
        row(1, 1630077605.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 1630077605.1, 1, 2, 300, {
            "tls.handshake.type": "1", "tls.record.content_type": "22",
            "tls.handshake.version": "0x0303",
            "tls.handshake.ciphersuite": "0xc030,0x002f,0x0005",
            "tls.handshake.extensions_server_name": "www.netscout.com"}),
        row(3, 1630077605.2, 1, 3, 120, {
            "tls.handshake.type": "2,11", "tls.record.content_type": "22",
            "tls.handshake.version": "0x0303", "tls.handshake.ciphersuite": "0xc030",
            "tls.handshake.server_named_curve": "0x001d",
            "x509af.utcTime": "2021-04-28 22:01:06 (UTC),2026-04-27 22:01:06 (UTC)",
            "x509sat.printableString": "US,Engg,Westford,www.netscout.com,US,Engg,Westford,www.netscout.com",
            "x509ce.dNSName": "www.netscout.com",
            "pkcs1.modulus": "00" + "ab" * 512,
            "x509af.algorithm.id": "1.2.840.113549.1.1.11,1.2.840.113549.1.1.1"}),
        row(4, 1630077605.3, 1, 4, 50, {
            "tls.alert_message.level": "2", "tls.alert_message.desc": "45"}),
    ]
    packets = packettrain.parse_rows(lines)
    packets[2].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["crypto_rating"] == "Good"
    assert tls["key_exchange_group_selected"] == {"hex": "0x001d", "name": "x25519"}
    cert = tls["certificate"]
    assert cert["common_name"] == "www.netscout.com"
    assert cert["self_signed"] is True
    assert cert["key_bits"] == 4096
    assert cert["signature_algorithm"] == "sha256WithRSA"
    assert cert["san"] == ["www.netscout.com"]
    assert cert["days_to_expiry_at_capture"] == 1704
    assert cert["valid_at_capture"] is True
    assert tls["alerts"] == [{"frame": 4, "level": "fatal", "code": 45,
                               "name": "certificate_expired"}]


def test_files_stay_inside_mount(tmp_path, monkeypatch):
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    (tmp_path / "good.pcap").write_bytes(b"capture")
    (tmp_path / "link.pcap").symlink_to(tmp_path / "good.pcap")
    client = packettrain.app.test_client()
    assert [x["name"] for x in client.get("/api/files").json["files"]] == ["good.pcap"]
    assert client.get("/api/streams?file=../good.pcap").status_code == 400
    assert client.get("/api/streams?file=link.pcap").status_code == 404


def test_stream_endpoints_use_tshark_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    (tmp_path / "sample.pcap").write_bytes(b"sample")
    lines = [row(1, 100.0, 3, 1, 0, {"tcp.flags.syn": "1"}),
             row(2, 100.2, 3, 2, 1460, {"tcp.flags.push": "1"})]

    class Completed:
        returncode = 0
        stdout = "\n".join(lines) + "\n"
        stderr = ""

    def fake_run(command, **kwargs):
        assert command[:4] == ["tshark", "-n", "-r", str(tmp_path / "sample.pcap")]
        assert kwargs["check"] is False
        return Completed()

    monkeypatch.setattr(packettrain.subprocess, "run", fake_run)
    client = packettrain.app.test_client()
    streams = client.get("/api/streams?file=sample.pcap").json["streams"]
    assert len(streams) == 1 and streams[0]["id"] == 3
    flow = client.get("/api/flow?file=sample.pcap&stream=3").json
    assert flow["packets"][1]["time_ms"] == pytest.approx(200)
    assert flow["packets"][1]["psh"] is True


@pytest.mark.parametrize("synack_time,ack_time,expected_side,expected_rtt", [
    (100.100, 100.101, "client", 100),
    (100.001, 100.101, "server", 100),
    (100.050, 100.101, "unknown", None),
])
def test_handshake_capture_side(synack_time, ack_time, expected_side, expected_rtt):
    syn = packettrain.parse_rows([row(1, 100.0, 1, 1, 0, {"tcp.flags.syn": "1"})])[0]
    synack = syn.copy()
    synack.update({"frame": 2, "ts": synack_time, "src": "198.51.100.2",
                   "dst": "192.0.2.1", "sport": 443, "dport": 50000,
                   "syn": True, "ack_flag": True})
    third = syn.copy()
    third.update({"frame": 3, "ts": ack_time, "syn": False, "ack_flag": True})
    detail = packettrain.stream_detail([syn, synack, third], 1)
    assert detail["capture_side"] == expected_side
    if expected_rtt is not None:
        assert detail["rtt_ms"] == pytest.approx(expected_rtt, abs=0.01)


def test_jumbo_first_flight_uses_captured_lengths():
    packets = packettrain.parse_rows([
        row(1, 0.0, 4, 1, 0, {"tcp.flags.syn": "1", "tcp.options.mss_val": "8960"}),
        row(2, 0.001, 4, 2, 8948),
        row(3, 0.002, 4, 8950, 8948),
        row(4, 0.003, 4, 17898, 8948),
    ])
    ack = packets[-1].copy()
    ack.update({"frame": 5, "ts": 0.220, "src": "198.51.100.2", "sport": 443,
                "dst": "192.0.2.1", "dport": 50000, "length": 0, "ack_flag": True})
    detail = packettrain.stream_detail(packets + [ack], 4)
    assert detail["facts"]["mss"] == [8960]
    assert detail["facts"]["large_capture_records"] == 3
    assert detail["facts"]["first_flight_packets"] == 3
    assert detail["facts"]["first_flight_bytes"] == 26844


def test_raw_tcp_flag_mask_covers_handshake_and_teardown():
    packets = packettrain.parse_rows([
        row(1, 0.0, 1, 1, 0, {"tcp.flags": "0x0002"}),
        row(2, 0.1, 1, 2, 0, {"tcp.flags": "0x0012"}),
        row(3, 0.2, 1, 3, 0, {"tcp.flags": "0x0011"}),
        row(4, 0.3, 1, 4, 0, {"tcp.flags": "0x0014"}),
    ])
    assert [(p["syn"], p["ack_flag"], p["fin"], p["rst"]) for p in packets] == [
        (True, False, False, False), (True, True, False, False),
        (False, True, True, False), (False, True, False, True),
    ]


def test_boolean_text_fallback():
    p = packettrain.parse_rows([row(1, 0.0, 1, 1, 0,
        {"tcp.flags.syn": "True", "tcp.flags.ack": "False"})])[0]
    assert p["syn"] and not p["ack_flag"]


def traffic(ts, side, size, syn=False, ack=False):
    return {"ts": ts, "src": "192.0.2.1" if side == "client" else "198.51.100.2",
            "sport": 50000 if side == "client" else 443, "length": size,
            "syn": syn, "ack_flag": ack}


def classify(packets):
    return packettrain.classify_stream(packets, ("192.0.2.1", 50000))


def test_bulk_patterns_are_directional_and_explain_themselves():
    download = [traffic(0, "client", 96)] + [traffic(0.3 + i * .01, "server", 9000)
                                             for i in range(50)]
    result = classify(download)
    assert result["label"] == "Bulk download pattern"
    assert result["confidence"] == "high"
    assert result["metrics"]["server_bytes"] == 450000
    upload = [traffic(0, "server", 96)] + [traffic(0.3 + i * .01, "client", 9000)
                                            for i in range(50)]
    assert classify(upload)["label"] == "Bulk upload pattern"


def test_periodic_polling_and_interactive_exchange():
    polling = [p for i in range(5) for p in
               (traffic(i * 2.0, "client", 80), traffic(i * 2.0 + .1, "server", 100))]
    assert classify(polling)["label"] == "Periodic polling pattern"
    chat = [p for i in range(4) for p in
            (traffic(i * 3.0, "client", 60), traffic(i * 3.0 + 1.2, "server", 110))]
    assert classify(chat)["label"] == "Interactive exchange pattern"


def test_short_exchange_and_control_only():
    assert classify([traffic(0, "client", 75), traffic(.2, "server", 800)])["label"] == "Request/response pattern"
    assert classify([traffic(0, "client", 0, syn=True)])["label"] == "Connection attempt"


def test_tls_stream_without_decoded_records_is_not_classified():
    """A detected hello with no decoded record types must not be classified.

    analyze_https returns None when no hello is found, so the guard is only
    reachable once a handshake type has been extracted. That is the real risk
    case: the card renders, record types are missing, and the remaining
    one-directional bytes would otherwise be read as an encrypted traffic
    pattern.
    """
    lines = [
        row(1, 0.00, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.02, 1, 2, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1"}),
        row(3, 0.03, 1, 3, 0, {"tcp.flags.ack": "1"}),
        # Hello detected -> the early "no hello" return does not fire.
        row(4, 0.04, 1, 4, 300, {"tls.handshake.type": "1"}),
    ]
    # A large client->server flight with no decoded TLS record type at all.
    for i in range(40):
        lines.append(row(5 + i, 0.05 + i * 0.001, 1, 5 + i, 1400, {}))
    packets = packettrain.parse_rows(lines)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls is not None
    assert tls["decoded_records"] == 0
    assert tls["undecoded_records"] is True
    assert tls["behavior"]["label"] == "Undetermined encrypted traffic"
    assert tls["behavior"]["confidence"] == "unknown"
    assert "no record types" in tls["limitation"].lower()


def test_tls_with_only_handshake_records_reports_no_payload():
    """Type 22/20 only means there is no encrypted payload to classify."""
    lines = [
        row(1, 0.00, 1, 1, 200, {"tls.handshake.type": "1", "tls.record.content_type": "22"}),
        row(2, 0.25, 1, 2, 90, {"tls.handshake.type": "2", "tls.record.content_type": "22"}),
    ]
    packets = packettrain.parse_rows(lines)
    for p in (packets[1],):
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["behavior"]["label"] == "Handshake / control only"
    assert tls["behavior"]["metrics"]["application_data_records"] == 0


def test_tls_with_application_data_still_classifies_normally():
    """The guard must not suppress genuine encrypted-payload classification."""
    lines = [
        row(1, 0.00, 1, 1, 200, {"tls.handshake.type": "1", "tls.record.content_type": "22"}),
        row(2, 0.25, 1, 2, 90, {"tls.handshake.type": "2", "tls.record.content_type": "22"}),
    ]
    for i in range(50):
        lines.append(row(3 + i, 0.30 + i * 0.01, 1, 3 + i, 9000,
                         {"tls.record.content_type": "23"} if i else
                         {"tls.record.content_type": "23"}))
    packets = packettrain.parse_rows(lines)
    # frames 3,4,... are server-origin: override them
    for p in packets[2:]:
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["behavior"]["label"] == "Bulk download pattern"
    assert tls["behavior"]["confidence"] == "high"
    assert tls["undecoded_records"] is False


def test_slicing_report_detects_truncated_capture():
    """A frame stored shorter than claimed is slicing (snaplen truncation).

    Mirrors the live ollama.com_001.pcap case, where frame 5 claimed tcp.len 120
    and stored only the 66-byte header, so the ClientHello's extensions (and its
    SNI) were never captured.
    """
    lines = [
        row(1, 0.0, 1, 1, 0, {}),
        row(2, 0.1, 1, 2, 1400, {}),
    ]
    packets = packettrain.parse_rows(lines)
    # Simulate slicing: claimed 186 on the wire, only 66 stored.
    packets[1]["frame_length"] = 186
    packets[1]["cap_length"] = 66
    packets[1]["sliced"] = True
    report = packettrain.slicing_report(packets)
    assert report["sliced"] is True
    assert report["sliced_frames"] == 1
    assert report["lost_bytes"] == 120
    assert report["total"] == 2
    assert "-s 0" in report["advice"]


def test_slicing_report_clean_capture_has_no_advice():
    packets = packettrain.parse_rows([row(1, 0.0, 1, 1, 100, {}), row(2, 0.1, 1, 2, 200, {})])
    for p in packets:
        p["cap_length"] = p["frame_length"]
        p["sliced"] = False
    report = packettrain.slicing_report(packets)
    assert report["sliced"] is False
    assert report["sliced_frames"] == 0
    assert report["lost_bytes"] == 0
    assert report["advice"] is None


def test_slicing_report_heavy_loss_flags_heavy_wording():
    packets = []
    for i in range(10):
        p = packettrain.parse_rows([row(i + 1, i * 0.1, 1, i + 1, 1400, {})])[0]
        p["frame_length"] = 186
        p["cap_length"] = 66
        p["sliced"] = True
        packets.append(p)
    report = packettrain.slicing_report(packets)
    assert report["sliced_fraction"] == 1.0
    assert "heavily sliced" in report["advice"]


def test_slicing_report_empty_is_safe():
    report = packettrain.slicing_report([])
    assert report["sliced"] is False
    assert report["total"] == 0
    assert report["advice"] is None


def test_flow_reports_slicing_for_stream():
    """A sliced stream must say so, instead of only hiding derived fields."""
    lines = [
        row(1, 0.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.02, 1, 2, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1"}),
        row(3, 0.03, 1, 3, 0, {"tcp.flags.ack": "1"}),
        row(4, 0.04, 1, 4, 1400, {}),
    ]
    packets = packettrain.parse_rows(lines)
    packets[3]["frame_length"] = 1466
    packets[3]["cap_length"] = 66
    packets[3]["sliced"] = True
    detail = packettrain.stream_detail(packets, 1)
    assert detail["slicing"]["sliced"] is True
    assert detail["slicing"]["lost_bytes"] == 1400


def test_https_self_reports_undecoded_handshake():
    """TLS records with no decoded handshake must say so, not read as 'no TLS'.

    A sliced capture contains the record type but loses the handshake body, so
    analyze_https previously returned None and the caller could not tell
    "no TLS here" from "TLS present but unreadable".
    """
    lines = [
        row(1, 0.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.2, 1, 2, 1400, {"tls.record.content_type": "22"}),
    ]
    packets = packettrain.parse_rows(lines)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls is not None
    assert tls["detected"] is False
    assert tls["handshake_decoded"] is False
    assert tls["behavior"] is None
    assert "no handshake was decoded" in tls["limitation"]


def test_https_absent_tls_still_returns_none():
    """A stream with no TLS indication at all keeps the old behaviour."""
    packets = packettrain.parse_rows([row(1, 0.0, 1, 1, 100, {"tcp.flags.ack": "1"})])
    assert packettrain.analyze_https(packets, ("192.0.2.1", 50000)) is None


def test_cipher_interval_has_both_names_and_agrees():
    lines = [
        row(1, 0.00, 1, 1, 300, {"tls.handshake.type": "1", "tls.record.content_type": "22"}),
        row(2, 0.25, 1, 2, 90, {"tls.handshake.type": "2", "tls.record.content_type": "22"}),
        row(3, 0.27, 1, 3, 900, {"tls.record.content_type": "23"}),
    ]
    packets = packettrain.parse_rows(lines)
    for p in packets[1:]:
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["server_hello_to_first_record_ms"] == tls["server_hello_to_first_server_cipher_ms"]
    assert tls["server_hello_to_first_record_ms"] == pytest.approx(20, abs=1)


def test_handshake_decoded_is_reported_on_both_paths():
    """handshake_decoded must be explicit, not only present when false."""
    lines = [
        row(1, 0.00, 1, 1, 300, {"tls.handshake.type": "1", "tls.record.content_type": "22"}),
        row(2, 0.25, 1, 2, 90, {"tls.handshake.type": "2", "tls.record.content_type": "22"}),
    ]
    packets = packettrain.parse_rows(lines)
    for p in packets[1:]:
        p.update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    tls = packettrain.analyze_https(packets, ("192.0.2.1", 50000))
    assert tls["detected"] is True
    assert tls["handshake_decoded"] is True


def test_position_evidence_reports_observations_and_side():
    """Position carries observations, not just a side string."""
    lines = [
        row(1, 0.000, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.100, 1, 2, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1"}),
        row(3, 0.101, 1, 3, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    ev = packettrain.position_evidence(packets, ("192.0.2.1", 50000), (100.0, 1.0))
    assert ev["side"] == "client"
    assert ev["confidence"] in {"moderate", "high"}
    kinds = {o["kind"] for o in ev["evidence"]}
    assert "handshake-intervals" in kinds
    assert ev["evidence"][0]["leg_syn_to_synack_ms"] == 100.0


def test_position_evidence_ambiguous_ttl_keeps_interval_answer():
    """Two endpoints at a common initial TTL must not silently pick one.

    TTL cannot say which endpoint is nearer, so the observation is surfaced and
    the handshake interval decides - rather than TTL quietly winning.
    """
    lines = [
        row(1, 0.000, 1, 1, 0, {"tcp.flags.syn": "1", "ip.ttl": "64"}),
        row(2, 0.100, 1, 2, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1", "ip.ttl": "128"}),
        row(3, 0.101, 1, 3, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    # The SYN-ACK comes from the server, so it needs the server's address and
    # port; row() defaults to the client tuple.
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    ev = packettrain.position_evidence(packets, ("192.0.2.1", 50000), (100.0, 1.0))
    assert ev["side"] == "client"
    assert any(o["kind"] == "ttl-pair" for o in ev["evidence"])


def test_position_evidence_without_handshake_is_unknown_not_absent():
    """A sliced/mid-stream capture still returns observations and says why."""
    packets = packettrain.parse_rows([row(1, 0.0, 1, 1, 1400, {"ip.ttl": "64"})])
    ev = packettrain.position_evidence(packets, ("192.0.2.1", 50000), (None, None))
    assert ev["side"] == "unknown"
    assert ev["evidence"][0]["kind"] == "handshake-intervals"
    assert ev["evidence"][0]["leg_syn_to_synack_ms"] is None
    assert any("Handshake legs unavailable" in o.get("note", "") for o in ev["evidence"])


def test_flow_carries_position_object():
    lines = [
        row(1, 0.000, 1, 1, 0, {"tcp.flags.syn": "1", "ip.ttl": "64"}),
        row(2, 0.100, 1, 2, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1", "ip.ttl": "64"}),
        row(3, 0.101, 1, 3, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    detail = packettrain.stream_detail(packets, 1)
    assert detail["capture_side"] == "client"
    assert detail["position"]["side"] == "client"
    assert isinstance(detail["position"]["evidence"], list)


def _stream(packets, ts=0.0):
    """Give packets a time_ms and direction, as stream_detail does.

    Call again after overriding a packet's src to refresh its direction.
    """
    for p in packets:
        p["time_ms"] = round((p["ts"] - packets[0]["ts"]) * 1000, 3)
        p["direction"] = "out" if p["src"] == "192.0.2.1" else "in"
    return packets


def test_unique_payload_dedupes_overlap():
    """Partial retransmission overlap must be counted once, not summed."""
    acc = packettrain.accounting_tcp
    # Two ranges overlapping by 100 bytes; naive sum would be 800.
    assert acc.unique_payload([(0, 500), (400, 700)]) == 700
    # Fully disjoint.
    assert acc.unique_payload([(0, 100), (200, 300)]) == 200
    # Exact duplicate.
    assert acc.unique_payload([(0, 100), (0, 100)]) == 100
    assert acc.unique_payload([]) == 0


def test_unique_payload_handles_wraparound():
    """A range crossing 2^32 is split, not treated as backwards."""
    acc = packettrain.accounting_tcp
    top = acc.SEQ_SPACE
    # 100 bytes at the very top plus 100 bytes at the bottom.
    assert acc.unique_payload([(top - 100, top), (0, 100)]) == 200


def test_window_scale_defaults_to_zero_when_syn_lacks_the_option():
    """A SYN without a window scale option means shift 0, not unknown.

    Per RFC 7323 the option is opt-in: absent means no scaling, so the
    advertised window is already the real window. Treating this as unknown
    suppressed the ACK+window ceiling for every such capture.
    """
    acc = packettrain.accounting_tcp
    lines = [
        row(1, 0.000, 1, 100, 0, {"tcp.flags.syn": "1", "tcp.window_size_value": "65535"}),
        row(2, 0.100, 1, 200, 1400, {"tcp.flags.ack": "1", "tcp.window_size_value": "7304"}),
    ]
    packets = _stream(packettrain.parse_rows(lines))
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    result = acc.scaled_window(packets)
    assert result["client_scale_shift"] == 0
    # The other side sent no SYN, so its shift genuinely cannot be known.
    assert result["server_scale_shift"] is None
    # Shift 0 multiplies by 1: scaled equals raw for non-SYN segments.
    scaled = [pt for pt in result["history"] if pt["scaled"] is not None]
    assert scaled, "expected scaled values with a zero shift"
    for pt in scaled:
        assert pt["scaled"] == pt["raw"]


def test_window_scale_is_none_when_no_syn_was_captured():
    """With no SYN at all the shift is unknowable and must stay None."""
    acc = packettrain.accounting_tcp
    lines = [
        row(1, 0.000, 1, 100, 1400, {"tcp.flags.ack": "1", "tcp.window_size_value": "7304"}),
        row(2, 0.100, 1, 1500, 1400, {"tcp.flags.ack": "1", "tcp.window_size_value": "7304"}),
    ]
    packets = _stream(packettrain.parse_rows(lines))
    result = acc.scaled_window(packets)
    assert result["client_scale_shift"] is None
    # Nothing is multiplied, and the basis says so rather than implying scale 1.
    assert all(pt["scaled"] is None for pt in result["history"])
    assert all("unscaled" in pt["counting_basis"] for pt in result["history"])


def test_window_scale_is_per_direction_and_skips_syn():
    """Each direction scales by its own advertised shift; a SYN window is unscaled.

    Window scale is negotiated independently per direction, so one side
    advertising shift 7 says nothing about the other side's windows.
    """
    acc = packettrain.accounting_tcp
    lines = [
        row(1, 0.000, 1, 100, 0, {"tcp.flags.syn": "1", "tcp.options.wscale.shift": "7"}),
        row(2, 0.010, 1, 200, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1",
                                   "tcp.options.wscale.shift": "8"}),
        row(3, 0.100, 1, 101, 1400, {"tcp.flags.ack": "1"}),
        row(4, 0.110, 1, 201, 1400, {"tcp.flags.ack": "1"}),
    ]
    packets = _stream(packettrain.parse_rows(lines))
    # Frames 2 and 4 travel server -> client.
    for idx in (1, 3):
        packets[idx].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    _stream(packets)
    packets[0]["window"] = 64240   # client SYN
    packets[1]["window"] = 64240   # server SYN-ACK
    packets[2]["window"] = 502     # client data
    packets[3]["window"] = 256     # server data

    result = acc.scaled_window(packets)
    assert result["client_scale_shift"] == 7
    assert result["server_scale_shift"] == 8

    by_dir = {}
    for pt in result["history"]:
        by_dir.setdefault(pt["direction"], []).append(pt)

    # Both SYN windows stay unscaled even though they carry the option.
    assert by_dir["out"][0]["scaled"] is None
    assert by_dir["in"][0]["scaled"] is None
    # Data windows scale by their own direction's shift.
    assert by_dir["out"][1]["scaled"] == 502 << 7    # 64256, matches TShark
    assert by_dir["in"][1]["scaled"] == 256 << 8     # 65536


def test_outstanding_bytes_starts_full_and_drains_on_ack():
    acc = packettrain.accounting_tcp
    lines = [
        row(1, 0.000, 1, 1000, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.010, 1, 1001, 500, {"tcp.flags.ack": "1"}),
        row(3, 0.020, 1, 1501, 500, {"tcp.flags.ack": "1"}),
        row(4, 0.030, 1, 2001, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = _stream(packettrain.parse_rows(lines))
    packets[3].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    _stream(packets)
    # The server acks to 1001, so both sent segments (1001-2001) stay outstanding.
    packets[3]["ack"] = 1001
    result = acc.outstanding_bytes(packets)
    points = [p for p in result["series"] if p["direction"] == "out"]
    assert points, "expected an outstanding series for the client direction"
    assert points[-1]["outstanding"] == 1000
    # Ack everything and confirm the outstanding figure drains to zero.
    packets[3]["ack"] = 2001
    drained = acc.outstanding_bytes(packets)
    assert all(p["outstanding"] == 0 for p in drained["series"]
               if p["direction"] == "out")


def test_largest_burst_reports_threshold_and_sensitivity():
    acc = packettrain.accounting_tcp
    lines = []
    for i in range(6):
        lines.append(row(i + 1, i * 0.01, 1, 1000 + i * 500, 500, {"tcp.flags.ack": "1"}))
    packets = _stream(packettrain.parse_rows(lines))
    result = acc.largest_burst(packets)
    assert result["largest"]["bytes"] == 3000
    assert result["largest"]["records"] == 6
    assert result["threshold_s"] == acc.BURST_GAP_S
    assert len(result["sensitivity"]) == 4


def test_accounting_reports_limitations():
    """Each result names its basis, so callers cannot read it as cwnd."""
    acc = packettrain.accounting_tcp
    lines = [
        row(1, 0.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.01, 1, 2, 1400, {"tcp.flags.ack": "1"}),
    ]
    packets = _stream(packettrain.parse_rows(lines))
    result = acc.tcp_accounting(packets)
    assert "not cwnd" in result["outstanding"]["limitation"]
    assert "not a congestion-window measurement" in result["bursts"]["limitation"]
    assert result["unique_payload_bytes"]["client"] == 1400


def test_flow_carries_accounting_with_limitations():
    """The flow payload exposes accounting, each part naming its basis."""
    lines = [
        row(1, 0.000, 1, 1000, 0, {"tcp.flags.syn": "1", "tcp.options.wscale.shift": "7"}),
        row(2, 0.010, 1, 2000, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1",
                                   "tcp.options.wscale.shift": "7"}),
        row(3, 0.100, 1, 1001, 1400, {"tcp.flags.ack": "1"}),
        row(4, 0.110, 1, 2001, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    for idx in (1, 3):
        packets[idx].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    detail = packettrain.stream_detail(packets, 1)
    acc = detail["accounting"]
    assert acc["unique_payload_bytes"]["client"] == 1400
    assert acc["window"]["client_scale_shift"] == 7
    assert acc["window"]["server_scale_shift"] == 7
    assert "not cwnd" in acc["outstanding"]["limitation"]
    assert acc["bursts"]["largest"]["bytes"] == 1400


def test_flow_response_drops_ts_but_keeps_time_ms():
    """The wire format must not grow a per-packet epoch timestamp.

    Accounting needs ts internally, but the response drops it because a million
    packets would carry a large redundant field.
    """
    lines = [
        row(1, 100.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 100.2, 1, 2, 1400, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    detail = packettrain.stream_detail(packets, 1)
    for p in detail["packets"]:
        assert "ts" not in p
        assert "time_ms" in p
    # Accounting still saw the real timestamps.
    assert detail["accounting"]["unique_payload_bytes"]["client"] == 1400


def test_accounting_does_not_mutate_input_packets():
    """Accounting works on a copy, so the response packets stay as documented."""
    lines = [
        row(1, 100.0, 1, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 100.2, 1, 2, 1400, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    before = [dict(p) for p in packets]
    packettrain.stream_detail(packets, 1)
    for original, after in zip(before, packets):
        assert original == after


def test_static_assets_are_served_and_scoped():
    """The vendored bundle is reachable, and only from static/."""
    client = packettrain.app.test_client()
    ok = client.get("/static/plotly.min.js")
    assert ok.status_code == 200
    assert b"plotly.js v2" in ok.data[:80]
    # Path traversal must not escape the static directory.
    assert client.get("/static/../app.py").status_code in (400, 404)
    assert client.get("/static/..%2fapp.py").status_code in (400, 404)


def _timed(lines):
    """Parse rows and attach time_ms/direction, as stream_detail does."""
    packets = packettrain.parse_rows(lines)
    first = packets[0]["ts"]
    for p in packets:
        p["time_ms"] = round((p["ts"] - first) * 1000, 3)
        p["direction"] = "out" if p["src"] == "192.0.2.1" else "in"
    return packets


def test_phases_label_bulk_flight_and_teardown():
    """A handshake followed immediately by data forms one phase, then teardown.

    A SYN and the data that follows it within the idle threshold are a single
    activity run, so the phase is labelled by its payload shape rather than
    being split into a separate setup phase.
    """
    lines = [row(1, 0.0, 1, 100, 0, {"tcp.flags.syn": "1"})]
    for i in range(60):
        lines.append(row(2 + i, 0.1 + i * 0.01, 1, 200 + i * 1400, 1400,
                         {"tcp.flags.ack": "1"}))
    lines.append(row(70, 30.0, 1, 90000, 0, {"tcp.flags.fin": "1",
                                             "tcp.flags.ack": "1"}))
    packets = _timed(lines)
    result = packettrain.phases.stream_phases(packets)
    by_label = {p["label"]: p for p in result["phases"]}
    assert "Bulk transfer" in by_label
    # The SYN is inside the bulk run, not lost.
    assert 1 in by_label["Bulk transfer"]["frames"]
    assert "Teardown" in by_label
    for ph in result["phases"]:
        assert "start_ms" in ph and "end_ms" in ph and "duration_ms" in ph
        assert ph["evidence"]
        assert isinstance(ph["frames"], list)
        assert "alternatives" in ph


def test_phases_report_a_payload_pause_between_activity():
    """The quiet interval between two activity runs is an explicit phase."""
    lines = [row(1, 0.0, 1, 100, 200, {"tcp.flags.ack": "1"})]
    lines.append(row(2, 10.0, 1, 300, 200, {"tcp.flags.ack": "1"}))
    packets = _timed(lines)
    result = packettrain.phases.stream_phases(packets)
    labels = [p["label"] for p in result["phases"]]
    assert any(lbl in ("Payload pause", "Idle") for lbl in labels)
    pause = next(p for p in result["phases"] if p["label"] in ("Payload pause", "Idle"))
    assert pause["packets"] == 0
    assert pause["duration_ms"] >= 2000
    assert pause["alternatives"], "a pause must admit a competing explanation"


def test_phase_thresholds_are_versioned_and_disclosed():
    packets = _timed([row(1, 0.0, 1, 100, 200, {"tcp.flags.ack": "1"})])
    result = packettrain.phases.stream_phases(packets)
    assert result["thresholds"]["version"]
    assert result["thresholds"]["idle_gap_s"] == packettrain.phases.THRESHOLDS["idle_gap_s"]
    assert "not unique" in result["limitation"]


def test_phases_handle_empty_stream():
    result = packettrain.phases.stream_phases([])
    assert result["phases"] == []


def test_transport_symptoms_keep_observation_apart_from_cause():
    """Each symptom states what it does not prove."""
    lines = [
        row(1, 0.0, 1, 100, 1400, {"tcp.flags.ack": "1",
                                    "tcp.analysis.retransmission": "1"}),
        row(2, 0.1, 1, 200, 0, {"tcp.flags.ack": "1", "tcp.window_size_value": "0"}),
        row(3, 0.2, 1, 300, 100, {"tcp.flags.ack": "1", "tcp.options.sack_le": "100"}),
        row(4, 0.3, 1, 400, 0, {"tcp.flags.reset": "1"}),
    ]
    packets = _timed(lines)
    result = packettrain.phases.transport_symptoms(packets)
    names = {s["symptom"] for s in result["symptoms"]}
    assert "Recovery observed" in names
    assert "Receiver flow-control stall" in names
    assert "SACK signalling present" in names
    assert "Connection failure" in names
    for s in result["symptoms"]:
        assert s["does_not_prove"], f"{s['symptom']} must say what it does not prove"
    assert "cwnd" in result["limitation"]


def test_transport_symptoms_absent_on_a_clean_stream():
    """A healthy segment advertises a window and shows no symptoms."""
    packets = _timed([row(1, 0.0, 1, 100, 500,
                          {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"})])
    result = packettrain.phases.transport_symptoms(packets)
    assert result["symptoms"] == []


def test_absent_window_is_not_a_zero_window_stall():
    """A missing window field is unknown, not a receiver stall.

    Sliced captures and non-TCP rows leave tcp.window_size_value empty; reading that
    as an advertised zero would invent a flow-control stall.
    """
    packets = _timed([row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1"})])
    assert packets[0]["window"] == 0
    assert packets[0]["window_present"] is False
    result = packettrain.phases.transport_symptoms(packets)
    assert result["symptoms"] == []


def test_advertised_zero_window_is_reported():
    """A genuine zero-window advertisement is a stall."""
    packets = _timed([row(1, 0.0, 1, 100, 500,
                          {"tcp.flags.ack": "1", "tcp.window_size_value": "0"})])
    assert packets[0]["window_present"] is True
    result = packettrain.phases.transport_symptoms(packets)
    assert any(s["symptom"] == "Receiver flow-control stall" for s in result["symptoms"])


def test_flow_carries_phases_and_symptoms():
    lines = [
        row(1, 0.0, 1, 100, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.1, 1, 200, 1400, {"tcp.flags.ack": "1",
                                    "tcp.analysis.retransmission": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    detail = packettrain.stream_detail(packets, 1)
    assert detail["phases"]["phases"]
    assert detail["phases"]["thresholds"]["version"]
    assert any(s["symptom"] == "Recovery observed" for s in detail["symptoms"]["symptoms"])


def test_option_parser_handles_repeats_and_padding():
    """Option order is preserved, including repeated NOP and EOL padding."""
    fp = packettrain.fingerprint
    # mss 1460, sack-perm, ts, nop, window-scale 7  (the real Linux SYN bytes)
    assert fp.parse_options("020405b40402080aab6d4ac00000000001030307") == \
        ["mss", "sack", "ts", "nop", "ws"]
    # Real Windows shape from ipv6SQUID: double nop after window scale.
    assert fp.parse_options("020405b40103030801010402") == \
        ["mss", "nop", "ws", "nop", "nop", "sack"]
    # EOL terminates parsing and is not treated as an option.
    assert fp.parse_options("020405b400") == ["mss"]
    # Empty and malformed input must not raise.
    assert fp.parse_options("") == []
    assert fp.parse_options("02") == []
    # A length that overruns the buffer is reported, not silently dropped.
    assert fp.parse_options("021e02020405b4") == ["malformed_2"]


def test_option_parser_reports_unknown_kind_by_number():
    """An unrecognised option still shows up, rather than being dropped."""
    fp = packettrain.fingerprint
    # kind 30 (0x1e) with length 4 and two payload bytes -> reported by number,
    # and parsing continues to the following option.
    assert fp.parse_options("1e040000") == ["kind30"]
    assert fp.parse_options("1e040000020405b4") == ["kind30", "mss"]


def test_fingerprint_matches_linux_from_real_syn_bytes():
    """The real Linux SYN from yum_001 matches the Linux signature."""
    fp = packettrain.fingerprint
    lines = [
        row(1, 0.000, 1, 100, 0, {"tcp.flags.syn": "1", "ip.ttl": "64",
                                   "tcp.options": "020405b40402080aab6d4ac00000000001030307",
                                   "tcp.options.mss_val": "1460",
                                   "tcp.options.wscale.shift": "7",
                                   "tcp.options.sack_perm": "0402",
                                   "tcp.options.timestamp.tsval": "2876066496",
                                   "tcp.window_size_value": "64240"}),
    ]
    packets = packettrain.parse_rows(lines)
    result = fp.fingerprint_endpoint(packets, ("192.0.2.1", 50000))
    client = result["client"]
    assert client["observed"] is True
    assert client["option_order"] == ["mss", "sack", "ts", "nop", "ws"]
    assert client["family"] == "Linux 4.x/5.x/6.x"
    assert client["confidence"] == "moderate"
    # Observed fields are reported whether or not a family matched.
    assert client["mss"] == 1460 and client["wscale"] == 7


def test_fingerprint_without_a_syn_reports_absence_not_a_guess():
    """A stream with no SYN must say so rather than estimate a stack."""
    fp = packettrain.fingerprint
    packets = packettrain.parse_rows([row(1, 0.0, 1, 100, 1400, {"tcp.flags.ack": "1"})])
    result = fp.fingerprint_endpoint(packets, ("192.0.2.1", 50000))
    assert result["client"]["observed"] is False
    assert "cannot be estimated" in result["client"]["note"]
    assert result["server"]["observed"] is False


def test_synack_is_marked_weaker_evidence_than_syn():
    """A responder's signature is shaped by the client's offer."""
    fp = packettrain.fingerprint
    lines = [
        row(1, 0.000, 1, 100, 0, {"tcp.flags.syn": "1",
                                   "tcp.options": "020405b40402080a000000000000000001030307",
                                   "tcp.options.mss_val": "1460",
                                   "tcp.options.wscale.shift": "7",
                                   "tcp.window_size_value": "64240"}),
        row(2, 0.020, 1, 200, 0, {"tcp.flags.syn": "1", "tcp.flags.ack": "1",
                                   "tcp.options": "020405b40402080a000000000000000001030307",
                                   "tcp.options.mss_val": "1460",
                                   "tcp.options.wscale.shift": "7",
                                   "tcp.window_size_value": "65160"}),
    ]
    packets = packettrain.parse_rows(lines)
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    result = fp.fingerprint_endpoint(packets, ("192.0.2.1", 50000))
    assert "moderate" in result["client"]["evidence_strength"]
    assert "weak" in result["server"]["evidence_strength"]


def test_fingerprint_never_claims_identity():
    """The result must carry its limitation and refuse uptime inference."""
    fp = packettrain.fingerprint
    packets = packettrain.parse_rows([row(1, 0.0, 1, 100, 0, {
        "tcp.flags.syn": "1", "tcp.options": "020405b400",
        "tcp.options.mss_val": "1460", "tcp.window_size_value": "64240"})])
    result = fp.fingerprint_endpoint(packets, ("192.0.2.1", 50000))
    assert "not an identification" in result["limitation"]
    assert "uptime is not inferred" in result["limitation"]


def test_cross_connection_consistency_counts_families():
    fp = packettrain.fingerprint
    per_stream = [
        {"client": {"family": "Linux 4.x/5.x/6.x"}, "server": {"family": "Linux 4.x/5.x/6.x"}},
        {"client": {"family": "Linux 4.x/5.x/6.x"}, "server": {"family": "Windows 10/11"}},
    ]
    result = fp.cross_connection_consistency(per_stream)
    counts = {(c["side"], c["family"]): c["connections"] for c in result["counts"]}
    assert counts[("client", "Linux 4.x/5.x/6.x")] == 2
    assert counts[("server", "Windows 10/11")] == 1
    assert "not proof" in result["note"]


def test_flow_carries_fingerprint():
    lines = [
        row(1, 0.0, 1, 100, 0, {"tcp.flags.syn": "1",
                                 "tcp.options": "020405b40402080a000000000000000001030307",
                                 "tcp.options.mss_val": "1460",
                                 "tcp.options.wscale.shift": "7",
                                 "tcp.window_size_value": "64240"}),
    ]
    packets = packettrain.parse_rows(lines)
    detail = packettrain.stream_detail(packets, 1)
    assert detail["fingerprint"]["client"]["observed"] is True
    assert detail["fingerprint"]["signature_version"]


def _stream_at(packets):
    """Attach time_ms/direction, as stream_detail does."""
    first = packets[0]["ts"]
    for p in packets:
        p["time_ms"] = round((p["ts"] - first) * 1000, 3)
        p["direction"] = "out" if p["src"] == "192.0.2.1" else "in"
    return packets


def test_idle_gap_is_compressed_in_smart_mode():
    """A long quiet gap becomes a labelled compressed segment."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="smart")
    gap = result["gaps"][0]
    assert gap["compressible"] is True
    assert gap["reason"] == "idle"
    assert gap["label"] == "Idle interval compressed \u00b7 30.0 s"
    assert gap["expandable"] is True
    assert result["compressed_seconds"] == 30.0


def test_faithful_mode_compresses_nothing():
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="faithful")
    assert result["compressed_count"] == 0
    assert all(g["label"] is None for g in result["gaps"])


def test_short_gap_is_not_compressed():
    """A gap below the playback trigger is left alone."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 0.05, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="smart")
    assert result["compressed_count"] == 0


def test_retransmission_wait_is_preserved_not_compressed():
    """Smart skip must not compress a retransmission wait."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240",
                                   "tcp.analysis.retransmission": "1"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="smart")
    gap = result["gaps"][0]
    assert gap["compressible"] is False
    assert gap["reason"] == "retransmission"
    assert gap["label"] is None
    assert "retransmission" in gap["preserved_because"]


def test_zero_window_wait_is_preserved():
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 0, {"tcp.flags.ack": "1", "tcp.window_size_value": "0"}),
        row(2, 30.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="smart")
    assert result["gaps"][0]["compressible"] is False
    assert result["gaps"][0]["reason"] == "zero_window"


def test_unresolved_outstanding_payload_is_preserved():
    """Payload still unacknowledged across the gap is not harmless idle."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 1000, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 2000, 0, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = packettrain.parse_rows(lines)
    # The server acks nothing the client sent, so the 1000 bytes stay
    # outstanding across the gap. Override the address before deriving
    # direction, or the ACK is attributed to the client.
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    packets[1]["ack"] = 100
    _stream_at(packets)
    result = idle.analyze_gaps(packets, mode="smart")
    assert result["gaps"][0]["compressible"] is False
    assert result["gaps"][0]["reason"] == "unresolved_outstanding"


def test_fast_mode_labels_a_compressed_transport_wait():
    """Fast review may compress a wait, but must name it."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240",
                                   "tcp.analysis.retransmission": "1"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.analyze_gaps(packets, mode="fast")
    label = result["gaps"][0]["label"]
    assert label.startswith("Transport wait compressed")
    assert "retransmission" in label


def test_timeline_keeps_every_packet_once():
    """Compression controls pacing only; no packet is dropped."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(3, 30.1, 1, 1100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    result = idle.timeline(packets, mode="smart")
    kinds = [s["kind"] for s in result["segments"]]
    assert kinds.count("packet") == 3
    assert "compressed" in kinds
    frames = [s["frame"] for s in result["segments"] if s["kind"] == "packet"]
    assert frames == [1, 2, 3]


def test_idle_uses_speed_for_the_trigger():
    """A gap that is short at 1x becomes compressible at a slow speed."""
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 3.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    # 3 s captured at 200x on the teaching clock = 0.45 s, below the 2 s trigger.
    assert idle.analyze_gaps(packets, mode="smart", speed=200)["compressed_count"] == 0
    # At 0.5x it is 180 s of playback, above the trigger.
    assert idle.analyze_gaps(packets, mode="smart", speed=0.5)["compressed_count"] == 1


def test_idle_never_rewrites_timestamps():
    idle = packettrain.idle
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = _stream_at(packettrain.parse_rows(lines))
    before = [p["time_ms"] for p in packets]
    idle.timeline(packets, mode="smart")
    assert [p["time_ms"] for p in packets] == before


def test_flow_playback_absent_unless_requested():
    """Compression is a playback concern and must not be computed by default."""
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]
    packets = packettrain.parse_rows(lines)
    detail = packettrain.stream_detail(packets, 1)
    assert "playback" not in detail


def _real_file_client(tmp_path, monkeypatch):
    """A test client with PCAP_DIR pointing at a directory holding one capture.

    Path validation runs before playback validation, so a nonexistent file
    would 404 first and never reach the mode or speed checks.
    """
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    (tmp_path / "sample.pcap").write_bytes(b"sample")
    lines = [
        row(1, 0.0, 1, 100, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
        row(2, 30.0, 1, 600, 500, {"tcp.flags.ack": "1", "tcp.window_size_value": "64240"}),
    ]

    class Completed:
        returncode = 0
        stdout = "\n".join(lines) + "\n"
        stderr = ""

    monkeypatch.setattr(packettrain.subprocess, "run", lambda *a, **k: Completed())
    return packettrain.app.test_client()


def test_flow_playback_requires_a_known_mode(tmp_path, monkeypatch):
    client = _real_file_client(tmp_path, monkeypatch)
    r = client.get("/api/flow?file=sample.pcap&stream=1&mode=nonsense")
    assert r.status_code == 400
    assert b"mode" in r.data.lower()


def test_flow_playback_rejects_bad_speed(tmp_path, monkeypatch):
    client = _real_file_client(tmp_path, monkeypatch)
    assert client.get("/api/flow?file=sample.pcap&stream=1&speed=abc").status_code == 400
    # Above the shared ceiling is still rejected.
    assert client.get("/api/flow?file=sample.pcap&stream=1&speed=99999").status_code == 400
    # Fast manual settings remain valid.
    assert client.get("/api/flow?file=sample.pcap&stream=1&speed=1122").status_code == 200
    assert client.get("/api/flow?file=sample.pcap&stream=1&speed=10000").status_code == 200
    assert client.get("/api/flow?file=sample.pcap&stream=1&speed=0.0001").status_code == 200


def test_flow_playback_compresses_a_long_gap(tmp_path, monkeypatch):
    """A requested mode returns a timeline with the idle gap compressed."""
    client = _real_file_client(tmp_path, monkeypatch)
    r = client.get("/api/flow?file=sample.pcap&stream=1&mode=smart&speed=1")
    assert r.status_code == 200
    playback = r.json["playback"]
    assert playback["analysis"]["mode"] == "smart"
    labels = [s.get("label") for s in playback["segments"] if s["kind"] == "compressed"]
    assert labels and labels[0].startswith("Idle interval compressed")
    # Every packet is still present exactly once.
    frames = [s["frame"] for s in playback["segments"] if s["kind"] == "packet"]
    assert frames == [1, 2]


def test_outstanding_is_relative_to_the_initial_sequence_number():
    """Absolute 32-bit sequence numbers must not be compared against zero.

    Real captures open with an ISN near 2^31 or above. Comparing absolute
    values meant `end <= acked` was false for nearly every range, so payload
    that had long since been acknowledged still counted as outstanding.
    """
    acc = packettrain.accounting_tcp
    base = 2038937247            # a real client ISN from Ollama_001
    lines = [
        row(1, 0.000, 1, base, 0, {"tcp.flags.syn": "1"}),
        row(2, 0.010, 1, base + 1, 1448, {"tcp.flags.ack": "1"}),
        row(3, 0.020, 1, base + 1449, 1448, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    packets.append(dict(packets[0]))
    for p in packets:
        p["time_ms"] = round(p["ts"] * 1000, 3)
        p["direction"] = "out" if p["src"] == "192.0.2.1" else "in"
    # A server ACK covering both segments.
    ack = dict(packets[2])
    ack.update(frame=4, time_ms=30.0, direction="in", src="198.51.100.2",
               dst="192.0.2.1", sport=443, dport=50000, length=0,
               ack=base + 1 + 1448 + 1448)
    packets.append(ack)

    series = acc.outstanding_bytes(packets)["series"]
    out_points = [pt for pt in series if pt["direction"] == "out"]
    assert out_points, "expected an outstanding series"
    # Everything was acknowledged, so the final reading must be zero. Before the
    # fix this stayed at 2896 because the absolute ACK never satisfied `end <= acked`.
    assert out_points[-1]["outstanding"] == 0


def test_no_payload_sent_means_nothing_outstanding():
    """A handshake with no payload must not report outstanding bytes."""
    acc = packettrain.accounting_tcp
    base = 3228030431
    packets = packettrain.parse_rows([
        row(1, 0.0, 1, base, 0, {"tcp.flags.syn": "1"}),
    ])
    packets[0].update(direction="out", time_ms=0.0)
    assert acc.outstanding_bytes(packets)["series"] == []


def test_initial_sequence_falls_back_without_a_syn():
    """A mid-stream capture still gets a consistent relative view."""
    acc = packettrain.accounting_tcp
    packets = packettrain.parse_rows(
        [row(1, 0.0, 1, 500000, 1448, {"tcp.flags.ack": "1"})])
    packets[0].update(direction="out", time_ms=0.0)
    assert acc.initial_sequence(packets, True) == 500000
    assert acc.relative(500100, 500000) == 100


def test_match_reports_recurring_families_across_streams(tmp_path, monkeypatch):
    """Cross-capture matching names families that recur across connections."""
    client = _real_file_client(tmp_path, monkeypatch)
    r = client.get("/api/match?file=sample.pcap")
    assert r.status_code == 200
    body = r.get_json()
    assert body["streams"] >= 1
    assert isinstance(body["counts"], list)
    # Every count names a side, a family and how many connections showed it.
    for c in body["counts"]:
        assert c["side"] in ("client", "server")
        assert c["family"]
        assert c["connections"] >= 1
    assert "note" in body


def test_burst_rate_measures_after_the_slow_start_ramp():
    """A burst sample needs 5+ packets and reports where it came from."""
    acc = packettrain.accounting_tcp
    import packettrain.accounting as acct
    # Two runs: a 2-packet slow-start opening and a 6-packet later run.
    group = []
    def add(frame, t, direction, length, tsval, ack=False):
        group.append({"frame": frame, "time_ms": t, "direction": direction,
                      "length": length, "tsval": tsval, "ack_flag": ack, "mss": 1460,
                      "frame_length": length + 54, "retrans": False, "sack": False,
                      "psh": False, "syn": False})
    add(1, 0.0, "out", 1448, 100)
    add(2, 0.1, "out", 1448, 101)          # only 2, below the minimum
    add(3, 20.0, "in", 0, 200, ack=True)   # ACK closes the run
    for i in range(6):                     # a qualifying 6-packet burst
        add(4 + i, 40.0 + i * 0.002, "out", 1448, 300 + i)
    add(20, 60.0, "in", 0, 400, ack=True)

    burst = acct.burst_rate(group, "out")
    assert burst["available"] is True
    assert burst["packets"] == 6
    # The 2-packet opening never qualifies, so it is not counted as a run at
    # all: the sampler does not treat the slow-start ramp as a candidate.
    assert burst["runs_before"] == 0
    assert burst["payload_bytes"] == 6 * 1448
    assert burst["capture_rate_mbps"] and burst["capture_rate_mbps"] > 0
    assert burst["tsval_span_ms"] == 5


def test_burst_rate_reports_unavailable_without_a_run():
    """Too few consecutive packets must not produce a fabricated rate."""
    import packettrain.accounting as acct
    group = [{"frame": 1, "time_ms": 0.0, "direction": "out", "length": 1448,
              "tsval": 1, "ack_flag": False, "mss": 1460, "frame_length": 1502,
              "retrans": False, "sack": False, "psh": False, "syn": False},
             {"frame": 2, "time_ms": 1.0, "direction": "in", "length": 0,
              "tsval": 2, "ack_flag": True, "mss": 1460, "frame_length": 54,
              "retrans": False, "sack": False, "psh": False, "syn": False}]
    burst = acct.burst_rate(group, "out")
    assert burst["available"] is False
    assert "min_packets" in burst


def test_burst_rate_explains_an_unresolvable_timestamp():
    """A burst inside one timestamp tick must say so, not return silence."""
    import packettrain.accounting as acct
    group = []
    def add(frame, t, direction, length, tsval, ack=False):
        group.append({"frame": frame, "time_ms": t, "direction": direction,
                      "length": length, "tsval": tsval, "ack_flag": ack, "mss": 1460,
                      "frame_length": length + 54, "retrans": False, "sack": False,
                      "psh": False, "syn": False})
    for i in range(6):
        add(1 + i, 10.0 + i * 0.00002, "out", 1448, 900000)   # all one tick
    add(20, 30.0, "in", 0, 900100, ack=True)

    burst = acct.burst_rate(group, "out")
    assert burst["available"] is True
    assert burst["tsval_rate_mbps"] is None
    assert "one timestamp tick" in burst["tsval_note"]


def test_burst_rate_reports_missing_timestamps_separately():
    """No timestamp option is a different outcome from a coarse one."""
    import packettrain.accounting as acct
    group = []
    for i in range(6):
        group.append({"frame": 1 + i, "time_ms": 10.0 + i * 0.002, "direction": "out",
                      "length": 1448, "tsval": None, "ack_flag": False, "mss": 1460,
                      "frame_length": 1502, "retrans": False, "sack": False,
                      "psh": False, "syn": False})
    group.append({"frame": 20, "time_ms": 30.0, "direction": "in", "length": 0,
                  "tsval": 5, "ack_flag": True, "mss": 1460, "frame_length": 54,
                  "retrans": False, "sack": False, "psh": False, "syn": False})

    burst = acct.burst_rate(group, "out")
    assert burst["available"] is True
    assert burst["tsval_rate_mbps"] is None
    assert "no TCP timestamp option" in burst["tsval_note"]



def test_follow_raw_reassembles_directions_and_bounds_preview():
    from packettrain.payload import parse_follow_raw
    text = """===================================================================
Follow: tcp,raw
Filter: tcp.stream eq 4
Node 0: 192.0.2.1:50000
Node 1: 198.51.100.2:80
48656c6c6f20
\t576f726c64
21
===================================================================
"""
    nodes, chunks, total = parse_follow_raw(text, limit=8)
    assert nodes == {0: "192.0.2.1:50000", 1: "198.51.100.2:80"}
    assert total == 12
    assert [(c["node"], bytes(c["data"])) for c in chunks] == [
        (0, b"Hello "), (1, b"Wo")
    ]


def test_conversation_payload_endpoint_defaults_to_preview(monkeypatch, tmp_path):
    import packettrain.payload as payload_module
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"pcap")
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)

    class Result:
        returncode = 0
        stderr = ""
        stdout = """Follow: tcp,raw
Node 0: 192.0.2.1:50000
Node 1: 198.51.100.2:80
""" + ("41" * 5005) + "\n"

    monkeypatch.setattr(payload_module.subprocess, "run", lambda *a, **k: Result())
    response = packettrain.app.test_client().get(
        "/api/conversation-payload?file=sample.pcap&stream=4"
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["scope"] == "conversation"
    assert data["length"] == 5000
    assert data["total_length"] == 5005
    assert data["truncated"] is True
    assert data["chunks"][0]["ascii"] == "A" * 5000


def test_follow_raw_offset_pages_continue_in_conversation_order():
    from packettrain.payload import parse_follow_raw
    text = """Follow: tcp,raw
Node 0: 192.0.2.1:50000
Node 1: 198.51.100.2:80
48656c6c6f20
\t576f726c64
21
"""
    nodes, chunks, total = parse_follow_raw(text, limit=5, offset=6)
    assert total == 12
    assert [(c["node"], bytes(c["data"])) for c in chunks] == [(1, b"World")]


def test_phase_reports_bit_rate_and_retransmission_byte_percent():
    lines = [
        row(1, 0.0, 1, 100, 126_824, {"tcp.flags.ack": "1"}),
        row(2, 1.6, 1, 126_924, 126_824,
            {"tcp.flags.ack": "1", "tcp.analysis.retransmission": "1"}),
    ]
    phase = packettrain.phases.stream_phases(_timed(lines))["phases"][0]
    assert phase["payload_bytes"] == 253_648
    assert phase["bits_per_second"] == pytest.approx(1_268_240)
    assert phase["retransmission_bytes"] == 126_824
    assert phase["retransmission_percent"] == pytest.approx(50.0)
    assert "253,648 payload bytes over 1.6s (1,268,240 bit/s)" in phase["evidence"]
    assert any("126,824 of 253,648" in item and "50.0%" in item
               for item in phase["alternatives"])


def test_capture_position_uses_ttl_as_primary_when_timing_conflicts():
    lines = [
        row(1, 0.000, 1, 1, 0, {"tcp.flags.syn": "1", "ip.ttl": "60"}),
        row(2, 0.100, 1, 2, 0,
            {"tcp.flags.syn": "1", "tcp.flags.ack": "1", "ip.ttl": "128"}),
        row(3, 0.101, 1, 3, 0, {"tcp.flags.ack": "1"}),
    ]
    packets = packettrain.parse_rows(lines)
    packets[1].update(src="198.51.100.2", dst="192.0.2.1", sport=443, dport=50000)
    ev = packettrain.position_evidence(packets, ("192.0.2.1", 50000), (100.0, 1.0))
    assert ev["primary_factor"] == "ttl"
    assert ev["side"] == "server"
    assert ev["confidence"] == "moderate"
    assert any("TTL (primary)" in c and "handshake timing" in c for c in ev["conflicts"])


def test_bootstrap_uses_one_tshark_pass_for_stream_flow_and_payload(tmp_path, monkeypatch):
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    # Exercise the non-indexed bootstrap path: this test checks one TShark
    # pass, not the asynchronous index lifecycle.
    from packettrain import indexing
    monkeypatch.setattr(indexing, "supported", lambda path: False)
    (tmp_path / "sample.pcap").write_bytes(b"sample")
    lines = [
        row(1, 100.0, 3, 1, 0, {"tcp.flags.syn": "1"}),
        row(2, 100.2, 3, 2, 5, {"tcp.flags.push": "1"}),
    ]
    follow = """===================================================================
Follow: tcp,raw
Filter: tcp.stream eq 3
Node 0: 192.0.2.1:50000
Node 1: 198.51.100.2:443
48656c6c6f
\t576f726c64
===================================================================
"""

    class Completed:
        returncode = 0
        stdout = "\n".join(lines) + "\n" + follow
        stderr = ""

    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        assert "-z" in command
        assert "follow,tcp,raw,3" in command
        return Completed()

    monkeypatch.setattr(packettrain.subprocess, "run", fake_run)
    response = packettrain.app.test_client().get(
        "/api/bootstrap?file=sample.pcap&stream=3"
    )
    assert response.status_code == 200
    data = response.get_json()
    assert len(calls) == 1
    assert data["tshark_passes"] == 1
    assert data["streams"][0]["id"] == 3
    assert data["flow"]["summary"]["id"] == 3
    assert data["flow"]["packets"][1]["time_ms"] == pytest.approx(200)
    assert data["payload"]["total_length"] == 10
    assert [c["ascii"] for c in data["payload"]["chunks"]] == ["Hello", "World"]


def test_bootstrap_rejects_invalid_stream_before_running_tshark(tmp_path, monkeypatch):
    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    (tmp_path / "sample.pcap").write_bytes(b"sample")
    called = False

    def fake_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("must not run")

    monkeypatch.setattr(packettrain.subprocess, "run", fake_run)
    response = packettrain.app.test_client().get(
        "/api/bootstrap?file=sample.pcap&stream=bad"
    )
    assert response.status_code == 400
    assert called is False


def test_index_manifest_summaries_preserve_client_direction(tmp_path, monkeypatch):
    import sqlite3
    from packettrain import indexing

    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"pcap")
    cache = tmp_path / "cache"
    monkeypatch.setattr(indexing, "INDEX_DIR", cache)
    directory = indexing.paths(capture)["dir"]
    directory.mkdir(parents=True)
    (directory / "READY").write_text("ready")
    (directory / "refs.bin").write_bytes(b"")
    connection = sqlite3.connect(directory / "capture.sqlite")
    connection.execute("""CREATE TABLE flows(
        id INTEGER,left_addr TEXT,left_port INTEGER,right_addr TEXT,right_port INTEGER,
        first_ts_ns INTEGER,last_ts_ns INTEGER,packets INTEGER,payload_bytes INTEGER,
        left_payload_bytes INTEGER,right_payload_bytes INTEGER,client_is_left INTEGER)""")
    connection.execute("INSERT INTO flows VALUES(0,'192.0.2.10',443,'198.51.100.20',51000,0,2000000000,12,300000,290000,10000,0)")
    connection.commit()
    connection.close()

    summary = indexing.stream_summaries(capture)[0]
    assert summary["client"] == "198.51.100.20"
    assert summary["server"] == "192.0.2.10"
    assert summary["pattern"] == "Bulk download pattern"
    assert summary["duration_ms"] == 2000


def test_index_reference_chain_returns_original_frames(tmp_path, monkeypatch):
    import sqlite3
    import struct
    from packettrain import indexing

    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"pcap")
    cache = tmp_path / "cache"
    monkeypatch.setattr(indexing, "INDEX_DIR", cache)
    directory = indexing.paths(capture)["dir"]
    directory.mkdir(parents=True)
    (directory / "READY").write_text("ready")
    connection = sqlite3.connect(directory / "capture.sqlite")
    connection.execute("CREATE TABLE flows(id INTEGER,last_ref INTEGER,packets INTEGER)")
    connection.execute("INSERT INTO flows VALUES(7,2,3)")
    connection.commit()
    connection.close()
    records = []
    for previous, frame in [(indexing.NO_REF, 101), (0, 205), (1, 999)]:
        records.append(struct.pack("<QIIQII", 0, 0, frame, previous, 7, 0))
    (directory / "refs.bin").write_bytes(b"".join(records))

    assert indexing.original_frames(capture, 7) == [101, 205, 999]


def test_index_api_returns_202_while_background_build_runs(tmp_path, monkeypatch):
    from packettrain import indexing

    monkeypatch.setattr(ptconfig, "PCAP_DIR", tmp_path)
    (tmp_path / "sample.pcap").write_bytes(b"capture")
    monkeypatch.setattr(indexing, "request_index", lambda path: {
        "supported": True, "state": "indexing", "frame": 1000, "flows": 12,
    })
    response = packettrain.app.test_client().get("/api/index?file=sample.pcap")
    assert response.status_code == 202
    assert response.json["frame"] == 1000


def test_match_skips_detail_and_flow_exposes_integrity(tmp_path, monkeypatch):
    client = _real_file_client(tmp_path, monkeypatch)
    result = client.get("/api/flow?file=sample.pcap&stream=1").get_json()
    assert result["integrity"]["role_basis"] == "first sender"
    assert result["integrity"]["issues"][0]["frames"] == [1]
    monkeypatch.setattr(packettrain, "stream_detail", None)
    assert client.get("/api/match?file=sample.pcap").status_code == 200


@pytest.mark.parametrize("rtt", [0.02, 0.4, 1, 20, 33, 200, 600])
def test_auto_speed_targets_two_seconds_one_way(rtt):
    from packettrain.idle import auto_speed
    speed = auto_speed(rtt)
    assert (rtt / 2) * 30 / speed == pytest.approx(2000, abs=3)
    if rtt == 20:
        assert speed == pytest.approx(0.15, rel=0.0012)


def test_auto_speed_fallback_and_slider_limits():
    from packettrain.idle import auto_speed, SPEED_MIN, SPEED_MAX
    assert auto_speed(None) == auto_speed(0) == 1
    assert auto_speed(0.001) == SPEED_MIN
    assert auto_speed(3000000) == SPEED_MAX

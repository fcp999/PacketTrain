from copy import deepcopy

import pytest
import app
from packettrain import config, indexing
from packettrain.correlation import shortlist
from packettrain.cross_capture import compare_streams


def trace(count=16, offset=0, ppm=0, transit=0, base=100, client="client"):
    packets = []
    for i in range(count):
        for side in (0, 1):
            t = 2*i + side*0.1
            packets.append(dict(
                frame=len(packets)+1, direction="in" if side else "out",
                stream=0, ts=1000+t+(offset+t*ppm/1000+(-transit if side else transit))/1000,
                src="server" if side else client, dst=client if side else "server",
                sport=443 if side else 55555, dport=55555 if side else 443,
                seq=base+side*10000+i*100, ack=base+(1-side)*10000+i*100,
                flags_raw=16, ack_flag=True, length=100, syn=False, fin=False,
                rst=False, retrans=False, psh=False, sack=False, dup_ack=False))
    return packets


def test_offset_drift_nat_and_transit():
    r = compare_streams(trace(), trace(offset=80, ppm=25, transit=5, client="translated"))
    assert r["compatibility"] == "correlated"
    assert r["clock"]["drift_ppm"] == pytest.approx(25)
    assert r["clock"]["offset_ms"] == pytest.approx(80)
    assert {s["value_ms"] for s in r["samples"]} == {5}
    assert r["transport_transformation"]["changed_fields"] == ["client"]
    assert not r["transport_transformation"]["proves_nat"]


def test_manual_alignment_and_capture_order():
    r = compare_streams(trace(), trace(offset=-6, transit=-8), -6, near="in")
    assert r["clock"]["method"] == "manual"
    assert {s["value_ms"] for s in r["samples"]} == {8}
    assert compare_streams(trace(), trace(transit=-8))["clock"]["method"] == "raw"


def test_coverage_coalescing_and_missing_ranges():
    a = trace(4)
    b = deepcopy(a)
    b[0]["length"] = 200
    del b[2]
    b[-1]["length"] = 50
    r = compare_streams(a, b)
    assert r["coverage"]["out"]["shared"] == 400
    assert not r["coverage"]["out"]["only_a"]["bytes"]
    assert r["coverage"]["in"]["only_a"]["examples"] == [
        {"frame": 8, "seq": 10450, "bytes": 50}]
    assert r["coverage"]["in"]["only_b"]["bytes"] == 0


def test_retry_tsval_and_ambiguous_duplicate():
    a, b = trace(4), trace(4)
    a[0]["tsval"] = 14
    a.append(dict(a[0], frame=9, ts=1010, tsval=18, retrans=True))
    b[0]["tsval"] = 18
    r = compare_streams(a, b)
    assert r["retries"]["rows"][0]["links"] == [[9, 1, "TSval"]]
    assert r["unique_matches"] == 7
    a[0]["tsval"] = 18
    assert not compare_streams(a, b)["retries"]["rows"][0]["links"]


def test_incompatible_handshake_and_partial_visibility():
    a, b = trace(4), trace(4)
    a[0].update(syn=True, ack_flag=False)
    b[0].update(syn=True, ack_flag=False, seq=999)
    r = compare_streams(a, b)
    assert r["compatibility"] == "different sequence spaces"
    assert "samples" not in r and "coverage" not in r
    unrelated = compare_streams(trace(), trace(base=12345))
    assert unrelated["compatibility"] == "insufficient evidence"
    assert "clock" not in unrelated
    assert unrelated["behavior"][0]["out_bytes"] == 1600
    assert "clock" not in compare_streams(a[::2], a[::2])


def test_midstream_direction_and_sequence_wrap():
    a = trace(6, base=2**32-120)
    for p in a:
        p["seq"] %= 2**32
        p["ack"] %= 2**32
    b = [dict(p, direction="in" if p["direction"]=="out" else "out") for p in a]
    result = compare_streams(a, b)
    assert result["reoriented"]
    assert result["coverage"]["out"]["shared"] == 600


def test_shortlist_bounded():
    source = app.summarize(trace())[0]
    rows = [dict(source, id=i, client=str(i), bytes=i) for i in range(200)]
    rows.append(dict(source, id=201))
    assert len(shortlist(source, rows)) == 5
    assert shortlist(source, rows)[0]["id"] == 201


def test_compare_api(tmp_path, monkeypatch):
    for name in ("a.cap", "b.cap"):
        (tmp_path / name).touch()
    monkeypatch.setattr(config, "PCAP_DIR", tmp_path)
    monkeypatch.setattr(indexing, "supported", lambda path: False)
    monkeypatch.setattr(app, "read_capture", lambda path: trace() if path.name=="a.cap" else
                        trace(base=5000)+[dict(p, stream=11) for p in trace(offset=100, transit=10)])
    client=app.app.test_client()
    url="/api/compare?file=a.cap&stream=0&other=b.cap"
    found=client.get(url+"&search=1")
    assert found.get_json()["candidates"][0]["id"] == 11
    assert client.get(url+"&other_stream=11").get_json()["clock"]["offset_ms"] == pytest.approx(100)
    assert client.get(url+"&other_stream=11&near=bogus").status_code == 400
    assert client.get(url+"&other_stream=11&clock_offset_ms=nan").status_code == 400


def test_contradictory_timestamp_options_withhold_timing():
    left = [dict(p, tsval=p["frame"]) for p in trace()]
    right = [dict(p, tsval=100+p["frame"]) for p in trace()]
    result = compare_streams(left, right)
    assert result["compatibility"] == "conflicting TCP timestamps"
    assert "clock" not in result


def test_original_missing_downstream_retry_visible():
    a, b = trace(4), trace(4)
    a[0]["tsval"] = 1
    a.append(dict(a[0], tsval=2, frame=9, retrans=True, ts=1010))
    b[0]["tsval"] = 2
    event = compare_streams(a, b)["retries"]["rows"][0]
    assert event["observation"] == "Retry matched downstream, first copy unmatched"
    reverse = compare_streams(b, a, near="in")["retries"]["rows"][0]
    assert reverse["observation"] == event["observation"]


def test_decimation_preserves_both_directions():
    records = trace(1500)
    samples = compare_streams(records, records)["samples"]
    assert len(samples) <= 1502
    assert {s["direction"] for s in samples} == {"out", "in"}

"""End-to-end check of the Rust indexer through PacketTrain's own indexing module.

Uses the compiled release binary and the deterministic 40-packet fixture. Skips
when the binary is absent so the suite still runs on hosts without Rust.
"""
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from packettrain import indexing

BINARY = Path(__file__).parent.parent / "indexer" / "target" / "release" / "packettrain-index"
FIXTURE = Path(__file__).parent / "fixtures" / "tcp_edge_cases.pcap"

pytestmark = pytest.mark.skipif(not BINARY.is_file(), reason="compiled indexer not built")


def _tshark():
    if not shutil.which("tshark"):
        pytest.skip("tshark not installed")


@pytest.fixture()
def indexed(tmp_path, monkeypatch):
    _tshark()
    monkeypatch.setattr(indexing, "INDEX_BINARY", BINARY)
    monkeypatch.setattr(indexing, "INDEX_DIR", tmp_path / "index")
    source = tmp_path / "tcp_edge_cases.pcap"
    shutil.copyfile(FIXTURE, source)
    state = indexing.request_index(source)
    assert state["state"] in {"indexing", "ready"}
    for _ in range(300):
        if indexing.is_ready(source):
            break
        time.sleep(0.02)
    else:
        raise AssertionError("index did not become ready")
    return source


def test_manifest_matches_fixture_flows(indexed):
    summaries = indexing.stream_summaries(indexed)
    assert [item["id"] for item in summaries] == [0, 1, 2, 3, 4, 5]
    by_id = {item["id"]: item for item in summaries}
    assert by_id[0]["packets"] == 6
    assert by_id[1]["packets"] == 11
    assert by_id[1]["bytes"] == 400
    assert by_id[4]["packets"] == 3
    assert by_id[4]["client_port"] == 41005
    assert by_id[5]["bytes"] == 2


def test_topology_pairs_aggregate_the_fixture(indexed):
    pairs = indexing.topology_pairs(indexed, limit=25)
    assert pairs
    total_streams = sum(pair["streams"] for pair in pairs)
    assert total_streams == 6
    assert all(pair["source"] and pair["target"] for pair in pairs)


def test_extraction_returns_only_its_flow(indexed):
    frames = indexing.original_frames(indexed, 3)
    assert frames == [24, 25, 26, 27, 28, 29, 30]
    with indexing.extracted_flow(indexed, 3) as extracted:
        out = subprocess.run(
            ["tshark", "-n", "-r", str(extracted), "-T", "fields", "-e", "tcp.srcport"],
            capture_output=True, text=True, check=True,
        ).stdout.split()
    assert set(out) == {"41004", "443"}
    assert len(out) == 7


def test_zero_window_flag_recorded(indexed):
    pairs = indexing.topology_pairs(indexed, limit=25)
    zeros = sum(pair.get("zero_window_events", 0) for pair in pairs)
    assert zeros == 1


def test_activity_rows_cover_every_flow(indexed):
    rows = indexing.activity_rows(indexed)
    assert len(rows) == 6
    assert {row["id"] for row in rows} == {0, 1, 2, 3, 4, 5}
    assert all(row["last_ts"] >= row["first_ts"] for row in rows)
    # JSON round-trip proves the payload the API would serialize.
    json.dumps(rows)


def test_pcapng_indexes_and_extracts_same_flows(indexed, tmp_path):
    source = tmp_path / "tcp_edge_cases.pcapng"
    subprocess.run(
        ["editcap", "-F", "pcapng", str(FIXTURE), str(source)],
        check=True,
    )
    state = indexing.request_index(source)
    assert state["state"] in {"indexing", "ready"}
    for _ in range(300):
        if indexing.is_ready(source):
            break
        time.sleep(0.02)
    else:
        raise AssertionError("pcapng index did not become ready")
    summaries = indexing.stream_summaries(source)
    assert [item["id"] for item in summaries] == [0, 1, 2, 3, 4, 5]
    assert indexing.original_frames(source, 3) == [24, 25, 26, 27, 28, 29, 30]
    with indexing.extracted_flow(source, 3) as extracted:
        out = subprocess.run(
            ["tshark", "-n", "-r", str(extracted), "-T", "fields", "-e", "tcp.srcport"],
            capture_output=True, text=True, check=True,
        ).stdout.split()
    assert set(out) == {"41004", "443"}
    assert len(out) == 7



def test_ranking_uses_manifest_without_extracting_flows(indexed, monkeypatch):
    from packettrain.ranking import rank_streams
    from packettrain.decode import read_capture
    from packettrain.ranking import packet_counts
    from packettrain import config
    import app

    summaries = indexing.stream_summaries(indexed)
    counts = indexing.ranking_counts(indexed)
    assert len(counts) == 6
    assert sum(r[0] for r in counts.values()) == 1
    assert sum(r[2] for r in counts.values()) >= 2
    assert rank_streams(summaries, counts)
    assert sorted(counts.values()) == sorted(tuple(v) for v in packet_counts(read_capture(indexed)).values())
    monkeypatch.setattr(config, "PCAP_DIR", indexed.parent)
    monkeypatch.setattr(app, "read_capture", None)
    monkeypatch.setattr(indexing, "extracted_flow", None)
    response = app.app.test_client().get("/api/index", query_string={"file": indexed.name})
    assert response.get_json()["ranking"] == rank_streams(summaries, counts)


def test_dual_capture_finds_peer_and_keeps_source_frames(indexed, monkeypatch):
    import app
    from packettrain import config

    peer = indexed.with_name("peer.pcap")
    shutil.copyfile(indexed, peer)
    monkeypatch.setattr(config, "PCAP_DIR", indexed.parent)
    client = app.app.test_client()
    query = {"file": indexed.name, "stream": "1", "other": peer.name}
    for _ in range(300):
        r = client.get("/api/compare", query_string={**query, "search": "1"})
        if r.status_code != 202:
            break
        time.sleep(0.02)
    assert r.status_code == 200, r.data
    assert r.get_json()["candidates"][0]["id"] == 1
    r = client.get("/api/compare", query_string={**query, "other_stream": "1"})
    assert r.status_code == 200, r.data
    data = r.get_json()
    assert data["compatibility"] == "correlated"
    assert data["coverage"]["out"]["shared"] == 300
    assert data["retries"]["rows"][0]["a"] == [12, 17]
    assert data["retries"]["rows"][0]["b"] == [12, 17]
    assert data["samples"][0]["frame_a"] == 7

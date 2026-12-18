import shutil
import subprocess
from pathlib import Path

import pytest

import app
from packettrain.waterfall import waterfall


def row(i, first, last, client="server"):
    return dict(id=i, first_ts=100+first, last_ts=100+last, client=client,
                server="db" if i else "server", server_port=443, bytes=10, packets=2)


ROWS = [row(0, 0, 10, "user"), row(1, 0, 3), row(2, 2, 4), row(3, 6, 9),
        row(4, 5, 5), row(5, 0, 10, "user"), row(6, 0, 10, "other")]


def test_parallel_and_clipping():
    result = waterfall(ROWS, 0, 1000, 8000)
    assert result["covered_ms"] == 5000
    assert result["parallel_ms"] == 1000
    assert result["peak"] == 2
    assert result["total"] == 4
    assert result["longest_gap_ms"] == 2000
    assert (result["gap_start_ms"], result["gap_end_ms"]) == (4000, 6000)
    assert [r["overlap_ms"] for r in result["flows"]] == [2000, 2000, 0, 2000]


def test_scope_and_limit_preserve_totals():
    result = waterfall(ROWS, 0, 1000, 8000, limit=1)
    assert result["total"] == 4
    assert result["flows"][0]["id"] == 2
    assert result["covered_ms"] == 5000
    assert waterfall(ROWS, 0, 0, None, "client")["total"] == 1
    assert waterfall(ROWS, 0, 0, None, "both")["peak"] == 3
    assert waterfall(ROWS[:1], 0, 0, None)["longest_gap_ms"] == 10000


def test_indexed_api_does_not_decode(monkeypatch):
    monkeypatch.setattr(app, "capture_path", lambda _: "demo")
    monkeypatch.setattr(app.indexing, "supported", lambda _: True)
    monkeypatch.setattr(app.indexing, "request_index", lambda _: {"state": "ready"})
    monkeypatch.setattr(app.indexing, "activity_rows", lambda _: ROWS)
    client = app.app.test_client()
    url = "/api/waterfall?file=demo&stream="
    assert client.get(url+"0").get_json()["covered_ms"] == 7000
    assert client.get("/api/activity?file=demo").get_json()["total"] == len(ROWS)
    assert client.get(url+"99").status_code == 404
    for args in ("x", "0&start=nan", "0&end=0", "0&end=11000", "0&scope=x"):
        assert client.get(url+args).status_code == 400


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node.js")
def test_payload_turns():
    subprocess.run(["node", "-e", """
const {payloadWaits}=require('./packettrain/static/waterfall');
const assert=require('node:assert/strict');
const p=(frame,direction,length=5,retrans=false)=>({frame,direction,length,retrans,time_ms:frame*10});
assert.deepEqual(payloadWaits([p(1,'in'),p(2,'out'),p(3,'out'),p(4,'in',0),
    p(5,'in',20,true),p(6,'in'),p(7,'in'),p(8,'out'),p(12,'in'),p(13,'out')]),
    [{start:80,end:120,first:8,last:12},{start:30,end:60,first:3,last:6}]);
"""], cwd=Path(__file__).resolve().parents[1], check=True, timeout=10)

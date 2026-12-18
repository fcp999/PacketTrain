import app
from packettrain.baseline import population
from test_app import row


def sample(i, size=100, server="host", port=443):
    return dict(id=i, duration_ms=i, bytes=size, packets=5, server=server, server_port=port)


def test_reference_filters_and_limits():
    rows = [sample(i, size) for i, size in enumerate([0, 49, 50, 100, 200, 201])]
    rows += [sample(6, server="other"), sample(7, port=80)]
    d = population(rows, "host", 443, 100, exclude=3)
    assert d["count"] == 2
    assert d["stats"]["duration_ms"] == {"median": 3, "p95": None}
    assert [e["id"] for e in d["examples"]] == [2, 4]
    assert population(rows, None, 443, 100)["count"] == 4
    assert population(rows, "host", 443, 0)["count"] == 1
    assert population(rows, "host", 443, None)["count"] == 6
    assert population(rows, "host", 22, None)["count"] == 0


def test_nearest_rank_threshold():
    rows = [sample(i) for i in range(1, 21)]
    assert population(rows[:-1], None, 443, None)["stats"]["duration_ms"]["p95"] is None
    result = population(rows, None, 443, None)
    assert result["stats"]["duration_ms"] == {"median": 10.5, "p95": 19}
    assert [r["id"] for r in result["examples"]] == [10, 19, 1, 20]


def test_baseline_api(monkeypatch):
    monkeypatch.setattr(app, "capture_path", lambda _: "test.cap")
    monkeypatch.setattr(app.indexing, "supported", lambda _: True)
    monkeypatch.setattr(app.indexing, "request_index", lambda _: {"state": "ready"})
    monkeypatch.setattr(app.indexing, "stream_summaries", lambda _: [sample(42)])
    client = app.app.test_client()
    url = "/api/baseline?file=test.cap&"
    assert client.get(url+"port=443").get_json()["count"] == 1
    for query in ("port=65536", "stream=-1", "port=443&size=x", "exclude=0"):
        assert client.get(url+query).status_code == 400
    monkeypatch.setattr(app.indexing, "supported", lambda _: False)
    monkeypatch.setattr(app, "read_capture", lambda _: app.parse_rows([
        row(1, 100, 1, 0, 100), row(2, 101, 1, 100, 100)]))
    assert client.get(url+"port=443&size=200").get_json()["count"] == 1
    assert client.get(url+"stream=2").status_code == 404
    detail = client.get(url+"stream=1").get_json()
    assert detail["summary"]["duration_ms"] == 1000
    assert "packets" not in detail
    assert detail["rtt_ms"] is None

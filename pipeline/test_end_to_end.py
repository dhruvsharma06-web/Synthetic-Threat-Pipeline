"""Logs -> labels -> features -> model -> live worker -> API -> alert, on made-up traffic (no Docker).

This is CI's smoke test. It proves the parts fit together; it says nothing about detection quality.
"""
import json
import re
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from controller import brain
from pipeline import api, dataset, train
from pipeline.sample_range import Range


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("range")
    r = Range(str(root), seed=1).scenario(7).write()
    card = dataset.build(r.logs, str(root / "data"), r.labels)
    model_card = train.build(str(root / "data"), str(root / "models"))
    return root, card, model_card


@pytest.fixture
def client(built, monkeypatch):
    monkeypatch.setenv("MODEL_DIR", str(built[0] / "models"))
    monkeypatch.setenv("DATA_DIR", str(built[0] / "data"))
    monkeypatch.delenv("API_READ_KEY", raising=False)
    monkeypatch.delenv("API_WRITE_KEY", raising=False)
    api._WINDOWS.clear()
    return TestClient(api.app)


class Net:
    """Stands in for requests.Session: an in-memory Loki, and the real API behind TestClient."""

    def __init__(self, client, clock):
        self.client, self.clock, self.lines = client, clock, []

    def push(self, job, line):
        # 1 ms ago: a query's end is exclusive, and the Windows clock can stand still between push and query
        self.lines.append((self.clock() - 10**6, job, line))

    def get(self, url, params, timeout):
        lo, hi = int(params["start"]), int(params["end"])
        hits = [x for x in self.lines if lo <= x[0] < hi][:params["limit"]]
        jobs = {j for _, j, _ in hits}
        assert all(re.search(rf"[\"|]{j}[\"|]", params["query"]) for j in jobs)
        result = [{"stream": {"job": j}, "values": [[str(t), ln] for t, k, ln in hits if k == j]} for j in jobs]
        return Reply({"data": {"result": result}})

    def post(self, url, json, headers, timeout):
        return self.client.post("/score", json=json, headers=headers)


class Reply:
    def __init__(self, body):
        self.body = body

    def json(self):
        return self.body

    def raise_for_status(self):
        pass


def test_every_source_is_parsed_and_labelled(built):
    _, card, _ = built
    assert card["events_by_label"]["unlabelled"] == 0 and card["label_conflicts"] == 0
    assert set(card["events_by_source"]) == {"cowrie", "vsftpd", "apache", "flask"}
    assert all(card["attack_events_by_type"][t] > 0 for t in dataset.ATTACK_TYPES)


def test_model_card_is_complete(built):
    card = built[2]
    assert card["status"] == "trained" and card["split"]["run_disjoint"]
    assert card["attack_type_model"]["status"] == "trained"
    assert card["targets"]["scoring_latency_ms"]["value"] > 0
    assert card["results"][card["best_model"]]["cv_f1"] is not None


def test_score_100_events(client):
    r = Range("unused", seed=5)
    while len(r.lines["cowrie"]) < 100:
        r.run("ssh_brute")
    events = brain.events_from_loki_streams([{"stream": {"job": "cowrie"},
                                              "values": [["0", ln] for ln in r.lines["cowrie"][:100]]}])
    assert len(events) == 100
    body = client.post("/score", json={"events": events}).json()
    assert body["scored"] > 0 and body["flagged"] > 0


@pytest.mark.parametrize("kind,job", [("ssh_brute", "cowrie"), ("ftp_brute", "vsftpd"), ("sqli", "dvwa"),
                                      ("cmdi", "dvwa"), ("dirscan", "dvwa")])
def test_live_attack_becomes_a_typed_alert(client, kind, job):
    now = datetime.now(UTC)
    net = Net(client, time.time_ns)
    worker = brain.Worker(session=net)
    r = Range("unused", start=now - timedelta(seconds=60), seed=3)
    ip = r.run(kind, seconds=55, gap=1.5)
    for line in r.lines[job]:
        net.push(job, line)
    started = time.perf_counter()
    worker.tick()
    elapsed = time.perf_counter() - started
    mine = [a for a in client.get("/alerts").json()["alerts"] if a["src_ip"] == ip]
    assert mine and mine[0]["attack_type"] == kind and mine[0]["confidence"] > 0.5
    assert elapsed < 1.0  # the worker's share of the 2 s log-line-to-dashboard budget


def test_normal_user_is_scored_and_not_flagged(client):
    net = Net(client, time.time_ns)
    r = Range("unused", start=datetime.now(UTC) - timedelta(seconds=100), seed=4)
    ip = r.run("normal_web", seconds=95)
    for line in r.lines["dvwa"]:
        net.push("dvwa", line)
    brain.Worker(session=net).tick()
    seen = [a for a in client.get("/alerts?include_normal=true").json()["alerts"] if a["src_ip"] == ip]
    assert seen and all(a["prediction"] == 0 for a in seen)


def test_attack_type_always_fits_the_service(client):
    """Two failed SSH logins look exactly like two failed FTP logins to the features."""
    lines = Range("unused", seed=9)
    ip = lines.run("ssh_brute", seconds=2, gap=0.5)
    events = brain.events_from_loki_streams([{"stream": {"job": "cowrie"},
                                              "values": [["0", ln] for ln in lines.lines["cowrie"][:2]]}])
    alerts = client.post("/score", json={"events": events}).json()["alerts"]
    assert {a["src_ip"] for a in alerts} == {ip}
    assert all(a["attack_type"] is None or a["attack_type"].startswith("ssh_") for a in alerts)


@pytest.mark.parametrize("name", ["a" * 9000, "root\ud800"], ids=["too long", "broken unicode"])
def test_odd_username_cannot_make_the_api_reject_the_attacker(client, name):
    line = json.dumps({"eventid": "cowrie.login.failed", "src_ip": "192.0.2.77", "username": name,
                       "password": "x", "timestamp": "2026-04-22T20:02:08Z"})
    events = brain.events_from_loki_streams([{"stream": {"job": "cowrie"}, "values": [["0", line]]}])
    assert len(events) == 1
    assert client.post("/score", content=json.dumps({"events": events}),
                       headers={"Content-Type": "application/json"}).status_code == 200


def test_card_reports_live_and_end_to_end_scores(built):
    card = json.loads((built[0] / "models" / "model_card.json").read_text(encoding="utf-8"))
    types = card["attack_type_model"]
    assert card["targets"]["attack_type_macro_f1"]["value"] == types["end_to_end_macro_f1"]
    assert card["partial_windows"]["support_total"] == card["split"]["partial_test_rows"] > 0
    assert card["results"][card["best_model"]]["support_total"] == card["split"]["test_rows"]

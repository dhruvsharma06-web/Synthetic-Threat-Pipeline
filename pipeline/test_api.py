"""Scoring API tests with an in-process client."""
import os
from collections import OrderedDict

import joblib
import pytest
from fastapi.testclient import TestClient

from pipeline import api, scorer
from pipeline.parsers import base
from pipeline.test_train import fallback  # noqa: F401


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_DIR", str(tmp_path))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("API_READ_KEY", raising=False)
    monkeypatch.delenv("API_WRITE_KEY", raising=False)
    monkeypatch.setattr(api, "_WINDOWS", OrderedDict())
    with TestClient(api.app) as client:
        yield client


def _event(second=1, ip="192.0.2.1"):
    return base.event(ts=f"2026-01-01T00:00:{second:02d}Z", source="cowrie", service="ssh",
                      src_ip=ip, dst_port=2222, event="login_fail", username="root")


def test_health_and_model(client, monkeypatch, request):
    model_dir, card = request.getfixturevalue("fallback")
    monkeypatch.setenv("MODEL_DIR", str(model_dir))
    health = client.get("/health").json()
    assert health == {"status": "ok", "model_loaded": True, "model_kind": "isolation_forest",
                      "model_version": card["model_version"]}
    assert client.get("/model").json() == card
    response = client.post("/score", json={"events": [_event()]})
    assert response.status_code == 200
    body = response.json()
    assert body["scored"] == len(body["alerts"]) == 3
    keys = {"src_ip", "window", "window_end", "prediction", "score", "severity", "model_kind"}
    assert all(keys <= alert.keys() for alert in body["alerts"])
    assert body["flagged"] == sum(alert["prediction"] for alert in body["alerts"])


def test_no_model_is_honest(client):
    assert client.get("/health").json()["model_loaded"] is False
    assert client.get("/model").json() == {"status": "no_model"}
    assert client.post("/score", json={"events": [_event()]}).status_code == 503


@pytest.mark.parametrize("key", [None, "wrong", "reader", "writer"])
def test_key_permissions(client, monkeypatch, key):
    monkeypatch.setenv("API_READ_KEY", "reader")
    monkeypatch.setenv("API_WRITE_KEY", "writer")
    headers = {} if key is None else {"X-API-Key": key}
    assert client.get("/health", headers=headers).status_code == 200
    read_status = 200 if key in {"reader", "writer"} else 401
    for route in ("/alerts", "/stats", "/model", "/data-card"):
        assert client.get(route, headers=headers).status_code == read_status
    response = client.post("/score", json={"events": [_event()]}, headers=headers)
    assert response.status_code == (503 if key == "writer" else 401)


@pytest.mark.parametrize("change", [
    {"src_ip": "not-an-ip"}, {"ts": "2026-01-01T00:00:01"}, {"event": "unknown"},
])
def test_invalid_event_is_rejected(client, change):
    response = client.post("/score", json={"events": [{**_event(), **change}]})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "events", 0, next(iter(change))]


@pytest.mark.parametrize("limit", [0, 501])
def test_alert_limit_bounds(client, limit):
    assert client.get("/alerts", params={"limit": limit}).status_code == 422


def test_rescore_replaces_window_and_updates_feed_and_stats(client, monkeypatch):
    def alerts(events, since=None):
        ip = events[0]["src_ip"]
        flagged = int(len(events) > 1)
        return [{"src_ip": ip, "window": "1min", "window_end": "2026-01-01T00:01:00+00:00",
                 "events": len(events), "prediction": flagged,
                 "attack_type": "ssh_brute" if flagged else None, "severity": "high" if flagged else "none"}]

    monkeypatch.setattr(scorer, "load_model", lambda: {"kind": "test"})
    monkeypatch.setattr(scorer, "score_events", alerts)
    for events in ([_event()], [_event(), _event(2)], [_event(ip="192.0.2.2")]):
        assert client.post("/score", json={"events": events}).status_code == 200
    flagged = client.get("/alerts").json()["alerts"]
    assert [(a["src_ip"], a["events"]) for a in flagged] == [("192.0.2.1", 2)]
    all_alerts = client.get("/alerts", params={"include_normal": True}).json()["alerts"]
    assert [a["src_ip"] for a in all_alerts] == ["192.0.2.2", "192.0.2.1"]
    assert client.get("/stats").json() == {
        "windows": 2, "flagged": 1, "normal": 1, "by_type": {"ssh_brute": 1}, "by_severity": {"high": 1},
    }


@pytest.mark.parametrize("origin,allowed", [("http://localhost:5173", True), ("https://example.invalid", False)])
def test_cors(client, origin, allowed):
    response = client.get("/health", headers={"Origin": origin})
    assert response.headers.get("access-control-allow-origin") == (origin if allowed else None)


def test_hot_reload_when_model_is_replaced(client, tmp_path):
    path = tmp_path / "model.joblib"
    joblib.dump({"kind": "isolation_forest", "version": "old", "features": []}, path)
    assert client.get("/health").json()["model_version"] == "old"
    replacement = tmp_path / "replacement.joblib"
    joblib.dump({"kind": "random_forest", "version": "new", "features": []}, replacement)
    stamp = path.stat().st_mtime_ns + 1_000_000_000
    os.utime(replacement, ns=(stamp, stamp))
    replacement.replace(path)
    health = client.get("/health").json()
    assert (health["model_version"], health["model_kind"]) == ("new", "random_forest")


def test_alerts_can_be_filtered_by_ip(client):
    for i, ip in enumerate(["192.0.2.1", "192.0.2.2", "192.0.2.1"]):
        api._WINDOWS[(ip, "1min", str(i))] = {"src_ip": ip, "prediction": 1}
    found = client.get("/alerts", params={"src_ip": "192.0.2.1"}).json()["alerts"]
    assert [a["src_ip"] for a in found] == ["192.0.2.1"] * 2


def test_wrong_key_is_refused_before_the_body_is_looked_at(client, monkeypatch):
    monkeypatch.setenv("API_WRITE_KEY", "writer")
    status = {k: client.post("/score", content=b"not json", headers={"X-API-Key": k}).status_code
              for k in ("wrong", "writer")}
    assert status == {"wrong": 401, "writer": 422}


def test_ip_filter_accepts_any_spelling(client):
    api._WINDOWS[("2001:db8::1", "1min", "x")] = {"src_ip": "2001:db8::1", "prediction": 1}
    assert len(client.get("/alerts", params={"src_ip": "2001:0db8::1"}).json()["alerts"]) == 1
    assert client.get("/alerts", params={"src_ip": "nonsense"}).json() == {"alerts": []}

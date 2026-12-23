"""Self-check for the Loki->events transform (no network, no Loki)."""
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import requests

from controller import brain
from pipeline import features


def _stream(job, lines):
    return {"stream": {"job": job}, "values": [[str(i), ln] for i, ln in enumerate(lines)]}


def test_parses_mixed_streams_by_job():
    streams = [
        _stream("cowrie", [
            '{"eventid":"cowrie.login.failed","src_ip":"1.2.3.4","username":"root","timestamp":"2026-04-22T20:02:08Z"}',
            '{"eventid":"cowrie.command.input","src_ip":"1.2.3.4","input":"whoami","timestamp":"2026-04-22T20:02:09Z"}',
        ]),
        _stream("vsftpd", ['Thu Apr 22 20:45:10 2026 [pid 2] [admin] FAIL LOGIN: Client "::ffff:5.6.7.8"']),
        _stream("something-else", ["ignored line"]),  # no parser -> dropped
    ]
    events = brain.events_from_loki_streams(streams)
    sources = sorted({e["source"] for e in events})
    assert sources == ["cowrie", "vsftpd"]
    assert any(e["event"] == "command" and e["payload"] == "whoami" for e in events)
    assert any(e["source"] == "vsftpd" and e["event"] == "login_fail" for e in events)


def test_empty_streams():
    assert brain.events_from_loki_streams([]) == []



class FakeSession:
    def __init__(self):
        self.now = datetime(2026, 1, 1, tzinfo=UTC)
        self.lines = []
        self.posts = []
        self.fail = False  # or the HTTP status to fail with
        self.bad_ip, self.bad_status = None, False

    def clock(self):
        return int(self.now.timestamp()) * 10**9

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)

    def push(self, ip="192.0.2.1", *, timestamp=None):
        line = json.dumps({"eventid": "cowrie.login.failed", "src_ip": ip,
                           "timestamp": (timestamp or self.now).isoformat(), "username": "sample"})
        stamp = self.clock() + len(self.lines)
        self.lines.append((stamp, line))

    def get(self, url, params, timeout):
        lo, hi = int(params["start"]), int(params["end"])
        hits = [(str(t), line) for t, line in self.lines if lo <= t <= hi][:params["limit"]]
        return FakeReply({"data": {"result": [{"stream": {"job": "cowrie"}, "values": hits}]}})

    def post(self, url, json, headers, timeout):
        self.posts.append(json)
        if self.fail == "unreachable":
            raise requests.ConnectionError("no route to the API")
        bad = json["events"][0]["src_ip"] == self.bad_ip
        return FakeReply({"alerts": []}, fail=self.bad_status if bad else self.fail)


class FakeReply:
    def __init__(self, body, fail=False):
        self.body = body
        self.fail = fail
        self.status_code = fail or 200

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.fail:
            raise requests.HTTPError("scoring unavailable", response=SimpleNamespace(status_code=self.fail))


@pytest.fixture
def live():
    session = FakeSession()
    return session, brain.Worker(session=session, clock=session.clock)


def test_pages_past_full_page_and_skips_overlap(live, monkeypatch):
    session, worker = live
    monkeypatch.setattr(brain, "PAGE", 2)
    for _ in range(5):
        session.advance(1)
        session.push()
    session.advance(1)
    worker.tick()
    assert len(session.posts) == 1
    assert len({event["ts"] for event in session.posts[0]["events"]}) == len(session.posts[0]["events"]) == 5
    worker.tick()
    assert len(session.posts) == 1


def test_failed_score_retries_same_pending_events(live):
    session, worker = live
    session.push()
    session.advance(1)
    session.fail = 503
    with pytest.raises(requests.HTTPError, match="scoring unavailable"):
        worker.tick()
    session.fail = False
    worker.tick()
    assert len(session.posts) == 2
    assert session.posts[1] == session.posts[0]
    worker.tick()
    assert len(session.posts) == 2


def test_multi_tick_burst_includes_earlier_events(live):
    session, worker = live
    for _ in range(3):
        session.advance(1)
        session.push()
        session.advance(1)
        worker.tick()
    assert [len(post["events"]) for post in session.posts] == [1, 2, 3]
    latest = session.posts[-1]
    assert latest["since"] == latest["events"][-1]["ts"]
    assert {event["event"] for event in latest["events"]} == {"login_fail"}


def test_late_event_preserves_previous_window(live):
    session, worker = live
    session.advance(13 * 60)
    previous = session.now
    session.push()
    session.advance(1)
    worker.tick()
    session.advance(3 * 60)
    session.push()
    session.advance(1)
    worker.tick()
    session.push(timestamp=previous + timedelta(seconds=2))
    session.advance(1)
    worker.tick()
    post = session.posts[-2]  # one request per block, oldest first
    assert post["since"].startswith("2026-01-01T00:13:02")
    rows = features.build(post["events"], since=features.epoch(post["since"]))
    prior = rows[(rows["window"] == "15min") & (rows["window_end"] == "2026-01-01T00:15:00+00:00")]
    assert prior["events"].tolist() == [2]


def test_invalid_ip_is_dropped_without_losing_valid_events(live):
    session, worker = live
    session.push("not-an-ip")
    session.push()
    session.advance(1)
    worker.tick()
    assert len(session.posts) == 1
    assert [event["src_ip"] for event in session.posts[0]["events"]] == ["192.0.2.1"]


def test_idle_ip_history_is_forgotten(live):
    session, worker = live
    session.push()
    session.advance(1)
    worker.tick()
    session.advance(31 * 60)
    worker.tick()
    session.push()
    session.advance(1)
    worker.tick()
    assert len(session.posts) == 2
    assert len(session.posts[-1]["events"]) == 1


def test_lines_survive_a_failed_second_page(live, monkeypatch):
    session, worker = live
    monkeypatch.setattr(brain, "PAGE", 2)
    for _ in range(3):
        session.advance(1)
        session.push()
    session.advance(1)
    real, calls = worker._query, []

    def flaky(start, end):
        calls.append(start)
        if len(calls) == 2:
            raise requests.ConnectionError("Loki went away")
        return real(start, end)

    monkeypatch.setattr(worker, "_query", flaky)
    with pytest.raises(requests.ConnectionError):
        worker.tick()
    worker.tick()
    assert len(session.posts[-1]["events"]) == 3


def test_big_backlog_is_scored_in_full(live, monkeypatch):
    session, worker = live
    monkeypatch.setattr(brain, "MAX_BATCH", 4)
    for _ in range(10):  # 10 events in one block, then 2 in the next
        session.advance(1)
        session.push()
    session.advance(15 * 60)
    for _ in range(2):
        session.advance(1)
        session.push()
    session.advance(1)
    worker.tick()
    assert [len(p["events"]) for p in session.posts] == [4, 4, 4, 2]
    assert len({e["ts"] for p in session.posts for e in p["events"]}) == 12
    assert not worker.pending


def test_event_too_late_for_its_block_cannot_replace_the_alert(live):
    session, worker = live
    session.advance(10 * 60)
    old = session.now
    session.push()
    session.advance(1)
    worker.tick()
    session.advance(35 * 60)
    session.push()
    session.advance(1)
    worker.tick()
    posts = len(session.posts)
    session.push(timestamp=old + timedelta(seconds=1))
    session.advance(1)
    worker.tick()
    assert len(session.posts) == posts


@pytest.mark.parametrize("failure", [503, "unreachable"])
def test_endless_api_outage_does_not_fill_the_memory(live, failure):
    session, worker = live
    session.fail = failure
    for _ in range(12):
        session.push()
        session.advance(3600)
        with pytest.raises(requests.RequestException):
            worker.tick()
    assert sum(map(len, worker.buffer.values())) <= 3
    session.fail, session.posts = False, []
    worker.tick()
    assert session.posts and not worker.pending


def test_api_outage_of_an_hour_loses_nothing(live):
    session, worker = live
    session.fail = 503
    for _ in range(4):
        session.push()
        session.advance(20 * 60)
        with pytest.raises(requests.HTTPError):
            worker.tick()
    session.fail, session.posts = False, []
    worker.tick()
    assert sum(len(p["events"]) for p in session.posts) == 4


@pytest.mark.parametrize("status, still_pending", [(422, set()), (500, {"192.0.2.9"})])
def test_one_bad_ip_does_not_block_the_others(live, status, still_pending):
    session, worker = live
    session.bad_ip, session.bad_status = "192.0.2.9", status
    session.push("192.0.2.9")
    session.push("192.0.2.1")
    session.advance(1)
    if still_pending:
        with pytest.raises(requests.HTTPError):
            worker.tick()
    else:
        worker.tick()
    assert set(worker.pending) == still_pending
    assert session.posts[-1]["events"][0]["src_ip"] == "192.0.2.1"


def test_line_dated_in_the_future_is_ignored(live):
    session, worker = live
    session.push("192.0.2.9", timestamp=session.now + timedelta(days=365))
    session.push("192.0.2.1")
    session.advance(1)
    worker.tick()
    assert {e["src_ip"] for p in session.posts for e in p["events"]} == {"192.0.2.1"}

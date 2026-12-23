"""Live threat worker: tail Loki -> parse into events -> score with the trained model.

Uses the same parsers as the dataset builder and the same feature code (through the scoring API),
so a live window looks like a training window. For that it keeps the current and the previous
15-minute block of events per IP: scoring only the newest lines would see a brute force as a handful
of unrelated logins.

Run: python -m controller.brain   (env: LOKI_URL, API_URL, API_WRITE_KEY, POLL_SECONDS)
"""
import os
import time
from ipaddress import ip_address

import requests

from pipeline.features import WINDOWS, epoch, window_end
from pipeline.parsers import BY_JOB

LOKI_URL = os.getenv("LOKI_URL", "http://localhost:3100")
API_URL = os.getenv("API_URL", "http://localhost:8000")
API_KEY = os.getenv("API_WRITE_KEY", "")
POLL_SECONDS = float(os.getenv("POLL_SECONDS", "0.5"))  # alerts must show within 2 s of the log line

LONGEST = max(WINDOWS.values())
QUERY = '{job=~"' + "|".join(BY_JOB) + '"}'
PAGE = 5000          # Loki's default maximum per query
OVERLAP_NS = 10**10  # re-read 10 s, because promtail can deliver one file later than another
MAX_BATCH = 20_000   # the API's limit
MAX_AHEAD = 60       # seconds a log line may be dated in the future before it is ignored
MAX_OUTAGE = 2 * 3600  # seconds of unscored events to hold while the API is down or has no model


def events_from_loki_streams(streams):
    """Loki query_range result -> events. Pure (no network)."""
    by_job = {}
    for s in streams:
        job = (s.get("stream", {}).get("job") or "").lower()
        if job in BY_JOB:
            by_job.setdefault(job, []).extend(v[1] for v in s.get("values", []))
    return [e for job, lines in by_job.items() for e in BY_JOB[job](lines) if _valid_ip(e["src_ip"])]


def _valid_ip(ip):
    try:
        return not ip_address(ip).is_loopback  # loopback = a container's own health check
    except ValueError:  # e.g. a hostname; one bad event would make the API reject the whole batch
        return False


def _oldest_kept(now_ns):
    return window_end(now_ns / 1e9, LONGEST) - 2 * LONGEST


def _requests(events, since):
    """Split one IP's sorted events into /score batches; windows never span two 15-minute blocks."""
    blocks = {}
    for e in events:
        blocks.setdefault(window_end(epoch(e["ts"]), LONGEST), []).append(e)
    for block in blocks.values():
        # A block over the API's limit is a flood. The last batch is a full one, so the 15-minute
        # window is judged on its newest 20,000 events.
        ends = [*range(MAX_BATCH, len(block), MAX_BATCH), len(block)]
        for end in ends:
            batch = block[max(0, end - MAX_BATCH):end]
            first_new = next((e["ts"] for e in batch if epoch(e["ts"]) >= since), None)
            if first_new:
                yield {"events": batch, "since": first_new}


class Worker:
    def __init__(self, session=None, clock=time.time_ns):
        self.http = session or requests.Session()
        self.clock = clock
        # Events up to here are gone from the buffer. It is always a 15-minute boundary, so every block
        # after it is complete. One before it is not, and scoring it again would replace a good alert.
        self.floor = _oldest_kept(clock())
        self.cursor = self.floor * 10**9
        self.seen = {}     # (job, ts, line) -> ts, for lines inside the overlap
        self.buffer = {}   # ip -> its events after the floor
        self.pending = {}  # ip -> epoch of the oldest event not scored yet

    def _query(self, start, end):
        r = self.http.get(f"{LOKI_URL}/loki/api/v1/query_range", timeout=10, params={
            "query": QUERY, "start": str(start), "end": str(end), "limit": PAGE, "direction": "forward"})
        r.raise_for_status()
        return r.json().get("data", {}).get("result", [])

    def fetch(self):
        """New log lines since the last call, as Loki streams."""
        end = self.clock()
        start = self.cursor - OVERLAP_NS
        fresh, seen = [], {}  # kept only if every page arrives; otherwise the retry reads them again
        while True:
            streams = self._query(start, end)
            stamps = []
            for s in streams:
                job, new = s.get("stream", {}).get("job"), []
                for ts, line in s.get("values", []):
                    stamps.append(int(ts))
                    key = (job, ts, line)
                    if key not in self.seen and key not in seen:
                        seen[key] = int(ts)
                        new.append((ts, line))
                if new:
                    fresh.append({"stream": s["stream"], "values": new})
            if len(stamps) < PAGE:
                break
            # The page was full: continue from its newest line (or step past one crammed nanosecond).
            start = max(stamps) if max(stamps) > start else start + 1
        self.cursor = end
        self.seen = {k: ts for k, ts in (self.seen | seen).items() if ts >= end - 2 * OVERLAP_NS}
        return fresh

    def add(self, events):
        late = 0
        newest = self.clock() / 1e9 + MAX_AHEAD
        for e in events:
            ip, t = e["src_ip"], epoch(e["ts"])
            if t > newest:
                continue  # forged or broken: its window would stay on top of the dashboard for years
            if t <= self.floor:
                late += 1
                continue
            self.buffer.setdefault(ip, []).append(e)
            self.pending[ip] = min(t, self.pending.get(ip, t))
        if late:
            print(f"[warn] skipped {late} events that arrived more than a block late", flush=True)

    def score(self):
        """Score every IP that has new events; keep them pending if the API is down."""
        flagged, error = 0, None
        for ip in list(self.pending):
            events = sorted(self.buffer[ip], key=lambda e: epoch(e["ts"]))
            try:
                for body in _requests(events, self.pending[ip]):
                    flagged += self._post(body)
            except requests.RequestException as e:
                error = e  # this IP stays pending
                if e.response is None or e.response.status_code in (401, 503):
                    break  # API unreachable, wrong key or no model: the other IPs would fail the same way
                continue
            del self.pending[ip]
        if error:
            self._forget(_oldest_kept(self.cursor) - MAX_OUTAGE)
            raise error
        self._forget(_oldest_kept(self.cursor))
        return flagged

    def _post(self, body):
        r = self.http.post(f"{API_URL}/score", json=body, headers={"X-API-Key": API_KEY}, timeout=30)
        if r.status_code == 422:  # retrying cannot help, and one odd log line must not stop the detector
            print(f"[warn] the API rejected {len(body['events'])} events of {body['events'][0]['src_ip']}", flush=True)
            return 0
        r.raise_for_status()
        flagged = [a for a in r.json()["alerts"] if a["prediction"]]
        for a in flagged:
            print(f"[ALERT] {a['attack_type'] or 'attack'} from {a['src_ip']} "
                  f"({a['window']}, {a['confidence']:.0%}, {a['events']} events)", flush=True)
        return len(flagged)

    def _forget(self, floor):
        """Drop the blocks up to `floor`, a 15-minute boundary."""
        if floor <= self.floor:
            return
        self.floor = floor
        kept = {ip: [e for e in ev if epoch(e["ts"]) > floor] for ip, ev in self.buffer.items()}
        self.buffer = {ip: ev for ip, ev in kept.items() if ev}
        self.pending = {ip: t for ip, t in self.pending.items() if ip in self.buffer}

    def tick(self):
        self.add(events_from_loki_streams(self.fetch()))
        return self.score()


def main():
    print(f"Threat worker: Loki={LOKI_URL} API={API_URL} every {POLL_SECONDS}s", flush=True)
    worker, last_error = Worker(), None
    while True:
        started = time.monotonic()
        try:
            worker.tick()
            if last_error:
                print("[ok] recovered", flush=True)
            last_error = None
        except requests.RequestException as e:  # Loki or the API is down: nothing is lost, retry
            if str(e) != last_error:            # say it once, not twice a second
                print(f"[warn] {e}", flush=True)
            last_error = str(e)
        time.sleep(max(0.0, POLL_SECONDS - (time.monotonic() - started)))


if __name__ == "__main__":
    main()

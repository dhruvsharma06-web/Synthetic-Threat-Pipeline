"""Time a live alert on a running range: from the honeypot's log line to the alert in the API.

Sends one short SSH brute force from its own address, watches /alerts, and compares each update with the
log line that caused it. The dashboard asks the API twice a second, so it adds up to half a second: the API
has 1.5 s of the 2 s target.

Run: python -m scripts.time_alert   (needs a trained model)
"""
import statistics
import subprocess
import time
from datetime import datetime

import requests

from pipeline.parsers import BY_JOB, base
from scripts.smoke_range import FILES, ROOT, read_headers

IP, SECONDS, LIMIT = "172.30.127.3", 30, 1.5
BOT = (f"ip addr add {IP}/32 dev eth0 && python -m bots attackers.ssh_brute --bot-id time-alert --rate 1 "
       f"--duration {SECONDS} --src-ip {IP} --labels-dir /tmp")


def alerts(headers):
    reply = requests.get("http://127.0.0.1:8000/alerts", params={"src_ip": IP}, headers=headers, timeout=3)
    reply.raise_for_status()
    return {(a["window_end"], a["events"]): a["attack_type"] for a in reply.json()["alerts"] if a["window"] == "15min"}


def main():
    headers = read_headers()
    earlier = alerts(headers)  # left over from a previous run of this script
    bot = subprocess.Popen(["docker", "compose", "--profile", "range", "--profile", "bots", "run", "--rm", "--no-deps",
                            "bots", "sh", "-c", BOT], cwd=ROOT)
    first_seen, types = {}, set()  # (window end, events in the window) -> when the API first showed it
    finished = time.time()
    while time.time() < finished + 5:  # keep watching for 5 s after the bot ends
        if bot.poll() is None:
            finished = time.time()
        for update, attack_type in alerts(headers).items():
            if update not in earlier:
                first_seen.setdefault(update, time.time())
                types.add(attack_type)
        time.sleep(0.05)
    lines = base.read_lines(ROOT / "logs" / FILES["cowrie"])
    logged = sorted(datetime.fromisoformat(e["ts"]).timestamp() for e in BY_JOB["cowrie"](lines) if e["src_ip"] == IP)
    delays = []
    for (end, count), seen in first_seen.items():
        end = datetime.fromisoformat(end).timestamp()
        window = [t for t in logged if end - 900 < t <= end]
        delays.append(seen - window[count - 1])
    if not delays:
        print(f"FAIL no alert for {IP} ({len(logged)} log events)")
        return 1
    print(f"{len(delays)} alert updates, types {sorted(map(str, types))}: "
          f"median {statistics.median(delays):.2f} s, slowest {max(delays):.2f} s from log line to API")
    return 0 if max(delays) < LIMIT else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Check a running range (profiles range + ml) from the host.

Probes every service, runs one short attack bot and one short normal bot against the honeypots, then
checks that logs grew, reached Loki, and carry the source address written in the bots' label files.
"""

import argparse
import csv
import ftplib
import json
import os
import socket
import subprocess
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "cowrie": "cowrie/cowrie.json",
    "vsftpd": "vsftpd/vsftpd.log",
    "dvwa": "dvwa/access.log",
    "sar2html": "sar2html/access.log",
    "victim": "victim/victim_app.log",
}


def read_headers():
    """The API's read key, from the environment or .env, as a request header."""
    key = os.getenv("API_READ_KEY")
    if key is None and (ROOT / ".env").exists():
        lines = (ROOT / ".env").read_text(encoding="utf-8").splitlines()
        key = next((line.split("=", 1)[1].strip() for line in lines if line.startswith("API_READ_KEY=")), None)
        if key and key[0] in "\"'" and key.count(key[0]) > 1:
            key = key[1:key.index(key[0], 1)]  # Compose strips the quotes too
    return {"X-API-Key": key} if key else {}


def file_size(path):
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


BOT_SECONDS = 15
BOTS = {"attackers.ssh_brute": ("172.30.127.1", "1"), "benign.login_ok": ("172.30.127.2", "0")}


def run_bots(timeout):
    """Run both bots from their own addresses and check label file and honeypot log agree."""
    stamp = int(time.time())
    script = " & ".join(
        f"(ip addr add {ip}/32 dev eth0 && python -m bots {name} --bot-id smoke-{name}-{stamp} --rate 1 "
        f"--duration {BOT_SECONDS} --src-ip {ip} --labels-dir data/labels)" for name, (ip, _) in BOTS.items())
    subprocess.run(["docker", "compose", "--profile", "range", "--profile", "ml", "--profile", "bots", "run", "--rm",
                    "--no-deps", "bots", "sh", "-c", f"{script} & wait"], cwd=ROOT, check=True, timeout=timeout)
    seen = set()
    with open(ROOT / "logs" / FILES["cowrie"], encoding="utf-8") as f:
        for line in f:
            event = json.loads(line)
            if event["eventid"].startswith("cowrie.login."):
                seen.add(event["src_ip"])
    for name, (ip, label) in BOTS.items():
        path = ROOT / "data" / "labels" / f"smoke-{name}-{stamp}.csv"
        with open(path, newline="", encoding="utf-8") as f:
            row = next(csv.DictReader(f))
        path.unlink()  # a check, not training data
        if (row["src_ip"], row["label"]) != (ip, label):
            raise RuntimeError(f"{name}: wrong label row {row}")
        if ip not in seen:
            raise RuntimeError(f"{name}: labelled {ip}, but Cowrie never logged a login from it")
        print(f"PASS {name} label matches the honeypot log", flush=True)


def check_isolation():
    """A hacked honeypot must not reach the detector, where it could plant log lines or stop it."""
    for target in ("loki:3100", "scorer:8000"):
        curl = ["curl", "-s", "-o", "/dev/null", "-m", "3", f"http://{target}/"]
        probe = subprocess.run(["docker", "compose", "--profile", "range", "exec", "-T", "victim-app", *curl],
                               cwd=ROOT, timeout=20, capture_output=True, text=True)
        if probe.returncode not in (6, 7, 28):  # curl: no such name, refused, timed out
            raise RuntimeError(f"honeypot isolation: curl {target} ended with {probe.returncode} {probe.stderr}")
    print("PASS honeypots cannot reach Loki or the scorer", flush=True)


def run(deadline):
    host = "127.0.0.1"
    expires = time.monotonic() + deadline

    def timeout():
        remaining = expires - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("overall deadline exceeded")
        return min(remaining, 3)

    def get(url, **kwargs):
        response = requests.get(url, timeout=timeout(), allow_redirects=False, **kwargs)
        response.raise_for_status()
        return response

    before = {job: file_size(ROOT / "logs" / path) for job, path in FILES.items()}
    start = time.time_ns()
    with socket.create_connection((host, 2222), timeout=timeout()) as ssh:
        ssh.settimeout(timeout())
        if not ssh.recv(256).startswith(b"SSH-"):
            raise RuntimeError("Cowrie did not send an SSH banner")
    print("PASS Cowrie SSH", flush=True)

    with ftplib.FTP(timeout=timeout()) as ftp:
        ftp.connect(host, 21)
        ftp.sock.settimeout(timeout())
        ftp.login("ftpuser", "ftpuser123")
    print("PASS vsftpd login", flush=True)

    for name, url in {
        "DVWA": f"http://{host}:8080/",
        "sar2html": f"http://{host}:80/",
        "victim": f"http://{host}:5000/",
        "scorer health": f"http://{host}:8000/health",
        "Loki readiness": f"http://{host}:3100/ready",
    }.items():
        get(url)
        print(f"PASS {name}", flush=True)

    check_isolation()
    run_bots(max(1, expires - time.monotonic()))

    pending_growth = set(FILES)
    pending_loki = set(FILES)
    while pending_growth or pending_loki:
        for job in sorted(pending_growth):
            if file_size(ROOT / "logs" / FILES[job]) > before[job]:
                print(f"PASS {job} log grew", flush=True)
                pending_growth.remove(job)
        if pending_loki:
            jobs = "|".join(sorted(pending_loki))
            result = get(
                f"http://{host}:3100/loki/api/v1/query_range",
                params={"query": '{job=~"' + jobs + '"}', "start": str(start), "limit": 500},
            ).json()
            for stream in result["data"]["result"]:
                job = stream["stream"]["job"]
                if job in pending_loki and stream["values"]:
                    print(f"PASS {job} reached Loki", flush=True)
                    pending_loki.remove(job)
        if pending_growth or pending_loki:
            remaining = expires - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"pending file growth: {sorted(pending_growth)}; "
                    f"pending Loki streams: {sorted(pending_loki)}"
                )
            time.sleep(min(0.5, remaining))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, default=180, help="overall time in seconds")
    args = parser.parse_args()
    if args.deadline <= 0:
        parser.error("--deadline must be positive")

    try:
        run(args.deadline)
    except (OSError, RuntimeError, ValueError, KeyError, StopIteration, subprocess.SubprocessError,
            ftplib.Error, requests.RequestException) as exc:
        print(f"FAIL {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

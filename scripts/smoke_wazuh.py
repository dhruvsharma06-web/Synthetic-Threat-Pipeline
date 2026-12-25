"""Check that Wazuh names every attack on a running range (./start.sh --soc).

Runs all 13 bots at once against the honeypots, each from its own address, then reads the Wazuh alerts from
the same place as the dashboard. Every attack must raise its rules; normal bots must raise nothing serious.

Run: python -m scripts.smoke_wazuh
"""
import json
import re
import subprocess
import time
from collections import Counter, defaultdict

import requests

from scripts.smoke_range import ROOT

LOKI = "http://127.0.0.1:3200/loki/api/v1/query_range"  # the dashboard's read-only door
SECONDS, WAIT, LIMIT = 40, 60, 5000
SERIOUS = 7
CONFIG = (ROOT / "frontend-simple/src/config.js").read_text(encoding="utf-8")
CARD_QUERY = re.search(r"WAZUH_ALERTS = '(.+)';", CONFIG)[1]
NOT_ON_CARD = {"100013"}  # level 3
EXPECTED = {
    "attackers.ssh_brute": {"100012"},
    "attackers.ssh_postlogin": {"100013", "100014", "100015"},
    "attackers.ftp_brute": {"11451"},
    "attackers.ftp_upload": {"100021"},
    "attackers.sqli": {"100030"},
    "attackers.xss": {"100031"},
    "attackers.dirscan": {"31151"},
    "attackers.traversal": {"100032"},
    "attackers.cmdi": {"100033"},
}
NORMAL = ["benign.browse", "benign.ftp_download", "benign.login_ok", "benign.typo_fail"]
ADDRESS = {name: f"172.30.127.{21 + i}" for i, name in enumerate([*EXPECTED, *NORMAL])}


def run_bots():
    stamp = int(time.time())
    bots = []
    for name, ip in ADDRESS.items():
        rate = " --rate 1" if name in EXPECTED else ""
        bots.append(f"(ip addr add {ip}/32 dev eth0 && python -m bots {name} --bot-id wazuh-{name}-{stamp}{rate} "
                    f"--duration {SECONDS} --seed 1 --src-ip {ip} --labels-dir /tmp) & pids=\"$pids $!\"")
    script = "\n".join([*bots, "for pid in $pids; do wait $pid || exit 1; done"])
    subprocess.run(["docker", "compose", "--profile", "range", "--profile", "bots", "run", "--rm", "--no-deps",
                    "bots", "sh", "-c", script], cwd=ROOT, check=True, timeout=SECONDS + 120)


def alerts(start, query='{job="wazuh"}'):
    """address -> how often each (rule id, level) fired since `start` (ns)."""
    reply = requests.get(LOKI, timeout=10, params={"query": query, "start": start, "end": time.time_ns(),
                                                   "limit": LIMIT, "direction": "backward"})
    reply.raise_for_status()
    lines = [line for stream in reply.json()["data"]["result"] for _, line in stream["values"]]
    if len(lines) >= LIMIT:
        raise SystemExit(f"FAIL {LIMIT} alerts or more, cannot judge a cut-off list")
    found = defaultdict(Counter)
    for line in lines:
        alert = json.loads(line)
        data, rule = alert.get("data", {}), alert["rule"]
        ip = (data.get("srcip") or data.get("src_ip") or "").removeprefix("::ffff:")
        found[ip][rule["id"], rule["level"]] += 1
    return found


def missing(found):
    return {name: need - {rule for rule, _ in found[ADDRESS[name]]} for name, need in EXPECTED.items()}


def main():
    start = time.time_ns()
    run_bots()
    deadline = time.time() + WAIT
    while any(missing(alerts(start)).values()) and time.time() < deadline:
        time.sleep(3)
    time.sleep(5)  # late alerts about the normal bots must count too
    found = alerts(start)
    absent, failed = missing(found), False
    for name, ip in ADDRESS.items():
        rules = found[ip]
        problem = f"missing {sorted(absent[name])}" if absent.get(name) else ""
        if name in NORMAL and any(level >= SERIOUS for _, level in rules):
            problem = f"level {SERIOUS} or more on normal traffic"
        failed |= bool(problem)
        seen = " ".join(f"{rule}({level})x{n}" for (rule, level), n in sorted(rules.items())) or "none"
        print(f"{'FAIL' if problem else 'ok':4} {name:24} {ip}  {seen}  {problem}".rstrip())
    card = alerts(start, CARD_QUERY)
    lost = {name: rules - NOT_ON_CARD for name, rules in missing(card).items() if rules - NOT_ON_CARD}
    print(f"FAIL not on the dashboard card: {lost}" if lost else "ok   the dashboard card's own query returns them")
    return 1 if failed or lost else 0


if __name__ == "__main__":
    raise SystemExit(main())

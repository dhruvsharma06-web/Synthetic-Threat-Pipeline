"""TEST ONLY: writes small honeypot logs plus bot label files in the real on-disk formats.

It lets the tests and CI run logs -> labels -> features -> model -> live scoring without Docker.
The traffic is made up, so a model trained on it says nothing about real detection quality, and
nothing here ever writes to data/ or models/.
"""
import csv
import json
import os
import random
from datetime import UTC, datetime, timedelta
from urllib.parse import quote_plus

from pipeline.dataset import ATTACK_TYPES

ACCOUNTS = [("alice", "alice2024"), ("bob", "bob-files"), ("ubuntu", "ubuntu")]
WEB = {
    "sqli": "/vulnerabilities/sqli/?id=" + quote_plus("1' OR '1'='1' -- -") + "&Submit=Submit",
    "xss": "/vulnerabilities/xss_r/?name=" + quote_plus("<script>alert(1)</script>"),
    "traversal": "/vulnerabilities/fi/?page=" + quote_plus("../../../etc/passwd"),
}
PROBES = ["/admin", "/.git/config", "/.env", "/backup.zip", "/wp-login.php", "/db.sql"]


class Range:
    def __init__(self, root, start=None, seed=0):
        self.logs, self.labels = os.path.join(root, "logs"), os.path.join(root, "labels")
        self.rng = random.Random(seed)
        self.t = start or datetime(2026, 5, 1, 8, tzinfo=UTC)
        self.runs = 0
        self.lines = {"cowrie": [], "vsftpd": [], "dvwa": [], "victim": []}
        self.rows = []

    def ssh(self, t, ip, eventid, **kw):
        self.lines["cowrie"].append(json.dumps(
            {"eventid": f"cowrie.{eventid}", "src_ip": ip, "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), **kw}))

    def ftp(self, t, ip, user, what, rest=""):
        self.lines["vsftpd"].append(f'{t:%a %b %d %H:%M:%S %Y} [pid 7] [{user}] {what}: Client "{ip}"{rest}')

    def web(self, t, ip, req, status, body="-"):
        self.lines["dvwa"].append(
            f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{req} HTTP/1.1" {status} 512 "-" "Mozilla/5.0" body="{body}"')

    def victim(self, t, ip, msg):
        self.lines["victim"].append(f"{t:%Y-%m-%d %H:%M:%S},{t.microsecond // 1000:03d} - INFO - {msg} - IP: {ip}")

    def act(self, kind, t, ip):
        rng = self.rng
        user, pw = rng.choice(ACCOUNTS)
        if kind == "ssh_brute":
            self.ssh(t, ip, "login.failed", username=rng.choice(["root", "oracle", "git"]), password=str(rng.random()))
        elif kind == "ssh_postlogin":
            self.ssh(t, ip, "login.success", username="root", password="root")
            self.ssh(t, ip, "command.input", input=rng.choice(["cat /etc/passwd", "uname -a; id", "ps aux | grep ssh"]))
        elif kind == "ftp_brute":
            self.ftp(t, ip, rng.choice(["admin", "test", "root"]), "FAIL LOGIN")
        elif kind == "ftp_upload":
            self.ftp(t, ip, "uploader", "OK LOGIN")
            self.ftp(t, ip, "uploader", "OK UPLOAD", f', "/x{rng.randrange(999)}.txt", 5 bytes, 1.00Kbyte/sec')
        elif kind == "dirscan":
            self.web(t, ip, "GET " + rng.choice(PROBES), 404)
        elif kind == "cmdi":
            self.web(t, ip, "POST /vulnerabilities/exec/", 302, "ip=127.0.0.1%3Bid&Submit=Submit")
        elif kind in WEB:
            self.web(t, ip, "GET " + WEB[kind], 302)
        elif kind == "normal_ssh":
            typo = rng.random() < 0.15
            self.ssh(t, ip, "login.failed" if typo else "login.success", username=user, password=pw + "x" * typo)
            if rng.random() < 0.3:
                self.ssh(t, ip, "command.input", input=rng.choice(["ls", "df -h", "uptime"]))
        elif kind == "normal_ftp":
            self.ftp(t, ip, user, "OK LOGIN")
            self.ftp(t, ip, user, "OK DOWNLOAD", ', "/readme.txt", 5 bytes, 1.00Kbyte/sec')
        elif kind == "normal_web":
            self.web(t, ip, "GET " + rng.choice(["/", "/login.php", "/about.php", "/instructions.php?doc=readme"]), 200)
        elif kind == "normal_victim":
            self.victim(t, ip, "Request - GET /login - Status: 200")
        else:
            raise ValueError(kind)

    def run(self, kind, seconds=100, gap=None):
        """One bot run from its own IP, plus its ground-truth row."""
        self.runs += 1
        ip = f"172.30.{64 + self.runs // 250}.{self.runs % 250 + 1}"
        attack = kind in ATTACK_TYPES
        gap = gap or self.rng.uniform(1, 4) if attack else gap or self.rng.uniform(4, 15)
        start, t = self.t, self.t
        while t < start + timedelta(seconds=seconds):
            self.act(kind, t, ip)
            t += timedelta(seconds=self.rng.expovariate(1 / gap))
        self.rows.append({"bot_id": f"{kind}-{self.runs}", "label": int(attack), "attack_type": kind if attack else "",
                          "t_start": start.isoformat(), "t_end": t.isoformat(), "src_ip": ip})
        self.t = start + timedelta(seconds=self.rng.uniform(20, 60))
        return ip

    def scenario(self, rounds):
        kinds = ATTACK_TYPES + ["normal_ssh", "normal_ftp", "normal_web", "normal_victim"] * 3
        for _ in range(rounds):
            self.rng.shuffle(kinds)
            for kind in kinds:
                self.run(kind)
        return self

    def write(self):
        for job, name in (("cowrie", "cowrie.json"), ("vsftpd", "vsftpd.log"),
                          ("dvwa", "access.log"), ("victim", "victim_app.log")):
            os.makedirs(os.path.join(self.logs, job), exist_ok=True)
            with open(os.path.join(self.logs, job, name), "w", encoding="utf-8") as f:
                f.write("\n".join(self.lines[job]) + "\n")
        os.makedirs(self.labels, exist_ok=True)
        with open(os.path.join(self.labels, "runs.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(self.rows[0]))
            w.writeheader()
            w.writerows(self.rows)
        return self

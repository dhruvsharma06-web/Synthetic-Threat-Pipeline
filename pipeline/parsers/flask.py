"""Victim Flask app log parser (line formats: docs/CONTRACT.md C4).

2026-04-22 20:45:10,123 - WARNING - Failed login attempt - User: admin - IP: 1.2.3.4
2026-04-22 20:45:10,123 - INFO - Successful login - User: alice - IP: 1.2.3.4
2026-04-22 20:45:10,123 - INFO - Request - GET /login?x=1 - Status: 200 - IP: 1.2.3.4
"""
import re
from datetime import datetime

from .base import decode_url, event, read_lines, to_utc_iso

_RE = re.compile(
    r'^(?P<time>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[,.]\d+)?)\s+-\s+\w+\s+-\s+(?P<msg>.*)$'
)
# The user name and path are attacker-controlled, so the IP is anchored to the END of the line:
# a login as "x - IP: 6.6.6.6" must not be able to frame another address.
_LOGIN = re.compile(
    r'^(?P<kind>Failed login attempt|Successful login)\s+-\s+User:\s*(?P<user>.*)\s+-\s+IP:\s*(?P<ip>\S+)$'
)
_REQ = re.compile(r'^Request\s+-\s+(?P<req>.*)\s+-\s+Status:\s*(?P<status>\d{3})\s+-\s+IP:\s*(?P<ip>\S+)$')


def parse_lines(lines):
    rows = []
    for line in lines:
        m = _RE.match(line.strip())
        if not m:
            continue
        t = m["time"].replace("T", " ").replace(",", ".")
        try:
            dt = datetime.strptime(t, "%Y-%m-%d %H:%M:%S.%f" if "." in t else "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        common = {"ts": to_utc_iso(dt), "source": "flask", "service": "http", "dst_port": 5000}
        if login := _LOGIN.match(m["msg"]):
            ok = login["kind"].startswith("Successful")
            rows.append(event(**common, src_ip=login["ip"], event="login_ok" if ok else "login_fail",
                              username=login["user"].strip()))
        elif req := _REQ.match(m["msg"]):
            payload, encoded = decode_url(req["req"])
            rows.append(event(**common, src_ip=req["ip"], event="request", payload=payload,
                              encoded_chars=encoded, status_code=int(req["status"])))
    return rows


def parse(path):
    return parse_lines(read_lines(path))

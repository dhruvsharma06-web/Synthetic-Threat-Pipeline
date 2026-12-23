"""Apache/Nginx combined access-log parser (DVWA, sar2html).

DVWA's log format appends ` body="..."`: without it a POSTed injection would look like a plain request.
"""
import re
import urllib.parse
from datetime import datetime

from .base import decode_url, event, read_lines, to_utc_iso

# Anchored at the start, where Apache writes the address: the user name after it comes from the client and
# may hold spaces, so a name like "z 6.6.6.6 - x" must not be able to frame another address.
_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>.*?) \[(?P<time>\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] '
    r'"(?P<req>(?:[^"\\]|\\.)*)"\s+(?P<status>\d{3}|-)'
)
_BODY = re.compile(r'\sbody="(?P<body>(?:[^"\\]|\\.)*)"\s*$')
_ESC = re.compile(r'\\(x[0-9a-fA-F]{2}|.)')
_NAMED = {"n": "\n", "r": "\r", "t": "\t"}


def _unescape(s):
    """Undo Apache's log escaping (\\", \\\\, \\n, \\xhh)."""
    return _ESC.sub(lambda m: chr(int(m[1][1:], 16)) if len(m[1]) == 3 else _NAMED.get(m[1], m[1]), s)


def parse_lines(lines, source="apache"):
    rows = []
    for line in lines:
        m = _RE.match(line)
        if not m:
            continue
        try:
            dt = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        payload, encoded = decode_url(_unescape(m["req"]))
        body = _BODY.search(line, m.end())
        if body and body["body"] not in ("", "-"):
            text, n = decode_url(_unescape(body["body"]))
            payload, encoded = f"{payload} {text}", encoded + n
        rows.append(event(
            ts=to_utc_iso(dt), source=source, service="http",
            src_ip=m["ip"], dst_port=80, event="request",
            username=None if m["user"] == "-" else urllib.parse.unquote(m["user"]),
            status_code=int(m["status"]) if m["status"].isdigit() else None,
            payload=payload, encoded_chars=encoded,
        ))
    return rows


def parse(path, source="apache"):
    return parse_lines(read_lines(path), source)

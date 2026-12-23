"""vsftpd log parser (vsftpd.log syslog-style lines)."""
import re
from datetime import datetime

from .base import event, read_lines, to_utc_iso

# Thu Apr 22 20:45:10 2026 [pid 2] [admin] FAIL LOGIN: Client "::ffff:172.18.0.1"
# Thu Apr 22 20:45:10 2026 [pid 2] [admin] OK UPLOAD: Client "1.2.3.4", "/f.txt", 12 bytes, 1.0Kbyte/sec
_HEAD = r'^(?P<time>[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s+\[pid \d+\]\s+'
# Anyone can type any user name, so a login line is read from both ends: the time at the start, the address
# at the end. A name like `x] OK LOGIN: Client "6.6.6.6"` must not be able to frame another address.
_LOGIN = re.compile(_HEAD + r'(?:\[(?P<user>.*)\]\s+)?(?P<status>OK|FAIL)\s+(?P<kind>LOGIN):\s*'
                    r'Client\s+"(?:::ffff:)?(?P<ip>[^"]+)"(?P<rest>)$')
# Only a real account gets this far, so its name is safe; the file name comes after the address.
_FILE = re.compile(_HEAD + r'(?:\[(?P<user>[^\]]*)\]\s+)?(?P<status>OK|FAIL)\s+(?P<kind>UPLOAD|DOWNLOAD):\s*'
                   r'Client\s+"(?:::ffff:)?(?P<ip>[^"]+)"(?P<rest>.*)$')


def parse_lines(lines):
    rows = []
    for line in lines:
        line = line.strip()
        m = _LOGIN.match(line) or _FILE.match(line)
        if not m:
            continue
        status, kind = m["status"], m["kind"]
        if kind == "LOGIN":
            ev = "login_ok" if status == "OK" else "login_fail"
        elif status != "OK":
            continue
        else:
            ev = kind.lower()
        try:
            dt = datetime.strptime(re.sub(r"\s+", " ", m["time"]), "%a %b %d %H:%M:%S %Y")
        except ValueError:
            continue
        payload = None
        if kind != "LOGIN":
            parts = re.findall(r'"([^"]*)"', m["rest"])
            payload = parts[0] if parts else None
        rows.append(event(
            ts=to_utc_iso(dt), source="vsftpd", service="ftp",
            src_ip=m["ip"], dst_port=21, event=ev,
            username=m["user"] or None, payload=payload,
        ))
    return rows


def parse(path):
    return parse_lines(read_lines(path))

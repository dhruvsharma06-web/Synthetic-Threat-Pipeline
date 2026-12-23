"""Shared event schema helpers for all honeypot parsers (docs/CONTRACT.md C1)."""
import hashlib
import re
import urllib.parse
from datetime import UTC

SCHEMA_KEYS = [
    "ts", "source", "service", "src_ip", "dst_port", "event", "username", "password_hash",
    "status_code", "payload", "encoded_chars", "label", "attack_type", "bot_id",
]
EVENTS = ["login_fail", "login_ok", "command", "request", "upload", "download", "connection"]
SOURCES = ["cowrie", "vsftpd", "apache", "flask", "cic-ids2017", "unsw-nb15"]
SERVICES = ["ssh", "ftp", "http"]
MAX_PAYLOAD = 4096
_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")


def event(**kwargs):
    """Return a dict with every schema key; missing keys -> None.

    label/attack_type/bot_id are always None (filled later by a join).
    Payload and username are attacker-controlled: cut to 4096 chars and made valid UTF-8, because the
    API rejects anything else and an attacker could hide behind that.
    """
    row = {k: kwargs.get(k) for k in SCHEMA_KEYS}
    row["label"] = None
    row["attack_type"] = None
    row["bot_id"] = None
    for k in ("payload", "username"):
        if row[k] is not None:
            row[k] = str(row[k])[:MAX_PAYLOAD].encode("utf-8", "replace").decode("utf-8")
    return row


def to_utc_iso(dt):
    """Format a datetime as ISO-8601 UTC (naive datetimes are assumed UTC)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def hash_password(password):
    """Short hash: enough to count distinct passwords without keeping any."""
    if password is None:
        return None
    return hashlib.sha256(str(password).encode("utf-8", "replace")).hexdigest()[:12]


def decode_url(raw):
    """(decoded text, number of %XX escapes). Encoding is itself a signal, and decoding erases it."""
    return urllib.parse.unquote_plus(raw), len(_ENCODED.findall(raw))


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        yield from f

import glob
import hashlib
import os
import time
from pathlib import Path

from pipeline.parsers import apache, base, cowrie, flask, vsftpd


def check(rows, source, service, ev=None):
    assert rows
    for r in rows:
        assert set(r) == set(base.SCHEMA_KEYS)
        assert r["source"] == source and r["service"] == service
        assert r["event"] in base.EVENTS
        if ev:
            assert r["event"] == ev
        assert r["label"] is None and r["attack_type"] is None and r["bot_id"] is None
        assert r["ts"].endswith("Z")


def write(tmp_path, text):
    p = tmp_path / "log.txt"
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_base_event():
    e = base.event(src_ip="1.1.1.1", payload="x" * 5000, label="bad")
    assert set(e) == set(base.SCHEMA_KEYS)
    assert e["label"] is None and len(e["payload"]) == 4096


def test_cowrie(tmp_path):
    p = write(tmp_path, "\n".join([
        '{"eventid":"cowrie.login.failed","src_ip":"1.2.3.4","username":"root","password":"sample-secret","timestamp":"2026-04-22T20:02:08.808273Z"}',
        '{"eventid":"cowrie.login.success","src_ip":"1.2.3.4","username":"root","timestamp":"2026-04-22T20:02:09.000000Z"}',
        '{"eventid":"cowrie.command.input","src_ip":"1.2.3.4","input":"ls -la","timestamp":"2026-04-22T20:02:10.000000Z"}',
        '{"eventid":"cowrie.session.file_download","src_ip":"1.2.3.4","url":"http://e/x.sh","timestamp":"2026-04-22T20:02:11.000000Z"}',
        '{"eventid":"cowrie.session.connect","src_ip":"1.2.3.4","timestamp":"2026-04-22T20:02:12.000000Z"}',
        'not json {{{',
    ]))
    rows = cowrie.parse(p)
    assert rows == cowrie.parse_lines(Path(p).read_text(encoding="utf-8").splitlines())
    assert rows[0]["password_hash"] == hashlib.sha256(b"sample-secret").hexdigest()[:12]
    assert "sample-secret" not in repr(rows)
    check(rows, "cowrie", "ssh")
    assert [r["event"] for r in rows] == ["login_fail", "login_ok", "command", "download"]
    assert rows[2]["payload"] == "ls -la" and rows[0]["dst_port"] == 2222
    assert rows[0]["ts"] == "2026-04-22T20:02:08.808Z"


def test_cowrie_real_logs():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    files = glob.glob(os.path.join(root, "logs", "cowrie", "cowrie.json.*"))
    if not files:
        import pytest
        pytest.skip("no real cowrie logs")
    total = []
    for f in files:
        total += cowrie.parse(f)
    assert len(total) > 0
    check(total, "cowrie", "ssh")


def test_vsftpd(tmp_path):
    p = write(tmp_path, "\n".join([
        'Thu Apr 22 20:45:10 2026 [pid 2] [admin] FAIL LOGIN: Client "::ffff:172.18.0.1"',
        'Thu Apr 22 20:45:11 2026 [pid 2] [admin] OK LOGIN: Client "::ffff:172.18.0.1"',
        'Thu Apr 22 20:45:12 2026 [pid 3] [admin] OK UPLOAD: Client "::ffff:172.18.0.1", "/a.txt", 12 bytes, 1.00Kbyte/sec',
        'Thu Apr 22 20:45:13 2026 [pid 3] [admin] OK DOWNLOAD: Client "::ffff:172.18.0.1", "/b.txt", 5 bytes, 1.00Kbyte/sec',
        'garbage line',
    ]))
    rows = vsftpd.parse(p)
    assert rows == vsftpd.parse_lines(Path(p).read_text(encoding="utf-8").splitlines())
    check(rows, "vsftpd", "ftp")
    assert [r["event"] for r in rows] == ["login_fail", "login_ok", "upload", "download"]
    assert rows[0]["src_ip"] == "172.18.0.1" and rows[0]["username"] == "admin"
    assert rows[2]["payload"] == "/a.txt" and rows[0]["dst_port"] == 21


def test_apache(tmp_path):
    p = write(tmp_path,
        '172.18.0.1 - - [22/Apr/2026:20:45:10 +0000] "GET /login.php?u=a%27%20OR%201=1 HTTP/1.1" 302 345 "-" "curl/8"\n'
        'bad line\n')
    rows = apache.parse(p)
    check(rows, "apache", "http", "request")
    assert rows[0]["status_code"] == 302 and rows[0]["dst_port"] == 80
    assert rows[0]["payload"].startswith("GET /login.php?u=a' OR 1=1")
    assert rows == apache.parse_lines(Path(p).read_text(encoding="utf-8").splitlines())


def test_flask(tmp_path):
    p = write(tmp_path,
        '2026-04-22 20:45:10,123 - WARNING - Failed login attempt - User: admin - IP: 10.0.0.5\n'
        '2026-04-22 20:45:11,000 - INFO - something else\n')
    rows = flask.parse(p)
    check(rows, "flask", "http", "login_fail")
    assert len(rows) == 1 and rows[0]["username"] == "admin"
    assert rows[0]["src_ip"] == "10.0.0.5" and rows[0]["dst_port"] == 5000



def test_dvwa_body(tmp_path):
    prefix = '192.0.2.1 - - [22/Apr/2026:20:45:10 +0000] "POST /form?q=%41 HTTP/1.1" 200 1 "-" "-"'
    lines = [prefix + r' body="note=\"\x3c%25%42"', prefix + ' body="-"']
    rows = apache.parse(write(tmp_path, "\n".join(lines)))
    assert rows == apache.parse_lines(lines)
    assert [row["payload"] for row in rows] == [
        'POST /form?q=A HTTP/1.1 note="<%B', 'POST /form?q=A HTTP/1.1',
    ]
    assert [row["encoded_chars"] for row in rows] == [3, 1]


def test_victim_login_and_request(tmp_path):
    prefix = "2026-04-22 20:45:10,123 - INFO - "
    lines = [prefix + msg + " - IP: 192.0.2.1" for msg in (
        "Successful login - User: alice",
        "Failed login attempt - User: alice - IP: 6.6.6.6",
        "Request - GET /form?q=%41 - Status: 404",
    )]
    rows = flask.parse(write(tmp_path, "\n".join(lines)))
    assert rows == flask.parse_lines(lines)
    check(rows, "flask", "http")
    assert [row["event"] for row in rows] == ["login_ok", "login_fail", "request"]
    assert {row["src_ip"] for row in rows} == {"192.0.2.1"}
    assert [row["username"] for row in rows] == ["alice", "alice - IP: 6.6.6.6", None]
    assert rows[2]["status_code"] == 404
    assert rows[2]["payload"] == "GET /form?q=A"
    assert rows[2]["encoded_chars"] == 1


def test_typed_user_name_cannot_frame_another_address():
    apache_line = '192.0.2.1 - {} [22/Apr/2026:20:45:10 +0000] "GET /login HTTP/1.1" 401 1 "-" "-"'
    for name in ("z 6.6.6.6 - x", "z 127.0.0.1 - x", "a [b] c"):
        (row,) = apache.parse_lines([apache_line.format(name)])
        assert (row["src_ip"], row["username"], row["status_code"]) == ("192.0.2.1", name, 401)
    ftp_line = 'Wed Apr 22 20:45:10 2026 [pid 2] [{}] FAIL LOGIN: Client "::ffff:192.0.2.1"'
    for name in ('x] OK LOGIN: Client "6.6.6.6"', 'x] OK UPLOAD: Client "6.6.6.6", "/f"',
                 'Fri Dec 31 23:59:59 9999 [pid 1] [a] OK LOGIN: Client "6.6.6.6"'):
        (row,) = vsftpd.parse_lines([ftp_line.format(name) + "\n"])
        assert (row["src_ip"], row["event"], row["username"]) == ("192.0.2.1", "login_fail", name)
        assert row["ts"].startswith("2026-04-22T20:45:10")


def test_long_unbroken_line_is_fast():
    start = time.perf_counter()
    apache.parse_lines(["A" * 100_000, '192.0.2.1 - - [22/Apr/2026:20:45:10 +0000] "GET /' + "A" * 100_000])
    assert time.perf_counter() - start < 1  # was quadratic: 2 s for 8,000 characters


def test_broken_cowrie_record_is_skipped():
    good = '{"eventid":"cowrie.login.failed","src_ip":"192.0.2.1","timestamp":"2026-04-22T20:02:08Z"}'
    bad = [good.replace("2026-04-22T20:02:08Z", "0001-01-01T00:00:00+01:00"), "[" * 200_000]
    assert len(cowrie.parse_lines([*bad, good])) == 1

"""Self-check for the bot runtime: python -m pytest bots (no containers needed)."""
import csv
import ftplib
import os
import signal
import socket
import threading
import types

import pytest

from bots import common
from bots.common import LABEL_FIELDS, run


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch):
    """Sleeping advances the clock instead of waiting; targets resolve without Docker."""
    now = [0.0]

    def sleep(seconds):
        now[0] += max(seconds, 0.001)

    monkeypatch.setattr(common, "time", types.SimpleNamespace(monotonic=lambda: now[0], sleep=sleep))
    monkeypatch.setitem(common.TARGETS, "ssh", ("127.0.0.1", 2222))


def bot(step, attack_type=None):
    return types.SimpleNamespace(ATTACK_TYPE=attack_type, DEFAULT_RATE=50.0, step=step)


def go(module, tmp_path, bot_id="t1", *extra):
    return run(module, ["--bot-id", bot_id, "--duration", "1", "--labels-dir", str(tmp_path), *extra])


def read(tmp_path, bot_id="t1"):
    with open(tmp_path / f"{bot_id}.csv", newline="") as f:
        return list(csv.DictReader(f))


def test_run_writes_one_label_row(tmp_path):
    calls = []
    row = go(bot(lambda ctx: calls.append(1), "ssh_brute"), tmp_path)
    rows = read(tmp_path)
    assert list(rows[0]) == LABEL_FIELDS and len(rows) == 1
    assert row["label"] == 1 and rows[0]["attack_type"] == "ssh_brute"
    assert rows[0]["t_start"] <= rows[0]["t_end"] and calls


def test_rejections_are_not_connection_failures(tmp_path, capsys):
    def reject(ctx):
        raise ftplib.error_perm("530 Login incorrect.")

    row = go(bot(reject), tmp_path, "n1")
    assert row["label"] == 0 and read(tmp_path, "n1")[0]["attack_type"] == ""
    assert " 0 connection failures" in capsys.readouterr().out


@pytest.mark.parametrize("error", [ConnectionRefusedError, TimeoutError, socket.gaierror])
def test_all_connection_failures_exit_nonzero_but_label(tmp_path, error):
    def boom(ctx):
        raise error("down")

    with pytest.raises(SystemExit) as exc:
        go(bot(boom), tmp_path)
    assert "connection level" in str(exc.value.code)
    assert len(read(tmp_path)) == 1


@pytest.mark.parametrize("how", ["ctrl-c", "sigterm"])
def test_label_written_on_interrupt(tmp_path, how):
    def step(ctx):
        common.time.sleep(0.01)
        if how == "ctrl-c":
            raise KeyboardInterrupt
        signal.raise_signal(signal.SIGTERM)

    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(KeyboardInterrupt):
        go(bot(step, "xss"), tmp_path)
    rows = read(tmp_path)
    assert len(rows) == 1 and rows[0]["t_end"] >= rows[0]["t_start"]
    assert signal.getsignal(signal.SIGTERM) == before


def test_unresolvable_target_fails_before_traffic(tmp_path, monkeypatch):
    def fail(host):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "gethostbyname", fail)
    calls = []
    with pytest.raises(SystemExit):
        go(bot(lambda ctx: calls.append(1)), tmp_path)
    assert not calls and not os.path.exists(tmp_path / "t1.csv")


def test_unbindable_source_fails_before_traffic(tmp_path):
    calls = []
    with pytest.raises(SystemExit):
        go(bot(lambda ctx: calls.append(1)), tmp_path, "t1", "--src-ip", "192.0.2.1")
    assert not calls


def test_src_ip_binds_connections_and_labels(tmp_path):
    """create_connection (urllib3, ftplib) and socket.socket().connect (paramiko) both use the address."""
    original = socket.socket
    peers = []
    with original() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        address = server.getsockname()

        def step(ctx):
            if peers:
                return
            with socket.create_connection(address, timeout=3):
                conn, peer = server.accept()
                conn.close()
                peers.append(peer[0])
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                assert s.connect_ex(address) == 0
                conn, peer = server.accept()
                conn.close()
                peers.append(peer[0])

        row = go(bot(step), tmp_path, "s1", "--src-ip", "127.0.0.2")
    assert peers == ["127.0.0.2", "127.0.0.2"]
    assert row["src_ip"] == "127.0.0.2"
    assert socket.socket is original


def test_ftp_passive_data_connection_uses_src_ip():
    peers = []
    original = socket.socket
    control, data = original(), original()
    for s in (control, data):
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.settimeout(3)
    port = data.getsockname()[1]

    def serve():
        conn, peer = control.accept()
        peers.append(peer[0])
        with conn, conn.makefile("rb") as lines:
            conn.sendall(b"220 ok\r\n")
            for line in lines:
                if line.startswith(b"PASV"):
                    conn.sendall(f"227 ({'127,0,0,1'},{port // 256},{port % 256})\r\n".encode())
                elif line.startswith(b"LIST"):
                    d, peer = data.accept()
                    peers.append(peer[0])
                    conn.sendall(b"150 here\r\n")
                    d.close()
                    conn.sendall(b"226 done\r\n")
                elif line.startswith(b"QUIT"):
                    conn.sendall(b"221 bye\r\n")
                    return
                else:
                    conn.sendall(b"200 ok\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    common.install_source_binding("127.0.0.2")
    try:
        ctx = types.SimpleNamespace(targets={"ftp": control.getsockname()}, timeout=3)
        with common.ftp_session(ctx) as ftp:
            ftp.retrlines("LIST", lambda line: None)
    finally:
        socket.socket = original
        thread.join(3)
        control.close()
        data.close()
    assert peers == ["127.0.0.2", "127.0.0.2"]


def test_seed_is_deterministic(tmp_path):
    seen = []
    module = bot(lambda ctx: seen.append(ctx.rng.random()))
    go(module, tmp_path, "a", "--seed", "7")
    first = seen[:]
    seen.clear()
    go(module, tmp_path, "b", "--seed", "7")
    assert first and seen == first

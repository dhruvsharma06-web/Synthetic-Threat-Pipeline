"""Shared bot runtime: CLI args, pacing, targets, source binding and ground-truth labels (CONTRACT C2, C3).

Each bot module defines ATTACK_TYPE (None for normal bots), TARGET_KEYS (which TARGETS it talks to),
EVENTS_PER_ACTION (mean log events one action produces) and step(ctx), which performs ONE action.
run() calls step() at --rate until --duration ends, then appends one label row covering the whole run.
"""
import argparse
import contextlib
import csv
import ftplib
import ipaddress
import os
import random
import signal
import socket
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

import paramiko
import requests

LABEL_FIELDS = ["bot_id", "label", "attack_type", "t_start", "t_end", "src_ip"]

# Service names on the honeynet network; override with env vars when running outside Docker.
TARGETS = {
    "ssh": (os.getenv("SSH_HOST", "cowrie-ssh"), int(os.getenv("SSH_PORT", "2222"))),
    "ftp": (os.getenv("FTP_HOST", "vsftpd-ftp"), int(os.getenv("FTP_PORT", "21"))),
    "dvwa": os.getenv("DVWA_URL", "http://dvwa-web"),
    "sar2html": os.getenv("SAR2HTML_URL", "http://sar2html-web"),
    "victim": os.getenv("VICTIM_URL", "http://victim-app:5000"),
}

# Accounts that must work (CONTRACT C3).
SSH_ACCOUNTS = [("ubuntu", "ubuntu"), ("admin", "admin"), ("pi", "raspberry"),
                ("user", "user123"), ("user", "user"), ("root", "root")]
FTP_ACCOUNTS = [("ftpuser", "ftpuser123"), ("alice", "alice2024"), ("bob", "bob-files")]
FTP_WEAK_ACCOUNTS = [("admin", "admin"), ("uploader", "changeme")]
VICTIM_ACCOUNTS = [("alice", "alice2024"), ("bob", "bob-files")]

BROWSER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Mobile/15E148 Safari/604.1",
]
# Attackers often spoof a browser, so they draw from both lists.
ATTACK_AGENTS = BROWSER_AGENTS + ["python-requests/2.31.0", "curl/8.5.0", "sqlmap/1.8 (https://sqlmap.org)",
                                  "Mozilla/5.00 (Nikto/2.5.0)", "Wget/1.21.4"]


class Ctx:
    def __init__(self, args):
        self.args = args
        self.rng = random.Random(args.seed)
        self.targets = TARGETS
        self.timeout = 3


def http(ctx, method, url, agents=ATTACK_AGENTS, **kwargs):
    """One HTTP request = one access-log line: redirects are not followed, for every bot alike."""
    headers = {"User-Agent": ctx.rng.choice(agents), "Accept": "text/html,*/*;q=0.8"}
    return requests.request(method, url, headers=headers, timeout=ctx.timeout, allow_redirects=False, **kwargs)


@contextlib.contextmanager
def ftp_session(ctx):
    """A connected (not logged in) FTP client that always closes without masking the real error."""
    ftp = ftplib.FTP()
    try:
        ftp.connect(*ctx.targets["ftp"], timeout=ctx.timeout)
        yield ftp
    finally:
        if ftp.sock is not None:
            try:
                ftp.quit()
            except ftplib.all_errors:
                ftp.close()


@contextlib.contextmanager
def ssh_session(ctx, username, password):
    host, port = ctx.targets["ssh"]
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=username, password=password, timeout=ctx.timeout,
                       allow_agent=False, look_for_keys=False, banner_timeout=ctx.timeout)
        yield client
    finally:
        client.close()


def ssh_exec(ctx, client, command):
    _, stdout, _ = client.exec_command(command, timeout=ctx.timeout)
    stdout.read()  # output is discarded; Cowrie logs the command itself


def install_source_binding(src_ip):
    """Make every outgoing IPv4 TCP connection in this process start at src_ip.

    paramiko, ftplib (control and passive data) and urllib3 each build sockets their own way, but all of
    them go through socket.socket. Returns the original class so the caller can restore it.
    """
    original = socket.socket

    class BoundSocket(original):
        def _bind_source(self):
            if self.family != socket.AF_INET or self.type != socket.SOCK_STREAM:
                return
            try:
                if self.getsockname()[1]:
                    return  # already bound by the caller
            except OSError:
                pass  # Windows raises for an unbound socket
            self.bind((src_ip, 0))

        def connect(self, address):
            self._bind_source()
            return super().connect(address)

        def connect_ex(self, address):
            self._bind_source()
            return super().connect_ex(address)

    socket.socket = BoundSocket
    return original


def utc_now():
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def target_host(key):
    target = TARGETS[key]
    return target[0] if isinstance(target, tuple) else urlsplit(target).hostname


def own_ip(host):
    """The IP the honeypots see for this bot (no packet is sent for a UDP connect). Raises OSError."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((socket.gethostbyname(host), 9))
        return s.getsockname()[0]


def is_connection_failure(exc):
    """True when the service was never really reached; a refused login is not one of these."""
    # ConnectionError, timeouts, DNS, unreachable, requests' and paramiko's connect errors are all OSError.
    return isinstance(exc, OSError) or (isinstance(exc, paramiko.SSHException) and "banner" in str(exc).lower())


def write_label(path, row):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=LABEL_FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)


def parse_args(argv=None, default_rate=1.0):
    p = argparse.ArgumentParser()
    p.add_argument("--bot-id", required=True)
    p.add_argument("--rate", type=float, default=default_rate, help="actions per second (mean)")
    p.add_argument("--duration", type=float, default=60, help="seconds")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--labels-dir", default=os.getenv("LABELS_DIR", "data/labels"))
    p.add_argument("--src-ip", type=lambda s: str(ipaddress.IPv4Address(s)),
                   help="originate every TCP connection from this address (must be configured on an interface)")
    return p.parse_args(argv)


def _source_address(args, target_keys):
    """Resolve targets and the source address before any traffic; exit loudly if either is unusable."""
    try:
        if args.src_ip:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((args.src_ip, 0))
            return args.src_ip
        return [own_ip(target_host(k)) for k in target_keys][0]
    except OSError as e:
        what = f"source address {args.src_ip}" if args.src_ip else "the target host"
        raise SystemExit(f"{args.bot_id}: cannot use {what}: {e}. No traffic sent.") from e


def run(module, argv=None):
    attack_type = getattr(module, "ATTACK_TYPE", None)
    args = parse_args(argv, getattr(module, "DEFAULT_RATE", 1.0))
    ctx = Ctx(args)
    src_ip = _source_address(args, getattr(module, "TARGET_KEYS", ("ssh",)))
    original_socket = install_source_binding(args.src_ip) if args.src_ip else None

    stopped = []

    def on_sigterm(signum, frame):
        if not stopped:  # a second SIGTERM must not interrupt the label write
            stopped.append(signum)
            raise KeyboardInterrupt

    try:
        previous = signal.signal(signal.SIGTERM, on_sigterm)
    except ValueError:  # not the main thread
        previous = None

    actions = rejected = unreachable = 0
    last_failure = None
    t_start = utc_now()
    try:
        end = time.monotonic() + args.duration
        while time.monotonic() < end and not stopped:
            # Exponential gaps keep timing irregular. They are measured from the start of the action,
            # so a slow server does not silently lower the rate the scheduler planned for.
            next_at = time.monotonic() + ctx.rng.expovariate(args.rate)
            actions += 1
            try:
                module.step(ctx)
            except Exception as e:  # honeypots drop and refuse; that is expected traffic
                if is_connection_failure(e):
                    unreachable += 1
                    last_failure = e
                else:
                    rejected += 1
            time.sleep(max(0.0, min(next_at, end) - time.monotonic()))
    finally:
        row = {
            "bot_id": args.bot_id,
            "label": 0 if attack_type is None else 1,
            "attack_type": attack_type or "",
            "t_start": t_start,
            "t_end": utc_now(),
            "src_ip": src_ip,
        }
        write_label(os.path.join(args.labels_dir, f"{args.bot_id}.csv"), row)
        if original_socket:
            socket.socket = original_socket
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    print(f"{args.bot_id}: {actions} actions, {rejected} rejected, {unreachable} connection failures, "
          f"label={row['label']} {row['attack_type']}")
    if actions and unreachable == actions:
        raise SystemExit(f"{args.bot_id}: all {actions} actions failed at connection level "
                         f"({type(last_failure).__name__}: {last_failure})")
    return row

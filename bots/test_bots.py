"""Every bot's step() against in-memory fakes: a typo in a bot would otherwise pass as a 'rejected' action."""
import importlib
import io
import re
import types
from urllib.parse import urlsplit

import pytest

from bots import common, scheduler

NAMES = [n for group in scheduler.discover().values() for n in group]


@pytest.fixture
def seen(monkeypatch):
    log = {"ssh": [], "ftp": [], "http": [], "commands": [], "stor": []}

    class SSH:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, host, username, password, **kwargs):
            log["ssh"].append((username, password))

        def exec_command(self, command, timeout):
            log["commands"].append(command)
            return None, io.BytesIO(), None

        def close(self):
            pass

    class FTP:
        sock = None

        def connect(self, *args, **kwargs):
            self.sock = object()

        def login(self, user, password):
            log["ftp"].append((user, password))

        def retrlines(self, command, callback):
            pass

        def retrbinary(self, command, callback):
            pass

        def storbinary(self, command, fp):
            log["stor"].append(command)

        def quit(self):
            pass

    monkeypatch.setattr(common.paramiko, "SSHClient", SSH)
    monkeypatch.setattr(common.ftplib, "FTP", FTP)
    monkeypatch.setattr(common.requests, "request", lambda method, url, **kw: log["http"].append((method, url, kw)))
    return log


def drive(name, times=400):
    module = importlib.import_module(f"bots.{name}")
    ctx = common.Ctx(types.SimpleNamespace(seed=1))
    for _ in range(times):
        module.step(ctx)
    return module


@pytest.mark.parametrize("name", NAMES)
def test_step_runs(name, seen):
    module = drive(name)
    assert module.TARGET_KEYS and set(module.TARGET_KEYS) <= set(common.TARGETS)
    assert seen["ssh"] or seen["ftp"] or seen["http"]
    assert all(kw["allow_redirects"] is False for _, _, kw in seen["http"])


def test_upload_and_postlogin_use_working_accounts(seen):
    drive("attackers.ftp_upload", 50)
    assert set(seen["ftp"]) == set(common.FTP_WEAK_ACCOUNTS) and len(seen["stor"]) == 50
    drive("attackers.ssh_postlogin")
    assert set(seen["ssh"]) <= set(common.SSH_ACCOUNTS)
    hosts = [urlsplit(u).hostname for c in seen["commands"] for u in re.findall(r"https?://\S+", c)]
    assert hosts and all(h == "example.com" or h.endswith(".example") for h in hosts)


def test_browse_stays_on_valid_victim_pages(seen):
    drive("benign.browse", 2000)
    victim = [(m, urlsplit(u).path) for m, u, _ in seen["http"] if urlsplit(u).port == 5000]
    odd = [p for _, p in victim if p not in ("/", "/login")]
    assert ("POST", "/login") in victim and 0 < len(odd) < len(victim) * 0.1

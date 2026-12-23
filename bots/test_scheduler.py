import ipaddress
import subprocess
import time
from pathlib import Path

import pytest

from bots import scheduler

BOTS = Path(scheduler.BOTS_DIR)
FAKE = {"attackers": ["attackers.a1", "attackers.a2"], "benign": ["benign.b1", "benign.b2", "benign.b3"]}


def test_plan_deterministic():
    a = scheduler.plan(2, 42, 0.3, bots=FAKE)
    b = scheduler.plan(2, 42, 0.3, bots=FAKE)
    assert a and a == b
    assert a != scheduler.plan(2, 43, 0.3, bots=FAKE)


def test_plan_deterministic_real_discovery():
    assert scheduler.plan(1, 7, 0.3) == scheduler.plan(1, 7, 0.3)


def test_attack_fraction_close_to_ratio():
    runs = scheduler.plan(200, 1, 0.30, bots=FAKE)
    assert len(runs) > 1000
    frac = sum(r.is_attack for r in runs) / len(runs)
    assert abs(frac - 0.30) < 0.05


def test_plan_fills_budget_and_ids_unique():
    runs = scheduler.plan(8, 42, 0.3, bots=FAKE)
    assert runs[0].start == 0
    assert all(x.start <= y.start for x, y in zip(runs, runs[1:]))
    assert runs[-1].start < 8 * 3600
    assert runs[-1].start > 8 * 3600 * 0.95
    assert len({r.bot_id for r in runs}) == len(runs)
    assert all(scheduler.MIN_DUR <= r.duration <= scheduler.MAX_DUR for r in runs)


def test_planned_bots_exist_on_disk():
    runs = scheduler.plan(4, 42, 0.3)  # real discovery
    for r in runs:
        group, mod = r.name.split(".")
        assert group in ("attackers", "benign")
        assert (BOTS / group / f"{mod}.py").is_file()
        assert not mod.startswith("_") and mod != "common"
        assert r.is_attack == (group == "attackers")


def test_discover_ignores_private_and_common():
    names = [n for g in scheduler.discover().values() for n in g]
    assert all(not n.split(".")[1].startswith("_") and n.split(".")[1] != "common" for n in names)


POOL = "172.30.64.0/18"
ATTACK_TYPES = {"ssh_brute", "ssh_postlogin", "ftp_brute", "ftp_upload", "sqli", "xss", "dirscan",
                "traversal", "cmdi"}


def test_default_8h_plan_meets_targets():
    runs = scheduler.plan(ip_pool=POOL)
    totals = scheduler.expected_events(runs)
    total = sum(totals.values())
    attack = {k.split(".")[1]: v for k, v in totals.items() if k.startswith("attackers.")}
    assert total >= 100_000
    assert 0.35 <= sum(attack.values()) / total <= 0.45
    assert set(attack) == ATTACK_TYPES and min(attack.values()) >= 1000
    for r in runs:
        low, high = scheduler.RATES[r.is_attack]
        assert low <= r.rate <= high


def test_plan_respects_concurrency():
    runs = scheduler.plan(2, concurrency=3, bots=FAKE)
    for r in runs:
        assert sum(o.start <= r.start < o.start + o.duration for o in runs) <= 3


def test_bot_types_are_balanced():
    runs = scheduler.plan(8, bots=FAKE)
    for group in FAKE.values():
        counts = [sum(r.name == n for r in runs) for n in group]
        assert max(counts) - min(counts) <= 1


def test_ips_unique_deterministic_and_usable():
    runs = scheduler.plan(8, bots=FAKE, ip_pool=POOL)
    net = ipaddress.IPv4Network(POOL)
    ips = [ipaddress.IPv4Address(r.src_ip) for r in runs]
    assert len(set(ips)) == len(ips)
    assert all(ip in net and ip not in (net.network_address, net.broadcast_address) for ip in ips)
    assert runs == scheduler.plan(8, bots=FAKE, ip_pool=POOL)


def test_small_pool_is_fully_usable():
    runs = scheduler.plan(1, bots=FAKE)[:6]
    ips = {r.src_ip for r in scheduler.assign_ips(runs, "10.0.0.0/29", 1)}
    assert ips == {f"10.0.0.{i}" for i in range(1, 7)}


def test_pool_too_small_exits_before_launch(monkeypatch, capsys):
    monkeypatch.setattr(scheduler, "_run_all", lambda *a: pytest.fail("launched"))
    with pytest.raises(SystemExit) as exc:
        scheduler.main(["--hours", "1", "--ip-pool", "10.0.0.0/29"])
    assert exc.value.code and "usable addresses" in capsys.readouterr().err


def test_no_pool_warns_and_runs_one_at_a_time(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(scheduler, "_run_all",
                        lambda runs, labels, iface, concurrency: seen.append(concurrency) or [False] * len(runs))
    assert scheduler.main(["--hours", "0.1"]) == 1  # nothing succeeded
    assert seen == [1] and "WARNING" in capsys.readouterr().err


def fake_runner(calls, fail=()):
    def runner(cmd, **kwargs):
        calls.append(cmd)
        action = cmd[2] if cmd[0] == "ip" else "bot"
        if action == "bot" and "timeout" in fail:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, int(action in fail), "done\n", "boom\n")

    return runner


RUN = scheduler.PlannedRun(0, "benign.browse", False, "b-0", 0.0, 1, 1.0, 1, "172.30.64.9")


@pytest.mark.parametrize("fail,ok", [((), True), (("bot",), False), (("timeout",), False)])
def test_launch_adds_and_always_removes_address(tmp_path, fail, ok):
    calls = []
    assert scheduler.launch(RUN, tmp_path, time.monotonic(), "eth9", fake_runner(calls, fail)) is ok
    assert calls[0] == ["ip", "addr", "add", "172.30.64.9/32", "dev", "eth9"]
    assert calls[1][calls[1].index("--src-ip") + 1] == "172.30.64.9"
    assert calls[2] == ["ip", "addr", "del", "172.30.64.9/32", "dev", "eth9"]


def test_launch_skips_run_when_add_fails(tmp_path, capsys):
    calls = []
    assert scheduler.launch(RUN, tmp_path, time.monotonic(), runner=fake_runner(calls, ("add",))) is False
    assert len(calls) == 1 and "FAIL" in capsys.readouterr().out

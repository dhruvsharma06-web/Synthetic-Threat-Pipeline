"""Scenario scheduler: runs mixed normal/attack bot bursts over N hours, one source IP per run.

    python -m bots.scheduler --hours 8 --seed 42 --ip-pool 172.30.64.0/18 [--dry-run]

Needs NET_ADMIN (it adds each run's address to --iface for the length of the run).
"""
import argparse
import heapq
import importlib
import ipaddress
import random
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path

BOTS_DIR = Path(__file__).resolve().parent
GROUPS = ("attackers", "benign")
MIN_DUR, MAX_DUR = 30, 180
# Actions per second. The ranges overlap on purpose: rate alone must not separate the classes.
RATES = {True: (0.3, 3.0), False: (0.05, 0.6)}
# Chosen so the default 8 h plan gives 100k+ events at about 60/40 normal to attack. Attack bots are
# several times faster than humans, so they are a much smaller share of runs than of events.
CONCURRENCY = 8
ATTACK_RATIO = 0.12


@dataclass(frozen=True)
class PlannedRun:
    index: int
    name: str          # e.g. "attackers.ssh_brute"
    is_attack: bool
    bot_id: str
    start: float       # seconds offset from scheduler start
    duration: int      # seconds
    rate: float        # actions per second
    seed: int
    src_ip: str = ""   # unique per run when an IP pool is given


def discover(bots_dir=BOTS_DIR):
    """Return {"attackers": [...], "benign": [...]} of dotted bot names."""
    found = {}
    for group in GROUPS:
        d = Path(bots_dir) / group
        names = []
        if d.is_dir():
            for f in sorted(d.glob("*.py")):
                if f.name.startswith("_") or f.stem == "common":
                    continue
                names.append(f"{group}.{f.stem}")
        found[group] = names
    return found


def _cycle(names, rng):
    """Endless shuffled cycle: every bot type gets the same number of runs (+-1)."""
    while True:
        deck = list(names)
        rng.shuffle(deck)
        yield from deck


def assign_ips(runs, ip_pool, seed):
    """Give every run its own host address from ip_pool (never the network or broadcast address)."""
    net = ipaddress.IPv4Network(ip_pool)
    usable = max(0, net.num_addresses - 2)
    if usable < len(runs):
        raise ValueError(f"--ip-pool {ip_pool} has {usable} usable addresses but the plan has {len(runs)} runs")
    offsets = random.Random(seed).sample(range(1, usable + 1), len(runs))
    return [replace(r, src_ip=str(net[o])) for r, o in zip(runs, offsets, strict=True)]


def plan(hours=8, seed=42, attack_ratio=ATTACK_RATIO, concurrency=CONCURRENCY, bots=None, ip_pool=None):
    """Return a deterministic list of PlannedRun covering ~`hours` of wall time.

    At most `concurrency` runs overlap. `bots` optionally overrides discovery:
    {"attackers": [...], "benign": [...]}. Raises ValueError if ip_pool is too small.
    """
    bots = bots if bots is not None else discover()
    attackers, benign = bots.get("attackers", []), bots.get("benign", [])
    if not attackers and not benign:
        return []
    rng = random.Random(seed)
    decks = {True: _cycle(attackers, rng), False: _cycle(benign, rng)}
    budget = hours * 3600.0
    free = [float(s) for s in range(max(1, concurrency))]  # when each slot is next free (staggered start)
    runs = []
    while free[0] < budget:
        start = heapq.heappop(free)
        want_attack = rng.random() < attack_ratio
        if not (attackers if want_attack else benign):  # one group missing: fall back to the other
            want_attack = bool(attackers)
        name = next(decks[want_attack])
        duration = rng.randint(MIN_DUR, MAX_DUR)
        rate = round(rng.uniform(*RATES[want_attack]), 3)
        runs.append(PlannedRun(len(runs), name, want_attack, f"{name}-{len(runs)}-{seed}",
                               round(start, 1), duration, rate, rng.randrange(2**31)))
        heapq.heappush(free, start + duration + rng.uniform(0.5, 3.0))
    return assign_ips(runs, ip_pool, seed) if ip_pool else runs


def events_per_action(name):
    try:
        return getattr(importlib.import_module(f"bots.{name}"), "EVENTS_PER_ACTION", 1.0)
    except ModuleNotFoundError:
        return 1.0


def expected_events(runs):
    """{bot name: expected log events}, from duration * rate * events-per-action."""
    totals = {}
    for r in runs:
        totals[r.name] = totals.get(r.name, 0.0) + r.duration * r.rate * events_per_action(r.name)
    return totals


_children = set()


def _run_process(cmd, timeout, **_):
    """subprocess.run, but a timeout or shutdown sends SIGTERM first so the bot can write its label."""
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        _children.add(proc)
        try:
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise
        finally:
            _children.discard(proc)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _ip(action, ip, iface, runner):
    return runner(["ip", "addr", action, f"{ip}/32", "dev", iface], capture_output=True, text=True, timeout=10)


def _execute(run, labels_dir, iface, runner):
    """Configure the run's address, run the bot, remove the address. Returns (ok, last output line)."""
    cmd = [sys.executable, "-m", "bots", run.name, "--bot-id", run.bot_id,
           "--rate", str(run.rate), "--duration", str(run.duration),
           "--seed", str(run.seed), "--labels-dir", str(labels_dir)]
    if run.src_ip:
        cmd += ["--src-ip", run.src_ip]
        added = _ip("add", run.src_ip, iface, runner)
        if added.returncode != 0:
            return False, f"ip addr add {run.src_ip} failed: {added.stderr.strip()}; run skipped"
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=run.duration + 120)
        ok = proc.returncode == 0
        lines = (proc.stdout if ok else proc.stderr).strip().splitlines()
        return ok, lines[-1] if lines else ""
    finally:
        if run.src_ip:
            removed = _ip("del", run.src_ip, iface, runner)
            if removed.returncode != 0:
                print(f"warning: ip addr del {run.src_ip} failed: {removed.stderr.strip()}", flush=True)


def launch(run, labels_dir, t0, iface="eth0", runner=_run_process, stop=None):
    """Wait for the run's start offset, then run the bot subprocess. Never raises."""
    stop = stop or threading.Event()
    if stop.wait(max(0.0, t0 + run.start - time.monotonic())):
        return False
    print(f"[+{time.monotonic() - t0:8.1f}s] launch {run.bot_id} ip={run.src_ip or '-'} "
          f"dur={run.duration}s rate={run.rate}", flush=True)
    try:
        ok, detail = _execute(run, labels_dir, iface, runner)
    except Exception as e:  # keep going no matter what
        ok, detail = False, f"{type(e).__name__}: {e}"
    print(f"[+{time.monotonic() - t0:8.1f}s] done   {run.bot_id} {'OK' if ok else 'FAIL'} {detail}", flush=True)
    return ok


def _dry_run(runs):
    for r in runs:
        print(f"{r.start:9.1f}s  {r.name:<28} dur={r.duration:3d}s rate={r.rate} seed={r.seed} "
              f"ip={r.src_ip or '-'} {'ATTACK' if r.is_attack else 'normal'}")
    totals = expected_events(runs)
    attack = sum(v for k, v in totals.items() if k.startswith("attackers."))
    total = sum(totals.values())
    print("expected events per type:")
    for name in sorted(totals):
        print(f"  {name:<28} {totals[name]:9.0f}")
    share = attack / total if total else 0.0
    print(f"expected events: total={total:.0f} normal={total - attack:.0f} ({1 - share:.0%}) "
          f"attack={attack:.0f} ({share:.0%})")
    n_attack = sum(r.is_attack for r in runs)
    print(f"planned {len(runs)} runs: {len(runs) - n_attack} normal, {n_attack} attack")


def _run_all(runs, labels_dir, iface, concurrency):
    stop = threading.Event()

    def on_sigterm(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_sigterm)
    t0 = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=concurrency)
    futures = [pool.submit(launch, r, labels_dir, t0, iface, _run_process, stop) for r in runs]
    try:
        return [f.result() for f in futures]
    except KeyboardInterrupt:
        print("stopping: asking running bots to write their labels", flush=True)
        stop.set()
        for proc in list(_children):
            proc.terminate()
        return [f.done() and f.result() for f in futures]
    finally:
        pool.shutdown(wait=True)  # lets every worker remove its address


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--hours", type=float, default=8)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--attack-ratio", type=float, default=ATTACK_RATIO, help="share of RUNS that attack")
    p.add_argument("--concurrency", type=int, default=CONCURRENCY)
    p.add_argument("--labels-dir", default="data/labels")
    p.add_argument("--ip-pool", help="CIDR to take one source address per run from, e.g. 172.30.64.0/18")
    p.add_argument("--iface", default="eth0")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    concurrency = max(1, args.concurrency)
    if not args.ip_pool:
        print("WARNING: no --ip-pool. All bots share one source IP, so labels are unreliable when runs "
              "overlap. Forcing concurrency 1.", file=sys.stderr, flush=True)
        concurrency = 1
    try:
        runs = plan(args.hours, args.seed, args.attack_ratio, concurrency, ip_pool=args.ip_pool)
    except ValueError as e:
        p.error(str(e))
    if args.dry_run:
        _dry_run(runs)
        return 0

    results = _run_all(runs, args.labels_dir, args.iface, concurrency)
    ok = sum(results)
    n_attack = sum(r.is_attack for r in runs)
    print(f"summary: total={len(runs)} normal={len(runs) - n_attack} attack={n_attack} "
          f"succeeded={ok} failed={len(runs) - ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

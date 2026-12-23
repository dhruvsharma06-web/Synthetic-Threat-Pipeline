"""Per-source-IP, time-window features (CONTRACT C1, PRD "Features").

Tumbling windows of 1, 5 and 15 minutes. One feature row per (src_ip, window_end, window).
Excludes event codes and the IP value itself — both leak the label (PRD "Not used").
A window's label is 1 if it holds any attack event, 0 if all its labelled events are
normal, else None (unlabelled → never trained on).

Training and live scoring both call build(), so the features can't drift apart. Payload
signals are averaged per event, not summed: a live window is scored while it is still
filling, and a sum would mostly say how full it is. For the same reason the training table
also holds each window as it looked part-filled (complete = False).
"""
import math
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime

import pandas as pd

WINDOWS = {"1min": 60, "5min": 300, "15min": 900}
META = ["src_ip", "window", "window_end", "last_event", "services", "sources", "label", "attack_type", "complete"]
FEATURES = [
    # volume
    "events", "events_per_min", "distinct_usernames", "distinct_passwords", "distinct_urls", "distinct_payloads",
    # outcome
    "failed_login_ratio", "http_error_ratio", "success_after_fail",
    # timing
    "iat_mean", "iat_std", "burstiness",
    # payload (mean per event)
    "payload_len_mean", "payload_special", "payload_sql_kw", "payload_traversal", "payload_shell_meta",
    "payload_encoded",
]
# No count of services or ports, though the PRD lists them: every attack bot hits one service and normal
# bots hit several, so a model learns "several = normal" and an attacker could hide by attacking more.
SQL_KW = re.compile(r"\b(?:select|union|or|and|drop|insert|sleep|benchmark)\b|--|#", re.I)
SHELL_META = re.compile(r"[;&|`$><]")
SPECIAL = re.compile(r"[^\w\s]|_")
_PAYLOAD_COLS = ("payload_special", "payload_sql_kw", "payload_traversal", "payload_shell_meta", "payload_encoded")


def epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def window_end(t, seconds):
    """Windows are (start, end]: an event exactly on a boundary closes the earlier window."""
    return math.ceil(t / seconds) * seconds


def _iso(t):
    return datetime.fromtimestamp(t, UTC).isoformat()


def _payload_signals(e):
    # user names are attacker-controlled text too (SQL injection into a login form)
    text = " ".join(str(x) for x in (e.get("payload"), e.get("username")) if x)
    if not text:
        return (0, 0, 0, 0, 0)
    return (len(SPECIAL.findall(text)), len(SQL_KW.findall(text)), text.count("../") + text.count("..\\"),
            len(SHELL_META.findall(text)), int(e.get("encoded_chars") or 0))


def _url(e):
    if e["service"] != "http" or not e.get("payload"):
        return None
    parts = str(e["payload"]).split(" ", 2)
    return parts[1].split("?", 1)[0] if len(parts) > 1 else None


def _distinct(rows, key):
    return len({v for r in rows if (v := r.get(key)) is not None})


def _window_row(items, seconds):
    """items: [(epoch, event, payload_signals, url)] sorted by time, all from one IP and window."""
    rows = [i[1] for i in items]
    n = len(rows)
    gaps = [b[0] - a[0] for a, b in zip(items, items[1:], strict=False)]
    mean = sum(gaps) / len(gaps) if gaps else 0.0
    std = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps)) if gaps else 0.0
    kinds = [r["event"] for r in rows]
    failed, ok = kinds.count("login_fail"), kinds.count("login_ok")
    codes = [int(r["status_code"]) for r in rows if r.get("status_code") is not None]
    payloads = [str(r["payload"]) for r in rows if r.get("payload")]
    first_fail = kinds.index("login_fail") if failed else n

    out = {
        "events": n,
        "events_per_min": n / (seconds / 60),
        "distinct_usernames": _distinct(rows, "username"),
        "distinct_passwords": _distinct(rows, "password_hash"),
        "distinct_urls": len({i[3] for i in items if i[3]}),
        "distinct_payloads": len(set(payloads)),
        "failed_login_ratio": failed / (failed + ok) if failed + ok else 0.0,
        "http_error_ratio": sum(c >= 400 for c in codes) / len(codes) if codes else 0.0,
        "success_after_fail": int("login_ok" in kinds[first_fail:]),
        "iat_mean": mean,
        "iat_std": std,
        "burstiness": std / mean if mean else 0.0,
        "payload_len_mean": sum(map(len, payloads)) / n,
    }
    for k, col in enumerate(_PAYLOAD_COLS):
        out[col] = sum(i[2][k] for i in items) / n

    labels = [r["label"] for r in rows if r.get("label") is not None]
    types = Counter(r["attack_type"] for r in rows if r.get("label") == 1 and r.get("attack_type"))
    out["label"] = (1 if 1 in labels else 0) if labels else None
    out["attack_type"] = types.most_common(1)[0][0] if types else None
    out["services"] = ",".join(sorted({r["service"] for r in rows if r["service"]}))
    out["sources"] = ",".join(sorted({r["source"] for r in rows if r.get("source")}))
    out["last_event"] = rows[-1]["ts"]
    return out


def _partial_sizes(n):
    """1, 2, 4, 8 ... events: the stages at which a live window has already been scored."""
    return [2**k for k in range(n.bit_length()) if 2**k < n]


def build(events, since=None, partial=False):
    """events: list[dict] (post label_join) -> DataFrame of feature rows.

    since: epoch seconds; skip windows whose newest event is older (live scoring only needs
    the windows that just changed).
    partial: add rows for the same windows while they were filling (training only).
    """
    by_ip = defaultdict(list)
    for e in events:
        if e.get("src_ip"):
            by_ip[e["src_ip"]].append((epoch(e["ts"]), e, _payload_signals(e), _url(e)))
    out = []
    for ip in sorted(by_ip):
        items = sorted(by_ip[ip], key=lambda i: i[0])
        for name, seconds in WINDOWS.items():
            groups = defaultdict(list)
            for i in items:
                groups[window_end(i[0], seconds)].append(i)
            for wend, group in groups.items():
                if since is not None and group[-1][0] < since:
                    continue
                for size in [*(_partial_sizes(len(group)) if partial else []), len(group)]:
                    row = _window_row(group[:size], seconds)
                    row.update(src_ip=ip, window=name, window_end=_iso(wend), complete=size == len(group))
                    out.append(row)
    if not out:
        return pd.DataFrame()
    return pd.DataFrame(out)[META + FEATURES]

"""Attach ground-truth labels to events by joining on src_ip + time window (CONTRACT C2).

A label row (bot_id,label,attack_type,t_start,t_end,src_ip) claims every event whose
src_ip matches and whose ts falls in [t_start, t_end]. An event no bot claims stays
unlabelled (label=None) and is NEVER defaulted to 0 — that was the v1 flaw. When two
rows claim the same event, an attack row (label=1) wins over a normal one, and the clash
is counted: with one IP per bot run it should never happen.
"""
import csv
import glob
import os
from datetime import datetime, timedelta

# vsftpd and Apache log whole seconds (rounded down), so a run's first events can carry a
# timestamp just before t_start; the last ones can be logged just after the bot stops.
SLACK_BEFORE = timedelta(seconds=1)
SLACK_AFTER = timedelta(seconds=2)


def _parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def load_labels(labels_dir):
    rows = []
    for path in sorted(glob.glob(os.path.join(labels_dir, "*.csv"))):
        with open(path, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                r["_start"] = _parse_ts(r["t_start"]) - SLACK_BEFORE
                r["_end"] = _parse_ts(r["t_end"]) + SLACK_AFTER
                r["label"] = int(r["label"])
                rows.append(r)
    # attack rows last, so they overwrite a normal match for the same event
    rows.sort(key=lambda r: r["label"])
    return rows


def join(events, labels_dir):
    """Fill label/attack_type/bot_id on each event in place; return (events, stats)."""
    by_ip = {}
    for lr in load_labels(labels_dir):
        by_ip.setdefault(lr["src_ip"], []).append(lr)
    labelled = conflicts = 0
    for e in events:
        rows = by_ip.get(e["src_ip"])
        if not rows:
            continue
        ts = _parse_ts(e["ts"])
        claims = [lr for lr in rows if lr["_start"] <= ts <= lr["_end"]]
        if not claims:
            continue
        lr = claims[-1]
        e["label"], e["attack_type"], e["bot_id"] = lr["label"], lr["attack_type"] or None, lr["bot_id"]
        labelled += 1
        conflicts += len({(c["label"], c["attack_type"]) for c in claims}) > 1
    return events, {"labelled": labelled, "conflicts": conflicts}

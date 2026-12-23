"""Build the labelled dataset: parse every log -> join labels -> features -> Parquet+CSV + data card.

Usage: python -m pipeline.dataset                 (paths from config.yaml / env: LOG_DIR, DATA_DIR, LABELS_DIR)
       python -m pipeline.dataset --export DIR    (copy of the built dataset that is safe to share)
"""
import argparse
import glob
import hashlib
import hmac
import json
import os
import secrets
from collections import Counter
from datetime import UTC, datetime

import pandas as pd
import yaml

from pipeline import features, label_join
from pipeline.parsers import BY_JOB, base

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_TYPES = ["ssh_brute", "ssh_postlogin", "ftp_brute", "ftp_upload", "sqli", "xss", "dirscan", "traversal", "cmdi"]
TARGET_EVENTS, TARGET_PER_TYPE = 100_000, 1_000  # PRD acceptance

_FILES = {
    "cowrie": "cowrie.json*",
    "vsftpd": "vsftpd.log*",
    "dvwa": "*access*.log*",
    "sar2html": "*access*.log*",
    "victim": "*.log*",
}


def _cfg():
    with open(os.path.join(ROOT, "config.yaml"), encoding="utf-8") as f:
        c = yaml.safe_load(f)
    data_dir = os.getenv("DATA_DIR", c["data_dir"])
    return (os.getenv("LOG_DIR", c["log_dir"]), data_dir,
            os.getenv("LABELS_DIR", os.path.join(data_dir, "labels")))


def parse_all(log_dir):
    events = []
    for job, pattern in _FILES.items():
        for path in sorted(glob.glob(os.path.join(log_dir, job, pattern))):
            events += BY_JOB[job](base.read_lines(path))
    return events


def data_card(events, stats, feat_df):
    by_label = Counter({"normal": 0, "attack": 0, "unlabelled": 0})
    by_source = {}
    by_type = Counter({t: 0 for t in ATTACK_TYPES})
    for e in events:
        name = {0: "normal", 1: "attack", None: "unlabelled"}[e["label"]]
        by_label[name] += 1
        by_source.setdefault(e["source"], Counter())[name] += 1
        if e["label"] == 1:
            by_type[e["attack_type"] or "other"] += 1
    note = ("Labels come from the bot ground-truth join, not string matching. "
            "Unlabelled events are captured traffic no bot claimed; they are never counted as normal.")
    if stats["conflicts"]:
        note += (f" WARNING: {stats['conflicts']} events were claimed by both classes or by two attack types, "
                 "so bot runs shared a source IP. Run the scheduler with --ip-pool.")
    windows = feat_df[feat_df["complete"].astype(bool)] if len(feat_df) else feat_df
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "events_total": len(events),
        "events_labelled": stats["labelled"],
        "label_conflicts": stats["conflicts"],
        "events_by_label": dict(by_label),
        "events_by_source": {s: sum(c.values()) for s, c in by_source.items()},
        "events_by_source_and_label": {s: dict(c) for s, c in by_source.items()},
        "attack_events_by_type": dict(by_type),
        "feature_rows": int(len(windows)),
        "feature_rows_by_window": windows["window"].value_counts().to_dict() if len(windows) else {},
        "partial_window_rows": int(len(feat_df) - len(windows)),
        "targets": {
            "labelled_events": {"target": TARGET_EVENTS, "value": stats["labelled"],
                                "met": stats["labelled"] >= TARGET_EVENTS},
            "events_per_attack_type": {"target": TARGET_PER_TYPE, "value": min(by_type[t] for t in ATTACK_TYPES),
                                       "met": all(by_type[t] >= TARGET_PER_TYPE for t in ATTACK_TYPES)},
        },
        "note": note,
    }


def _write(df, out_dir, name):
    df.to_parquet(os.path.join(out_dir, f"{name}.parquet"), index=False)
    df.to_csv(os.path.join(out_dir, f"{name}.csv"), index=False)


def build(log_dir=None, data_dir=None, labels_dir=None):
    log_dir, data_dir, labels_dir = (log_dir, data_dir, labels_dir) if log_dir else _cfg()
    events, stats = label_join.join(parse_all(log_dir), labels_dir)
    # reindex: with no events the tables are still written, empty, so an older build can't be trained on
    feat_df = features.build(events, partial=True).reindex(columns=features.META + features.FEATURES)
    os.makedirs(data_dir, exist_ok=True)
    _write(pd.DataFrame(events, columns=base.SCHEMA_KEYS), data_dir, "events")
    _write(feat_df, data_dir, "features")
    card = data_card(events, stats, feat_df)
    with open(os.path.join(data_dir, "data_card.json"), "w", encoding="utf-8") as f:
        json.dump(card, f, indent=2)
    print(json.dumps(card, indent=2))
    return card


def export(data_dir, out_dir, key=None):
    """Copy the dataset with every source IP replaced by a keyed hash.

    Keyed, because a plain hash of an IPv4 address is reversed by trying all 4 billion. The key is
    thrown away, so rows of one IP still group together but nobody can get the IP back. The events'
    free text (user names, payloads) is left out: it can hold addresses and credentials.
    """
    if os.path.abspath(out_dir) == os.path.abspath(data_dir):
        raise SystemExit("export needs its own folder, not the data folder")
    key = key or secrets.token_bytes(32)
    os.makedirs(out_dir, exist_ok=True)
    for name, drop in (("features", []), ("events", ["username", "password_hash", "payload"])):
        df = pd.read_parquet(os.path.join(data_dir, f"{name}.parquet")).drop(columns=drop)
        df["src_ip"] = df["src_ip"].map(
            lambda ip: hmac.new(key, str(ip).encode(), hashlib.sha256).hexdigest()[:16], na_action="ignore")
        _write(df, out_dir, name)
    print(f"anonymised dataset written to {out_dir}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--export", metavar="DIR", help="write an anonymised copy of the built dataset to DIR")
    args = p.parse_args()
    if args.export:
        export(_cfg()[1], args.export)
    else:
        build()

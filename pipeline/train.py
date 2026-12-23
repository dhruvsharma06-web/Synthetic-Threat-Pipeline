"""Train and compare attack detectors on the feature table (CONTRACT C6, PRD "ML").

features.parquet -> time split -> tune on the older part -> score once on the newest part ->
joblib bundle + model card. Two stages: attack / normal, then attack type for flagged windows.

What keeps the scores honest:
  - The test set is the newest 30% of time. A window that overlaps the training period, or an IP
    (= bot run) that was trained on, is not tested on: 1/5/15-minute windows share events.
  - Models, settings and the alert threshold are chosen by cross-validation inside the training
    part. The test set picks nothing.
  - The headline scores count finished windows. Models also train on, and the threshold also has to
    hold for, the same windows while they were filling, because that is what live scoring sees.
  - Only labelled windows train. Unlabelled captured traffic is used for the cross-source check.

Run: python -m pipeline.train [--with-public]   (paths from config.yaml / env: DATA_DIR, MODEL_DIR)
"""
import argparse
import glob
import hashlib
import json
import os
import platform
import sys
import time
import warnings
from datetime import UTC, datetime
from ipaddress import ip_address

import joblib
import numpy as np
import pandas as pd
import sklearn
from lightgbm import LGBMClassifier
from sklearn.base import clone
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from pipeline import scorer
from pipeline.dataset import ATTACK_TYPES
from pipeline.features import FEATURES, META, WINDOWS
from pipeline.parsers import base

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V1_FEATURES = ["events", "failed_login_ratio", "iat_mean"]  # the old 3-feature detector, as a floor
SEED = 42
TEST_FRAC = 0.3      # newest 30% of windows
CV_FOLDS = 5
MIN_LABELLED = 10
MIN_TYPE_ROWS = 5    # training windows an attack type needs before the type model learns it
MAX_FPR = 0.02       # PRD target; also the ceiling when choosing the alert threshold
TARGETS = {
    "attack_recall": (">=", 0.95),
    "attack_precision": (">=", 0.90),
    "false_positive_rate": ("<=", MAX_FPR),
    "attack_type_macro_f1": (">=", 0.85),
    "scoring_latency_ms": ("<=", 50),
}


def _cfg():
    import yaml
    with open(os.path.join(ROOT, "config.yaml"), encoding="utf-8") as f:
        c = yaml.safe_load(f)
    return (os.getenv("DATA_DIR", c["data_dir"]), os.getenv("MODEL_DIR", c["model_dir"]))


def feature_cols(df):
    return [c for c in FEATURES if c in df.columns]


# ---------- time-ordered, non-overlapping splits ----------

def _bounds(df):
    ends = pd.to_datetime(df["window_end"], utc=True, format="ISO8601")
    return ends - pd.to_timedelta(df["window"].map(WINDOWS), unit="s"), ends


def _after(df, starts, train_mask, cut):
    """Rows that begin at/after `cut` and come from IPs the training rows never saw."""
    later = starts >= cut
    unseen = later & ~df["src_ip"].isin(set(df.loc[train_mask, "src_ip"]))
    # One IP doing everything (no --ip-pool) leaves nothing unseen. Report that instead of an empty set.
    return (unseen, True) if unseen.sum() >= 0.5 * later.sum() else (later, False)


def time_split(df):
    """(train, test): the oldest windows train, the newest TEST_FRAC test, sharing no events."""
    df = df.sort_values("window_end").reset_index(drop=True)
    starts, ends = _bounds(df)
    cut = ends.sort_values().iloc[max(0, int(len(df) * (1 - TEST_FRAC)) - 1)]
    train = ends <= cut
    test, disjoint = _after(df, starts, train, cut)
    tr, te = df[train].reset_index(drop=True), df[test].reset_index(drop=True)
    tr.attrs["run_disjoint"] = disjoint
    return tr, te


def _folds(df, n=CV_FOLDS):
    """Expanding time folds with the same no-overlap rule as time_split."""
    starts, ends = _bounds(df)
    cuts = ends.sort_values().iloc[[int(len(df) * k / (n + 1)) - 1 for k in range(1, n + 2)]].tolist()
    out = []
    for a, b in zip(cuts, cuts[1:], strict=False):
        tr = ends <= a
        va, _ = _after(df, starts, tr, a)
        va &= ends <= b
        if df.loc[tr, "label"].nunique() == 2 and va.any():
            out.append((np.flatnonzero(tr), np.flatnonzero(va)))
    return out


# ---------- metrics ----------

def _r(x):
    return None if x is None or not np.isfinite(x) else round(float(x), 4)


def _scores(y, pred, proba=None):
    y, pred = np.asarray(y), np.asarray(pred)
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=[0, 1], zero_division=0)
    (tn, fp), (fn, tp) = cm = confusion_matrix(y, pred, labels=[0, 1])
    both = proba is not None and len(set(y)) == 2
    per_class = {}
    for i, name in enumerate(("normal", "attack")):
        side = None if not both else average_precision_score(y == i, proba if i else 1 - proba)
        # a class with no test rows was not measured; zero would read as a failure
        per_class[name] = {"precision": _r(p[i]) if s[i] else None, "recall": _r(r[i]) if s[i] else None,
                           "f1": _r(f[i]) if s[i] else None, "pr_auc": _r(side), "support": int(s[i])}
    a = per_class["attack"]
    return {
        "precision": a["precision"], "recall": a["recall"], "f1": a["f1"],
        "fpr": _r(fp / (fp + tn)) if fp + tn else None,
        "roc_auc": _r(roc_auc_score(y, proba)) if both else None,
        "pr_auc": a["pr_auc"],
        "per_class": per_class,
        "confusion": cm.tolist(),  # [[tn, fp], [fn, tp]]
        "support_pos": int(y.sum()), "support_total": int(len(y)),
    }


def _f1_fpr(y, pred):
    tp, fp = ((pred == 1) & (y == 1)).sum(), ((pred == 1) & (y == 0)).sum()
    fn, tn = ((pred == 0) & (y == 1)).sum(), ((pred == 0) & (y == 0)).sum()
    return 2 * tp / max(1, 2 * tp + fp + fn), fp / max(1, fp + tn)


# ---------- models ----------

def _rules_baseline(df):
    """Hand-written detector, the floor every learned model must clear: more than 10 failed logins
    in 5 minutes, or a clear injection/traversal payload, or mostly HTTP errors."""
    failed = df["failed_login_ratio"] * df["events_per_min"] * 5
    return ((failed > 10) | (df["payload_sql_kw"] > 0) | (df["payload_traversal"] > 0)
            | (df["payload_shell_meta"] >= 1) | ((df["http_error_ratio"] >= 0.5) & (df["events"] >= 5))
            ).astype(int).to_numpy()


def _models():
    """name -> candidate settings, tuned by time-series CV."""
    lgbm = {"class_weight": "balanced", "random_state": SEED, "deterministic": True, "force_row_wise": True,
            "n_jobs": 1, "verbose": -1}
    forest = {"class_weight": "balanced", "random_state": SEED, "n_jobs": -1}
    return {
        "logreg": [make_pipeline(StandardScaler(), LogisticRegression(C=c, max_iter=2000, class_weight="balanced"))
                   for c in (0.1, 1.0, 10.0)],
        "random_forest": [RandomForestClassifier(n_estimators=200, min_samples_leaf=leaf, **forest)
                          for leaf in (1, 5)],
        "lightgbm": [LGBMClassifier(n_estimators=n, num_leaves=leaves, learning_rate=lr, **lgbm)
                     for n, leaves, lr in ((200, 15, 0.05), (300, 31, 0.05))],
    }


def _fit(model, X, y, extra=None):
    """Clone and fit; `extra` = (X, y) of public rows, which are only ever trained on."""
    if extra is not None:
        X, y = pd.concat([X, extra[0]], ignore_index=True), pd.concat([y, extra[1]], ignore_index=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", sklearn.exceptions.ConvergenceWarning)
        return clone(model).fit(X, y)


def _threshold(y, p):
    """Best-F1 threshold among those that keep false alarms within MAX_FPR; ties go nearest 0.5."""
    # The even grid gives round numbers; the scores themselves cover models that bunch up near 0 or 1.
    grid = np.round(np.linspace(0.05, 0.95, 91), 2)
    scores = np.quantile(p, np.linspace(0, 1, 501), method="nearest")
    options = []
    for t in np.unique(np.concatenate([grid, scores])):
        f1, fpr = _f1_fpr(y, (p >= t).astype(int))
        options.append((fpr <= MAX_FPR, round(f1, 6), -abs(t - 0.5), float(t)))
    ok, _, _, t = max(options)
    return t if ok else float(np.nextafter(p.max(), 2))  # nothing meets the ceiling: flag nothing


def _tune(candidates, X, y, folds, extra):
    """Best candidate by F1 on pooled out-of-fold predictions -> (model, cv_f1, threshold)."""
    best = None
    for model in candidates:
        ys, ps = [], []
        for tr, va in folds:
            ps.append(_fit(model, X.iloc[tr], y.iloc[tr], extra).predict_proba(X.iloc[va])[:, 1])
            ys.append(y.iloc[va].to_numpy())
        if not ys:
            return candidates[0], None, 0.5
        yy, pp = np.concatenate(ys), np.concatenate(ps)
        t = _threshold(yy, pp)
        f1, _ = _f1_fpr(yy, (pp >= t).astype(int))
        if best is None or f1 > best[1]:
            best = (model, f1, t)
    return best


def _type_names(model, X, services):
    return [t or "undetermined" for t, _ in scorer.predict_types(model, X, services)]


def _end_to_end_f1(model, te, cols, flagged):
    """Macro F1 over attack types for what a user sees: a missed attack counts against its type, and
    a false alarm counts against the type it was given."""
    truth = te["attack_type"].where(te["label"] == 1, "normal").fillna("undetermined")
    pred = np.array(["normal"] * len(te), dtype=object)
    if flagged.any():
        pred[flagged] = _type_names(model, te[cols][flagged].fillna(0), te["services"][flagged])
    if not (te["label"] == 1).any():
        return None
    types = sorted((set(truth) | set(pred)) - {"normal", "undetermined"})
    if not types:
        return None
    return _r(precision_recall_fscore_support(truth, pred, labels=types, average="macro", zero_division=0)[2])


def _type_model(tr, te, cols):
    """Second stage: which attack is it? Trained and judged on attack windows only."""
    tr, te = tr[(tr["label"] == 1) & tr["attack_type"].notna()], te[(te["label"] == 1) & te["attack_type"].notna()]
    counts = tr.loc[tr["complete"], "attack_type"].value_counts()
    known = sorted(counts[counts >= MIN_TYPE_ROWS].index)
    if len(known) < 2:
        return None, {"status": "not_trained", "labels": known,
                      "note": f"Needs two or more attack types with {MIN_TYPE_ROWS}+ training windows each."}
    tr = tr[tr["attack_type"].isin(known)]
    model = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=SEED, n_jobs=-1)
    model.fit(tr[cols], tr["attack_type"])
    info = {"status": "trained", "labels": known, "macro_f1": None, "per_class": {}, "confusion": None,
            "untrained_types": sorted(set(counts.index) - set(known)),
            "untested_types": sorted(set(ATTACK_TYPES) - set(te["attack_type"]))}
    if len(te):
        # every type counts in the average, including ones the model never learned
        pred = _type_names(model, te[cols], te["services"])
        labels = sorted(set(known) | set(te["attack_type"]) | set(pred))
        p, r, f, s = precision_recall_fscore_support(te["attack_type"], pred, labels=labels, zero_division=0)
        info["per_class"] = {t: {"precision": _r(p[i]), "recall": _r(r[i]), "f1": _r(f[i]), "support": int(s[i])}
                             if s[i] else {"precision": None, "recall": None, "f1": None, "support": 0}
                             for i, t in enumerate(labels)}
        info["macro_f1"] = _r(np.mean([f[i] for i in range(len(labels)) if s[i]]))
        info["labels"] = labels
        info["confusion"] = confusion_matrix(te["attack_type"], pred, labels=labels).tolist()
    return model, info


# ---------- reporting ----------

def _explain(model, X, y, cols):
    """What drives the model: SHAP, or permutation importance if SHAP can't handle it."""
    X = X.sample(min(len(X), 300), random_state=SEED)
    y = y.loc[X.index]
    try:
        import shap
        if hasattr(model, "steps"):  # scaled linear model: SHAP values have a closed form
            z = model[:-1].transform(X)
            vals = np.abs(model[-1].coef_[0] * (z - z.mean(axis=0))).mean(axis=0)
        else:
            sv = shap.TreeExplainer(model).shap_values(X)
            sv = np.asarray(sv[1] if isinstance(sv, list) else sv)
            vals = np.abs(sv[..., 1] if sv.ndim == 3 else sv).mean(axis=0)
        method = "shap"
    except Exception as e:  # explanation is a report, not a reason to lose the trained model
        print(f"[warn] SHAP failed ({type(e).__name__}: {e}); using permutation importance", file=sys.stderr)
        vals = permutation_importance(model, X, y, n_repeats=5, random_state=SEED, scoring="f1").importances_mean
        method = "permutation_importance"
    top = sorted(zip(cols, vals, strict=True), key=lambda kv: -kv[1])[:10]
    return {"method": method, "top_features": {k: _r(v) for k, v in top}}


def _cross_source(df, model, cols, threshold):
    """Trained on bots, tried on captured Cowrie sessions nobody labelled."""
    real = df[df["label"].isna() & (df["sources"] == "cowrie") & df["complete"]]
    if real.empty:
        return {"status": "no_unlabelled_cowrie_data"}
    p = model.predict_proba(real[cols].fillna(0))[:, 1]
    ips = int(real["src_ip"].nunique())
    note = ("Share of captured, unlabelled Cowrie windows the bot-trained model flags. It approximates "
            "recall only if that traffic is all hostile; precision cannot be measured without labels.")
    if all(ip_address(ip).is_private for ip in real["src_ip"].unique()):
        note += " Every source IP here is private, so this is lab traffic, not attackers from the internet."
    return {"status": "measured", "windows": int(len(real)), "source_ips": ips,
            "flagged_rate": _r((p >= threshold).mean()), "note": note}


def _latency_ms(model_dir):
    """Median time to score one new event for an IP that already has a busy 15-minute window."""
    events = [base.event(ts=f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z", source="cowrie", service="ssh",
                         src_ip="10.0.0.1", dst_port=2222, event="login_fail", username=f"u{i % 9}")
              for i in range(1, 301)]
    since = events[-1]["ts"]
    scorer.score_events(events, model_dir=model_dir, since=since)  # warm up
    times = []
    for _ in range(20):
        t = time.perf_counter()
        scorer.score_events(events, model_dir=model_dir, since=since)
        times.append((time.perf_counter() - t) * 1000)
    return _r(np.median(times))


def _targets(values):
    out = {}
    for name, (op, target) in TARGETS.items():
        v = values.get(name)
        met = None if v is None else bool(v >= target if op == ">=" else v <= target)
        out[name] = {"target": target, "op": op, "value": v, "met": met}
    return out


def _load_public(data_dir):
    frames = [pd.read_parquet(p) for p in sorted(glob.glob(os.path.join(data_dir, "public", "*.parquet")))]
    if not frames:
        raise SystemExit(f"--with-public: nothing in {data_dir}/public — see docs/PUBLIC_DATASETS.md")
    df = pd.concat(frames, ignore_index=True)
    return df[df["label"].isin([0, 1])]


def _version(df, public):
    """Same data + seed + code settings -> same version."""
    h = hashlib.sha256(f"{SEED}|{sklearn.__version__}|{FEATURES}".encode())
    for d in (df, public):
        if d is not None:
            h.update(pd.util.hash_pandas_object(d.astype(str), index=False).to_numpy().tobytes())
    return h.hexdigest()[:12]


def _serial(model):
    """One window at a time is scored live; thread start-up would cost more than the work."""
    if model is not None and "n_jobs" in model.get_params():
        model.set_params(n_jobs=1)
    return model


def _save(model_dir, bundle, card):
    # Replace in one step: the live scorer reloads this file as soon as it changes.
    path = os.path.join(model_dir, "model.joblib")
    joblib.dump(bundle, path + ".tmp")
    os.replace(path + ".tmp", path)
    if card["status"] == "trained":
        latency = card["targets"]["scoring_latency_ms"]
        latency["value"] = _latency_ms(model_dir)
        latency["met"] = latency["value"] <= latency["target"]
    with open(os.path.join(model_dir, "model_card.json"), "w", encoding="utf-8") as f:
        json.dump(card, f, indent=2)
    print(json.dumps(card, indent=2))
    return card


def build(data_dir=None, model_dir=None, with_public=False):
    data_dir, model_dir = (data_dir, model_dir) if data_dir else _cfg()
    path = os.path.join(data_dir, "features.parquet")
    if not os.path.exists(path):
        raise SystemExit(f"no feature table at {path} — run `make dataset` first")
    df = pd.read_parquet(path)
    if missing := set(META + FEATURES) - set(df.columns):
        raise SystemExit(f"{path} was built by an older version (missing {sorted(missing)}) — run `make dataset`")
    if df.empty:
        raise SystemExit(f"{path} is empty: no log line was parsed. Collect traffic, then run `make dataset`")
    df["complete"] = df["complete"].astype(bool)
    public = _load_public(data_dir) if with_public else None
    labelled = df[df["label"].isin([0, 1])].copy()
    labelled["label"] = labelled["label"].astype(int)
    cols = FEATURES
    os.makedirs(model_dir, exist_ok=True)

    trained_at = datetime.now(UTC).isoformat(timespec="seconds")
    version = _version(df, public)
    bundle = {"features": cols, "threshold": 0.5, "type_model": None, "version": version, "trained_at": trained_at}
    card = {
        "model_version": version,
        "trained_at": trained_at,
        "seed": SEED,
        "libraries": {"python": platform.python_version(), "scikit-learn": sklearn.__version__},
        "feature_rows_total": int(df["complete"].sum()),
        "labelled_rows": int(labelled["complete"].sum()),
        "label_balance": {("normal", "attack")[k]: int(v)
                          for k, v in labelled.loc[labelled["complete"], "label"].value_counts().items()},
        "public_training_rows": 0 if public is None else int(len(public)),
        "features": cols,
    }

    tr = te = None
    if labelled["complete"].sum() >= MIN_LABELLED and labelled["label"].nunique() == 2:
        tr, te = time_split(labelled)
    if tr is None or tr["label"].nunique() < 2 or not te["complete"].any():
        # Still ship an unsupervised detector, and say so, instead of crashing or faking a classifier.
        card.update(
            status="insufficient_labelled_data", best_model="isolation_forest",
            shipped_model="isolation_forest (unsupervised, no usable labels yet)",
            note=f"Needs both classes, {MIN_LABELLED}+ labelled windows, and data on both sides of the time split. "
                 "Run the bots (they write the ground-truth labels), rebuild the dataset, retrain.")
        iso = IsolationForest(random_state=SEED).fit(df[cols].fillna(0))
        return _save(model_dir, {**bundle, "model": iso, "kind": "isolation_forest"}, card)

    filling, te = te[~te["complete"]], te[te["complete"]].reset_index(drop=True)
    Xtr, ytr, Xte, yte = tr[cols].fillna(0), tr["label"], te[cols].fillna(0), te["label"]
    extra = None if public is None else (public[cols].fillna(0), public["label"].astype(int))
    folds = _folds(tr)

    done = tr["complete"]  # v1 knew finished windows only
    v1 = _fit(RandomForestClassifier(n_estimators=100, random_state=SEED), Xtr.loc[done, V1_FEATURES], ytr[done])
    iso = IsolationForest(random_state=SEED).fit(Xtr[ytr == 0])  # learns normal only: the unseen-attack check
    v1_proba = np.zeros(len(te))
    if 1 in v1.classes_:  # finished windows alone may hold a single class
        v1_proba = v1.predict_proba(Xte[V1_FEATURES])[:, list(v1.classes_).index(1)]
    results = {
        "baseline_rules": _scores(yte, _rules_baseline(te)),
        "baseline_v1_3feat": _scores(yte, v1.predict(Xte[V1_FEATURES]), v1_proba),
        "isolation_forest": _scores(yte, (iso.predict(Xte) == -1).astype(int)),
    }
    fitted = {}
    for name, candidates in _models().items():
        chosen, cv_f1, threshold = _tune(candidates, Xtr, ytr, folds, extra)
        model = _fit(chosen, Xtr, ytr, extra)
        proba = model.predict_proba(Xte)[:, 1]
        results[name] = {**_scores(yte, (proba >= threshold).astype(int), proba),
                         "cv_f1": _r(cv_f1), "threshold": threshold}
        fitted[name] = (model, threshold, -1.0 if cv_f1 is None else cv_f1)

    best = max(fitted, key=lambda n: fitted[n][2])
    model, threshold, _ = fitted[best]
    type_model, type_info = _type_model(tr, te, cols)
    if type_model is not None:
        flagged = model.predict_proba(Xte)[:, 1] >= threshold
        type_info["end_to_end_macro_f1"] = _end_to_end_f1(type_model, te, cols, flagged)
    early = None
    if len(filling):
        p = model.predict_proba(filling[cols].fillna(0))[:, 1]
        early = _scores(filling["label"], (p >= threshold).astype(int), p)
    score = results[best]

    def beats(baseline):
        a, b = score["f1"], results[baseline]["f1"]
        return None if a is None or b is None else a > b

    card.update({
        "status": "trained",
        "best_model": best,
        "chosen_by": ("cross-validated F1 on the training period" if folds
                      else "default (too little data to cross-validate)"),
        "threshold": threshold,
        "split": {"scheme": "time-ordered, no shared windows", "test_frac": TEST_FRAC, "cv_folds": len(folds),
                  "train_rows": int(done.sum()), "test_rows": int(len(te)),
                  "partial_train_rows": int((~done).sum()), "partial_test_rows": int(len(filling)),
                  "run_disjoint": bool(tr.attrs["run_disjoint"]),
                  # One run fills many overlapping windows, so these say how much evidence the scores rest on.
                  "test_attack_runs": int(te.loc[te["label"] == 1, "src_ip"].nunique()),
                  "test_normal_runs": int(te.loc[te["label"] == 0, "src_ip"].nunique()),
                  "train_until": tr["window_end"].max(), "test_until": te["window_end"].max()},
        "results": results,
        "partial_windows": early,  # the shipped model on the test windows while they were filling
        "beats_rules_baseline": beats("baseline_rules"),
        "beats_v1_baseline": beats("baseline_v1_3feat"),
        "attack_type_model": type_info,
        "cross_source": _cross_source(df, model, cols, threshold),
        "explainability": _explain(model, Xte, yte, cols),
        "targets": _targets({"attack_recall": score["recall"], "attack_precision": score["precision"],
                             "false_positive_rate": score["fpr"],
                             "attack_type_macro_f1": type_info.get("end_to_end_macro_f1")}),
        "leak_warning": ("F1 is close to 1.00. Treat this as a leak, or as bots that are too easy to tell apart, "
                         "until the features have been checked.") if (score["f1"] or 0) >= 0.995 else None,
        "note": "Scores come from bot traffic in the lab, not from real attackers.",
    })
    macro = card["targets"]["attack_type_macro_f1"]
    if macro["met"] and type_info.get("untested_types"):
        macro["met"] = None  # good on the types that were tested, unknown for the rest
    return _save(model_dir, {**bundle, "model": _serial(model), "kind": best, "threshold": threshold,
                             "type_model": _serial(type_model)}, card)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--with-public", action="store_true", help="also train (never test) on data/public/*.parquet")
    build(with_public=p.parse_args().with_public)

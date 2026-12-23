"""The one scoring path shared by the API and the tests (CONTRACT C5).

Events (common schema) -> window features (the same features.build the training set uses) -> the
trained bundle -> per-window alerts. Works for the supervised detector and for the IsolationForest
fallback, so the service runs even before the bots have labelled data.
"""
import os
import threading
from datetime import UTC, datetime

import numpy as np

from pipeline import features

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CACHE = {}  # path -> (mtime, bundle)
_LOCK = threading.Lock()


def model_dir_path(model_dir=None):
    if model_dir is None:
        import yaml
        with open(os.path.join(ROOT, "config.yaml"), encoding="utf-8") as f:
            model_dir = os.getenv("MODEL_DIR") or yaml.safe_load(f)["model_dir"]
    return model_dir if os.path.isabs(model_dir) else os.path.join(ROOT, model_dir)


def load_model(model_dir=None):
    """The trained bundle, or None if there is none for this code. Reloads when `make train` replaces the file."""
    path = os.path.join(model_dir_path(model_dir), "model.joblib")
    try:
        mtime = os.stat(path).st_mtime_ns
    except FileNotFoundError:
        return None
    with _LOCK:
        if _CACHE.get(path, (None,))[0] != mtime:
            import joblib
            bundle = joblib.load(path)
            unknown = sorted(set(bundle["features"]) - set(features.FEATURES))
            if unknown:  # trained by older code: scoring with it would fail on every request
                print(f"[warn] {path} needs features that no longer exist ({', '.join(unknown)}): retrain", flush=True)
                bundle = None
            _CACHE[path] = (mtime, bundle)
        return _CACHE[path][1]


def _severity(prediction, score):
    if not prediction:
        return "none"
    return "critical" if score >= 0.8 else "high" if score >= 0.5 else "medium"


def _predict(bundle, X):
    model, kind = bundle["model"], bundle["kind"]
    if kind == "isolation_forest":
        d = model.decision_function(X)              # 0 or below = anomaly
        return 1 / (1 + np.exp(10 * d)), (d <= 0).astype(int)
    p = model.predict_proba(X)[:, 1]
    return p, (p >= bundle.get("threshold", 0.5)).astype(int)


def _service_of(attack_type):
    prefix = attack_type.split("_", 1)[0]
    return prefix if prefix in ("ssh", "ftp") else "http"


def predict_types(model, X, services):
    """[(attack_type, confidence)] per row, limited to attacks possible on the services in that window.

    The features don't say which service was hit, and two failed SSH logins look just like two failed
    FTP logins, but the log does say. The confidence is
    the model's own probability, so it stays low when the real type is one it never learned.
    (None, None) if the model knows no attack on that service."""
    p = model.predict_proba(X)
    allowed = np.array([[_service_of(t) in s.split(",") for t in model.classes_] for s in services])
    p = np.where(allowed, p, 0.0)
    best = p.argmax(axis=1)
    return [(str(model.classes_[k]), round(float(row[k]), 4)) if row[k] > 0 else (None, None)
            for row, k in zip(p, best, strict=True)]


def score_events(events, model_dir=None, since=None):
    """events: list[dict] -> list of per-window alert dicts (attack windows have prediction=1).

    since: ISO timestamp; only score windows holding an event at or after it."""
    bundle = load_model(model_dir)
    if bundle is None:
        return []
    feats = features.build(events, since=features.epoch(since) if since else None)
    if feats.empty:
        return []
    X = feats[bundle["features"]].fillna(0)
    score, pred = _predict(bundle, X)

    types, type_conf = [None] * len(feats), [None] * len(feats)
    flagged = np.flatnonzero(pred)
    if bundle.get("type_model") is not None and len(flagged):
        found = predict_types(bundle["type_model"], X.iloc[flagged], feats["services"].iloc[flagged])
        for i, (name, confidence) in zip(flagged, found, strict=True):
            types[i], type_conf[i] = name, confidence

    now = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    out = []
    for i, r in enumerate(feats.to_dict("records")):
        s, flag = round(float(score[i]), 4), int(pred[i])
        out.append({
            "src_ip": r["src_ip"],
            "window": r["window"],
            "window_end": r["window_end"],
            "last_event": r["last_event"],
            "events": int(r["events"]),
            "services": r["services"].split(",") if r["services"] else [],
            "prediction": flag,
            "score": s,
            "confidence": s if flag else round(1 - s, 4),
            "attack_type": types[i],
            "type_confidence": type_conf[i],
            "model_kind": bundle["kind"],
            "severity": _severity(flag, s),
            "scored_at": now,
        })
    return out

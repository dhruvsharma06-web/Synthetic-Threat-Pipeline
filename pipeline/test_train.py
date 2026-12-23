"""Self-check for train.py — runs on a synthetic feature table, no containers, no real models kept."""
import joblib
import numpy as np
import pandas as pd
import pytest

from pipeline import features, scorer, train
from pipeline.parsers import base as schema


def _table(n=60, seed=0):
    """Separable toy data: attacks = high failed-login + SQL payload, normals = quiet."""
    rng = np.random.default_rng(seed)
    rows = []
    base = pd.Timestamp("2026-01-01T00:00:00Z")
    for i in range(n):
        attack = i % 2 == 0
        row = {c: float(rng.random()) for c in features.FEATURES}
        row["failed_login_ratio"] = rng.uniform(0.85, 1.0) if attack else rng.uniform(0, 0.2)
        row["events"] = rng.uniform(8, 20) if attack else rng.uniform(1, 4)
        row["payload_sql_kw"] = rng.integers(1, 5) if attack else 0
        row.update(src_ip=f"10.0.0.{i}", window_end=(base + pd.Timedelta(minutes=i)).isoformat(),
                   window="1min", last_event=(base + pd.Timedelta(minutes=i)).isoformat(),
                   services="ssh", sources="cowrie", label=1 if attack else 0, attack_type="sqli" if attack else None,
                   complete=True)
        rows.append(row)
    return pd.DataFrame(rows)


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    root = tmp_path_factory.mktemp("train")
    table = _table()
    table.to_parquet(root / "features.parquet", index=False)
    public = root / "public"
    public.mkdir()
    extra = table.tail(4).assign(
        src_ip="192.0.2.100", sources="cic-ids2017",
        window_end="2027-01-01T00:01:00+00:00", last_event="2027-01-01T00:00:30Z",
    )
    extra.to_parquet(public / "public.parquet", index=False)
    card = train.build(root, root / "m", with_public=True)
    return root, table, card


def test_trains_and_reports_metrics(trained):
    root, table, card = trained
    assert card["status"] == "trained"
    best = card["results"][card["best_model"]]
    baseline = card["results"]["baseline_rules"]
    assert card["beats_rules_baseline"] == (best["f1"] > baseline["f1"])
    assert "top_features" in card["explainability"]
    assert (root / "m" / "model.joblib").exists()
    assert (root / "m" / "model_card.json").exists()
    assert card["public_training_rows"] == 4
    assert card["split"]["test_rows"] == len(train.time_split(table)[1])
    assert card["split"]["test_until"] == table["window_end"].max()
    assert all(result["support_total"] == card["split"]["test_rows"] for result in card["results"].values())


def test_same_training_data_is_reproducible(trained):
    root, _, first = trained
    second = train.build(root, root / "repeat", with_public=True)
    assert first["model_version"] == second["model_version"]
    assert first["results"] == second["results"]


def _assert_disjoint(older, later):
    assert len(older) and len(later)
    starts = pd.to_datetime(later["window_end"]) - pd.to_timedelta(later["window"].map(features.WINDOWS), unit="s")
    assert starts.min() >= pd.to_datetime(older["window_end"]).max()
    assert set(older["src_ip"]).isdisjoint(later["src_ip"])


def test_time_split_and_folds_keep_time_and_ip_disjoint():
    df = _table().assign(window="5min")
    df.loc[1, "src_ip"] = df.loc[55, "src_ip"]
    df.loc[2, "src_ip"] = df.loc[21, "src_ip"]
    df = df.sample(frac=1, random_state=1)
    _assert_disjoint(*train.time_split(df))
    folds = train._folds(df)
    assert folds
    for older, later in folds:
        _assert_disjoint(df.iloc[older], df.iloc[later])


def test_single_shared_ip_reports_non_disjoint_split():
    older, later = train.time_split(_table().assign(src_ip="192.0.2.1"))
    assert len(later) and older.attrs["run_disjoint"] is False


@pytest.fixture(scope="module")
def fallback(tmp_path_factory):
    root = tmp_path_factory.mktemp("fallback")
    table = _table(n=20).assign(label=0, attack_type=None)
    table.to_parquet(root / "features.parquet", index=False)
    return root / "m", train.build(root, root / "m")


def test_one_class_degrades_gracefully(fallback):
    model_dir, card = fallback
    assert card["status"] == "insufficient_labelled_data"
    assert "isolation_forest" in card["shipped_model"]
    assert (model_dir / "model.joblib").exists()


@pytest.mark.parametrize("high_negative", [0.65, 0.98])
def test_threshold_caps_false_positives(high_negative):
    labels = np.array([0] * 100 + [1] * 2)
    scores = np.array([0.1] * 97 + [high_negative] * 3 + [0.99, 1.0])
    flagged = scores >= train._threshold(labels, scores)
    assert flagged[labels == 0].mean() <= 0.02
    assert flagged[labels == 1].all()


def test_metrics_for_an_unrepresented_class_are_missing():
    metrics = train._scores([0, 0], [0, 1])
    assert metrics["per_class"]["attack"] == dict(precision=None, recall=None, f1=None, pr_auc=None, support=0)


def test_missing_feature_columns_explain_how_to_rebuild(tmp_path):
    _table().drop(columns="distinct_urls").to_parquet(tmp_path / "features.parquet", index=False)
    with pytest.raises(SystemExit, match=r"missing.*distinct_urls.*make dataset"):
        train.build(tmp_path, tmp_path / "m")


def _events(ip):
    return [schema.event(ts="2026-01-01T00:00:25Z", src_ip=ip, service="ssh", event="login_fail")]


def test_isolation_scores_are_independent_of_batch(fallback):
    model_dir, _ = fallback
    mine = _events("192.0.2.1")
    single = scorer.score_events(mine, model_dir)
    batch = scorer.score_events(mine + _events("192.0.2.2") * 30, model_dir)
    assert len(single) == 3
    assert [(a["window"], a["score"], a["prediction"]) for a in single] == [
        (a["window"], a["score"], a["prediction"]) for a in batch if a["src_ip"] == "192.0.2.1"
    ]
    assert all((a["score"] >= 0.5) == (a["prediction"] == 1) for a in batch)


class BoundaryIsolationModel:
    def decision_function(self, windows):
        return np.zeros(len(windows))


def test_isolation_score_at_boundary_matches_prediction(tmp_path):
    joblib.dump({"kind": "isolation_forest", "features": features.FEATURES, "model": BoundaryIsolationModel()},
                tmp_path / "model.joblib")
    alerts = scorer.score_events(_events("192.0.2.1"), tmp_path)
    assert alerts and all((a["score"] >= 0.5) == (a["prediction"] == 1) for a in alerts)


def test_missed_attacks_and_false_alarms_lower_the_end_to_end_type_score():
    class Perfect:
        classes_ = np.array(["ftp_brute", "sqli"])

        def predict_proba(self, X):
            return np.column_stack([X["t"] == 0, X["t"] == 1]).astype(float)

    te = pd.DataFrame({"t": [0, 0, 1, 1, 1], "label": [1, 1, 1, 1, 0], "services": ["ftp"] * 2 + ["http"] * 3,
                       "attack_type": ["ftp_brute", "ftp_brute", "sqli", "sqli", None]})
    def f1(*flagged):
        return train._end_to_end_f1(Perfect(), te, ["t"], np.array(flagged, dtype=bool))
    assert f1(1, 1, 1, 1, 0) == 1.0
    assert f1(0, 0, 0, 0, 0) == 0.0
    assert f1(1, 1, 1, 1, 1) == pytest.approx(0.9)  # sqli: precision 2/3, recall 1


def test_empty_feature_table_is_refused(tmp_path):
    _table().head(0).to_parquet(tmp_path / "features.parquet", index=False)
    with pytest.raises(SystemExit, match="empty"):
        train.build(tmp_path, tmp_path / "m")


def test_false_alarm_of_a_type_not_in_the_test_set_still_costs():
    class SaysFtp:
        classes_ = np.array(["ftp_brute", "ssh_brute"])

        def predict_proba(self, X):
            return np.column_stack([X["t"] == 0, X["t"] == 1]).astype(float)

    te = pd.DataFrame({"t": [1, 0], "label": [1, 0], "services": ["ssh", "ftp"], "attack_type": ["ssh_brute", None]})
    assert train._end_to_end_f1(SaysFtp(), te, ["t"], np.array([True, True])) == 0.5


def test_trains_when_finished_training_windows_hold_one_class(tmp_path):
    table = _table()
    partial = table.assign(complete=False)
    early = table.index < 45
    table = pd.concat([table[~early | (table["label"] == 1)], partial[early]])
    table.to_parquet(tmp_path / "features.parquet", index=False)
    assert train.build(tmp_path, tmp_path / "m")["status"] == "trained"


def test_type_confidence_is_not_inflated_when_the_real_type_was_never_learned():
    class OnlyPostlogin:
        classes_ = np.array(["dirscan", "ssh_postlogin"])

        def predict_proba(self, X):
            return np.array([[0.6, 0.4]])

    assert scorer.predict_types(OnlyPostlogin(), pd.DataFrame([{}]), ["ssh"]) == [("ssh_postlogin", 0.4)]


def test_type_target_is_not_met_while_types_are_untested(trained):
    _, _, card = trained
    assert "distinct_services" not in card["features"]  # attack bots hit one service: it gives the label away
    assert card["split"]["test_attack_runs"] > 0
    if card["attack_type_model"].get("untested_types"):
        assert card["targets"]["attack_type_macro_f1"]["met"] is not True


def test_model_from_older_code_counts_as_no_model(tmp_path):
    joblib.dump({"features": ["events", "distinct_ports"], "kind": "logreg", "model": None}, tmp_path / "model.joblib")
    assert scorer.load_model(str(tmp_path)) is None

"""Self-check for label_join + features (no containers)."""

import pandas as pd
import pytest

from pipeline import dataset, features, label_join
from pipeline.parsers import base


def _ev(ts, ip, event="login_fail", **kw):
    kw.setdefault("service", "ssh")
    kw.setdefault("source", "cowrie")
    return base.event(ts=ts, src_ip=ip, event=event, **kw)


def test_join_labels_by_ip_and_window(tmp_path):
    (tmp_path / "b.csv").write_text(
        "bot_id,label,attack_type,t_start,t_end,src_ip\n"
        "ssh-1,1,ssh_brute,2026-01-01T00:05:00.750Z,2026-01-01T00:10:00Z,10.0.0.5\n")
    evs = [_ev("2026-01-01T00:05:00Z", "10.0.0.5"),   # inside window -> labelled 1
           _ev("2026-01-01T00:10:10Z", "10.0.0.5"),   # outside window -> stays None
           _ev("2026-01-01T00:05:00Z", "10.0.0.9")]   # other IP -> stays None
    evs, stats = label_join.join(evs, str(tmp_path))
    assert stats == {"labelled": 1, "conflicts": 0}
    assert evs[0]["label"] == 1 and evs[0]["attack_type"] == "ssh_brute" and evs[0]["bot_id"] == "ssh-1"
    assert evs[1]["label"] is None and evs[2]["label"] is None  # never defaulted to 0


def test_attack_label_wins_overlap(tmp_path):
    (tmp_path / "l.csv").write_text(
        "bot_id,label,attack_type,t_start,t_end,src_ip\n"
        "n,0,,2026-01-01T00:00:00Z,2026-01-01T00:10:00Z,10.0.0.5\n"
        "a,1,sqli,2026-01-01T00:00:00Z,2026-01-01T00:10:00Z,10.0.0.5\n")
    evs, stats = label_join.join([_ev("2026-01-01T00:05:00Z", "10.0.0.5")], str(tmp_path))
    assert evs[0]["label"] == 1 and evs[0]["attack_type"] == "sqli"
    assert stats == {"labelled": 1, "conflicts": 1}


def test_features_windows_and_payload_signals():
    evs = []
    for i in range(6):
        e = _ev(f"2026-01-01T00:0{i}:00Z", "10.0.0.5",
                payload="id=1' OR '1'='1 ../../etc/passwd; whoami", event="request",
                service="http", status_code=500, dst_port=80)
        e["label"], e["attack_type"] = 1, "sqli"  # set by the join in the real pipeline
        evs.append(e)
    df = features.build(evs)
    assert set(df["window"]) == {"1min", "5min", "15min"}
    row = df[df["window"] == "15min"].iloc[0]
    assert row["label"] == 1 and row["attack_type"] == "sqli"
    assert row["payload_sql_kw"] > 0 and row["payload_traversal"] > 0 and row["payload_shell_meta"] > 0
    # IP value and raw event/status codes must not leak in as features (PRD "Not used")
    assert set(features.META).isdisjoint(features.FEATURES)
    feature_cols = features.FEATURES
    assert not any("status" in c or c == "src_ip" or c == "dst_port" for c in feature_cols)


def test_features_empty():
    assert features.build([]).empty



def test_boundary_url_and_since():
    events = [
        _ev(f"2026-01-01T00:01:{second:02d}Z", "192.0.2.1", "request",
            service="http", payload=f"GET /form?q={second}", encoded_chars=second)
        for second in (0, 1, 2)
    ]
    full = features.build(events)
    minute = full[full["window"] == "1min"]
    assert minute["window_end"].tolist() == ["2026-01-01T00:01:00+00:00", "2026-01-01T00:02:00+00:00"]
    assert minute["events"].tolist() == [1, 2]
    assert minute["distinct_urls"].tolist() == [1, 1]
    assert minute["payload_encoded"].tolist() == [0, 1.5]
    recent = features.build(events, since=features.epoch(events[1]["ts"]))
    pd.testing.assert_frame_equal(recent, full.drop(index=minute.index[0]).reset_index(drop=True))


@pytest.mark.parametrize("events,expected", [(("login_ok", "login_fail"), 0), (("login_fail", "login_ok"), 1)])
def test_success_after_fail(events, expected):
    rows = [_ev(f"2026-01-01T00:00:0{i + 1}Z", "192.0.2.1", kind) for i, kind in enumerate(events)]
    assert set(features.build(rows[::-1])["success_after_fail"]) == {expected}


def test_payload_length_is_averaged_over_all_events():
    rows = [
        _ev("2026-01-01T00:00:01Z", "192.0.2.1", payload="abcd"),
        _ev("2026-01-01T00:00:02Z", "192.0.2.1"),
    ]
    assert set(features.build(rows)["payload_len_mean"]) == {2.0}


def test_data_card_counts_and_warning():
    events = [_ev("2026-01-01T00:00:01Z", "192.0.2.1", source=source)
              for source in ("cowrie", "cowrie", "apache")]
    events[0].update(label=1, attack_type="ssh_brute")
    events[1]["label"] = 0
    card = dataset.data_card(events, {"labelled": 2, "conflicts": 1}, features.build(events))
    assert card["events_by_source"] == {"cowrie": 2, "apache": 1}
    assert card["events_by_label"] == {"attack": 1, "normal": 1, "unlabelled": 1}
    assert card["events_by_source_and_label"] == {"cowrie": {"attack": 1, "normal": 1}, "apache": {"unlabelled": 1}}
    assert card["attack_events_by_type"]["ssh_brute"] == sum(card["attack_events_by_type"].values()) == 1
    assert card["label_conflicts"] == 1
    assert "WARNING" in card["note"] and "shared a source IP" in card["note"]
    assert all(target["met"] is False for target in card["targets"].values())


def test_export_anonymises_and_preserves_groups(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    ips = ["192.0.2.1", "192.0.2.1", "192.0.2.2"]
    events = [_ev("2026-01-01T00:00:01Z", ip, username="private-user", payload="private-body") for ip in ips]
    pd.DataFrame(events).to_parquet(data / "events.parquet", index=False)
    features.build(events).to_parquet(data / "features.parquet", index=False)
    with pytest.raises(SystemExit, match="own folder"):
        dataset.export(data, data)
    first, second = tmp_path / "first", tmp_path / "second"
    dataset.export(data, first)
    dataset.export(data, second)
    for folder in (first, second):
        exported = pd.read_parquet(folder / "events.parquet")
        a, b, c = exported["src_ip"]
        assert a == b and a != c
        assert {a, c}.isdisjoint(ips)
        assert {"username", "password_hash", "payload"}.isdisjoint(exported.columns)
        assert set(pd.read_parquet(folder / "features.parquet")["src_ip"]) == {a, c}
        for name in ("features.csv", "events.csv"):
            csv = (folder / name).read_text(encoding="utf-8")
            assert all(value not in csv for value in (*ips, "private-user", "private-body"))
    assert set(pd.read_parquet(first / "events.parquet")["src_ip"]).isdisjoint(
        pd.read_parquet(second / "events.parquet")["src_ip"]
    )


def test_partial_rows_show_windows_while_they_fill():
    events = [_ev(f"2026-01-01T00:00:{s:02d}Z", "192.0.2.1") for s in range(1, 7)]
    rows = features.build(events, partial=True).query("window == '1min'")
    assert rows["events"].tolist() == [1, 2, 4, 6]
    assert rows["complete"].tolist() == [False, False, False, True]
    live = features.build(events[:2]).query("window == '1min'")
    assert live[features.FEATURES].values.tolist() == rows.iloc[[1]][features.FEATURES].values.tolist()


def test_empty_rebuild_replaces_the_old_tables(tmp_path):
    for folder in ("data", "logs", "labels"):
        (tmp_path / folder).mkdir()
    for name in ("events", "features"):
        pd.DataFrame({"old": [1]}).to_parquet(tmp_path / "data" / f"{name}.parquet")
    dataset.build(str(tmp_path / "logs"), str(tmp_path / "data"), str(tmp_path / "labels"))
    table = pd.read_parquet(tmp_path / "data" / "features.parquet")
    assert table.empty and list(table.columns) == features.META + features.FEATURES

import csv
from collections import Counter

import pandas as pd
import pytest

from pipeline.adapters import cicids, unsw
from pipeline.adapters.__main__ import main

CIC_HEADER = " Source IP, Destination Port, Timestamp, Label\n"


def assert_flow_only(events):
    for event in events:
        assert event["event"] == "connection"
        assert all(event[key] is None for key in ("username", "payload", "status_code"))


def test_cicids(tmp_path):
    path = tmp_path / "flows.csv"
    content = (
        CIC_HEADER
        + "192.0.2.1,80,4/7/2017 1:05,Web Attack \u2013 XSS\n"
        + CIC_HEADER
        + "192.0.2.1,443,4/7/2017 2:06:12,Web Attack \u2013 Sql Injection\n"
        + "192.0.2.2,22,4/7/2017 8:00,SSH-Patator\n"
        + "192.0.2.2,21,4/7/2017 15:00,FTP-Patator\n"
        + "192.0.2.3,8080,4/7/2017 17:00,DoS Hulk\n"
        + "192.0.2.3,80,4/7/2017 17:01,BENIGN\n"
        + "192.0.2.3,53,4/7/2017 9:00,BENIGN\n\n"
    )
    path.write_bytes(content.encode("cp1252"))
    skipped = Counter()
    events = list(cicids.parse(path, skipped=skipped))
    assert [event["attack_type"] for event in events] == ["xss", "sqli", "ssh_brute", "ftp_brute", None, None]
    assert [event["label"] for event in events] == [1, 1, 1, 1, 1, 0]
    assert [event["service"] for event in events] == ["http", "http", "ssh", "ftp", "http", "http"]
    assert [event["ts"] for event in events[:4]] == [
        "2017-07-04T16:05:00.000Z",
        "2017-07-04T17:06:12.000Z",
        "2017-07-04T11:00:00.000Z",
        "2017-07-04T18:00:00.000Z",
    ]
    assert all(event["source"] == "cic-ids2017" for event in events)
    assert skipped == {"repeated_header": 1, "unsupported_port": 1, "blank": 1}
    assert_flow_only(events)


def test_unsw(tmp_path):
    path = tmp_path / "UNSW-NB15_1.csv"
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        for port, category, label in [("0x16", "Generic", "1"), ("021", "", "0"), ("-", "", "0"), ("53", "", "0")]:
            row = ["0"] * 49
            row[0], row[3], row[13], row[28], row[47], row[48] = "192.0.2.1", port, "dns", "1421927414", category, label
            writer.writerow(row)
    skipped = Counter()
    events = list(unsw.parse(path, skipped=skipped))
    assert [event["dst_port"] for event in events] == [22, 21]
    assert [event["service"] for event in events] == ["ssh", "ftp"]
    assert [event["label"] for event in events] == [1, 0]
    for event in events:
        assert event["src_ip"] == "192.0.2.1"
        assert event["ts"] == "2015-01-22T11:50:14.000Z"
        assert event["source"] == "unsw-nb15"
        assert event["attack_type"] is None
    assert skipped == {"missing_port": 1, "unsupported_port": 1}
    assert_flow_only(events)


@pytest.mark.parametrize(
    ("adapter", "header", "error"),
    [
        (cicids, " Destination Port, Flow Duration, Label\n", "MachineLearningCSV"),
        (unsw, "id,dur,proto,service,attack_cat,label\n", "training-set/testing-set"),
    ],
)
def test_rejects_preprocessed_files(tmp_path, adapter, header, error):
    path = tmp_path / "preprocessed.csv"
    path.write_text(header, encoding="ascii")
    with pytest.raises(ValueError, match=error):
        list(adapter.parse(path))


def test_cli_combines_per_file_features(tmp_path, capsys):
    first = tmp_path / "first.csv"
    second = tmp_path / "second.csv"
    first.write_text(CIC_HEADER + "192.0.2.1,22,4/7/2017 8:00,SSH-Patator\n", encoding="ascii")
    second.write_text(CIC_HEADER + "192.0.2.1,22,4/7/2017 8:00,BENIGN\n\n", encoding="ascii")

    main(["cicids", str(first), str(second), "--out", str(tmp_path)])
    frame = pd.read_parquet(tmp_path / "cicids.parquet")
    assert frame["events"].tolist() == [1] * 6
    assert frame["label"].tolist() == [1] * 3 + [0] * 3
    output = capsys.readouterr().out
    assert "labels={1: 1}, attack_types={'ssh_brute': 1}" in output
    assert "skipped_rows={'blank': 1}" in output

"""Read headerless UNSW-NB15 raw flow CSVs."""

import csv
from collections import Counter
from datetime import UTC, datetime

from pipeline.adapters import PORT_SERVICES, flow_event

SOURCE = "unsw-nb15"
COLUMNS = (
    "srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss "
    "service Sload Dload Spkts Dpkts swin dwin stcpb dtcpb smeansz dmeansz trans_depth "
    "res_bdy_len Sjit Djit Stime Ltime Sintpkt Dintpkt tcprtt synack ackdat is_sm_ips_ports "
    "ct_state_ttl ct_flw_http_mthd is_ftp_login ct_ftp_cmd ct_srv_src ct_srv_dst "
    "ct_dst_ltm ct_src_ltm ct_src_dport_ltm ct_dst_sport_ltm ct_dst_src_ltm attack_cat Label"
).split()


def parse(path, *, skipped=None):
    """Yield supported flows and optionally record skipped rows in a counter."""
    skipped = Counter() if skipped is None else skipped
    with open(path, encoding="utf-8-sig", newline="") as handle:
        for raw in csv.reader(handle):
            fields = [field.strip() for field in raw]
            if not any(fields):
                skipped["blank"] += 1
                continue
            header = {field.lower() for field in fields}
            if {"attack_cat", "label"} <= header:
                if not {"srcip", "stime"} <= header:
                    raise ValueError(
                        "UNSW-NB15 training-set/testing-set CSVs lack source IP and time. "
                        "Use the headerless UNSW-NB15_1..4.csv files."
                    )
                skipped["repeated_header"] += 1
                continue
            if len(fields) != len(COLUMNS):
                skipped["wrong_column_count"] += 1
                continue
            row = dict(zip(COLUMNS, fields, strict=True))
            raw_port = row["dsport"]
            if raw_port in {"", "-"}:
                skipped["missing_port"] += 1
                continue
            try:
                port = int(raw_port, 16 if raw_port.lower().startswith("0x") else 10)
            except ValueError:
                skipped["invalid_port"] += 1
                continue
            if port not in PORT_SERVICES:
                skipped["unsupported_port"] += 1
                continue
            if row["Label"] not in {"0", "1"}:
                skipped["invalid_label"] += 1
                continue
            if not row["srcip"]:
                skipped["missing_ip"] += 1
                continue
            try:
                timestamp = datetime.fromtimestamp(int(row["Stime"]), tz=UTC)
            except (ValueError, OverflowError, OSError):
                skipped["invalid_timestamp"] += 1
                continue

            # Raw service and attack_cat are broader than the common schema.
            yield flow_event(SOURCE, row["srcip"], port, timestamp, int(row["Label"]))

"""Read CIC-IDS2017 TrafficLabelling flow CSVs."""

import csv
import re
from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

from pipeline.adapters import PORT_SERVICES, flow_event

SOURCE = "cic-ids2017"
REQUIRED = {"Source IP", "Destination Port", "Timestamp", "Label"}
ATTACK_TYPES = {
    "ssh-patator": "ssh_brute",
    "ftp-patator": "ftp_brute",
    "web attack sql injection": "sqli",
    "web attack xss": "xss",
}


def parse(path, *, skipped=None):
    """Yield supported flows and optionally record skipped rows in a counter."""
    skipped = Counter() if skipped is None else skipped
    # Replacement characters preserve the ASCII fields in cp1252 files and
    # are handled as separators in web attack labels.
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as handle:
        rows = csv.reader(handle)
        for raw in rows:
            header = [field.strip() for field in raw]
            if any(header):
                break
            skipped["blank"] += 1
        else:
            header = []

        if not REQUIRED.issubset(header):
            raise ValueError(
                "Use CIC-IDS2017 GeneratedLabelledFlows / TrafficLabelling CSVs. "
                "MachineLearningCSV lacks Source IP and Timestamp."
            )

        local_zone = ZoneInfo("America/Halifax")
        for raw in rows:
            fields = [field.strip() for field in raw]
            if not any(fields):
                skipped["blank"] += 1
                continue
            if fields == header:
                skipped["repeated_header"] += 1
                continue
            if len(fields) != len(header):
                skipped["wrong_column_count"] += 1
                continue
            row = dict(zip(header, fields, strict=True))
            try:
                port = int(row["Destination Port"])
            except ValueError:
                skipped["invalid_port"] += 1
                continue
            if port not in PORT_SERVICES:
                skipped["unsupported_port"] += 1
                continue
            if not row["Source IP"] or not row["Label"]:
                skipped["missing_ip_or_label"] += 1
                continue
            try:
                fmt = "%d/%m/%Y %H:%M:%S" if row["Timestamp"].count(":") == 2 else "%d/%m/%Y %H:%M"
                timestamp = datetime.strptime(row["Timestamp"], fmt)
            except ValueError:
                skipped["invalid_timestamp"] += 1
                continue
            if 1 <= timestamp.hour <= 7:
                timestamp = timestamp.replace(hour=timestamp.hour + 12)
            timestamp = timestamp.replace(tzinfo=local_zone)

            label = row["Label"].lower()
            attack_type = re.sub(r"^web attack[^a-z0-9]+", "web attack ", label)
            yield flow_event(
                SOURCE, row["Source IP"], port, timestamp, int(label != "benign"),
                ATTACK_TYPES.get(attack_type),
            )

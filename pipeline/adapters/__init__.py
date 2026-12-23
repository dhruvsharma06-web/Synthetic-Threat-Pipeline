"""Convert public flow datasets to common events."""

from pipeline.parsers import base

PORT_SERVICES = {21: "ftp", 22: "ssh", 80: "http", 443: "http", 8080: "http"}


def flow_event(source, src_ip, port, timestamp, label, attack_type=None):
    row = base.event(
        ts=base.to_utc_iso(timestamp),
        source=source,
        service=PORT_SERVICES[port],
        src_ip=src_ip,
        dst_port=port,
        event="connection",
    )
    row.update(label=label, attack_type=attack_type)
    return row

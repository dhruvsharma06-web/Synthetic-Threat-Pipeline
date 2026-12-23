# Data card

A fresh clone has no generated data card or logs. The numbers below come from a [two-hour range run](https://github.com/dhruvsharma06-web/Synthetic-Threat-Pipeline/actions/runs/51329310658) on 2026-12-23. All traffic is lab traffic from our own bots, with no outside attackers.

| Events | Count |
| --- | --- |
| Total | 102,893 |
| Normal | 63,979 |
| Attack | 38,872 |
| Unlabelled | 42 |

By source: vsftpd 34,837, Cowrie 30,551, Apache 26,749 and the victim app 10,756. By attack type: SSH post-login 7,182, FTP upload 6,078, SQL injection 4,725, XSS 4,070, command injection 4,031, directory scan 3,942, FTP brute force 3,872, path traversal 3,664 and SSH brute force 1,308. No event matched two conflicting labels.

The builder reads Cowrie SSH logs, vsftpd logs, Apache access logs from DVWA and sar2html, and victim-app logs under `logs/`. The [interface contract](CONTRACT.md) defines the event schema, log formats and label CSV fields.

Run CSVs in `data/labels/` supply ground truth. The join uses source IP and run timestamps to attach the run label and attack type. It allows 1 second before the run starts and 2 seconds after it ends. Unclaimed traffic stays unlabelled and cannot count as normal. The feature table also holds each window as it looked after 1, 2, 4, 8 and more events (`complete` = false), because live scoring sees windows while they fill. The card counts those rows separately. That run met both dataset targets, 100,000 labelled events and 1,000 events per attack type.

Optional CIC-IDS2017 and UNSW-NB15 adapters use labels supplied with those datasets. Their flow records have fewer fields than lab events and may differ substantially from lab traffic. Public rows are excluded from the evaluation set. See [public dataset inputs](PUBLIC_DATASETS.md).

Collect traffic first. To regenerate the card, run this from the repo root after installing the Python dependencies in a virtual environment.

```sh
python -m pipeline.dataset
```

Inspect `data/data_card.json` for counts. The builder writes events and features as CSV and Parquet. Use `make export` after building to write an export under `export/`. It replaces IPs with keyed hashes and removes usernames, password hashes and payloads from event rows. Review exports before sharing.

# Data card

A fresh clone has no generated data card or Cowrie logs. An earlier data card generated locally recorded 181 parsed events, zero labelled. All 181 came from `logs/cowrie` and one private IP, `172.18.0.1`, the Docker gateway. These are lab traffic, with no evidence of outside attackers.

The builder reads Cowrie SSH logs, vsftpd logs, Apache access logs from DVWA and sar2html, and victim-app logs under `logs/`. The [interface contract](CONTRACT.md) defines the event schema, log formats and label CSV fields.

Run CSVs in `data/labels/` supply ground truth. The join uses source IP and run timestamps to attach the run label and attack type. Unclaimed traffic stays unlabelled and cannot count as normal. The feature table also holds each window as it looked after 1, 2, 4, 8 and more events (`complete` = false), because live scoring sees windows while they fill. The card counts those rows separately. The current snapshot falls short of the dataset targets of 100,000 labelled events and 1,000 events per attack type. The overnight bot run has yet to take place. Its dry-run plan estimates about 133,000 labelled events in 8 hours. Collection losses and join failures can reduce the actual count.

Optional CIC-IDS2017 and UNSW-NB15 adapters use labels supplied with those datasets. Their flow records have fewer fields than lab events and may differ substantially from lab traffic. Public rows are excluded from the evaluation set. See [public dataset inputs](PUBLIC_DATASETS.md).

Collect traffic first. To regenerate the card, run this from the repo root after installing the Python dependencies in a virtual environment.

```sh
python -m pipeline.dataset
```

Inspect `data/data_card.json` for counts. The builder writes events and features as CSV and Parquet. Use `make export` after building to write an export under `export/`. It replaces IPs with keyed hashes and removes usernames, password hashes and payloads from event rows. Review exports before sharing.

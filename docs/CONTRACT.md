# Interface contract (v2)

The interfaces the parts of the project agree on. Change this file first, then the code.
Requirement IDs (R1.1 …) refer to the v2 PRD.

## C1 — Event schema (`pipeline/parsers/base.py`)

`ts` (UTC ISO-8601, `Z`) · `source` · `service` (ssh/ftp/http) · `src_ip` · `dst_port` · `event` ·
`username` · `password_hash` (first 12 hex chars of SHA-256, never the password) · `status_code` ·
`payload` (URL-decoded, max 4096 chars) · `encoded_chars` (count of `%XX` before decoding) · `label` · `attack_type` · `bot_id`

- `event`: `login_fail login_ok command request upload download connection`
  (`connection` is only for public flow datasets, which do not say what happened inside the flow).
- `source`: `cowrie vsftpd apache flask cic-ids2017 unsw-nb15`.
- Parsers leave `label`, `attack_type`, `bot_id` as `None`. Only the label join (or a public dataset
  adapter, from the dataset's own label column) fills them.

## C2 — Ground-truth labels (`data/labels/*.csv`)

`bot_id,label,attack_type,t_start,t_end,src_ip` — one row per bot run.

- **Every bot run has its own source IP**, unique within a scheduler run. The join and the features are
  both per IP, so two runs sharing an IP would contaminate each other's labels.
- `attack_type`: `ssh_brute ssh_postlogin ftp_brute ftp_upload sqli xss dirscan traversal cmdi`; empty for normal.
- An event no bot claims stays unlabelled. It is never turned into "normal".

## C3 — Networks and addresses (`docker-compose.yml`)

| What | Value |
|---|---|
| `honeynet` subnet | `172.30.0.0/16` |
| `backend` services | Scorer, worker, Loki, Promtail and the Loki proxy |
| `honeynet` container addresses | `172.30.0.0/24` |
| Bot source-IP pool | `172.30.64.0/18` |

Service names seen by bots: `cowrie-ssh:2222`, `vsftpd-ftp:21`, `http://dvwa-web` (DVWA at the web root),
`http://sar2html-web`, `http://victim-app:5000`.

Accounts that must work (bots depend on them):
- Cowrie: `ubuntu/ubuntu admin/admin pi/raspberry user/user123 user/user root/root`; everything else fails.
- vsftpd: normal `ftpuser/ftpuser123 alice/alice2024 bob/bob-files`; weak `admin/admin uploader/changeme`.
  Each home has `readme.txt report.txt notes.txt` and is writable.
- Victim app: `alice/alice2024 bob/bob-files`.

## C4 — Log lines and Loki jobs

| Loki `job` | File under `logs/` | Format |
|---|---|---|
| `cowrie` | `cowrie/cowrie.json` | Cowrie JSON |
| `vsftpd` | `vsftpd/vsftpd.log` | vsftpd native (`xferlog_std_format=NO`), UTC |
| `dvwa`, `sar2html` | `<job>/access.log` | Apache combined; DVWA appends ` body="<raw POST body>"` |
| `victim` | `victim/victim_app.log` | see below, UTC |
| `wazuh` | `alerts/alerts.json` in the `wazuh-manager-logs` volume | Wazuh alert JSON. Only with the `soc` profile, and never scored |

Victim app, after `%(asctime)s - %(levelname)s - `:
- `Failed login attempt - User: <u> - IP: <ip>` (unchanged, the Wazuh rule matches it)
- `Successful login - User: <u> - IP: <ip>`
- `Request - <METHOD> <path?query> - Status: <code> - IP: <ip>` (every request except the login POST)

## C5 — Scoring API (`pipeline/api.py`, port 8000)

Header `X-API-Key`. `API_WRITE_KEY` guards `POST /score`; `API_READ_KEY` guards the reads (the write key
also reads). A key that is not set leaves that access open, for local development. `/health` is always open.
`CORS_ORIGINS` is a comma-separated allowlist (default `http://localhost:8081,http://localhost:5173`).

- `GET /health` → `{status, model_loaded, model_kind, model_version}`
- `GET /model` → model card (C6), or `{"status": "no_model"}`
- `GET /data-card` → data card, or `{"status": "no_data_card"}`
- `POST /score` `{"events": [event, …], "since": ts?}` (max 20 000 events) → `{scored, flagged, alerts: [alert, …]}`.
  With `since`, only windows holding an event at or after it are scored. `503` when no model is trained yet.
- `GET /alerts?limit=50&include_normal=false&src_ip=` → `{"alerts": [alert, …]}`, newest first, limit 1–500
- `GET /stats` → `{windows, flagged, normal, by_type: {type: n}, by_severity: {severity: n}}`

`alert`:
```json
{"src_ip": "172.30.64.7", "window": "1min", "window_end": "2026-12-01T10:01:00+00:00",
 "last_event": "2026-12-01T10:00:41.120Z", "events": 23, "services": ["ssh"], "prediction": 1,
 "score": 0.94, "confidence": 0.94, "attack_type": "ssh_brute", "type_confidence": 0.91,
 "severity": "critical", "model_kind": "random_forest", "scored_at": "2026-12-01T10:00:41.900Z"}
```
`score` = attack probability. `confidence` = probability of the predicted class. `attack_type` and
`type_confidence` are `null` when the window is normal or no type model exists. `severity`: `none medium high critical`.
There is one alert per (`src_ip`, `window`, `window_end`); scoring that window again replaces it.

## C6 — Model card (`models/model_card.json`)

`status` (`trained` | `insufficient_labelled_data`), `model_version`, `trained_at`, `seed`, `features`,
`label_balance`, `split`, `best_model`, `threshold`, `results` `{name: metrics}`,
`beats_rules_baseline`, `beats_v1_baseline`, `explainability` `{method, top_features}`,
`attack_type_model` `{status, macro_f1, per_class, confusion, labels}`, `cross_source`,
`targets` `{name: {target, value, met}}`, `partial_windows` (metrics of the shipped model on test windows
that were still filling), `leak_warning`, `note`. `results` and `targets` count finished windows only.
`attack_type_model.macro_f1` judges the type model alone; the target uses `end_to_end_macro_f1`.

`metrics`: `precision recall f1 fpr roc_auc pr_auc per_class confusion support_pos support_total cv_f1`.
Any value may be missing or `null` when it could not be measured. Show that; never show it as 0.

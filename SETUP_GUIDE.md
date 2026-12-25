# Setup guide

Run commands from the repo root. Use Docker with Compose v2 that supports `up --wait`. Install Python 3.11 for the smoke test. Keep host ports 21, 80, 2222, 3000, 3100, 3200, 5000, 8000, 8080, 8081 and 40000-40005 free. With SOC, also free ports 443, 1514 and 55000. The first build needs access to image and package registries. Use an isolated demo host or VM.

## Windows

Start Docker Desktop in Linux container mode. In PowerShell, copy the example environment, edit the passwords described below and start the stack. The command below bypasses the execution policy for this PowerShell process.

```powershell
Copy-Item .env.example .env
powershell -ExecutionPolicy Bypass -File .\Start-SOC.ps1
```

## Linux

Start Docker and make sure your account can run Compose. Copy the example environment, edit the passwords and start.

```sh
cp .env.example .env
./start.sh
```

Both launchers create the log, label and model directories and start `range`, `ml` and `ui`. Linux startup makes the log directories writable by the containers. The optional `--soc` and `-Soc` switches add Wazuh. The `--bots` and `-Bots` switches also start labelled traffic.

## Smoke test

Check the running range from the host. The script probes every service, runs one short attack bot and one short normal bot, and checks that their traffic reaches the logs and Loki with the right addresses.

On Debian or Ubuntu, install `python3-venv`. Make sure `python3` runs Python 3.11 before creating the environment.

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install requests
python scripts/smoke_range.py
```

On Windows, use PowerShell.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install requests
.\.venv\Scripts\python scripts/smoke_range.py
```

## Test with a friend

The current version is on the `v2-pipeline` branch. `main` still holds the old one, so name the branch when cloning. The machine that runs the lab needs Docker. The lab has been tested on Linux only, not yet on Docker Desktop for Windows.

```sh
git clone -b v2-pipeline https://github.com/dhruvsharma06-web/Synthetic-Threat-Pipeline.git
cd Synthetic-Threat-Pipeline
cp .env.example .env
```

1. In `.env`, replace every `change-me`, then set `BOT_HOURS=0.34` and `BOT_CONCURRENCY=24` for a 20-minute collection.
2. Run `./start.sh --bots` and wait until the `bots` container has exited.
3. Run `docker compose --profile tools run --rm trainer`. The dashboard at http://localhost:8081 can now name attacks.
4. Follow the [three-minute demo](README.md#three-minute-demo) to launch one attack at a time and watch the alert.

To let your friend attack from their own computer, set `HONEYPOT_BIND=0.0.0.0` and rerun the start script. They can then use ports 2222, 21, 80 and 8080 on your machine. Do this only on a private network you trust, or on a VM whose firewall admits only their address. DVWA and sar2html can be taken over on purpose. Set the value back to `127.0.0.1` when you finish. The model learned from bots, so it may miss or misname what a person does. On Docker Desktop, visitors may all appear under one address, which makes the model score them as one.

## Optional SOC

On the Linux Docker host, run `sudo sysctl -w vm.max_map_count=262144` if the current value is lower. Start with `./start.sh --soc` on Linux or `powershell -ExecutionPolicy Bypass -File .\Start-SOC.ps1 -Soc` on Windows. Allow about 8 GB of RAM for Wazuh. Open the Wazuh dashboard at https://localhost and sign in as `admin`. Set `WAZUH_INDEXER_PASSWORD` and `WAZUH_API_PASSWORD` before the first start.

One Wazuh agent, in the victim app's container, reads the logs of every honeypot. The rules in `local_rules.xml` add names for the attacks Wazuh does not know. Alerts of level 5 and up that name an IPv4 address also appear in the **Wazuh alerts** card on the Live page, next to the model's own alerts, so you can compare the two. To check it, run `python -m scripts.smoke_wazuh`: it runs all 13 bots and reports which rules each one raised. The SOC workflow on GitHub does the same.

## Stop

Run `docker compose --profile "*" down` from the repo root. Add `-v` to also delete Compose volumes and their data. Log, dataset and model files in the repo stay on disk. Services with a restart policy come back after a reboot when Docker starts, unless you stop them.

## Cloud VM

Use the Linux instructions and set `HONEYPOT_BIND=0.0.0.0` in .env. The default, `127.0.0.1`, keeps the vulnerable services on the machine itself. Of the range ports, only 2222 (Cowrie SSH), 21 (FTP control), 80 (sar2html) and 8080 (DVWA) may be public. Limit ingress to demo participant addresses. Use a private management SSH path and an SSH tunnel for everything else. Enforce the allowlist at the cloud firewall. With that setting Compose also publishes FTP passive ports 40000–40005, and 1514 if SOC is enabled. Keep those off public ingress. Everything else, including the lab app on 5000, always listens on loopback. Port 21 alone does not support passive FTP data transfers.

Forward the dashboard and its two backends together. Keep the local port numbers so the built-in frontend URLs and CORS defaults match. Replace `user@vm` with your management SSH destination.

```sh
ssh -N -L 8081:127.0.0.1:8081 -L 3200:127.0.0.1:3200 -L 8000:127.0.0.1:8000 -L 3000:127.0.0.1:3000 -L 5000:127.0.0.1:5000 user@vm
```

Open the dashboard at http://localhost:8081 locally. Port 3000 is Grafana. Port 5000 is the lab app. For optional SOC administration, forward VM loopback ports 443 and 55000 as needed.

## Compose profiles

| Profile | Services |
| --- | --- |
| range | Cowrie, vsftpd, DVWA and its database, sar2html, victim app, Loki, Promtail |
| ml | Scoring API and live worker |
| ui | Loki read proxy, Grafana, frontend |
| bots | Finite synthetic traffic scheduler |
| tools | One-shot dataset build and training |
| soc | Wazuh indexer, manager and dashboard |

## Environment

| Variable | Use |
| --- | --- |
| `DVWA_DB_ROOT_PASSWORD`, `DVWA_DB_PASSWORD` | Set database passwords before launch. |
| `GRAFANA_ADMIN_PASSWORD` | Password for Grafana's `admin` user. |
| `WAZUH_INDEXER_PASSWORD`, `WAZUH_API_PASSWORD` | Must be present, but only the optional SOC uses them. Allowed characters and length are in .env.example. Sign in to the Wazuh dashboard as `admin` with the first one. Changing it after the first start needs `docker compose --profile "*" down -v`. |
| `WAZUH_ENABLED` | Starts the Wazuh agent. `--soc` and `-Soc` set it for you. |
| `BOT_HOURS`, `BOT_CONCURRENCY`, `BOT_SEED` | Scheduler duration, runs at the same time and reproducible plan, defaulting to 8 hours, 8 runs and seed 42. Reusing a seed repeats run IDs and source addresses. |
| `HONEYPOT_BIND` | Address the honeypot ports listen on. Defaults to `127.0.0.1`. |
| `API_WRITE_KEY` | Required. Used by the live worker to submit events. |
| `API_READ_KEY` | Optional locally. Set it, different from the write key, before exposing the API. |
| `CORS_ORIGINS` | Comma-separated browser origins. Local defaults are `http://localhost:8081,http://localhost:5173`. |
| `VITE_API_URL`, `VITE_LOKI_URL`, `VITE_API_READ_KEY` | Browser-facing endpoints and read key baked in at build time. Rebuild after changing them. |

Standalone Python commands use paths from `config.yaml`. Override them with `LOG_DIR`, `DATA_DIR`, `LABELS_DIR` or `MODEL_DIR` where applicable. Export API environment variables in the shell for standalone serving. Compose injects its own service environment.

## Overnight data and training

Two hours with `BOT_CONCURRENCY=24` and `BOT_SEED=7` gave 102,851 labelled events on a GitHub Actions machine. The default, 8 hours with 8 runs at a time, is planned to give about 133,000 but has not been run in full. Compare actual counts and per-class coverage with the data card after collection.

Start the range with bots and leave it running for `BOT_HOURS` hours. Keep the computer awake.

```sh
./start.sh --bots
```

On Windows, run `powershell -ExecutionPolicy Bypass -File .\Start-SOC.ps1 -Bots`. Follow the bot logs on either platform.

```sh
docker compose --profile range --profile bots logs -f bots
```

The bots only target services inside the lab network. Each run writes its label rows to `data/labels/`. When the `bots` container has exited, build the dataset and train:

```sh
docker compose --profile tools run --rm trainer
```

The trainer runs the dataset builder and then training. On Linux, files it writes can be owned by root. Inspect `data/data_card.json` and `models/model_card.json`. The scorer reloads the bundle when it changes.

## API keys

Send keys in `X-API-Key`. A configured read key protects `/model`, `/data-card`, `/alerts` and `/stats`. The write key also authorizes reads and separately protects `POST /score`. Compose requires a write key. It prevents anyone who can reach the API from submitting fake events without the key. An empty read key leaves reads open. Standalone serving also accepts an empty write key. `/health` is always open. The Compose worker receives the write key from .env.

## Dashboard on Vercel

The demo site is https://honeynet-soc.vercel.app. It has no lab behind it: `frontend-simple/vercel.json` builds it with `VITE_DEMO=true`, which shows made-up sample alerts and the real cards of a two-hour range run. To publish it again, run `npx vercel deploy --prod` in `frontend-simple`.

To show a real lab instead, remove `VITE_DEMO=true` from that file and follow the rest of this section.

Use `frontend-simple` as the project root and the `npm run build` script with Vite's `dist` output. Configure the three `VITE_*` connection settings shown above and rebuild. The read key is public by design because it ships in browser JavaScript. Keep the write key on the server.

Include the exact Vercel origin, with scheme, in API `CORS_ORIGINS`. An HTTPS page cannot call an HTTP API. The API needs TLS, and the Loki endpoint needs HTTPS if the browser uses it. The repo supplies neither public TLS termination nor a private browser access gateway. Keep the VM restrictions above by providing private access to those HTTPS endpoints. The bundled Loki proxy forwards only `/loki/api/v1/query_range`. Its default CORS allowlist covers the local dashboard addresses. Add your Vercel origin to the list in [nginx/loki.conf](nginx/loki.conf). After editing `nginx/loki.conf`, run `docker compose --profile range --profile ui restart loki-proxy`. Rerun the start script after changing `CORS_ORIGINS`. The proxy does not authenticate readers. Give viewers access only to logs they may read.

## Demo-video checklist

- Start before recording and wait for images and services.
- Show the dashboard and API health, then make a normal request to the lab app.
- Look for the request in logs and show the dashboard's actual state, including missing data if applicable.
- Show the generated data and model cards if you have trained. A fresh clone has no generated cards, model bundle or Cowrie logs. Say that all traffic comes from our own bots and that the scores do not measure detection of real attackers.
- `python scripts/record_demo.py` records such a video by itself against a running, trained range. Install it first with `pip install playwright` and `playwright install chromium`. The Range workflow also saves one as its `demo` artifact.

## Troubleshooting

- If a launch fails, inspect `docker compose --profile range --profile ml --profile ui ps` and `docker compose --profile range --profile ml --profile ui logs scorer worker loki promtail`.
- If the UI is empty, check the browser-facing URLs, SSH forwards, CORS origin and read key. A 401 means the relevant key is missing or wrong.
- If scoring returns 503, check `/health` for model availability and make sure the trainer wrote the bundle to `models/`.
- If labels are missing, compare the CSV source addresses and time bounds with captured events. Unclaimed events stay unlabelled.
- If FTP control connects but transfers fail, check passive data connectivity. Those data ports must stay off public ingress.

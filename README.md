# Synthetic Threat Pipeline

A Docker lab that collects honeypot logs, builds features from them and scores recent activity in a dashboard. Training and live scoring share the same parsers and feature code.

## Quick start

From the repo root, with Docker running and Compose v2 installed, copy .env.example to .env and replace every `change-me`. On Linux run `./start.sh`. On Windows PowerShell run `powershell -ExecutionPolicy Bypass -File .\Start-SOC.ps1`. Both start the range, ML worker and UI. The optional Wazuh profile is selected with `--soc` or `-Soc`. Add `--bots` or `-Bots` to start labelled traffic for `BOT_HOURS` hours. Use Python 3.11 for the [smoke test](SETUP_GUIDE.md#smoke-test).

## Three-minute demo

A fresh clone has no model, so the dashboard shows no alerts yet. Training without labelled traffic gives a detector that flags unusual activity but cannot name an attack type. Collect and train first ([overnight steps](SETUP_GUIDE.md#overnight-data-and-training)), and build the images before recording.

1. Run `./start.sh` or `powershell -ExecutionPolicy Bypass -File .\Start-SOC.ps1` and open the [dashboard](http://localhost:8081).
2. Send normal traffic, then an attack:

   ```sh
   docker compose --profile range --profile bots run --rm bots sh -c "ip addr add 172.30.127.10/32 dev eth0 && python -m bots benign.browse --bot-id demo-normal --src-ip 172.30.127.10"
   docker compose --profile range --profile bots run --rm bots sh -c "ip addr add 172.30.127.11/32 dev eth0 && python -m bots attackers.ssh_brute --bot-id demo-ssh --src-ip 172.30.127.11"
   ```

   Other attacks are `attackers.ftp_brute`, `attackers.sqli`, `attackers.dirscan` and `attackers.cmdi`.
3. Watch the alert appear with its type and confidence, then open the attacker profile.
4. Show the Model and Dataset pages, including which targets are met.

## Build, train and serve

First [collect traffic](SETUP_GUIDE.md#overnight-data-and-training). The recommended build and train command is `docker compose --profile tools run --rm trainer`. On Linux, files written by the container can be owned by root.

For local training, use Python 3.11 in a [virtual environment](SETUP_GUIDE.md#smoke-test). Run the commands below from the repo root. On Windows, use `.\.venv\Scripts\python` in place of `python`.

```sh
python -m pip install -r requirements.txt
python -m pipeline.dataset
python -m pipeline.train
python -m uvicorn pipeline.api:app --host 127.0.0.1 --port 8000
```

Use the last command for standalone serving when Compose does not already own port 8000.

## Stop

Run `docker compose --profile "*" down` from the repo root. Add `-v` to also delete Compose volumes and their data. Log, dataset and model files in the repo stay on disk. Services with a restart policy come back after a reboot when Docker starts, unless you stop them.

## Security and status

The range contains deliberately vulnerable services. By default every port listens on this computer only. Read the [setup guide](SETUP_GUIDE.md#cloud-vm) before opening any of them. Keep the write key out of browser builds and treat captured logs as sensitive.

The Docker range and overnight bot run have yet to be run for this round. The under-2-seconds log-to-alert target was met only in a partial test: with Promtail left out and made-up traffic, six attack types took 0.8 to 1.4 seconds from log line to browser alert. There are no real detection scores. CI's end-to-end test uses made-up traffic and checks wiring only. The Wazuh profile has not been tested.

See the [setup guide](SETUP_GUIDE.md) for platform instructions. The [architecture](docs/ARCHITECTURE.md) maps `controller/`, `pipeline/`, `bots/` and `frontend-simple/`. The [data card](docs/DATA_CARD.md) and [model card](docs/MODEL_CARD.md) describe the dataset and the model. The generated files in `data/` and `models/` stay out of git, so a fresh clone has neither until you collect and train.

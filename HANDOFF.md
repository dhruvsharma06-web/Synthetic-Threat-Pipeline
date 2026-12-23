# Handoff

**Goal:** finish PRD v2 (Synthetic Threat Pipeline). Interfaces are in `docs/CONTRACT.md`.
**Rules from the PRD:** no commit or push without Dhruv's OK, and no AI attribution lines in commits.

## State (2026-12-23): all changes are uncommitted on `v2-pipeline`

Code for every PRD part is written: parsers, label join, features, training, scorer, API, live worker, bots and scheduler, public dataset adapters, Docker range, CI, dashboard and docs.

Checked on this laptop:
- Python tests, ruff, frontend lint and build, Compose config for all profiles
- Real worker, API and dashboard together with a stand-in Loki and made-up traffic: right attack type in 0.8 to 1.4 s
- Three Codex reviews. Fixed all but two findings: label time slack (harmless, each run has its own IP), and batch edges when one IP sends over 20,000 events in 15 minutes (noted in `docs/ARCHITECTURE.md`)

## Not checked: needs a machine with Docker
1. `cp .env.example .env`, replace every `change-me`, then `./start.sh` or `.\Start-SOC.ps1`
2. `python scripts/smoke_range.py`. The image builds, the real log formats and the bots' own IP addresses are proven only here.
3. `./start.sh --bots` overnight, then `docker compose --profile tools run --rm trainer`
4. Read `targets` in `data/data_card.json` and `models/model_card.json`. Until then there are no real scores.
5. Record the demo video, deploy to a VM and Vercel

## Open for Dhruv
- Old Cowrie logs in `logs/cowrie/` are tracked in git from before v2. The PRD says raw logs never go into git.
- Is Wazuh needed in the final demo? The `soc` profile was not tested.
- PRD questions still open: which VM, and whether to put the honeypot on the internet

## Verify
```sh
python -m pytest bots pipeline controller -q
python -m ruff check bots pipeline controller scripts
cd frontend-simple && npm ci && npm run lint && npm run build
```

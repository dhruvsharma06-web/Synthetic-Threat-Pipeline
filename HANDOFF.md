# Handoff

**Goal:** finish PRD v2 (Synthetic Threat Pipeline). Interfaces are in `docs/CONTRACT.md`.
**Rules from the PRD:** no AI attribution lines in commits. Dhruv has allowed commits and pushes on `v2-pipeline` only: not `main`, not the upstream repo, no history rewrite.

## State (2026-12-23)

Everything is committed and pushed on `v2-pipeline`. GitHub Actions is the Docker test machine, because this laptop has no Docker:
- **CI**: tests, lint, build, secret scan
- **Range**: starts the whole lab, runs the bots, trains, times a live alert, records the demo video. Results are the run's `cards` and `demo` artifacts. A push that touches the lab runs about 30 minutes. `[full range]` in the commit message makes it 2 hours of traffic, `[skip range]` skips it.
- **SOC**: starts the range with Wazuh, runs all 13 bots (`scripts/smoke_wazuh.py`) and checks each attack's alert. Alerts reach the dashboard's Wazuh card through Promtail and Loki, job `wazuh`

Wazuh run 51719951992 (2026-12-25): all 9 attack bots raised their rule, the 4 normal bots nothing of level 7 or more. A custom rule must have a higher level than a stock rule that also matches, or the stock one wins.

Full run 51329310658 (2 hours of traffic) met every measured PRD target:
- 102,851 labelled events, at least 1,308 per attack type, no service restarted
- LightGBM precision, recall and type F1 1.00, false positives 0%, on 48 attack runs and 385 normal runs. The leak warning is on: bots are easy to tell apart. Cross-validated F1 0.93, recall on unfinished windows 0.88.
- Log line to API alert: 0.64 s median, 0.83 s worst, plus up to 0.5 s of dashboard polling
- Demo video: `demo/demo.webm` (not in git) and the run's `demo` artifact. GitHub deletes artifacts after 90 days.

## Not done
- 8 hours unattended in one go. The longest run so far is 2 hours, the limit of a free GitHub job is 6.
- VM deployment. The Vercel site (project `honeynet-soc`, team `elites22`, https://honeynet-soc.vercel.app) runs on demo data until a lab is online.
- Demo landing page: `frontend-simple/src/home/scene.js` (three.js, one scene) and `Story.jsx` (scroll progress, timer, reveals). Demo build only, loaded on demand; reduced motion or no WebGL gets the still layout.
- Dashboard cards: dark glass `.panel` in `frontend-simple/src/styles.css`; `--lx`/`--ly` pick the corner the red light catches. Column widths come from `wide`, `narrow`, `third`, `eighth`.
- The range on Windows Docker Desktop

## Open for Dhruv
- Git history (commit 096d537, public) and `main` still hold old Wazuh files and raw Cowrie logs. Checked on 2026-12-24: every password is a published default, the key is from Wazuh's own demo certificate, `.env` held display settings only, and the logs hold only private Docker addresses. Nothing needs replacing.
- Which VM, whether to put the honeypot on the internet, and when to merge to `main`

## Verify
```sh
python -m pytest bots pipeline controller -q
python -m ruff check bots pipeline controller scripts
cd frontend-simple && npm ci && npm run lint && npm run build
```

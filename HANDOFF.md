# Handoff

**Goal:** finish PRD v2 (Synthetic Threat Pipeline). Interfaces are in `docs/CONTRACT.md`.
**Rules from the PRD:** no AI attribution lines in commits. Dhruv has allowed commits and pushes on `v2-pipeline` only: not `main`, not the upstream repo, no history rewrite.

## State (2026-12-23)

Everything is committed and pushed on `v2-pipeline`. GitHub Actions is the Docker test machine, because this laptop has no Docker:
- **CI**: tests, lint, build, secret scan
- **Range**: starts the whole lab, runs the bots, trains, times a live alert, records the demo video. Results are the run's `cards` and `demo` artifacts. A push that touches the lab runs about 30 minutes. `[full range]` in the commit message makes it 2 hours of traffic, `[skip range]` skips it.
- **SOC**: starts Wazuh and checks that a failed login raises an alert

Full run 51329310658 (2 hours of traffic) met every measured PRD target:
- 102,851 labelled events, at least 1,308 per attack type, no service restarted
- LightGBM precision, recall and type F1 1.00, false positives 0%, on 48 attack runs and 385 normal runs. The leak warning is on: bots are easy to tell apart. Cross-validated F1 0.93, recall on unfinished windows 0.88.
- Log line to API alert: 0.64 s median, 0.83 s worst, plus up to 0.5 s of dashboard polling
- Demo video: `demo/demo.webm` (not in git) and the run's `demo` artifact. GitHub deletes artifacts after 90 days.

## Not done
- 8 hours unattended in one go. The longest run so far is 2 hours, the limit of a free GitHub job is 6.
- VM and Vercel deployment
- The range on Windows Docker Desktop

## Open for Dhruv
- Git history (commit 096d537, public) still holds old Wazuh keys, `internal_users.yml`, `frontend-simple/.env` and raw Cowrie logs. Replace those secrets if they were ever used elsewhere, then decide on rewriting history.
- `Dockerfile.manager`, `filebeat.yml` and `wazuh-dashboard-config.yml` are unused. Delete them?
- Which VM, whether to put the honeypot on the internet, and when to merge to `main`

## Verify
```sh
python -m pytest bots pipeline controller -q
python -m ruff check bots pipeline controller scripts
cd frontend-simple && npm ci && npm run lint && npm run build
```

#!/usr/bin/env bash
# Start the range. Usage: ./start.sh [--soc] [--bots]
#   --soc   adds Wazuh, needs ~8 GB RAM
#   --bots  starts labelled traffic for BOT_HOURS hours
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "No .env found. Run: cp .env.example .env  and set the passwords." >&2
  exit 1
fi

profiles=(--profile range --profile ml --profile ui)
bots=false
export WAZUH_ENABLED=false   # the agent is of no use without the soc profile
for arg in "$@"; do
  case "$arg" in
    --soc)  profiles+=(--profile soc); WAZUH_ENABLED=true ;;
    --bots) bots=true ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

log_dirs=(logs/cowrie logs/vsftpd logs/dvwa logs/sar2html logs/victim)
mkdir -p "${log_dirs[@]}" data/labels models
if [[ "$(uname -s)" == Linux ]]; then
  # vsftpd would create this readable by root only, and the dataset builder needs it
  [ -e logs/vsftpd/vsftpd.log ] || touch logs/vsftpd/vsftpd.log
  chmod a+rwx "${log_dirs[@]}"
fi
docker compose "${profiles[@]}" up -d --build --wait
docker compose "${profiles[@]}" ps
# Started separately: `up --wait` treats a container that finishes, as the bots do, as a failure.
if $bots; then
  docker compose "${profiles[@]}" --profile bots up -d bots
fi
echo "Range is up. Dashboard: http://localhost:8081   Grafana: http://localhost:3000"
if $WAZUH_ENABLED; then echo "Wazuh: https://localhost   user admin, password WAZUH_INDEXER_PASSWORD from .env"; fi

#!/bin/bash
mkdir -p /var/log/victim

# The Wazuh agent only runs with the soc profile (WAZUH_ENABLED=true in .env)
if [ "$WAZUH_ENABLED" = "true" ]; then
  sed -i 's#<address>.*</address>#<address>wazuh.manager</address>#' /var/ossec/etc/ossec.conf
  # The agent skips lines written before it notices a new file, so the log has to exist first
  touch /var/log/victim/victim_app.log
  # No agent-auth here: the agent enrols itself and keeps retrying until the manager is up
  /var/ossec/bin/wazuh-control start
fi

exec python /app/app.py

#!/bin/sh
set -e

chown -R root:root /opt/fimagent /etc/fimagent /var/lib/fim
chmod 755 /opt/fimagent /opt/fimagent/FIMAgent
chmod 700 /etc/fimagent /var/lib/fim
chmod 600 /etc/fimagent/config.yaml /etc/fimagent/policy_os.yaml /etc/fimagent/trust_store.json

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable fimagent.service
  systemctl restart --no-block fimagent.service || true
elif command -v rc-service >/dev/null 2>&1 && [ -x /etc/init.d/fimagent ]; then
  rc-update add fimagent default || true
  rc-service fimagent restart || true
elif [ -f /etc/rc.common ] && [ -x /etc/init.d/fimagent ]; then
  /etc/init.d/fimagent enable || true
  /etc/init.d/fimagent restart || true
fi

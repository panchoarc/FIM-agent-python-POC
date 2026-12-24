#!/bin/sh
set -e

case "$1" in
  upgrade|1|2)
    # Actualización en DEB, RPM o IPK: postinstall reiniciará el servicio
    exit 0
    ;;
esac

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop fimagent.service || true
  systemctl disable fimagent.service || true
elif command -v rc-service >/dev/null 2>&1 && [ -x /etc/init.d/fimagent ]; then
  rc-service fimagent stop || true
  rc-update del fimagent default || true
elif [ -f /etc/rc.common ] && [ -x /etc/init.d/fimagent ]; then
  /etc/init.d/fimagent stop || true
  /etc/init.d/fimagent disable || true
fi

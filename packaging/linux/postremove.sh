#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
fi

case "$1" in
  purge|0)
    # Purga en DEB o desinstalación total en RPM: borra datos, config y binarios
    rm -rf /var/lib/fim /etc/fimagent /opt/fimagent
    ;;
  upgrade|1|2)
    # En actualización de RPM/IPK no borrar archivos recién instalados
    exit 0
    ;;
  remove|"")
    # Desinstalación en DEB (remove), IPK (remove), APK ("") o Arch Linux ("")
    rm -rf /opt/fimagent
    ;;
esac

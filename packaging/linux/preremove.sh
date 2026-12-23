#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop fimagent.service || true
    systemctl disable fimagent.service || true
  fi
fi

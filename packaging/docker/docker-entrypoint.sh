#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

for arg in "$@"; do
  case "$arg" in
    --help|-h|--version|-V|--check-backend|--hash-password|--validate-config)
      exec /usr/local/bin/nxdrop "$@"
      ;;
  esac
done

if [ "$(id -u)" = "0" ]; then
  mkdir -p /etc/nxdrop/lists /var/lib/nxdrop
  chown -R nxdrop:nxdrop /etc/nxdrop /var/lib/nxdrop 2>/dev/null || true
  if command -v setpriv >/dev/null 2>&1; then
    uid="$(id -u nxdrop)"
    gid="$(id -g nxdrop)"
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups \
      --inh-caps=+net_bind_service --ambient-caps=+net_bind_service true 2>/dev/null; then
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service /usr/local/bin/nxdrop "$@"
    fi
  fi
fi

exec /usr/local/bin/nxdrop "$@"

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
      --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
      sh -c 'test -w /etc/nxdrop && test -w /var/lib/nxdrop' 2>/dev/null; then
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service /usr/local/bin/nxdrop "$@"
    fi
  fi
  if [ "${NXDROP_ALLOW_ROOT:-0}" != "1" ]; then
    echo "nxdrop: unable to drop privileges to 'nxdrop' with writable /etc/nxdrop and /var/lib/nxdrop; run with --user and writable volumes, allow CAP_SETUID/CAP_SETGID/CAP_CHOWN, or set NXDROP_ALLOW_ROOT=1" >&2
    exit 1
  fi
fi

exec /usr/local/bin/nxdrop "$@"

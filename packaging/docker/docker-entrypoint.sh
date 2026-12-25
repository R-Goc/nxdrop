#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

image_bin="${NXDROP_IMAGE_BIN:-/usr/local/bin/nxdrop}"
update_bin_dir="${NXDROP_UPDATE_BIN_DIR:-/var/lib/nxdrop/bin}"
export NXDROP_IMAGE_BIN="$image_bin"
export NXDROP_UPDATE_BIN_DIR="$update_bin_dir"

has_supervise=0
for arg in "$@"; do
  case "$arg" in
    --help|-h|--version|-V|--check-backend|--hash-password|--validate-config)
      exec "$image_bin" "$@"
      ;;
    --supervise)
      has_supervise=1
      ;;
  esac
done

if [ "$has_supervise" = "0" ] && [ "${NXDROP_DISABLE_SELF_UPDATE:-0}" != "1" ]; then
  set -- --supervise "$@"
fi

if [ "$(id -u)" = "0" ]; then
  mkdir -p /etc/nxdrop/lists /var/lib/nxdrop /var/lib/nxdrop/staging
  mkdir -p "$update_bin_dir" 2>/dev/null || true
  chmod 0700 /var/lib/nxdrop/staging 2>/dev/null || true
  can_drop=0
  uid=""
  gid=""
  if command -v setpriv >/dev/null 2>&1 && id -u nxdrop >/dev/null 2>&1; then
    uid="$(id -u nxdrop)"
    gid="$(id -g nxdrop)"
    can_drop=1
  fi
  chown -R nxdrop:nxdrop /etc/nxdrop /var/lib/nxdrop 2>/dev/null || true
  if [ "$update_bin_dir" != "/var/lib/nxdrop/bin" ]; then
    chown -R nxdrop:nxdrop "$update_bin_dir" 2>/dev/null || true
  fi
  if [ "$can_drop" = "1" ]; then
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups \
      sh -c 'test -w /var/lib/nxdrop && (test -w /etc/nxdrop || test -r /etc/nxdrop/config.toml)' 2>/dev/null; then
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        --bounding-set=-all,+net_bind_service \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
        --no-new-privs "$image_bin" "$@"
    fi
  fi
  if [ "${NXDROP_ALLOW_ROOT:-0}" != "1" ]; then
    echo "nxdrop: unable to drop privileges to 'nxdrop' with writable /var/lib/nxdrop and accessible /etc/nxdrop (writable or readable /etc/nxdrop/config.toml); run with --user and writable volumes, allow CAP_SETUID/CAP_SETGID/CAP_CHOWN, or set NXDROP_ALLOW_ROOT=1" >&2
    exit 1
  fi
else
  mkdir -p "$update_bin_dir" 2>/dev/null || true
  mkdir -p /var/lib/nxdrop/staging 2>/dev/null || true
  chmod 0700 /var/lib/nxdrop/staging 2>/dev/null || true
fi

exec "$image_bin" "$@"

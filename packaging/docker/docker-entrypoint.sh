#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

image_bin="${NXDROP_IMAGE_BIN:-/usr/local/bin/nxdrop}"
data_dir="${NXDROP_DATA_DIR:-/var/lib/nxdrop/data}"
update_bin_dir="${NXDROP_UPDATE_BIN_DIR:-/var/lib/nxdrop/bin}"
staging_dir="${NXDROP_UPDATE_STAGING_DIR:-/var/lib/nxdrop/staging}"
export NXDROP_IMAGE_BIN="$image_bin"
export NXDROP_DATA_DIR="$data_dir"
export NXDROP_UPDATE_BIN_DIR="$update_bin_dir"
export NXDROP_UPDATE_STAGING_DIR="$staging_dir"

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

if [ "$has_supervise" = "0" ]; then
  set -- --supervise "$@"
fi

if [ "$(id -u)" = "0" ]; then
  mkdir -p /etc/nxdrop/lists 2>/dev/null || true
  mkdir -p "$data_dir" "$update_bin_dir" "$staging_dir" 2>/dev/null || true
  chmod 0700 "$staging_dir" 2>/dev/null || true
  can_drop=0
  uid=""
  gid=""
  if command -v setpriv >/dev/null 2>&1 && id -u nxdrop >/dev/null 2>&1; then
    uid="$(id -u nxdrop)"
    gid="$(id -g nxdrop)"
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups true 2>/dev/null; then
      can_drop=1
    fi
  fi
  if [ "$can_drop" = "1" ]; then
    chown -R nxdrop:nxdrop /etc/nxdrop "$data_dir" "$update_bin_dir" "$staging_dir" 2>/dev/null || true
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups \
      sh -c 'test -w "$1" && (test -w /etc/nxdrop || test -r /etc/nxdrop/config.toml)' _ "$data_dir" 2>/dev/null; then
      setpriv_flags="--reuid=$uid --regid=$gid --clear-groups"
      if setpriv $setpriv_flags --bounding-set=-all,+net_bind_service true 2>/dev/null; then
        setpriv_flags="$setpriv_flags --bounding-set=-all,+net_bind_service"
      fi
      if setpriv $setpriv_flags --inh-caps=+net_bind_service --ambient-caps=+net_bind_service true 2>/dev/null; then
        setpriv_flags="$setpriv_flags --inh-caps=+net_bind_service --ambient-caps=+net_bind_service"
      fi
      if setpriv $setpriv_flags --no-new-privs true 2>/dev/null; then
        setpriv_flags="$setpriv_flags --no-new-privs"
      fi
      # shellcheck disable=SC2086
      exec setpriv $setpriv_flags "$image_bin" "$@"
    fi
  fi
  if [ "${NXDROP_ALLOW_ROOT:-0}" != "1" ]; then
    echo "nxdrop: unable to drop privileges to 'nxdrop' with writable $data_dir and accessible /etc/nxdrop (writable or readable /etc/nxdrop/config.toml); run with --user (and --sysctl net.ipv4.ip_unprivileged_port_start=53 or unprivileged ports) and writable volumes, allow CAP_SETUID/CAP_SETGID/CAP_CHOWN, or set NXDROP_ALLOW_ROOT=1" >&2
    exit 1
  fi
else
  mkdir -p "$data_dir" "$update_bin_dir" "$staging_dir" 2>/dev/null || true
  chmod 0700 "$staging_dir" 2>/dev/null || true
fi

exec "$image_bin" "$@"

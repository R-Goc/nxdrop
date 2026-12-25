#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

image_bin="${NXDROP_IMAGE_BIN:-/usr/local/bin/nxdrop}"
update_bin_dir="${NXDROP_UPDATE_BIN_DIR:-/var/lib/nxdrop/bin}"
export NXDROP_UPDATE_BIN_DIR="$update_bin_dir"

for arg in "$@"; do
  case "$arg" in
    --help|-h|--version|-V|--check-backend|--hash-password|--validate-config)
      exec "$image_bin" "$@"
      ;;
  esac
done

normalize_semver() {
  _nv="$1"
  # Strip optional leading "nxdrop " and trim CR/leading/trailing spaces.
  _nv="${_nv#nxdrop }"
  _cr="$(printf '\r')"
  _nv="${_nv%"$_cr"}"
  while :; do
    case "$_nv" in
      ' '*) _nv="${_nv# }" ;;
      *' ') _nv="${_nv% }" ;;
      *) break ;;
    esac
  done
  case "$_nv" in
    v*|V*) _nv="${_nv#?}" ;;
  esac
  # Strip optional +build metadata.
  _nv="${_nv%%+*}"
  printf '%s' "$_nv"
}

is_digits() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

is_valid_semver() {
  _iv_full="$(normalize_semver "$1")"
  case "$_iv_full" in
    *-*)
      _iv_core="${_iv_full%%-*}"
      _iv_pre="${_iv_full#*-}"
      [ -n "$_iv_pre" ] || return 1
      ;;
    *)
      _iv_core="$_iv_full"
      _iv_pre=""
      ;;
  esac
  _iv_maj="${_iv_core%%.*}"
  _iv_rest="${_iv_core#*.}"
  [ "$_iv_rest" != "$_iv_core" ] || return 1
  _iv_min="${_iv_rest%%.*}"
  _iv_pat="${_iv_rest#*.}"
  [ "$_iv_pat" != "$_iv_rest" ] || return 1
  case "$_iv_pat" in
    *.*) return 1 ;;
  esac
  is_digits "$_iv_maj" && is_digits "$_iv_min" && is_digits "$_iv_pat" || return 1
  return 0
}

# Returns 0 if SemVer $1 > SemVer $2, else 1.
semver_gt() {
  _sa="$(normalize_semver "$1")"
  _sb="$(normalize_semver "$2")"
  is_valid_semver "$_sa" && is_valid_semver "$_sb" || return 1

  case "$_sa" in
    *-*) _sa_core="${_sa%%-*}"; _sa_pre="${_sa#*-}" ;;
    *)   _sa_core="$_sa"; _sa_pre="" ;;
  esac
  case "$_sb" in
    *-*) _sb_core="${_sb%%-*}"; _sb_pre="${_sb#*-}" ;;
    *)   _sb_core="$_sb"; _sb_pre="" ;;
  esac

  _sa_maj="${_sa_core%%.*}"; _sa_r="${_sa_core#*.}"; _sa_min="${_sa_r%%.*}"; _sa_pat="${_sa_r#*.}"
  _sb_maj="${_sb_core%%.*}"; _sb_r="${_sb_core#*.}"; _sb_min="${_sb_r%%.*}"; _sb_pat="${_sb_r#*.}"

  if [ "$_sa_maj" -ne "$_sb_maj" ]; then [ "$_sa_maj" -gt "$_sb_maj" ]; return $?; fi
  if [ "$_sa_min" -ne "$_sb_min" ]; then [ "$_sa_min" -gt "$_sb_min" ]; return $?; fi
  if [ "$_sa_pat" -ne "$_sb_pat" ]; then [ "$_sa_pat" -gt "$_sb_pat" ]; return $?; fi

  if [ -z "$_sa_pre" ] && [ -z "$_sb_pre" ]; then return 1; fi
  if [ -z "$_sa_pre" ]; then return 0; fi
  if [ -z "$_sb_pre" ]; then return 1; fi

  _pa_rem="$_sa_pre"
  _pb_rem="$_sb_pre"
  while [ -n "$_pa_rem" ] && [ -n "$_pb_rem" ]; do
    _pa="${_pa_rem%%.*}"
    if [ "$_pa" = "$_pa_rem" ]; then _pa_rem=""; else _pa_rem="${_pa_rem#*.}"; fi
    _pb="${_pb_rem%%.*}"
    if [ "$_pb" = "$_pb_rem" ]; then _pb_rem=""; else _pb_rem="${_pb_rem#*.}"; fi

    if [ "$_pa" = "$_pb" ]; then
      continue
    fi
    _pa_num=0; _pb_num=0
    is_digits "$_pa" && _pa_num=1
    is_digits "$_pb" && _pb_num=1
    if [ "$_pa_num" -eq 1 ] && [ "$_pb_num" -eq 1 ]; then
      if [ "${#_pa}" -ne "${#_pb}" ]; then
        [ "${#_pa}" -gt "${#_pb}" ]
        return $?
      fi
      expr "X$_pa" \> "X$_pb" >/dev/null 2>&1
      return $?
    fi
    if [ "$_pa_num" -ne "$_pb_num" ]; then
      [ "$_pa_num" -eq 0 ]
      return $?
    fi
    expr "X$_pa" \> "X$_pb" >/dev/null 2>&1
    return $?
  done

  [ -n "$_pa_rem" ] && [ -z "$_pb_rem" ]
}

probe_version() {
  _pv_bin="$1"
  _pv_drop_priv="$2"
  if [ "$_pv_drop_priv" = "1" ]; then
    _pv_out="$(setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$_pv_bin" --version 2>/dev/null | head -n 1 || true)"
  else
    _pv_out="$("$_pv_bin" --version 2>/dev/null | head -n 1 || true)"
  fi
  _pv_norm="$(normalize_semver "$_pv_out")"
  if is_valid_semver "$_pv_norm"; then
    printf '%s' "$_pv_norm"
    return 0
  fi
  return 1
}

recover_and_select_bin() {
  _is_root="$1"
  _can_drop="$2"
  if [ -f "$update_bin_dir/pending_update" ] && [ ! -L "$update_bin_dir/pending_update" ] && [ -w "$update_bin_dir" ]; then
    if [ -f "$update_bin_dir/nxdrop.prev" ] && [ ! -L "$update_bin_dir/nxdrop.prev" ] && [ -x "$update_bin_dir/nxdrop.prev" ]; then
      mv -f "$update_bin_dir/nxdrop.prev" "$update_bin_dir/nxdrop"
      _reason="Automatic rollback: previous update crashed before becoming healthy; restored prior binary."
    else
      rm -f "$update_bin_dir/nxdrop"
      _reason="Automatic rollback: previous update crashed before becoming healthy; reverted to container image binary."
    fi
    rm -f "$update_bin_dir/pending_update"
    printf '%s\n' "$_reason" > "$update_bin_dir/last_rollback_reason"
    chmod 0644 "$update_bin_dir/last_rollback_reason" 2>/dev/null || true
    if [ "$_is_root" = "1" ]; then
      chown nxdrop:nxdrop "$update_bin_dir/last_rollback_reason" 2>/dev/null || true
    fi
  fi

  chosen_bin="$image_bin"
  if [ -f "$update_bin_dir/nxdrop" ] && [ ! -L "$update_bin_dir/nxdrop" ] && [ -x "$update_bin_dir/nxdrop" ]; then
    if [ "$_is_root" = "1" ] && [ "$_can_drop" != "1" ] && [ "${NXDROP_ALLOW_ROOT:-0}" != "1" ]; then
      echo "nxdrop: refusing to probe managed binary as root without privilege drop; using container image binary" >&2
      chosen_bin="$image_bin"
      return 0
    fi
    local_ver="$(probe_version "$update_bin_dir/nxdrop" "$_can_drop" || true)"
    image_ver="$(probe_version "$image_bin" 0 || true)"
    if [ -z "$local_ver" ] || { [ -n "$image_ver" ] && semver_gt "$image_ver" "$local_ver"; }; then
      if [ -w "$update_bin_dir" ]; then
        rm -f "$update_bin_dir/nxdrop" "$update_bin_dir/nxdrop.prev" "$update_bin_dir/pending_update"
      fi
      chosen_bin="$image_bin"
    else
      chosen_bin="$update_bin_dir/nxdrop"
    fi
  fi
}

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
  recover_and_select_bin 1 "$can_drop"
  if [ "$can_drop" = "1" ]; then
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups \
      sh -c 'test -w /var/lib/nxdrop && (test -w /etc/nxdrop || test -r /etc/nxdrop/config.toml)' 2>/dev/null; then
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        --bounding-set=-all,+net_bind_service \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
        --no-new-privs "$chosen_bin" "$@"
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
  recover_and_select_bin 0 0
fi

exec "$chosen_bin" "$@"

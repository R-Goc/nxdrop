#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ENTRYPOINT="$REPO_ROOT/packaging/docker/docker-entrypoint.sh"

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/nxdrop_entrypoint_test.XXXXXX")"
chmod 0755 "$TMPDIR"
export NXDROP_ALLOW_ROOT=1
trap 'rm -rf "$TMPDIR"' EXIT

make_fake_bin() {
  _path="$1"
  _ver="$2"
  cat > "$_path" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  echo "nxdrop $_ver"
  exit 0
fi
printf 'IMAGE_BIN=%s DATA_DIR=%s UPDATE_BIN_DIR=%s STAGING_DIR=%s DISABLE_SELF_UPDATE=%s ARGS=%s\n' "\${NXDROP_IMAGE_BIN:-}" "\${NXDROP_DATA_DIR:-}" "\${NXDROP_UPDATE_BIN_DIR:-}" "\${NXDROP_UPDATE_STAGING_DIR:-}" "\${NXDROP_DISABLE_SELF_UPDATE:-}" "\$*"
EOF
  chmod 0755 "$_path"
}

run_case() {
  _name="$1"
  _img_ver="$2"
  _case_dir="$TMPDIR/$_name"
  mkdir -p "$_case_dir/data" "$_case_dir/bin" "$_case_dir/staging"
  make_fake_bin "$_case_dir/image_nxdrop" "$_img_ver"
  export NXDROP_IMAGE_BIN="$_case_dir/image_nxdrop"
  export NXDROP_DATA_DIR="$_case_dir/data"
  export NXDROP_UPDATE_BIN_DIR="$_case_dir/bin"
  export NXDROP_UPDATE_STAGING_DIR="$_case_dir/staging"
  unset NXDROP_DISABLE_SELF_UPDATE || true
}

assert_contains() {
  _haystack="$1"
  _needle="$2"
  _msg="$3"
  case "$_haystack" in
    *"$_needle"*) ;;
    *)
      echo "FAIL: $_msg (expected '$_needle' in '$_haystack')" >&2
      exit 1
      ;;
  esac
}

assert_not_contains() {
  _haystack="$1"
  _needle="$2"
  _msg="$3"
  case "$_haystack" in
    *"$_needle"*)
      echo "FAIL: $_msg (did not expect '$_needle' in '$_haystack')" >&2
      exit 1
      ;;
  esac
}

# 1. Default daemon launch passes --supervise and exports NXDROP_IMAGE_BIN & NXDROP_UPDATE_BIN_DIR.
run_case default_supervise "0.1.2"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "IMAGE_BIN=$NXDROP_IMAGE_BIN" "entrypoint must export NXDROP_IMAGE_BIN"
assert_contains "$out" "UPDATE_BIN_DIR=$NXDROP_UPDATE_BIN_DIR" "entrypoint must export NXDROP_UPDATE_BIN_DIR"
assert_contains "$out" "ARGS=--supervise --config /etc/nxdrop/config.toml" "default launch should prepend --supervise"

# 2. NXDROP_DISABLE_SELF_UPDATE=1 still wraps with --supervise so managed-binary selection
#    and pending_update crash recovery remain active, while preserving the kill-switch env var.
run_case disable_self_update "0.1.2"
export NXDROP_DISABLE_SELF_UPDATE=1
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "IMAGE_BIN=$NXDROP_IMAGE_BIN" "disabled launch must still export NXDROP_IMAGE_BIN"
assert_contains "$out" "UPDATE_BIN_DIR=$NXDROP_UPDATE_BIN_DIR" "disabled launch must still export NXDROP_UPDATE_BIN_DIR"
assert_contains "$out" "DISABLE_SELF_UPDATE=1" "disabled launch must preserve NXDROP_DISABLE_SELF_UPDATE=1"
assert_contains "$out" "ARGS=--supervise --config /etc/nxdrop/config.toml" "disabled launch must keep --supervise for binary selection and recovery"

# 3. CLI fast-path --version bypasses wrapping cleanly.
run_case fastpath_version "0.1.2"
out="$(sh "$ENTRYPOINT" --version)"
test "$out" = "nxdrop 0.1.2"

# 4. CLI fast-path --validate-config bypasses wrapping cleanly.
run_case fastpath_validate "0.1.2"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml --validate-config)"
assert_contains "$out" "ARGS=--config /etc/nxdrop/config.toml --validate-config" "validate-config should bypass wrapping"
assert_not_contains "$out" "--supervise" "validate-config must not prepend --supervise"

# 5. CLI fast-path --supervise passes through without duplicating --supervise.
run_case fastpath_supervise "0.1.2"
out="$(sh "$ENTRYPOINT" --supervise --config /etc/nxdrop/config.toml)"
assert_contains "$out" "IMAGE_BIN=$NXDROP_IMAGE_BIN" "explicit --supervise must export NXDROP_IMAGE_BIN"
assert_contains "$out" "UPDATE_BIN_DIR=$NXDROP_UPDATE_BIN_DIR" "explicit --supervise must export NXDROP_UPDATE_BIN_DIR"
assert_contains "$out" "ARGS=--supervise --config /etc/nxdrop/config.toml" "explicit --supervise must not be duplicated"

# 6. Data/staging/bin env vars default cleanly and export to worker.
run_case custom_dirs "0.1.2"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "DATA_DIR=$NXDROP_DATA_DIR" "entrypoint must export NXDROP_DATA_DIR"
assert_contains "$out" "STAGING_DIR=$NXDROP_UPDATE_STAGING_DIR" "entrypoint must export NXDROP_UPDATE_STAGING_DIR"

echo "test_docker_entrypoint.sh: all 6 cases passed"

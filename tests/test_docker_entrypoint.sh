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
  _label="$3"
  cat > "$_path" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  echo "nxdrop $_ver"
  exit 0
fi
printf 'RAN=%s VER=%s UPDATE_BIN_DIR=%s ARGS=%s\n' "$_label" "$_ver" "\${NXDROP_UPDATE_BIN_DIR:-}" "\$*"
EOF
  chmod 0755 "$_path"
}

run_case() {
  _name="$1"
  _img_ver="$2"
  _case_dir="$TMPDIR/$_name"
  mkdir -p "$_case_dir/bin"
  make_fake_bin "$_case_dir/image_nxdrop" "$_img_ver" "image"
  export NXDROP_IMAGE_BIN="$_case_dir/image_nxdrop"
  export NXDROP_UPDATE_BIN_DIR="$_case_dir/bin"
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

# 1. Fresh boot chooses image binary and exports NXDROP_UPDATE_BIN_DIR.
run_case fresh "0.1.2"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=image VER=0.1.2" "fresh boot should exec image binary"
assert_contains "$out" "UPDATE_BIN_DIR=$NXDROP_UPDATE_BIN_DIR" "entrypoint must export NXDROP_UPDATE_BIN_DIR"

# 2. In-place binary with equal version is selected over image binary.
run_case equal "0.1.2"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.1.2" "local"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=local VER=0.1.2" "equal local version should be selected"

# 3. In-place binary with newer version is selected over image binary.
run_case newer "0.1.2"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.2.0" "local"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=local VER=0.2.0" "newer local version should be selected"

# 4. Newer image binary supersedes older in-place binary and cleans stale artifacts.
run_case image_newer "0.3.0"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.2.0" "local"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop.prev" "0.1.2" "prev"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=image VER=0.3.0" "newer image version should win"
test ! -e "$NXDROP_UPDATE_BIN_DIR/nxdrop"
test ! -e "$NXDROP_UPDATE_BIN_DIR/nxdrop.prev"
test ! -e "$NXDROP_UPDATE_BIN_DIR/pending_update"

# 5. Crash recovery with pending_update + nxdrop.prev restores nxdrop.prev.
run_case recover_prev "0.1.2"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.2.0" "broken"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop.prev" "0.1.5" "prev"
echo "0.1.5 -> 0.2.0" > "$NXDROP_UPDATE_BIN_DIR/pending_update"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=prev VER=0.1.5" "crash recovery should restore nxdrop.prev"
test ! -e "$NXDROP_UPDATE_BIN_DIR/pending_update"
test -f "$NXDROP_UPDATE_BIN_DIR/last_rollback_reason"
assert_contains "$(cat "$NXDROP_UPDATE_BIN_DIR/last_rollback_reason")" "restored prior binary" "rollback reason should mention restore"

# 6. Crash recovery with pending_update and NO nxdrop.prev falls back to image binary.
run_case recover_image "0.1.2"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.2.0" "broken"
echo "0.1.2 -> 0.2.0" > "$NXDROP_UPDATE_BIN_DIR/pending_update"
out="$(sh "$ENTRYPOINT" --config /etc/nxdrop/config.toml)"
assert_contains "$out" "RAN=image VER=0.1.2" "crash recovery without prev should fall back to image binary"
test ! -e "$NXDROP_UPDATE_BIN_DIR/nxdrop"
test ! -e "$NXDROP_UPDATE_BIN_DIR/pending_update"
test -f "$NXDROP_UPDATE_BIN_DIR/last_rollback_reason"
assert_contains "$(cat "$NXDROP_UPDATE_BIN_DIR/last_rollback_reason")" "container image binary" "rollback reason should mention image binary"

# 7. CLI fast-path flags always hit image binary.
run_case fastpath "0.1.2"
make_fake_bin "$NXDROP_UPDATE_BIN_DIR/nxdrop" "0.2.0" "local"
out="$(sh "$ENTRYPOINT" --version)"
test "$out" = "nxdrop 0.1.2"

echo "test_docker_entrypoint.sh: all 7 cases passed"

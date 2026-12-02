#!/bin/bash
# Verify Cargo --message-format=json (and optional -v stderr) from a release build:
#   - Rejects ambient RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS / CARGO_BUILD_RUSTFLAGS /
#     CARGO_TARGET_*_RUSTFLAGS enabling cfg(test), and rejects RUSTC_WRAPPER /
#     RUSTC_WORKSPACE_WRAPPER overrides.
#   - Rejects in-repo .cargo directories at repo root, crates/, or bin/.
#   - Inspects Cargo's own build-script-executed and compiler-artifact JSON records:
#     * Only bin/irondivid and crates/divi-crypto may execute build scripts.
#     * Every audited build-script-executed record must have cfgs == [] and
#       allowlisted linked_libs / linked_paths / env keys (no CR/LF in env values).
#     * Every workspace compiler-artifact must have profile.test == false, and
#       the expected shipped bin artifact(s) must be present.
#   - Supports both POSIX (`path+file:///abs/path/`) and Windows (`path+file:///D:/abs/path/`)
#     Cargo package_id prefixes.
#   - When a cargo -v stderr log is supplied, asserts no `Running \`rustc ...`
#     invocation for any audited crate passed `--cfg test` / `--cfg=test`
#     (covers config.toml, per-target rustflags, and build-script cfgs on compiled units;
#     Cargo always emits `build-script-executed` JSON even on Fresh units).
#
# Usage: verify-build-json.sh [--require-cli] [--ws-prefix <prefix>] <ws-root> <json-file> [stderr-log]
set -euo pipefail

require_cli=false
ws_prefix_override=""
while [ "$#" -gt 0 ]; do
  case "${1:-}" in
    --require-cli)
      require_cli=true
      shift
      ;;
    --ws-prefix)
      ws_prefix_override="${2:?missing value for --ws-prefix}"
      shift 2
      ;;
    *)
      break
      ;;
  esac
done

WS_ROOT="${1:?usage: verify-build-json.sh [--require-cli] [--ws-prefix <prefix>] <ws-root> <json-file> [stderr-log]}"
JSON_FILE="${2:?usage: verify-build-json.sh [--require-cli] [--ws-prefix <prefix>] <ws-root> <json-file> [stderr-log]}"
STDERR_LOG="${3:-}"

if ! command -v jq >/dev/null 2>&1; then
  echo "verify-build-json: jq is not installed" >&2
  exit 1
fi

# Resolve canonical workspace root and Cargo path+file:// package_id prefix (POSIX and Windows).
WS_CANON=$(cd "$WS_ROOT" && pwd -P)
if [ -n "$ws_prefix_override" ]; then
  WS_PREFIX="$ws_prefix_override"
elif command -v cygpath >/dev/null 2>&1; then
  WS_WIN=$(cygpath -m "$WS_CANON")
  WS_PREFIX="path+file:///${WS_WIN%/}/"
else
  WS_PREFIX="path+file://${WS_CANON%/}/"
fi

# 1. Check ambient rustflags and rustc wrapper overrides across all Cargo env vars.
if [ -n "${RUSTC_WRAPPER:-}" ] || [ -n "${RUSTC_WORKSPACE_WRAPPER:-}" ]; then
  echo "verify-build-json: RUSTC_WRAPPER/RUSTC_WORKSPACE_WRAPPER must be unset for verified builds" >&2
  exit 1
fi

check_rustflags_value() {
  local name="$1"
  local val="$2"
  [ -n "$val" ] || return 0
  if printf '%s\n' "$val" | tr '\037' ' ' | grep -Eq '(^|[[:space:]])(--cfg|-Ccfg)(=|[[:space:]]+)["'\'']?test([,"'\'')[:space:]]|$)'; then
    echo "verify-build-json: $name enables cfg(test)" >&2
    exit 1
  fi
}

check_rustflags_value "RUSTFLAGS" "${RUSTFLAGS:-}"
check_rustflags_value "CARGO_ENCODED_RUSTFLAGS" "${CARGO_ENCODED_RUSTFLAGS:-}"
check_rustflags_value "CARGO_BUILD_RUSTFLAGS" "${CARGO_BUILD_RUSTFLAGS:-}"
while IFS='=' read -r k v; do
  case "$k" in
    CARGO_TARGET_*_RUSTFLAGS)
      check_rustflags_value "$k" "$v"
      ;;
  esac
done < <(env)

# 2. Reject in-repo .cargo config directories.
for rel in ".cargo" "crates/.cargo" "bin/.cargo"; do
  if [ -e "$WS_CANON/$rel" ] || [ -L "$WS_CANON/$rel" ]; then
    echo "verify-build-json: forbidden .cargo entry at $WS_CANON/$rel" >&2
    exit 1
  fi
done

# 3. Verify Cargo's build-script-executed and compiler-artifact JSON records.
# Normalize Windows drive-letter casing (`path+file:///D:/...` vs `path+file:///d:/...`).
if ! jq -e -s \
  --arg prefix "$WS_PREFIX" \
  --argjson require_cli "$require_cli" '
  def norm_id:
    if test("^path\\+file:///[A-Za-z]:/") then
      ("path+file:///" + (.[13:14] | ascii_downcase) + .[14:])
    else
      .
    end;
  ($prefix | norm_id) as $nprefix |
  [ .[] | select(.reason == "build-script-executed" and ((.package_id | norm_id) | startswith($nprefix))) ] as $bs |
  [ .[] | select(.reason == "compiler-artifact" and ((.package_id | norm_id) | startswith($nprefix))) ] as $ca |
  def pkg_rel: ((.package_id | norm_id) | ltrimstr($nprefix) | split("#")[0]);
  def is_crypto: (pkg_rel == "crates/divi-crypto");
  def is_irondivid: (pkg_rel == "bin/irondivid");
  def valid_bs:
    (.cfgs == []) and
    (if is_crypto then
       (.linked_libs | all(. == "static=sph_crypto" or . == "static=divi_pqcrypto_c99")) and
       (.out_dir as $od | .linked_paths | all(. == ("native=" + $od))) and
       (.env == [])
     elif is_irondivid then
       (.linked_libs == []) and
       (.linked_paths == []) and
       (.env | all(
         (.[0] | IN("IRONDIVID_RUSTC","IRONDIVID_GIT","IRONDIVID_TARGET","IRONDIVID_PROFILE","IRONDIVID_FRAME_POINTERS")) and
         ((.[1] | (contains("\n") or contains("\r"))) | not)
       ))
     else
       false
     end);
  (($bs | map(pkg_rel) | unique | sort) == ["bin/irondivid", "crates/divi-crypto"]) and
  ($bs | all(valid_bs)) and
  (($ca | map(select(.target.kind == ["bin"] and pkg_rel == "bin/irondivid")) | length) >= 1) and
  ((($require_cli | not) or (($ca | map(select(.target.kind == ["bin"] and pkg_rel == "bin/irondivi-cli")) | length) >= 1))) and
  ($ca | all(.profile.test == false))
' "$JSON_FILE" >/dev/null; then
  echo "verify-build-json: build-script directives or non-test artifacts failed policy" >&2
  jq -c --arg prefix "$WS_PREFIX" \
    'def norm_id: if test("^path\\+file:///[A-Za-z]:/") then ("path+file:///" + (.[13:14] | ascii_downcase) + .[14:]) else . end;
     select((.reason == "build-script-executed" or .reason == "compiler-artifact") and ((.package_id | norm_id) | startswith($prefix | norm_id)))' \
    "$JSON_FILE" >&2 || true
  exit 1
fi

# 4. If cargo -v stderr is provided, verify no audited rustc invocation received --cfg test.
if [ -n "$STDERR_LOG" ]; then
  if [ ! -f "$STDERR_LOG" ]; then
    echo "verify-build-json: stderr log not found: $STDERR_LOG" >&2
    exit 1
  fi
  if grep -E 'Running `[^`]*rustc[^`]*--crate-name (irondivid|irondivi_cli|divi_[a-z0-9_]+)\b' "$STDERR_LOG" \
      | tr '`' ' ' \
      | grep -Eq '(^|[[:space:]])(--cfg|-Ccfg)(=|[[:space:]]+)["'\'']?test([,"'\'')[:space:]]|$)'; then
    echo "verify-build-json: rustc invocation for an audited crate passed --cfg test" >&2
    grep -E 'Running `[^`]*rustc[^`]*--crate-name (irondivid|irondivi_cli|divi_[a-z0-9_]+)\b' "$STDERR_LOG" \
      | tr '`' ' ' \
      | grep -E '(^|[[:space:]])(--cfg|-Ccfg)(=|[[:space:]]+)["'\'']?test([,"'\'')[:space:]]|$)' >&2 || true
    exit 1
  fi
fi

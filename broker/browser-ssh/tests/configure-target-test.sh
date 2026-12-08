#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/id" <<'ID'
#!/usr/bin/env bash
if [[ "$*" == '-u' ]]; then printf '0\n'; else exec /usr/bin/id "$@"; fi
ID
cat >"$work/bin/chown" <<'CHOWN'
#!/usr/bin/env bash
exit 0
CHOWN
cat >"$work/bin/install" <<'INSTALL'
#!/usr/bin/env bash
set -euo pipefail
mode=0755
directory=0
while [[ "$1" == -* ]]; do
  case "$1" in
    -d) directory=1; shift ;;
    -o|-g) shift 2 ;;
    -m) mode="$2"; shift 2 ;;
    *) exit 2 ;;
  esac
done
if [[ "$directory" == '1' ]]; then
  mkdir -p -- "$@"
  chmod "$mode" "$@"
else
  cp -- "$1" "$2"
  chmod "$mode" "$2"
fi
INSTALL
cat >"$work/bin/ssh" <<'SSH'
#!/usr/bin/env bash
printf 'ssh-mldsa44-ed25519-cert\n'
SSH
cat >"$work/bin/ssh-keyscan" <<'SCAN'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" >"$TEST_WORK/scan-arguments"
printf '127.0.0.1 ssh-ed25519 fake-host-key\n'
SCAN
cat >"$work/bin/ssh-keygen" <<'KEYGEN'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == '-lf' ]]; then
  printf '256 SHA256:verified fake (ED25519)\n'
  exit
fi
if [[ "$1" == '-y' ]]; then
  type="$(sed -n 's/^private-//p' "${@: -1}")"
  printf 'ssh-%s public-key\n' "$type"
  exit
fi
file='' type='' ca=''
while (( $# )); do
  case "$1" in
    -q) shift ;;
    -f) file="$2"; shift 2 ;;
    -t) type="$2"; shift 2 ;;
    -s) ca="$2"; shift 2 ;;
    -N|-C|-I|-n|-V|-O) shift 2 ;;
    *) file="$1"; shift ;;
  esac
done
if [[ -n "$ca" ]]; then
  [[ "${TEST_SIGN_FAIL:-0}" == '0' ]] || exit 1
  printf 'ssh-mldsa44-ed25519-cert certificate\n' >"${file%.pub}-cert.pub"
else
  printf 'private-%s\n' "$type" >"$file"
  printf 'ssh-%s public-key\n' "$type" >"$file.pub"
fi
KEYGEN
chmod 0700 "$work/bin/"*

configure() {
  PATH="$work/bin:$PATH" TEST_WORK="$work" APPLY=1 BROKER_USER="$(/usr/bin/id -un)" \
    CONFIG_ROOT="$work/config" TARGET_ID="${TEST_TARGET_ID:-default}" \
    TARGET_HOST=127.0.0.1 TARGET_USER="$(/usr/bin/id -un)" \
    TARGET_REMOTE_HOME="$work/remote" \
    TARGET_HOST_KEY_SHA256="${TEST_PIN:-SHA256:verified}" \
    TARGET_AUTH_MODE="${TEST_AUTH_MODE:-static-key}" \
    TARGET_HOST_KEY_TYPE="${TEST_HOST_KEY_TYPE:-ed25519}" \
    TARGET_SSH_BIN="$work/bin/ssh" "$ROOT/deploy/configure-target.sh"
}
configure >"$work/static-output"
grep -Fx 'TARGET_AUTH_MODE=static-key' "$work/config/targets/default.conf" >/dev/null
[[ -f "$work/config/keys/default" ]]
static_pin="$(sed -n 's/^TARGET_KNOWN_HOSTS=//p' "$work/config/targets/default.conf")"
cp "$work/config/targets/default.conf" "$work/original.conf"
cp "$static_pin" "$work/original-pin"
expect_preserved() {
  if configure >"$work/output" 2>&1; then
    printf 'expected configure-target to fail\n' >&2
    exit 1
  fi
  cmp "$work/original.conf" "$work/config/targets/default.conf"
  cmp "$work/original-pin" "$static_pin"
}
TEST_PIN=SHA256:wrong TEST_AUTH_MODE=hybrid-cert expect_preserved
TEST_SIGN_FAIL=1 TEST_AUTH_MODE=hybrid-cert expect_preserved
[[ ! -f "$work/config/ca/default-hybrid" ]]
TEST_TARGET_ID=hybrid-canary TEST_AUTH_MODE=hybrid-cert \
  TEST_HOST_KEY_TYPE=mldsa44-ed25519 configure >"$work/hybrid-output"
grep -F "cert-authority,principals=\"$(/usr/bin/id -un)\",restrict,pty ssh-mldsa44-ed25519 " \
  "$work/hybrid-output" >/dev/null
grep -Fx 'mldsa44-ed25519' "$work/scan-arguments" >/dev/null
grep -Fx 'TARGET_HOST_KEY_TYPE=mldsa44-ed25519' "$work/config/targets/hybrid-canary.conf" >/dev/null
[[ "$(stat -c %a "$work/config/ca/hybrid-canary-hybrid")" == '640' ]]
cmp "$work/original.conf" "$work/config/targets/default.conf"
cmp "$work/original-pin" "$static_pin"
ca_hash="$(sha256sum "$work/config/ca/hybrid-canary-hybrid" | cut -d' ' -f1)"
TEST_TARGET_ID=hybrid-canary TEST_AUTH_MODE=hybrid-cert configure >"$work/hybrid-rerun-output"
[[ "$(sha256sum "$work/config/ca/hybrid-canary-hybrid" | cut -d' ' -f1)" == "$ca_hash" ]]
TEST_TARGET_ID=parallel-canary TEST_AUTH_MODE=hybrid-cert configure >"$work/parallel-first" &
first_pid=$!
TEST_TARGET_ID=parallel-canary TEST_AUTH_MODE=hybrid-cert configure >"$work/parallel-second" &
second_pid=$!
wait "$first_pid"
wait "$second_pid"
# Re-registering a target keeps the previous pin usable by a saved config.
configure >"$work/reconfigure-output"
new_pin="$(sed -n 's/^TARGET_KNOWN_HOSTS=//p' "$work/config/targets/default.conf")"
[[ "$new_pin" != "$static_pin" && -f "$static_pin" && -f "$new_pin" ]]
printf 'target configuration staging tests passed\n'

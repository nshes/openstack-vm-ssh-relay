#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
broker_pid=""
cleanup() {
  [[ -z "$broker_pid" ]] || kill "$broker_pid" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/config/targets" "$work/config/ca" "$work/config/known-hosts" \
  "$work/remote/uploads" "$work/credentials" "$work/captured"
cat >"$work/fake-keygen" <<'KEYGEN'
#!/usr/bin/env bash
set -euo pipefail
file='' type='' ca='' principal='' validity='' extensions='' cert_id=''
while (( $# )); do
  case "$1" in
    -q) shift ;;
    -y) cat "${@: -1}.pub"; exit ;;
    -t) type="$2"; shift 2 ;;
    -f) file="$2"; shift 2 ;;
    -s) ca="$2"; shift 2 ;;
    -n) principal="$2"; shift 2 ;;
    -V) validity="$2"; shift 2 ;;
    -O) extensions+="$2 "; shift 2 ;;
    -I) cert_id="$2"; shift 2 ;;
    -N|-C) shift 2 ;;
    *) file="$1"; shift ;;
  esac
done
if [[ -n "$ca" ]]; then
  expected_extensions='clear '
  [[ "$cert_id" != *':terminal:'* ]] || expected_extensions+='permit-pty '
  [[ "$principal" == "$(id -un)" && "$validity" == '-30s:+300s' \
      && "$extensions" == "$expected_extensions" ]]
  printf 'ssh-mldsa44-ed25519-cert fake-certificate\n' >"${file%.pub}-cert.pub"
else
  printf 'private key\n' >"$file"
  printf 'ssh-%s fake-public-key\n' "$type" >"$file.pub"
fi
KEYGEN
cat >"$work/fake-ssh" <<'SSH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == '-Q' ]]; then
  printf '%s\n' ssh-ed25519 "${TEST_HYBRID_ALGORITHM:-ssh-mldsa44-ed25519-cert}"
  exit
fi
identity='' certificate=''
for arg; do
  case "$arg" in
    IdentityFile=*) identity="${arg#*=}" ;;
    CertificateFile=*) certificate="${arg#*=}" ;;
  esac
done
[[ -f "$identity" && -f "$certificate" ]]
[[ "$(stat -c %a -- "$(dirname -- "$identity")")" == '700' ]]
[[ "$(stat -c %a -- "$identity")" == '600' ]]
printf '%s\n' "$@" >"$TEST_CAPTURE/arguments"
printf '%s\n' "$identity" >>"$TEST_CAPTURE/identities"
cp "$certificate" "$TEST_CAPTURE/certificate.pub"
if [[ "${TEST_SSH_WAIT:-0}" == '1' ]]; then
  touch "$TEST_CAPTURE/ready"
  exec sleep 30
fi
[[ "${TEST_SSH_EXIT:-0}" == '0' ]] || exit "$TEST_SSH_EXIT"
command="${!#}"
if [[ "$command" == *@127.0.0.1 ]]; then
  printf 'terminal connected\n'
  exit
fi
exec /bin/bash -c "$command"
SSH
chmod 0700 "$work/fake-keygen" "$work/fake-ssh"
keygen="${BROWSER_SSH_TEST_KEYGEN:-$work/fake-keygen}"
"$keygen" -q -t mldsa44-ed25519 -N '' -f "$work/config/ca/default"
"$keygen" -q -t ed25519 -N '' -f "$work/config/ca/classical"
touch "$work/config/known-hosts/default"
cat >"$work/config/targets/default.conf" <<CONFIG
TARGET_HOST=127.0.0.1
TARGET_PORT=22
TARGET_USER=$(id -un)
TARGET_AUTH_MODE=hybrid-cert
TARGET_CA_KEY=$work/config/ca/default
TARGET_SSH_BIN=$work/fake-ssh
TARGET_SSH_KEYGEN_BIN=$keygen
TARGET_CERT_TTL_SECONDS=300
TARGET_HOST_KEY_TYPE=mldsa44-ed25519
TARGET_KNOWN_HOSTS=$work/config/known-hosts/default
TARGET_REMOTE_HOME=$work/remote
TARGET_UPLOAD_ROOT=$work/remote/uploads
TARGET_DOWNLOAD_ROOT=$work/remote
CONFIG
cp "$work/config/targets/default.conf" "$work/valid.conf"

broker() {
  BROWSER_SSH_BROKER_CONFIG_ROOT="$work/config" TMPDIR="$work/credentials" \
    TEST_CAPTURE="$work/captured" SSH_ORIGINAL_COMMAND="$1" "$ROOT/deploy/browser-ssh-broker"
}
expect_rejected() {
  local expected="$1" output
  if output="$(broker 'v1 default terminal 0 -' 2>&1)"; then
    printf 'expected rejection: %s\n' "$expected" >&2
    exit 1
  fi
  [[ "$output" == *"$expected"* ]] || { printf 'unexpected error: %s\n' "$output" >&2; exit 1; }
  [[ -z "$(ls -A "$work/credentials")" ]]
}
encode_path() { printf '%s' "$1" | base64 -w 0 | tr '+/' '-_' | tr -d '='; }

printf abc | broker "v1 default upload 3 $(encode_path "$work/remote/uploads/file")"
[[ "$(<"$work/remote/uploads/file")" == 'abc' ]]
[[ -z "$(ls -A "$work/credentials")" ]]
for expected in IdentityAgent=none PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519 \
  CASignatureAlgorithms=ssh-mldsa44-ed25519 HostKeyAlgorithms=ssh-mldsa44-ed25519; do
  grep -Fx "$expected" "$work/captured/arguments" >/dev/null
done
[[ "$(broker "v1 default download-file 3 $(encode_path "$work/remote/uploads/file")")" == 'abc' ]]
[[ "$(sort -u "$work/captured/identities" | wc -l)" == '2' ]]
[[ -z "$(ls -A "$work/credentials")" ]]
if [[ -n "${BROWSER_SSH_TEST_KEYGEN:-}" ]]; then
  "$keygen" -Lf "$work/captured/certificate.pub" >"$work/certificate.txt"
  grep -F 'ssh-mldsa44-ed25519-cert user certificate' "$work/certificate.txt" >/dev/null
  grep -F '(using ssh-mldsa44-ed25519)' "$work/certificate.txt" >/dev/null
  grep -F "$(id -un)" "$work/certificate.txt" >/dev/null
  ! grep -E 'permit-pty|permit-(agent|port|X11)-forwarding|permit-user-rc' "$work/certificate.txt"
fi
[[ "$(broker 'v1 default terminal 0 -')" == 'terminal connected' ]]
if [[ -n "${BROWSER_SSH_TEST_KEYGEN:-}" ]]; then
  "$keygen" -Lf "$work/captured/certificate.pub" >"$work/terminal-certificate.txt"
  grep -F 'permit-pty' "$work/terminal-certificate.txt" >/dev/null
  ! grep -E 'permit-(agent|port|X11)-forwarding|permit-user-rc' "$work/terminal-certificate.txt"
fi

sed -i 's@/ca/default$@/ca/classical@' "$work/config/targets/default.conf"
expect_rejected 'CA must use ssh-mldsa44-ed25519'
cp "$work/valid.conf" "$work/config/targets/default.conf"
sed -i 's@/ca/default$@/../remote/uploads/file@' "$work/config/targets/default.conf"
expect_rejected 'CA key is unavailable'
cp "$work/valid.conf" "$work/config/targets/default.conf"
sed -i 's/TTL_SECONDS=300/TTL_SECONDS=901/' "$work/config/targets/default.conf"
expect_rejected 'lifetime must be 60 to 900'
cp "$work/valid.conf" "$work/config/targets/default.conf"
sed -i 's/AUTH_MODE=hybrid-cert/AUTH_MODE=unsupported/' "$work/config/targets/default.conf"
expect_rejected 'invalid target authentication mode'
cp "$work/valid.conf" "$work/config/targets/default.conf"
TEST_HYBRID_ALGORITHM=ssh-ed25519-cert-v01@openssh.com expect_rejected 'does not support hybrid certificates'

if TEST_SSH_EXIT=42 broker 'v1 default terminal 0 -'; then
  printf 'SSH failure was swallowed\n' >&2
  exit 1
else
  [[ "$?" == '42' ]]
fi
[[ -z "$(ls -A "$work/credentials")" ]]
BROWSER_SSH_BROKER_CONFIG_ROOT="$work/config" TMPDIR="$work/credentials" \
  TEST_CAPTURE="$work/captured" TEST_SSH_WAIT=1 SSH_ORIGINAL_COMMAND='v1 default terminal 0 -' \
  "$ROOT/deploy/browser-ssh-broker" &
broker_pid=$!
for (( attempt=0; attempt<100; attempt++ )); do
  [[ ! -f "$work/captured/ready" ]] || break
  sleep 0.05
done
[[ -f "$work/captured/ready" ]]
kill -HUP "$broker_pid"
if wait "$broker_pid"; then
  printf 'broker ignored SIGHUP\n' >&2
  exit 1
else
  [[ "$?" == '129' ]]
fi
broker_pid=''
[[ -z "$(ls -A "$work/credentials")" ]]
printf 'broker hybrid credential tests passed\n'

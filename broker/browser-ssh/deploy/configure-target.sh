#!/usr/bin/env bash
set -euo pipefail

APPLY="${APPLY:-0}"
TARGET_ID="${TARGET_ID:-default}"
TARGET_HOST="${TARGET_HOST:-}"
TARGET_PORT="${TARGET_PORT:-22}"
TARGET_USER="${TARGET_USER:-}"
TARGET_REMOTE_HOME="${TARGET_REMOTE_HOME:-}"
TARGET_UPLOAD_ROOT="${TARGET_UPLOAD_ROOT:-${TARGET_REMOTE_HOME}/uploads}"
TARGET_DOWNLOAD_ROOT="${TARGET_DOWNLOAD_ROOT:-${TARGET_REMOTE_HOME}}"
TARGET_HOST_KEY_SHA256="${TARGET_HOST_KEY_SHA256:-}"
TARGET_HOST_KEY_TYPE="${TARGET_HOST_KEY_TYPE:-ed25519}"
TARGET_AUTH_MODE="${TARGET_AUTH_MODE:-static-key}"
TARGET_SSH_BIN="${TARGET_SSH_BIN:-/usr/bin/ssh}"
TARGET_SSH_KEYGEN_BIN="${TARGET_SSH_KEYGEN_BIN:-${TARGET_SSH_BIN%/*}/ssh-keygen}"
TARGET_SSH_KEYSCAN_BIN="${TARGET_SSH_KEYSCAN_BIN:-${TARGET_SSH_BIN%/*}/ssh-keyscan}"
TARGET_CERT_TTL_SECONDS="${TARGET_CERT_TTL_SECONDS:-300}"
BROKER_USER="${BROKER_USER:-browser-ssh-broker}"
CONFIG_ROOT="${CONFIG_ROOT:-/etc/browser-ssh-broker}"

fail() { printf '%s\n' "$1" >&2; exit 2; }
[[ "$TARGET_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || fail 'invalid TARGET_ID'
[[ "$TARGET_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.:%_-]{0,252}$ ]] || fail 'invalid TARGET_HOST'
[[ "$TARGET_PORT" =~ ^[0-9]+$ ]] && (( TARGET_PORT >= 1 && TARGET_PORT <= 65535 )) \
  || fail 'invalid TARGET_PORT'
[[ "$TARGET_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || fail 'invalid TARGET_USER'
for path in "$TARGET_REMOTE_HOME" "$TARGET_UPLOAD_ROOT" "$TARGET_DOWNLOAD_ROOT" \
  "$CONFIG_ROOT" "$TARGET_SSH_BIN" "$TARGET_SSH_KEYGEN_BIN" "$TARGET_SSH_KEYSCAN_BIN"; do
  [[ "$path" == /* && "$path" != *$'\n'* && "$path" != *$'\r'* ]] \
    || fail 'target paths must be absolute and single-line'
done
remote_home="$(realpath -m -- "$TARGET_REMOTE_HOME")"
upload_root="$(realpath -m -- "$TARGET_UPLOAD_ROOT")"
download_root="$(realpath -m -- "$TARGET_DOWNLOAD_ROOT")"
for path in "$upload_root" "$download_root"; do
  [[ "$path" == "$remote_home" || "$path" == "$remote_home"/* ]] \
    || fail 'transfer roots must be inside the remote home'
done
[[ "$TARGET_HOST_KEY_SHA256" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] \
  || fail 'TARGET_HOST_KEY_SHA256 is required to prevent trust-on-first-use'
case "$TARGET_HOST_KEY_TYPE" in
  ed25519|mldsa44-ed25519) ;;
  *) fail 'invalid TARGET_HOST_KEY_TYPE' ;;
esac
case "$TARGET_AUTH_MODE" in
  static-key|hybrid-cert) ;;
  *) fail 'invalid TARGET_AUTH_MODE' ;;
esac
[[ "$TARGET_CERT_TTL_SECONDS" =~ ^[1-9][0-9]{1,2}$ ]] \
  && (( TARGET_CERT_TTL_SECONDS >= 60 && TARGET_CERT_TTL_SECONDS <= 900 )) \
  || fail 'TARGET_CERT_TTL_SECONDS must be 60 to 900 seconds'
if [[ "$APPLY" == "1" && "$(id -u)" != "0" ]]; then
  fail 'run with sudo when APPLY=1'
fi
getent passwd "$BROKER_USER" >/dev/null || fail 'broker user does not exist'

key_path="${CONFIG_ROOT}/keys/${TARGET_ID}"
ca_key="${CONFIG_ROOT}/ca/${TARGET_ID}-hybrid"
known_hosts="${CONFIG_ROOT}/known-hosts/${TARGET_ID}"
target_file="${CONFIG_ROOT}/targets/${TARGET_ID}.conf"

if [[ "$APPLY" != "1" ]]; then
  printf 'dry run: configure target %s as %s@%s:%s (%s)\n' \
    "$TARGET_ID" "$TARGET_USER" "$TARGET_HOST" "$TARGET_PORT" "$TARGET_AUTH_MODE"
  printf 'key: %s\nCA: %s\nknown hosts: %s\ntarget config: %s\n' \
    "$key_path" "$ca_key" "$known_hosts" "$target_file"
  exit 0
fi

for binary in "$TARGET_SSH_BIN" "$TARGET_SSH_KEYGEN_BIN" "$TARGET_SSH_KEYSCAN_BIN"; do
  [[ -x "$binary" ]] || fail 'configured OpenSSH binary is unavailable'
done
umask 077
install -d -o root -g "$BROKER_USER" -m 0750 "$CONFIG_ROOT"
install -d -o root -g root -m 0700 "$CONFIG_ROOT/locks"
exec {lock_fd}>"$CONFIG_ROOT/locks/${TARGET_ID}.lock"
flock -x "$lock_fd"
work="$(mktemp -d)"
staged_known_hosts=""
staged_target=""
committed=0
cleanup() {
  rm -rf -- "$work"
  [[ -z "$staged_target" ]] || rm -f -- "$staged_target"
  if [[ "$committed" != '1' && -n "$staged_known_hosts" ]]; then
    rm -f -- "$staged_known_hosts"
  fi
}
trap cleanup EXIT
umask 077

# Validate the pin and credential support before replacing any existing files.
"$TARGET_SSH_KEYSCAN_BIN" -T 10 -t "$TARGET_HOST_KEY_TYPE" -p "$TARGET_PORT" "$TARGET_HOST" \
  >"$work/known-hosts" 2>/dev/null
mapfile -t actual_fingerprints < <("$TARGET_SSH_KEYGEN_BIN" -lf "$work/known-hosts" -E sha256 \
  | awk '{ print $2 }' | sort -u)
[[ "${#actual_fingerprints[@]}" -eq 1 && "${actual_fingerprints[0]}" == "$TARGET_HOST_KEY_SHA256" ]] \
  || fail 'target SSH host key fingerprint mismatch'

if [[ "$TARGET_AUTH_MODE" == 'hybrid-cert' ]]; then
  "$TARGET_SSH_BIN" -Q key | grep -Fx 'ssh-mldsa44-ed25519-cert' >/dev/null \
    || fail 'configured SSH client does not support hybrid certificates'
  new_ca=0
  if [[ -e "$ca_key" ]]; then
    # ssh-keygen rejects a root-owned group-readable key when invoked as root.
    install -o root -g root -m 0600 "$ca_key" "$work/ca"
  else
    "$TARGET_SSH_KEYGEN_BIN" -q -t mldsa44-ed25519 -N '' \
      -C "browser-ssh-ca-${TARGET_ID}" -f "$work/ca" </dev/null
    new_ca=1
  fi
  ca_public="$("$TARGET_SSH_KEYGEN_BIN" -y -P '' -f "$work/ca" </dev/null)" \
    || fail 'CA key cannot be loaded'
  [[ "$ca_public" == 'ssh-mldsa44-ed25519 '* ]] || fail 'CA must use ssh-mldsa44-ed25519'
  printf '%s\n' "$ca_public" >"$work/ca.pub"
  signing_key="$work/ca"
  "$TARGET_SSH_KEYGEN_BIN" -q -t mldsa44-ed25519 -N '' -f "$work/probe" </dev/null
  "$TARGET_SSH_KEYGEN_BIN" -q -s "$signing_key" -I "browser-ssh-preflight:${TARGET_ID}" \
    -n "$TARGET_USER" -V '-30s:+60s' -O clear -O permit-pty "$work/probe.pub" </dev/null
else
  if [[ ! -e "$key_path" ]]; then
    "$TARGET_SSH_KEYGEN_BIN" -q -t ed25519 -N '' \
      -C "browser-ssh-target-${TARGET_ID}" -f "$work/key" </dev/null
  fi
fi

install -d -o root -g "$BROKER_USER" -m 0750 \
  "$CONFIG_ROOT/keys" "$CONFIG_ROOT/ca" "$CONFIG_ROOT/known-hosts" "$CONFIG_ROOT/targets"
if [[ "$TARGET_AUTH_MODE" == 'hybrid-cert' ]]; then
  if [[ "$new_ca" == '1' ]]; then
    install -o root -g "$BROKER_USER" -m 0640 "$work/ca" "$ca_key"
  fi
  install -o root -g root -m 0644 "$work/ca.pub" "${ca_key}.pub"
  chown root:"$BROKER_USER" "$ca_key"
  chmod 0640 "$ca_key"
else
  if [[ -f "$work/key" ]]; then
    install -o root -g "$BROKER_USER" -m 0640 "$work/key" "$key_path"
    install -o root -g root -m 0644 "$work/key.pub" "${key_path}.pub"
  fi
  chown root:"$BROKER_USER" "$key_path"
  chmod 0640 "$key_path"
fi

# A new pin file lets the final config rename commit both settings together.
staged_known_hosts="$(mktemp "$CONFIG_ROOT/known-hosts/${TARGET_ID}.XXXXXXXX")"
install -o root -g "$BROKER_USER" -m 0640 "$work/known-hosts" "$staged_known_hosts"
known_hosts="$staged_known_hosts"
{
  printf 'TARGET_HOST=%s\n' "$TARGET_HOST"
  printf 'TARGET_PORT=%s\n' "$TARGET_PORT"
  printf 'TARGET_USER=%s\n' "$TARGET_USER"
  printf 'TARGET_AUTH_MODE=%s\n' "$TARGET_AUTH_MODE"
  printf 'TARGET_SSH_BIN=%s\n' "$TARGET_SSH_BIN"
  if [[ "$TARGET_AUTH_MODE" == 'hybrid-cert' ]]; then
    printf 'TARGET_CA_KEY=%s\n' "$ca_key"
    printf 'TARGET_SSH_KEYGEN_BIN=%s\n' "$TARGET_SSH_KEYGEN_BIN"
    printf 'TARGET_CERT_TTL_SECONDS=%s\n' "$TARGET_CERT_TTL_SECONDS"
  else
    printf 'TARGET_KEY=%s\n' "$key_path"
  fi
  printf 'TARGET_HOST_KEY_TYPE=%s\n' "$TARGET_HOST_KEY_TYPE"
  printf 'TARGET_KNOWN_HOSTS=%s\n' "$known_hosts"
  printf 'TARGET_REMOTE_HOME=%s\n' "$remote_home"
  printf 'TARGET_UPLOAD_ROOT=%s\n' "$upload_root"
  printf 'TARGET_DOWNLOAD_ROOT=%s\n' "$download_root"
} >"$work/target.conf"

staged_target="$(mktemp "$CONFIG_ROOT/targets/.${TARGET_ID}.XXXXXXXX")"
install -o root -g "$BROKER_USER" -m 0640 "$work/target.conf" "$staged_target"
mv -f -- "$staged_target" "$target_file"
committed=1
printf 'target configured: %s\n' "$TARGET_ID"
if [[ "$TARGET_AUTH_MODE" == 'hybrid-cert' ]]; then
  printf 'install this CA authorization line in %s@%s authorized_keys (OpenSSH 10.6p2+):\n' \
    "$TARGET_USER" "$TARGET_HOST"
  printf 'cert-authority,principals="%s",restrict,pty %s\n' "$TARGET_USER" "$(<"${ca_key}.pub")"
else
  printf 'install this public key for %s@%s with forwarding disabled:\n' "$TARGET_USER" "$TARGET_HOST"
  cat "${key_path}.pub"
fi

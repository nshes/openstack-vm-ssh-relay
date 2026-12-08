#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/getent" <<'GETENT'
#!/usr/bin/env bash
[[ "$*" != 'passwd browser-ssh' ]] || { printf 'browser-ssh:x:31002:31002::/home/browser-ssh:/bin/bash\n'; exit; }
exit 2
GETENT
chmod 0700 "$work/bin/getent"
PATH="$work/bin:$PATH" APPLY=0 START=1 "$ROOT/deploy/install-broker.sh" >"$work/output"
for asset in browser-ssh-broker browser-ssh-broker.service browser-ssh-broker-sshd.conf target.conf.example; do
  [[ -f "$ROOT/deploy/$asset" ]]
done
grep -F "[dry-run] install -o root -g root -m 0755 $ROOT/deploy/browser-ssh-broker /usr/local/libexec/browser-ssh-broker" "$work/output" >/dev/null
grep -F "[dry-run] install -o root -g root -m 0644 $ROOT/deploy/browser-ssh-broker.service /etc/systemd/system/browser-ssh-broker.service" "$work/output" >/dev/null
grep -F '[dry-run] install -d -o root -g browser-ssh-broker -m 0750 /var/lib/browser-ssh-broker' "$work/output" >/dev/null
grep -F '[dry-run] /usr/sbin/sshd -t -f /etc/browser-ssh-broker/sshd_config' "$work/output" >/dev/null
grep -F '[dry-run] systemctl enable --now browser-ssh-broker.service' "$work/output" >/dev/null
printf 'broker installation dry-run tests passed\n'

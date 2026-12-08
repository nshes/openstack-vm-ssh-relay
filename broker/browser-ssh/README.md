# Standalone Browser SSH broker

This directory owns the Bash server-side broker extracted from Browser SSH,
its installer, target configuration helper, sshd/service assets and policy
tests. Browser SSH keeps its Java gateway, reusable terminal core and broker
client. The files were moved without changes to the broker policy or credential
handling.

This broker works with any registered SSH-accessible Linux target; OpenStack
is optional. Its `v1 <target-id> <mode> <max-bytes> <encoded-path>` forced-command
protocol is separate from the Python gateway/provider protocol elsewhere in
this repository. The two implementations do not substitute for one another.

`deploy/install-broker.sh` still installs:

- the `browser-ssh-broker` account, UID/GID `31003`, home
  `/var/lib/browser-ssh-broker`;
- `/usr/local/libexec/browser-ssh-broker` and
  `/etc/systemd/system/browser-ssh-broker.service`;
- a loopback sshd on `127.0.0.1:10022`, with the fixed broker command;
- root-managed broker credentials and target definitions under
  `/etc/browser-ssh-broker`, and the gateway's constrained client key and pinned
  host key under `/etc/browser-ssh-gateway`.

Existing account checks, ownership, modes, forwarding restrictions and key
generation behavior are preserved. The installer requires the existing
`browser-ssh` gateway account. Installation and target configuration default to
dry-run; `APPLY=1` requires root, and `START=0` remains the installer default.
Existing installations keep their paths and credentials.

From this directory, review the dry run before applying:

```bash
./deploy/install-broker.sh
TARGET_ID=default TARGET_HOST=192.0.2.10 TARGET_USER=operator \
  TARGET_REMOTE_HOME=/home/operator \
  TARGET_HOST_KEY_SHA256='SHA256:replace-with-verified-fingerprint' \
  ./deploy/configure-target.sh
```

Use `deploy/target.conf.example` to review the complete static-key and opt-in
hybrid-certificate settings. Target files are parsed as data. Host fingerprints
must be verified independently; the helper rejects trust-on-first-use.

The old Browser SSH install/configuration and broker test commands are
compatibility wrappers. They find this checkout through `VM_SSH_RELAY_ROOT`,
or the sibling directory `../openstack-vm-ssh-relay`; they never fetch code.
When invoking a wrapper through sudo, include the path in that command:

```bash
sudo VM_SSH_RELAY_ROOT=/path/to/openstack-vm-ssh-relay \
  APPLY=1 START=0 /path/to/browser-ssh/deploy/install-broker.sh
```

Run the broker checks without sudo or changes to running services:

```bash
for file in deploy/*.sh deploy/browser-ssh-broker tests/*.sh; do bash -n "$file"; done
./tests/broker-policy-test.sh
./tests/broker-hybrid-test.sh
./tests/configure-target-test.sh
./tests/install-broker-test.sh
```

The tests use temporary configuration, fake SSH/key-generation commands and
installation command shims. The installer test uses its real dry-run path.
They do not create host accounts, modify installed keys or start services.

The source retains the Apache 2.0 license of Browser SSH; see the repository
root's `LICENSE` and `NOTICE`.

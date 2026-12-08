# OpenStack Linux SSH broker

This is the shared source for `openstack-portal-ssh-broker`, its read-only host-key wrapper, verified enrollment tool and optional remote network-host forced command. It retains the existing browser terminal and file operations, and exposes a separate raw SSH byte stream for the desktop workflow. It is independent of an operations checkout and contains no tenant credentials, production destinations or cloud SDK dependency for the relay process.

The host-side broker is privileged. The Internet-facing application and Python relay remain unprivileged, authenticate their users, authorize each operation and revalidate current sessions. The broker receives a provider-selected project, router, instance and address; it does not establish user ownership or replace the application's grants, revocation, host-pin API, watchdogs or guest key-lease endpoint.

Run the offline checks from the repository root:

```sh
python3 -B -m unittest discover -s broker/openstack/tests -v
python3 broker/openstack/stage_install.py
```

The first command uses fake OpenStack, namespace and SSH executables, mocked deployment ownership, local files and a Unix socketpair. No test invokes sudo, enters a namespace, connects to a provider or installs a service. The second prints a JSON file/mode plan without writing anything. To create a review tree, give it a new, absent directory:

```sh
python3 broker/openstack/stage_install.py --destdir ./openstack-broker-review
```

Staging copies files owned by the invoking user. It never changes ownership, configures sudo, activates services, enrolls keys, creates CAs or contacts OpenStack. The `.example` configuration files remain inactive. The tree includes both broker-side and optional receiver-side executables; place only the needed files on each reviewed host.

## Runtime and installation contract

The broker requires Linux with Neutron `qrouter-<router-uuid>` namespaces, Bash, Python 3.11+, iproute2, OpenSSH `ssh`/`ssh-keygen`, coreutils, `awk`, `grep`, and an installed OpenStack CLI with Keystone/Nova/Neutron commands. The generic CLI default is `/usr/bin/openstack`; configure the physical absolute executable path if using a root-owned virtual environment. A root-owned OpenRC supplies operator credentials permitted to read projects, instance ownership/addresses and router ownership. Enrollment additionally reads compute placement, lifecycle fields and Nova console logs. The OpenRC is shell code executed as root and must receive the same review as the broker.

This route requires the conventional Neutron L3 namespace model. OVN-only routing and other namespace layouts need a separate reviewed adapter. The broker checks the local namespace exists; it does not create namespaces, routes, NAT rules or security-group permissions. Guests need SSH on TCP 22. Browser modes require an existing `ubuntu` account and either the project user CA installed in guest sshd or the exact existing persistent project key. They do not install guest access. Hostname mode needs the guest's existing narrowly scoped permission for `hostnamectl`.

The following live ownership and modes are required after a separately approved host installation. All ancestors must also be root-owned and unwritable by group/others; configuration, credential and pin paths must not traverse symlinks.

| Installed path | Owner and mode | Purpose |
| --- | --- | --- |
| `/usr/local/sbin/openstack-portal-ssh-broker` | `root:root 0755` | Validated broker entry point |
| `/usr/local/sbin/openstack-portal-ssh-host-key` | `root:root 0755` | API read-only wrapper |
| `/usr/local/sbin/openstack-portal-enroll-instance-host-key` | `root:root 0755` | Operator-only enrollment |
| `/usr/local/libexec/openstack-portal-ssh/broker_policy.py` | `root:root 0644` | Shared policy helper |
| `/etc/openstack-portal/broker.json` | `root:root 0600` | Optional administrative settings |
| `/etc/openstack-portal/openrc` | `root:root 0600` | Trusted inventory credential script |
| `/etc/openstack-portal/instance-host-keys` | `root:root 0755` | Verified UUID-scoped public pins, files `0644` |
| `/etc/openstack-portal/ssh-ca` | `root:root 0700` | Project CA private keys, files `0600` |
| `/var/lib/openstack-portal` | `root:root 0700` | Browser known_hosts, file `0600` |
| `/run/openstack-portal/ssh-sessions` | `root:root 0700` | Ephemeral browser credentials; broker creates it |

Root-owned administrative config is fixed at `/etc/openstack-portal/broker.json`; absent config uses the defaults in [broker_policy.py](broker_policy.py). Its schema is the keys in [examples/broker.json](examples/broker.json). Unknown/duplicate keys, unsafe paths and malformed remote mappings are denied. The broker ignores `KOLLA_*` and caller-selected config/OpenRC paths, resets PATH and runs its Python helpers in isolated mode. Privilege delegation must also discard caller-controlled authentication/interpreter environment variables (`env_reset`, `NOSETENV`, no custom `OS_*`/`PYTHON*`/`BASH_ENV` env-keep rules). Do not delegate a shell, Python interpreter, `ip`, enrollment tool or general SSH command.

The dedicated Linux accounts have these distinct privileges:

| Caller through the reviewed privilege boundary | Allowed broker operations |
| --- | --- |
| `portal-web` | Existing browser modes, `raw`, `host-key` |
| `portal-api` | `host-key` only, through `openstack-portal-ssh-host-key` |
| `portal-relay` | `raw` only; no guest login keys, CA or host-pin read privilege |
| Other non-root accounts | Denied |

The script enforces these restrictions using the privilege boundary's trusted `SUDO_USER`, before loading cloud credentials. The account must never be allowed to set or preserve `SUDO_USER`. Root operators can invoke it directly. Keep existing reviewed web-account permissions when replacing an installation; staging adds no new grant.

[examples/sudoers](examples/sudoers) provides narrow executable rules for those three accounts, with `env_reset` and `NOSETENV`. Each rule names one exact root-owned entry point; no interpreter, shell, command-path wildcard or credentials are delegated. Its caller/mode gates and strict argument parser are the authoritative restrictions. `portal-api` can run only the read-only wrapper; `portal-relay` can run the broker only in raw mode, and cannot use browser credentials. The broker uses a fixed privileged Bash interpreter with `-p` so startup environment files/functions cannot replace its initial setup. Validate the policy with the actual host's `visudo -cf` before any separately approved installation. Tests parse a disposable copy when `visudo` is available. Staging never writes `/etc/sudoers.d`.

## Modes and fixed policy

All modes resolve the project, validate instance ownership and the target against actual address values in current Nova inventory (OSC network-to-address lists, Nova `addr` records, or unambiguous `network=IP[, IP]` text), enforce `<project>-router`, and check the router's owning project and canonical UUID. The caller cannot select a different port, namespace, executable, jump command or arbitrary remote command.

| Mode | Behavior |
| --- | --- |
| `terminal` | Existing `ubuntu` SSH login with PTY; terminal input/output stay on stdio |
| `upload` | Fixed `mkdir`/bounded `head` command, normalized path strictly under `/home/ubuntu/` |
| `download` | Fixed readable-file `cat`, normalized path strictly under `/home/ubuntu/` |
| `hostname` | Validated DNS-safe name passed to fixed `sudo -n hostnamectl set-hostname` |
| `probe` | Fixed certificate probe marker |
| `raw` | Only TCP 22 bytes to the verified guest; no guest authentication or guest private key |
| `host-key` | Exactly one verified UUID-scoped public pin; no keyscan or guest authentication |

`raw` and `host-key` require a canonical instance UUID, private non-loopback/non-link-local IPv4 and timeout 1–60 seconds. They reject user/key/command/file/hostname/certificate controls. Example provider-selected arguments, using documentation-only values:

```text
--project tenant-example --router tenant-example-router
--instance 00000000-0000-4000-8000-000000000010 --target 10.40.1.20
--mode raw --connect-timeout 20
```

The Python `vm_ssh_relay.openstack_broker.open_raw` adapter uses this fixed subprocess interface under `portal-relay`. It must receive current trusted inventory after application authorization. Its returned writer terminates and reaps the subprocess on close. An established stream's idle time, maximum lifetime and revocation are enforced by the caller, not this broker. Each connection gets its own process.

Browser credentials use project CA `portal-ssh-ca-<project>`, an ephemeral key and 120-second certificate, `clear` extensions and only terminal `permit-pty`, with cleanup on process exit. `--certificate-only` rejects persistent fallback; otherwise the exact existing key `/home/portal-web/ssh/portal-key-<project>` must be present. Legacy credential directories/files may be owned by root or `portal-web`, without group/other write permission; the key must be regular, at most 64 KiB and mode `0600` or `0640`. The broker traverses directory/file descriptors without following symlinks and snapshots that key into its private session directory before root SSH reads it. CA private keys instead require root-owned paths and no group/other access. Browser login remains `ubuntu` only. **Unmarked legacy browser sessions retain accept-new/TOFU**; hybrid sessions below use a verified UUID pin. File path normalization is lexical and does not prevent a guest-owned symlink inside its home from pointing elsewhere accessible to that guest. Upload size is bounded by `--max-bytes` (100 MiB default); the application owns download quotas and the total upload policy.

A root-owned, non-writable-by-group/others `ssh-ca/mldsa44-ed25519/required/<uuid>.enabled` marker forces hybrid policy even when the browser supplied an instance alias. Marker symlinks and unsafe ancestors are rejected. Explicit `--hybrid-certificate-only` is probe-only and uses the same policy: a fresh hybrid user certificate signed by the hybrid project CA; `HostKeyAlgorithms=ssh-mldsa44-ed25519`; `CASignatureAlgorithms=ssh-mldsa44-ed25519`; and `KexAlgorithms=mlkem768x25519-sha256`. Only the enrolled hybrid public pin in `instance-host-keys/<uuid>.pub` is accepted, under a UUID host alias in a private per-session known_hosts file, with strict checking and system known_hosts/DNS/update discovery disabled. A missing/classical/changed pin, incompatible binary or absent CA fails closed; there is no persistent-key, TOFU or classical-algorithm fallback. Raw transport remains credential-free and its desktop client verifies the guest pin end to end.

Provision [native OpenSSH 10.6p2 or a compatible newer release](../HYBRID.md) under the configured physical `hybridBinDirectory`. The operator separately provisions the guest listener, project CA, current console evidence, enrolled host pin and marker. Staging never enables or migrates them, and a marker does not change guest sshd or protect other SSH hops.

## Optional remote router host

Merge the root-owned mapping in [examples/remote-router.fragment.json](examples/remote-router.fragment.json) into the broker configuration only after provisioning the receiver. Local routers without a mapping retain their local namespace path. A mapped router always takes its configured remote path: invalid config, missing key/pin, SSH failure or absent receiver never falls back to a local namespace.

The broker constructs the fixed command `guest-proxy <router-uuid> <target-ipv4>` with system `/usr/bin/ssh`, root remote user, fixed TCP 22, no PTY/forwarding/agent/local commands, root-only key files and strict pinned remote host verification. Provision the receiver's independently verified host key in the configured known_hosts file under the generic alias `openstack-portal-guest-proxy`. No SSH config file, arbitrary ProxyCommand, client host key or client jump destination is accepted. The separate guest host pin is still verified by the desktop OpenSSH client, end to end.

On the selected remote Linux network host, install `openstack-portal-guest-proxy` root-owned at `/usr/local/sbin/openstack-portal-guest-proxy`, mode `0755`. Provision `/etc/openstack-portal/router-proxy.json` as `root:root 0600`, using [examples/router-proxy.json](examples/router-proxy.json) as a schema example. Replace every example router/subnet/reserved address and **infrastructureCidrs** with reviewed inventory. The nonempty infrastructure exclusion list replaces environment-specific hardcoded management/control networks. Router allowlist CIDRs must be RFC1918, must not overlap those exclusions, and must explicitly reserve DHCP/service/non-guest addresses. Empty router maps deny every request.

Authorize only the broker's public key on that host, restricted to the actual broker source address. The following is a template, not an installed key:

```text
from="192.0.2.20",restrict,command="/usr/local/sbin/openstack-portal-guest-proxy" ssh-ed25519 <BROKER_PROXY_PUBLIC_KEY>
```

The peer's sshd must honor the forced command and disable forwarding, PTY and user rc for this authorization. The receiver accepts no CLI arguments; it parses only the exact `SSH_ORIGINAL_COMMAND` grammar. It validates the root-owned router map, opens the allowlisted `qrouter-<uuid>` namespace without symlinks, checks a directly attached `qr-*` interface and excludes router, reserved, network/broadcast and infrastructure addresses. It then drops groups/UID/GID to `nobody` before opening only guest TCP 22. It uses bounded relay buffers and propagates stream half-closes. It requires root namespace privileges, Python 3 with Linux `setns` or libc support, `/usr/sbin/ip -j`, an existing `nobody` account and a conventional Neutron qrouter namespace. Other remote proxy implementations are unsupported unless they enforce this fixed peer contract; there is no generic SSH-shell fallback.

## Verified host-key enrollment

`openstack-portal-enroll-instance-host-key` is an **operator-only** tool, never delegated to a web/API/relay service account. Configure `enrollmentHosts` with your approved compute hostnames from authoritative placement inventory; the default empty list denies all enrollment. The example `.invalid` hostname is intentionally unusable. Configure the operator's trusted OpenStack authentication environment before running it; the Python enrollment tool does not source OpenRC itself. In an already approved root operator shell, review then source the trusted root-owned OpenRC (`source /etc/openstack-portal/openrc` for the default) and invoke `/usr/local/sbin/openstack-portal-enroll-instance-host-key` with the selected instance/project arguments. If `openrc` was customized, use that reviewed configured file. The configured absolute `openstack` executable is used for server, list and console calls. No general shell privilege is delegated to service accounts.

A root operator can perform a read-only candidate check with `--instance <canonical-uuid> --project <32-lowercase-hex-project-id>`. This contacts OpenStack but writes no pin. Only an explicit `--apply` publishes a verified pin. `--reconcile` is a separate write operation: it checks up to 100 ACTIVE instances per run, publishes eligible new pins and maintains a private cache; unavailable unchanged evidence is retried after an hour. No service or timer is installed by staging.

The tool requires an ACTIVE owned instance on an approved compute host, a clear task state, addresses, the last complete **SSH HOST KEY KEYS** and **SSH HOST KEY FINGERPRINTS** sections in authenticated Nova console output, a structurally valid selected key whose computed SHA-256 fingerprint matches that section, and an unchanged before/after inventory snapshot. The default selected type remains Ed25519. It never uses `ssh-keyscan`, user-key console sections or first-seen network keys. Public pin publication is atomic and never replaces a changed existing pin, including on concurrent enrollment. A changed key requires a separate operator review of rebuild lineage; enabling a hybrid marker does not rotate a previous Ed25519 pin. ECDSA/RSA console enrollment is unsupported.

For a new hybrid pin, independently verify the current guest boot's hybrid host fingerprint through an authenticated management/bootstrap channel. Ensure the current console evidence contains that same native hybrid public key and fingerprint in the sections above, then use `--host-key-type mldsa44-ed25519 --expected-fingerprint '<independently verified SHA256 fingerprint>'` together with the existing instance/project arguments. Review without `--apply` first; only an explicit `--apply` publishes the pin. The extra fingerprint is mandatory for hybrid enrollment and must not be copied from an unverified first network connection or stale console history. Missing, malformed, ambiguous or mismatched current evidence is denied. Hybrid enrollment is an explicit per-instance operation; `--reconcile` retains legacy Ed25519 selection and cannot accept hybrid/fingerprint options. Neither path rotates or downgrades an existing pin. If current console evidence cannot be established, use a separately reviewed authenticated provisioning procedure; do not weaken enrollment to accept an earlier boot.

The trust source is the operator's reviewed initial cloud-init/bootstrap output via Nova. Console access and a matching printed fingerprint do not independently prove integrity of an already compromised guest, a reused/stale console history or a malicious cloud image. Only enroll with established bootstrap provenance; use a separately reviewed authenticated pin source when that assumption is unavailable. The reconciliation cache is private evidence and never supplies the public key itself.

Tests cover authorization boundaries, argument refusal, browser certificate restrictions/cleanup, quoted fixed file commands, alias-to-UUID policy, configured proxy rejection, secure config/pin paths, console fingerprint matching, lifecycle races, changed-pin refusal, receiver command/route restrictions, privilege-drop ordering, local stream half-close and staging refusal to overwrite. They do not prove a live cloud route, actual sudo/sshd deployment, guest credentials or hybrid algorithm interoperability.

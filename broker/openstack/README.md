# OpenStack SSH transport broker

This host component performs read-only OpenStack inventory checks and opens a
fixed TCP 22 byte stream. Run it on a Linux network host with Neutron L3
`qrouter-<router-uuid>` namespaces, use the restricted remote receiver, or attach
a broker VM to an [OVN network](#ovn-networks). Guest SSH access, security
groups, route authorization and host-key verification are operator responsibilities.

## Runtime and installation contract

Use the source checkout with Bash, iproute2, coreutils, awk, grep, Python 3.11+,
OpenSSH and the OpenStack CLI. Review the plan and stage a new directory.

```sh
python3 broker/openstack/stage_install.py
python3 broker/openstack/stage_install.py --destdir ./openstack-broker-review
```

Staging writes only to the new directory as the invoking user. It never
activates files, changes permissions on the host or invokes OpenStack.

1. Install `openstack-vm-ssh-broker` and `openstack-vm-ssh-host-key` in
   `/usr/local/sbin` as root:root 0755. Install `broker_policy.py` and
   `route.py` in `/usr/local/libexec/openstack-vm-ssh` as root:root 0644.
   The enrollment and remote receiver commands are optional. Install those
   only on their respective hosts.
2. Provision a trusted OpenRC at `/etc/openstack-vm-ssh/openrc` as root:root
   0600. It runs as root and must be reviewed as code. Grant only the project,
   server and router read permissions needed for inventory. OVN also requires
   read access to Neutron networks and ports. Use a separate
   operator credential for optional enrollment. The default CLI path is
   `/usr/bin/openstack`. For a virtual environment, configure a physical
   root-owned executable path.
3. Adapt [broker.json](examples/broker.json) and install it as
   `/etc/openstack-vm-ssh/broker.json` with root:root 0600. Map each permitted
   Keystone project ID to its approved Neutron router UUID in `projectRouters`.
   An empty map denies all routes. The mapping is an independent authorization
   check, so project and router names need no naming convention. Use one
   unambiguous tenant routing domain per project. The provider must exclude
   control-plane, service and overlapping destinations and only select the
   VM's reachable fixed IP.
4. Place independently verified public pins at
   `/etc/openstack-vm-ssh/instance-host-keys/<uuid>.pub` as root:root 0644,
   one key per file. See [verified enrollment](#verified-host-key-enrollment)
   for the optional enrollment method. All administrative paths and ancestors
   must be root-owned, free of symlinks and unwritable by group or others.
5. Create separate unprivileged service accounts as needed. Review
   [the sudoers example](examples/sudoers) with `visudo -cf` before installation.
   Only `vm-ssh-relay` may request raw mode through sudo. Only `vm-ssh-pins`
   may invoke the read-only host-key wrapper. Preserve `env_reset` and
   `NOSETENV`. Do not retain caller-controlled `OS_*`, `PYTHON*`, `BASH_ENV`
   or `SUDO_USER` settings. Never grant general shell, interpreter, namespace
   or enrollment privileges. Root operators can run the commands directly.

## Modes and fixed policy

A trusted application authenticates a user and selects a route from current
inventory. The broker independently verifies ownership, instance UUID, actual
address values and the administrator's project/router mapping. It accepts no
guest login, private key, arbitrary port, command or file operation.

Example read-only pin lookup with documentation values, from an authorized
pin service account after installation.

```sh
sudo -n /usr/local/sbin/openstack-vm-ssh-host-key \
  --project aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --router 00000000-0000-4000-8000-000000000001 \
  --instance 00000000-0000-4000-8000-000000000010 --target 10.40.1.20
```

The authenticated application must distribute this pin to the SSH client over a
trusted channel. The raw service uses the same route with
`openstack-vm-ssh-broker --mode raw` and an optional `--connect-timeout` of
1–60 seconds. The broker forwards bytes on stdio. It never authenticates to
the guest. The client enforces the pin end to end and supplies its own SSH
credentials. The embedding application enforces idle and lifetime bounds,
revalidation and revocation as described in the [contract](../../CONTRACT.md).

## OVN networks

Use a trusted broker VM with a dedicated Neutron port on the guest's network.
Provision that port and its security groups separately. Keep the management
interface separate and limit guest SSH ingress to the relay source. The broker
does not configure OVN, change routes, enter metadata namespaces or need
access to OVN databases.

Add the router UUID and **broker VM port UUID** to the root-owned
`broker.json`. The following example uses the same router as the pin lookup.

```json
{
  "projectRouters": {
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "00000000-0000-4000-8000-000000000001"
  },
  "ovnRelayPorts": {
    "00000000-0000-4000-8000-000000000001": "00000000-0000-4000-8000-000000000050"
  }
}
```

- Each mapped router supports one directly attached IPv4 subnet. Its relay
  port must have exactly one fixed IPv4 address. Both ports must be active
  compute ports in the approved project on distinct VMs. The target IP must
  be fixed on the requested VM in that same network and subnet.
- The broker checks the router's `interfaces_info` and the Neutron ports for
  both pin lookups and raw sessions. The relay MAC and address must match a
  single active Linux interface with an on-link route to the guest. The
  socket binds to that interface and source address and disallows gateways.
- A router cannot use both `ovnRelayPorts` and `routerSshProxies`. An
  unavailable or ambiguous OVN attachment denies the request. There is no
  automatic fallback to a namespace or the management interface. Unmapped
  routers retain the existing qrouter behavior.

Verify the operator-enrolled pin first, then run an authorized SSH session
with strict host-key checking. In an isolated test network, disconnect the
relay interface and confirm that both operations fail. Restore the interface
before repeating the check.

## Optional remote router host

Merge the root-owned mapping in [examples/remote-router.fragment.json](examples/remote-router.fragment.json) into the broker configuration only after provisioning the receiver. A mapped router always takes its configured remote path. Invalid configuration, a missing key or pin, an SSH failure or an absent receiver denies the connection.

The broker constructs the fixed command `guest-proxy <router-uuid> <target-ipv4>` with system `/usr/bin/ssh`, root remote user, fixed TCP 22, no PTY/forwarding/agent/local commands, root-only key files and strict pinned remote host verification. Provision the receiver's independently verified host key in the configured known_hosts file under the generic alias `openstack-vm-guest-proxy`. No SSH config file, arbitrary ProxyCommand, client host key or client jump destination is accepted. The separate guest host pin is still verified by the desktop OpenSSH client, end to end.

On the selected remote Linux network host, install `openstack-vm-guest-proxy` root-owned at `/usr/local/sbin/openstack-vm-guest-proxy`, mode `0755`. Provision `/etc/openstack-vm-ssh/router-proxy.json` as `root:root 0600`, using [examples/router-proxy.json](examples/router-proxy.json) as a schema example. Replace every example router/subnet/reserved address and **infrastructureCidrs** with reviewed inventory. The nonempty infrastructure exclusion list replaces environment-specific hardcoded management/control networks. Router allowlist CIDRs must be RFC1918, must not overlap those exclusions, and must explicitly reserve DHCP/service/non-guest addresses. Empty router maps deny every request.

Authorize only the broker's public key on that host, restricted to the actual broker source address. The following is a template, not an installed key:

```text
from="192.0.2.20",restrict,command="/usr/local/sbin/openstack-vm-guest-proxy" ssh-ed25519 <BROKER_PROXY_PUBLIC_KEY>
```

The peer's sshd must honor the forced command and disable forwarding, PTY and user rc for this authorization. The receiver accepts no CLI arguments; it parses only the exact `SSH_ORIGINAL_COMMAND` grammar. It validates the root-owned router map, opens the allowlisted `qrouter-<uuid>` namespace without symlinks, checks a directly attached `qr-*` interface and excludes router, reserved, network/broadcast and infrastructure addresses. It then drops groups/UID/GID to `nobody` before opening only guest TCP 22. It uses bounded relay buffers and propagates stream half-closes. It requires root namespace privileges, Python 3 with Linux `setns` or libc support, `/usr/sbin/ip -j`, an existing `nobody` account and a conventional Neutron qrouter namespace. Other remote proxy implementations are unsupported unless they enforce this fixed peer contract; there is no generic SSH-shell fallback.

## Verified host-key enrollment

`openstack-vm-enroll-instance-host-key` is an **operator-only** tool, never delegated to a web/API/relay service account. Configure `enrollmentHosts` with your approved compute hostnames from authoritative placement inventory; the default empty list denies all enrollment. The example `.invalid` hostname is intentionally unusable. Configure the operator's trusted OpenStack authentication environment before running it; the Python enrollment tool does not source OpenRC itself. In an already approved root operator shell, review then source the trusted root-owned OpenRC (`source /etc/openstack-vm-ssh/openrc` for the default) and invoke `/usr/local/sbin/openstack-vm-enroll-instance-host-key` with the selected instance/project arguments. If `openrc` was customized, use that reviewed configured file. The configured absolute `openstack` executable is used for server, list and console calls. No general shell privilege is delegated to service accounts.

A root operator can perform a read-only candidate check with `--instance <canonical-uuid> --project <32-lowercase-hex-project-id>`. This contacts OpenStack but writes no pin. Only an explicit `--apply` publishes a verified pin. `--reconcile` is a separate write operation: it checks up to 100 ACTIVE instances per run, publishes eligible new pins and maintains a private cache; unavailable unchanged evidence is retried after an hour. No service or timer is installed by staging.

The tool requires an ACTIVE owned instance on an approved compute host, a clear task state, addresses, the last complete **SSH HOST KEY KEYS** and **SSH HOST KEY FINGERPRINTS** sections in authenticated Nova console output, a structurally valid selected key whose computed SHA-256 fingerprint matches that section, and an unchanged before/after inventory snapshot. The default selected type remains Ed25519. It never uses `ssh-keyscan`, user-key console sections or first-seen network keys. Public pin publication is atomic and never replaces a changed existing pin, including on concurrent enrollment. A changed key requires a separate operator review of rebuild lineage; the operator must review any transition from an Ed25519 pin. ECDSA/RSA console enrollment is unsupported.

For a new hybrid pin, independently verify the current guest boot's hybrid host fingerprint through an authenticated management/bootstrap channel. Ensure the current console evidence contains that same native hybrid public key and fingerprint in the sections above, then use `--host-key-type mldsa44-ed25519 --expected-fingerprint '<independently verified SHA256 fingerprint>'` together with the existing instance/project arguments. Review without `--apply` first; only an explicit `--apply` publishes the pin. The extra fingerprint is mandatory for hybrid enrollment and must not be copied from an unverified first network connection or stale console history. Missing, malformed, ambiguous or mismatched current evidence is denied. Hybrid enrollment is an explicit per-instance operation; `--reconcile` retains legacy Ed25519 selection and cannot accept hybrid/fingerprint options. Neither path rotates or downgrades an existing pin. If current console evidence cannot be established, use a separately reviewed authenticated provisioning procedure; do not weaken enrollment to accept an earlier boot.

The trust source is the operator's reviewed initial cloud-init/bootstrap output via Nova. Console access and a matching printed fingerprint do not independently prove integrity of an already compromised guest, a reused/stale console history or a malicious cloud image. Only enroll with established bootstrap provenance; use a separately reviewed authenticated pin source when that assumption is unavailable. The reconciliation cache is private evidence and never supplies the public key itself.

# VM SSH relay and broker

This repository owns the WebSocket SSH relay, the Linux brokers that open authorized connections, and the optional guest key-lease helper. The relay runs as an unprivileged service. The brokers run under separate accounts with the privileges needed for their targets. The Python gateway requires Python 3.11+. The project is licensed under Apache-2.0.

| Repository | Responsibility |
| --- | --- |
| `browser-ssh` | Browser terminal, file transfer UI, gateway and the client that calls a configured broker. |
| `openstack-vm-ssh-relay` (this repo) | Relay protocol, broker implementations and guest key leases. |
| `openstack-portal-mcp` | Desktop MCP tools, SSH agent integration, local approvals and host-pinned OpenSSH client. |

### Choose the broker for the deployment

- **Standalone Browser SSH** uses the registered target IDs in its broker's local configuration. The gateway runs `browser-ssh-broker-client`; the service, forced command, target configuration and broker policy tests live under [broker/browser-ssh](broker/browser-ssh/README.md).
- **Browser SSH embedded in the OpenStack portal** calls `openstack-portal-ssh-broker` in terminal or file-transfer mode. The broker validates the project and VM against inventory before opening the internal route. See [the OpenStack broker](broker/openstack/README.md).
- **The desktop MCP** connects to the portal's `/ws/local-ssh` endpoint over TLS. The portal authenticates the request and redeems a single-use grant. The relay calls the same OpenStack broker in `raw` mode, and the desktop OpenSSH client verifies the host pin and authenticates to the guest. Each connection launches its own restricted broker process.

Keep the Internet-facing gateway separate from the broker account and its credentials. The application supplies identity, grants, inventory and the operator-verified host pin. Only the optional [key-lease helper](#opt-in-a-linux-guest) is installed in the VM. The broker needs an existing internal route to the guest's SSH port.

## Run the independent checks

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s guest -v
.venv/bin/python -m unittest discover -s broker/openstack/tests -v
for script in broker/browser-ssh/tests/*.sh; do bash "$script"; done
```

The gateway tests create real loopback WebSocket connections and exercise two backend adapters: a fixed TCP stream and a fixed subprocess stream. They verify binary roundtrips, identity isolation, atomic single-use redemption, expiration, revocation, blocked revalidation, admission limits, protocol rejection and cleanup. These fixture streams echo bytes; they are not an SSH implementation. Guest tests cover real TLS verification and redirect refusal, bounded lookup, one-connection SQLite binding, malformed keys, expiry and a second non-OpenStack identity/endpoint adapter. To exercise a disposable loopback sshd and the isolated installer rollback fixture, run `sudo env PORTAL_LEASE_SSHD_PROOF=1 python3 -B -m unittest discover -s guest -v` from a regular user account on Linux with OpenSSH server installed.

## Embed the gateway

Implement the five asynchronous operations in `vm_ssh_relay.Provider`: `authenticate`, `redeem`, `open`, `revalidate`, `close`. See [the contract](CONTRACT.md). Export your implementation as `provider` from an installed Python module. The runnable wiring requires explicit certificates and allowed browser origins:

```sh
.venv/bin/python examples/serve_provider.py my_provider \
  --origin https://console.example.invalid \
  --cert /path/to/fullchain.pem --key /path/to/key.pem
```

Or embed it in your service:

```python
import asyncio
from vm_ssh_relay import server

async def run(provider, tls_context):
    async with server(provider, host='127.0.0.1', port=8443,
                      origins=['https://console.example.invalid'], ssl=tls_context):
        await asyncio.Future()
```

`server()` exposes `/ws/local-ssh` and configures TLS, exact browser origins, a bounded receive queue, disabled compression, frame size and close deadlines. The provider must authenticate each connection independently of the Origin header. Browser implementations normally use the application's authenticated session cookie; the test adapters use fixture bearer headers. Native clients may omit Origin only with a nonempty Bearer header; the provider still verifies it. Unlisted browser origins and other paths are rejected before upgrade. Do not put credentials in URLs. The gateway has no unauthenticated default provider and accepts no client-selected host, port, command or route.

Protocol: send exactly one text message `{"grantId":"<canonical UUID>","grantToken":"<secret>"}`. Receive `{"type":"ready","grantId":"..."}` after redemption, revalidation and route opening. All subsequent messages must be binary SSH bytes, maximum 32768 bytes per message. Text, extra JSON keys, duplicate keys, invalid grants and oversize frames close the connection. WebSocket fragments are reassembled by the transport and bounded by the same total message limit. This differs from the source Java handler, which rejected fragmented messages outright.

Defaults: 16 connections total, 2 per authenticated identity, 25-second admission deadline, 128 incoming messages/second, 10-second write deadlines, 15-minute idle and 2-hour absolute lifetime. Nonempty SSH stream bytes in either direction count as activity. WebSocket pings, pongs, empty frames and authorization rechecks leave the idle deadline unchanged. Clients that can see terminal input/output, such as the companion MCP, also enforce idle time at that level. Revalidation runs every 5 seconds with a 5-second deadline. Counts are per gateway process; shared provider quotas must cover multiple workers. Provider methods must be asynchronous, cancellation-safe and bounded; blocking synchronous cloud or database clients must not run on the event loop.

## Opt in a Linux guest

Copy the `guest/` directory onto the VM. The installer is an explicit guest-owner operation; running tests or starting the gateway never installs it. Requirements: Linux `/proc`, Python 3 with SQLite and trusted CA roots, systemd, sshd supporting `AuthorizedKeysCommand`, `%C`, `restrict` and `expiry-time`, and an existing non-root login user. Public-key login must already be enabled.

For the compatible OpenStack adapter (cloud-init's canonical instance UUID and `/api/v2/instances/{instance}/ssh-key-leases/{digest}`):

```sh
# On the chosen guest only, after reviewing the scripts:
sudo python3 guest/install_guest_key_lease.py \
  --user ubuntu --origin https://lease.example.invalid
```

For a second provider, provision a root-owned, non-writable identity file, then choose its fixed same-origin API path:

```sh
sudo python3 guest/install_guest_key_lease.py \
  --user ubuntu --origin https://lease.example.invalid \
  --identity-file /etc/my-cloud/instance-id --identity-format opaque \
  --lease-path '/v1/machines/{instance}/keys/{digest}'
```

The custom identity accepts only 1–128 ASCII letters, digits, `_` and `-`. UUID mode enforces canonical UUIDs. Configurable identity files and endpoint templates are administrative configuration, never SSH client input. The lease service must derive the actual grant from its database; neither an instance ID nor a public-key digest is an authentication secret.

The helper performs a verified HTTPS GET with no proxies or redirects, 2-second timeout and 2048-byte JSON response cap. The response has exactly `grantId` (canonical UUID), `username` and `expiresAt` (UTC, future, at most 60 seconds away). The helper binds that lease durably to the offered key digest, canonical TCP tuple, boot ID and privileged sshd monitor identity. Repeated key probes from the same SSH connection work; a second connection cannot reuse the lease. Output is restricted to `restrict,expiry-time="..." <algorithm> <key>`; failures produce no key or sensitive diagnostics. `restrict` disables PTY and forwarding, so interactive PTY support requires a separate reviewed policy change.

Compatibility paths retain the original names: `/etc/portal-ssh-lease.json`, `/etc/ssh/portal-key-lease.conf`, `/usr/local/libexec/portal-ssh-key-lease`, `/var/lib/portal-ssh-lease`, dedicated `portal-ssh-lease` account. Existing two-field configurations remain accepted. The installer refuses a different existing scope, conflicting AuthorizedKeysCommand or unexpected effective sshd policy changes. It snapshots managed files, verifies `sshd -t` and effective user policy, and restores files on activation failure. Existing authorized_keys files are preserved. Account/state creation precedes the file transaction; a preflight failure can leave an unused service account or state directory for the owner to inspect.

To disable, remove the exact managed Include appended to `sshd_config`, validate with `sshd -t`, then reload the active SSH service. Keep a working administrator connection during any manual SSH configuration change. No automated uninstall is provided.

## Deployment artifacts

Use the source release for the two broker directories, their host installation files and the guest helper. Installing the Python wheel provides the relay library and the OpenStack subprocess adapter. Host installation is an operator action on the selected Linux machine. Existing broker executable names, installed paths and dedicated service accounts are documented in each broker's README.

See [0.2.1 release notes](CHANGELOG.md) and the [native hybrid OpenSSH prerequisites](broker/HYBRID.md). The source package includes relay/broker code; guest policy, authenticated inventory/grants, independently verified pins and native OpenSSH provisioning remain deployment-owned.

For an OpenStack installation, `python3 broker/openstack/stage_install.py` prints the files and permissions to review. Add `--destdir` with a new local directory to stage those files. For an existing standalone Browser SSH installation, use its established broker commands with `VM_SSH_RELAY_ROOT` pointing to this checkout, or place both checkouts side by side. The MCP client connects over HTTPS/WSS and has no checkout dependency on either server repository.

The application embedding the relay supplies the authenticated identity, atomic grant store, authorized inventory, host pins, revocation and optional guest lease endpoint described in the [provider contract](CONTRACT.md).

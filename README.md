# VM SSH relay

A small provider-neutral WebSocket ↔ authorized SSH byte-stream gateway and Linux guest key-lease helper. Python 3.11+, Apache-2.0. The repository name reflects its OpenStack origin; the gateway imports no cloud SDK or portal application.

The companion **openstack-portal-mcp** client opens a TLS WebSocket on `/ws/local-ssh`. After the gateway redeems its one-use grant, it carries OpenSSH bytes to the guest. The client verifies the operator-enrolled host-key pin and authenticates directly to the guest. Only the optional key-lease helper runs in the VM.

## Run the independent checks

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s guest -v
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

## Boundaries

This is a reusable transport and guest policy core, not an OpenStack control plane. Your application still owns grant issuance, tenant ownership checks, VM-to-fixed-route mapping, host-key enrollment, credential revocation, guest lease API and UI. [CONTRACT.md](CONTRACT.md) states those obligations. The examples contain no production credentials or destinations. There is no permissive standalone proxy or deploy script.

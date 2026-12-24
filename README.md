# OpenStack VM SSH Relay

OpenStack VM SSH Relay provides a [Linux broker](broker/openstack/README.md)
and an optional Python WebSocket relay for integrating SSH access into existing
applications and operator workflows. It connects authorized clients to private
OpenStack instances without requiring a floating IP or a guest agent.

The broker runs without the WebSocket library. It checks OpenStack inventory
and opens a byte stream to guest TCP port 22. The relay carries SSH bytes
over a TLS WebSocket.
Your SSH client verifies the guest host key and authenticates directly with
the guest. **No portal API, portal account or MCP server is required.**

| Integration | What you provide |
| --- | --- |
| [OpenStack host broker](broker/openstack/README.md) | A trusted application or operator, a read-only inventory credential, an approved project-to-router mapping and a verified guest host key. |
| [Python WebSocket relay](CONTRACT.md) | A TLS endpoint plus a provider implementing identity, single-use grants, authorized routes and revocation. Use the packaged OpenStack adapter or your own fixed stream. |
| [Standalone Browser SSH](https://github.com/nshes/browser-ssh) | The separate gateway repository includes its own fixed-target broker from version 0.3.0. It does not require this project. |

## Try these tasks

| Task | Integration |
| --- | --- |
| Reach a private VM without a floating IP | Connect your SSH client to the native broker's raw stdin/stdout stream. |
| Add SSH access to a management application | Call the Python subprocess adapter's `open_raw()` with an authorized route from server-side inventory. |
| Offer temporary access in a browser | Supply a browser terminal and SSH client, then use the TLS WebSocket relay with your authorization provider. |
| Reach a guest on an OVN network | Attach a dedicated Neutron port to a broker VM on the guest's IPv4 subnet. |
| Revoke an active relay session | Record revocation in your provider. The gateway closes the stream when `revalidate()` rejects it. |
| Test without a live cloud | Run the local suites with the supplied fixture backends and fake CLI programs. |

## Deployment requirements

Install the broker separately from OpenStack. A Kolla Ansible deployment alone
does not configure it. The broker needs the OpenStack CLI, access to the
service APIs and a trusted, root-owned OpenRC. Grant read access to Keystone
projects, Nova servers and Neutron routers. OVN also requires read access to
Neutron networks and ports.

| Requirement | Neutron L3 agent / qrouter namespace | OVN / dedicated Neutron port |
| --- | --- | --- |
| Connection method | Open TCP 22 inside the approved `qrouter-<uuid>` namespace. | Bind the socket to the verified relay interface and its source IPv4 address. |
| Broker placement | Run locally on the network host or use a restricted SSH receiver on the host that owns the namespace. | Run on a trusted VM attached to the guest network. |
| Broker VM | No separate VM required. | Required, distinct from the guest. |
| Network access | Allow TCP 22 from the namespace to the guest and, for remote access, from the broker to the receiver. | Allow TCP 22 from the relay port to the guest on the same subnet, with no intervening gateway. |
| Dedicated interface | No additional broker interface required. | One dedicated relay interface separate from management. |
| Guest floating IP | Not required. | Not required. |
| Guest agent | Not required. | Not required. |
| Guest IP versions | Private IPv4 only. | Private IPv4 only. |
| Operator configuration | For remote access, configure `routerSshProxies`, a forced command and receiver subnet allowlists. | Provision the port and security groups, then map the router UUID to the broker port UUID in `ovnRelayPorts`. |

Map each approved Keystone project ID to one Neutron router UUID in
`projectRouters`. Multiple projects can share a configuration, but each needs
an unambiguous routing domain. The [remote receiver](broker/openstack/README.md#optional-remote-router-host)
requires an allowlist of directly attached RFC 1918 subnets. Exclude reserved
and infrastructure addresses.

The [OVN path](broker/openstack/README.md#ovn-networks) reaches the guest
directly from the broker VM. Each mapped router needs its own relay port with
exactly one fixed IPv4 address on a subnet attached to that router. Both
ports must be active compute ports in the same project, network and subnet.
The broker matches the relay port's MAC and IP to a single active interface
and requires a direct route to the guest.
Other subnets on that router are outside this mapping. A router cannot use
both OVN and a remote receiver. A failed OVN check never falls back to a
namespace or the management interface.

## Security model

| Component | Responsibility |
| --- | --- |
| Trusted application or operator | Authenticate the user, authorize the project, VM, login and operation, and select the guest's fixed IP from trusted inventory. Deliver the verified host key over an authenticated channel. |
| Authorization provider | Authenticate each WebSocket connection, atomically redeem the user's grant and open only its approved route. Recheck ownership, route, host key and revocation. Release resources on close. |
| Linux broker | Check that the Keystone project owns the Nova instance and approved Neutron router. Verify the instance UUID and address, plus both port attachments for OVN. Connect only to guest TCP 22. |
| WebSocket relay | Enforce the WebSocket protocol and session limits. Call the provider before opening the stream and periodically afterward. Close the stream on failed or timed-out revalidation. |
| SSH client | Verify the enrolled guest host key before presenting the user's SSH credentials. Never trust a key on first use. |
| Guest VM | Authenticate the SSH user and enforce the account's operating-system permissions. |

With the **native broker alone**, the caller controls admission, idle and
lifetime limits, revalidation and revocation. Exclude metadata, control-plane,
service and ambiguous addresses when selecting a route. For a remote receiver,
the broker uses a separate SSH key and checks the receiver's pinned host key.
Raw mode does not verify the guest host key. Neither the broker nor the relay
needs the user's guest private key.

With the **WebSocket relay**, your application issues a short-lived grant
bound to the session, VM, login, route revision and guest host key. The
redemption message carries only the grant ID and token. The gateway accepts
no client-selected host, port, command or route.

Grant expiry limits admission. Your provider must enforce a separate session
expiry that survives gateway failure, reject revoked access and coordinate
single-use redemption and quotas across workers. See the
[provider and client contract](CONTRACT.md).

## Run tests without an OpenStack cloud

Use Python 3.11+ and run these commands from a source checkout. Installing the
project and its dependencies may require network access. The tests need no
OpenStack connection, production credentials or guest VM login.

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s broker/openstack/tests -v
python3 broker/openstack/stage_install.py
```

The tests use loopback TLS WebSockets, fixture backends, fake CLI programs and
local sockets. They exercise single-use admission, revocation, stream bounds,
process cleanup, route and pin checks. The TLS and sudoers checks require
`openssl` and `visudo`, respectively. The staging command above only prints
an installation plan. None of these steps install host services.

## Use the native broker

Follow the [installation guide](broker/openstack/README.md) to stage and
review the root-owned files. After deployment, an authenticated application
can open a transport from its **server-side** inventory. Never accept
destinations from a WebSocket message.

```python
from vm_ssh_relay.openstack_broker import open_raw

async def open(self, target):
    route = await self.authorized_route(target)
    return await open_raw(project=route.project_id, router=route.router_id,
                          instance=route.instance_id, private_ip=route.private_ip)
```

Run the adapter on the broker host as `vm-ssh-relay` with the restricted sudo
rule in the guide. It invokes the local broker as root via `sudo -n` and waits
for the first byte from the guest SSH server. Use the separate `vm-ssh-pins`
account for the read-only host-key wrapper. Reserve enrollment for operators.
The wheel contains the Python relay and subprocess adapter. Host tools ship
in the source distribution.

## Embed the gateway

Implement `authenticate`, `redeem`, `open`, `revalidate` and `close` from
`vm_ssh_relay.Provider`. Export your implementation as `provider` from an
installed Python module. The example requires explicit certificates and
allowed browser origins.

```sh
.venv/bin/python examples/serve_provider.py my_provider \
  --origin https://console.example.invalid \
  --cert /path/to/fullchain.pem --key /path/to/key.pem
```

You can also embed the gateway in your service.

```python
import asyncio
from vm_ssh_relay import server

async def run(provider, tls_context):
    async with server(provider, host='127.0.0.1', port=8443,
                      origins=['https://console.example.invalid'], ssl=tls_context):
        await asyncio.Future()
```

`server()` defaults to `/ws/local-ssh` and requires TLS and exact HTTPS browser
origins. It bounds the receive queue, message size and close time, and disables
compression. Unlisted browser origins and other paths are rejected before
upgrade. Native clients may omit `Origin` only with a single
`Authorization: Bearer <token>` header containing a nonempty token without
whitespace.

There is no default provider. The provider must authenticate every connection
independently of `Origin`. Browser clients normally use the application's
authenticated session cookie. The test adapters use fixture bearer headers.
Do not put credentials in URLs.

Send exactly one text message `{"grantId":"<canonical UUID>","grantToken":"<secret>"}`
of at most 1024 UTF-8 bytes. The token must contain 1–512 characters.
Wait for `{"type":"ready","grantId":"..."}` after redemption, revalidation
and route opening. The ready message carries no host key. Verify the guest
against the pin obtained during grant issuance.

All subsequent messages must be binary SSH bytes, maximum 32768 bytes per
message. The same limit applies to reassembled WebSocket fragments. Extra or
duplicate JSON keys, invalid grants, subsequent text and oversized messages
close the connection.

By default, each `Gateway` instance allows up to 16 connections including
pending authentication, with 2 per authenticated identity. These counters
are local to the process. Admission has a 25-second deadline. The gateway
allows 128 incoming messages/second and applies 10-second write deadlines,
a 15-minute idle timeout and a 2-hour absolute lifetime after admission.
Periodic revalidation runs every 5 seconds with a 5-second deadline.

Nonempty SSH stream bytes in either direction count as activity. WebSocket
pings, pongs, empty frames and authorization rechecks leave the idle deadline
unchanged. Clients that can see terminal input/output also enforce idle time
at that level. Provider methods must be asynchronous, cancellation-safe and
bounded. Blocking synchronous cloud or database clients must not run on the
event loop.

## Upgrading from 0.2.x

Version 0.3.0 separates the fixed-target broker and deployment-specific SSH
features. Review the [migration notes](CHANGELOG.md) before upgrading.
Licensed under [Apache-2.0](LICENSE).

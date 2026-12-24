# OpenStack VM SSH Relay

Connect an authorized SSH client to a VM on a private Neutron network. The
[Linux broker](broker/openstack/README.md) uses the OpenStack CLI to verify
the Keystone project, Nova instance and address, and Neutron router. It
opens TCP 22 through a local or remote `qrouter-<uuid>` namespace or a
[dedicated Neutron port on an OVN network](broker/openstack/README.md#ovn-networks).
The client verifies the guest host key and authenticates with the guest directly.

**No portal API, portal account, guest agent or MCP server is required.**
The broker is an additional operator-installed component. A Kolla Ansible
deployment alone does not configure it. OVN requires a broker VM with a
dedicated interface on the guest's IPv4 subnet. No floating IP is required.

| Integration | What you provide |
| --- | --- |
| [OpenStack host broker](broker/openstack/README.md) | A trusted application or operator, a read-only inventory credential, an approved project-to-router mapping and a verified guest host key. The broker has no dependency on the WebSocket library. |
| [Python WebSocket relay](CONTRACT.md) | A TLS endpoint plus a provider implementing identity, single-use grants, authorized routes and revocation. Use the packaged OpenStack adapter or your own fixed stream. |
| [Standalone Browser SSH](https://github.com/nshes/browser-ssh) | The separate gateway repository includes its own fixed-target broker from version 0.3.0. It does not require this project. |

## Try the checks offline

After installing Python 3.11+ and dependencies, run the following from a source checkout.

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s broker/openstack/tests -v
python3 broker/openstack/stage_install.py
```

The tests use loopback TLS WebSockets, fixture backends, fake CLI programs and
local sockets. They exercise single-use admission, revocation, stream bounds,
process cleanup, route and pin checks. Staging prints an installation plan.
These steps do not install host services, open a cloud session or log in to a VM.

## Use the native broker

Follow the [installation guide](broker/openstack/README.md) to stage and
review the root-owned files. After deployment, an authenticated application
can open a transport from its **server-side** inventory.

```python
from vm_ssh_relay.openstack_broker import open_raw

async def open(self, target):
    route = await self.authorized_route(target)
    return await open_raw(project=route.project_id, router=route.router_id,
                          instance=route.instance_id, private_ip=route.private_ip)
```

The adapter starts the installed broker under a dedicated identity. The caller
owns session authorization and lifetime. Never accept destinations from a
WebSocket message. Verify the guest's enrolled pin before user authentication.
The wheel contains the Python relay and subprocess adapter. Host tools ship
in the source distribution.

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

`server()` exposes `/ws/local-ssh` and configures TLS, exact browser origins, a bounded receive queue, disabled compression, frame size and close deadlines. The provider must authenticate each connection independently of the Origin header. Browser implementations normally use the application's authenticated session cookie. The test adapters use fixture bearer headers. Native clients may omit Origin only with a nonempty Bearer header. The provider still verifies it. Unlisted browser origins and other paths are rejected before upgrade. Do not put credentials in URLs. The gateway has no unauthenticated default provider and accepts no client-selected host, port, command or route.

Protocol: send exactly one text message `{"grantId":"<canonical UUID>","grantToken":"<secret>"}`. Receive `{"type":"ready","grantId":"..."}` after redemption, revalidation and route opening. All subsequent messages must be binary SSH bytes, maximum 32768 bytes per message. Text, extra JSON keys, duplicate keys, invalid grants and oversize frames close the connection. WebSocket fragments are reassembled by the transport and bounded by the same total message limit.

Defaults: 16 connections total, 2 per authenticated identity, 25-second admission deadline, 128 incoming messages/second, 10-second write deadlines, 15-minute idle and 2-hour absolute lifetime. Nonempty SSH stream bytes in either direction count as activity. WebSocket pings, pongs, empty frames and authorization rechecks leave the idle deadline unchanged. Clients that can see terminal input/output also enforce idle time at that level. Revalidation runs every 5 seconds with a 5-second deadline. Counts are per gateway process. Shared provider quotas must cover multiple workers. Provider methods must be asynchronous, cancellation-safe and bounded. Blocking synchronous cloud or database clients must not run on the event loop.

## Upgrading from 0.2.x

Version 0.3.0 separates the fixed-target broker and deployment-specific SSH
features. Review the [migration notes](CHANGELOG.md) before upgrading.
Licensed under [Apache-2.0](LICENSE).

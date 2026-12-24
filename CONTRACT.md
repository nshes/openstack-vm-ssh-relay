# Provider and client contract

## Grant issuance (application-owned)

After authenticating the user, authorize the requested instance, tenant, login user and operation against current provider state. Resolve the route from trusted inventory; never use client-supplied IPs, ports, shell commands, jump hosts or known_hosts material. Apply route and destination allowlists, including metadata and control-plane exclusions. Bind the grant to stable principal/session identity, instance, login user, exact route revision and enrolled guest host-key pin. Issue an unguessable secret and short absolute expiry. Return the guest host-key pin through the authenticated application channel so the SSH client can enforce it. Do not use trust-on-first-use.

The gateway's ready message deliberately does not contain a host pin. It cannot manufacture provider trust; a client must obtain the pin during issuance before starting SSH.

## Gateway adapter

`authenticate(request) -> str`: validate credentials on the WebSocket upgrade request using the application's identity/session store. Reject invalid paths, expired sessions and disabled users. An Origin allowlist is an additional browser boundary, not authentication. Return a stable, nonempty principal key; gateway per-user counts use this value. Reject ambiguous/multiple credential headers. Do not log bearer tokens, grant tokens or SSH payloads.

`redeem(identity, grant_id, token) -> target`: in one atomic database transaction verify identity ownership, token (constant-time comparison of appropriate stored secret material), unexpired/unused grant and current authorization, then consume exactly once. Concurrent calls and different workers must not both succeed. Return an opaque provider-owned target. No route data comes from the redemption JSON. If cancellation can occur after committing consumption, the transaction must expire/clean up the grant without relying on a target being returned to the gateway.

`revalidate(target)`: raise on session or grant revocation, loss of instance ownership, route revision change, removed/changed host pin or any policy change. Also enforce the established session’s absolute expiry. Do not terminate an already authenticated stream merely because its short admission grant expired; that deadline controls new admission, while established sessions have a separate bounded lifetime. Revocation still closes an active stream. Called before opening the stream and periodically thereafter. A transport revalidation cannot undo commands already accepted by the guest; shorter authorization windows are provider policy.

`open(target) -> (StreamReader, StreamWriter)`: resolve only the redeemed route. Return a raw bidirectional stream to the guest SSH endpoint. A jump tunnel must itself enforce pinned jump-host authentication and fixed forwarding destinations. The client verifies the guest pin end-to-end. Open must clean up any sockets/subprocesses if it raises or is cancelled before returning; the gateway only owns resources successfully returned to it. Never interpolate shell commands, accept destination parameters from WebSocket messages, or open general-purpose SOCKS forwarding.

`close(target)`: idempotently release provider-owned resources and revoke outstanding access. The gateway closes its writer and calls this on every obtained-target exit, including setup failure. Close has a deadline and can fail; the provider must enforce an absolute expiration even after process loss. If using a subprocess stream, close must terminate and reap it. A returned writer must implement `write`, `drain`, `close`, `wait_closed` with normal asyncio semantics.

Every adapter coroutine must cooperate with cancellation. No detached connection creation or unbounded synchronous calls. Enforce shared quotas and durable atomic grant consumption in the provider; in-memory fixture logic is single-loop testing only. Run blocking libraries in a bounded worker facility with their own deadlines and cancellation cleanup. Ensure provider cleanup survives gateway process loss.

### OpenStack broker integration

For deployments that meet the [OpenStack broker requirements](broker/openstack/README.md#runtime-and-installation-contract), obtain the route from the authenticated, redeemed target and call the packaged adapter from `open(target)`. Other providers can implement `open` with their own authorized stream.

```python
from vm_ssh_relay.openstack_broker import open_raw

async def open(self, target):
    route = await self.authorized_route(target)  # supplied by the embedding application
    return await open_raw(project=route.project_id, router=route.router_id,
                          instance=route.instance_id, private_ip=route.private_ip)
```

The adapter invokes the installed broker with fixed raw mode and port policy. It waits for the first byte from the SSH server before returning the stream. That byte is passed through to the client unchanged. A broker denial or EOF before the greeting fails admission. This adapter expects a server that sends its SSH identification on connection, as OpenSSH does. The broker rechecks inventory and the route at the process boundary. Keep the application's grant checks, host pin verification and revocation checks in place.

For [OVN networks](broker/openstack/README.md#ovn-networks), use the same
adapter and grant format. Only the broker administrator selects the relay
port. Include the authorized network, subnet and VM port in the provider's
route revision so a moved or detached interface invalidates the grant.

## Client

Obtain a single-use grant and pinned guest key through the authenticated
provider. Redeem the grant over TLS, wait for ready and pass subsequent binary
bytes to the SSH engine. Verify the guest host key before sending user
authentication. Request a new grant after disconnection. An established
connection cannot replay its admission grant.

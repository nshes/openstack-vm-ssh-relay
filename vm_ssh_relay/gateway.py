"""Bounded binary WebSocket relay. Provider methods are the authorization boundary."""
import asyncio
from collections import Counter
from dataclasses import dataclass
import json
import time
from typing import Protocol
import uuid


class Provider(Protocol):
    async def authenticate(self, request) -> str:
        """Verify transport credentials and return a stable principal ID; otherwise raise."""

    async def redeem(self, identity: str, grant_id: str, token: str):
        """Atomically consume a short-lived, principal-bound grant; return opaque target."""

    async def open(self, target) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open the authorized, fixed SSH route, never a client-supplied destination."""

    async def revalidate(self, target):
        """Raise unless identity, ownership, route, host pin and grant remain authorized."""

    async def close(self, target):
        """Idempotently release provider resources. Absolute expiry must survive failures."""


@dataclass(frozen=True)
class Limits:
    sessions: int = 16
    per_identity: int = 2
    frame: int = 32768
    frames_per_second: int = 128
    admission: float = 25
    operation: float = 5
    write: float = 10
    revalidate: float = 5
    idle: float = 15 * 60
    lifetime: float = 2 * 60 * 60


def redemption(message):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate field')
            result[key] = value
        return result
    if not isinstance(message, str) or len(message.encode()) > 1024:
        raise ValueError('redemption required')
    value = json.loads(message, object_pairs_hook=unique)
    if not isinstance(value, dict) or set(value) != {'grantId', 'grantToken'}:
        raise ValueError('invalid redemption')
    if str(uuid.UUID(value['grantId'])) != value['grantId']:
        raise ValueError('canonical grant UUID required')
    if not isinstance(value['grantToken'], str) or not 1 <= len(value['grantToken']) <= 512:
        raise ValueError('invalid token')
    return value


class Gateway:
    def __init__(self, provider: Provider, limits=Limits()):
        self.provider, self.limits = provider, limits
        self.identities = Counter()
        self.connections = 0

    async def __call__(self, socket):
        p, limits = self.provider, self.limits
        target = writer = identity = None
        counted = False
        # Include unauthenticated handshakes in the global resource bound.
        if self.connections >= limits.sessions:
            await socket.close(1008, 'SSH unavailable')
            return
        self.connections += 1
        try:
            async with asyncio.timeout(limits.admission) as deadline:
                identity = await p.authenticate(socket.request)
                if not isinstance(identity, str) or not identity or self.identities[identity] >= limits.per_identity:
                    raise ValueError('identity unavailable')
                self.identities[identity] += 1
                counted = True
                request = redemption(await socket.recv())
                target = await p.redeem(identity, request['grantId'], request['grantToken'])
                if target is None:
                    raise ValueError('target required')
                await p.revalidate(target)
                reader, writer = await p.open(target)
                deadline.reschedule(asyncio.get_running_loop().time() + limits.lifetime)
                async with asyncio.timeout(limits.write):
                    await socket.send(json.dumps({'type': 'ready', 'grantId': request['grantId']}))
                last_activity = time.monotonic()

                # timeout contexts preserve cancellation when I/O completes concurrently on Python 3.11.
                async def inbound():
                    nonlocal last_activity
                    second, count = 0, 0
                    async for data in socket:
                        now = int(time.monotonic())
                        if now != second:
                            second, count = now, 0
                        count += 1
                        if not isinstance(data, bytes) or len(data) > limits.frame or count > limits.frames_per_second:
                            raise ValueError('invalid stream frame')
                        if not data:
                            continue
                        writer.write(data)
                        async with asyncio.timeout(limits.write):
                            await writer.drain()
                        last_activity = time.monotonic()

                async def outbound():
                    nonlocal last_activity
                    while data := await reader.read(limits.frame):
                        async with asyncio.timeout(limits.write):
                            await socket.send(data)
                        last_activity = time.monotonic()

                async def watchdog():
                    while True:
                        await asyncio.sleep(min(limits.revalidate, limits.idle))
                        if time.monotonic() - last_activity >= limits.idle:
                            raise TimeoutError('idle')
                        async with asyncio.timeout(limits.operation):
                            await p.revalidate(target)

                tasks = [asyncio.create_task(fn()) for fn in (inbound, outbound, watchdog)]
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except Exception:
            pass  # Never expose credentials, provider errors or routes to clients/logs.
        finally:
            if writer is not None:
                writer.close()
                try:
                    async with asyncio.timeout(limits.operation):
                        await writer.wait_closed()
                except Exception:
                    pass
            if target is not None:
                try:
                    async with asyncio.timeout(limits.operation):
                        await p.close(target)
                except Exception:
                    pass
            if counted:
                self.identities[identity] -= 1
                if not self.identities[identity]:
                    del self.identities[identity]
            self.connections -= 1
            await socket.close(1000, 'SSH closed')

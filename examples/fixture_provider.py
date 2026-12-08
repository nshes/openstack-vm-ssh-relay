"""Two disposable test backends. Neither accesses VM networks or production policy."""
import asyncio
import secrets
import sys
import time
import uuid

from vm_ssh_relay import Limits


class FixtureProvider:
    def __init__(self):
        self.credentials = {'fixture-alice': 'alice', 'fixture-bob': 'bob'}
        self.grants = {}
        self.closed = []
        self.active = {}
        self.revoked = False
        self.route = None

    def issue(self, identity='alice'):
        grant_id, token = str(uuid.uuid4()), secrets.token_urlsafe(32)
        self.grants[grant_id] = [identity, token, time.monotonic() + 30, False]
        return {'grantId': grant_id, 'grantToken': token}

    async def authenticate(self, request):
        credential = request.headers.get('Authorization', '').removeprefix('Bearer ')
        return self.credentials[credential]

    async def redeem(self, identity, grant_id, token):
        grant = self.grants[grant_id]
        if grant[0] != identity or not secrets.compare_digest(grant[1], token) or grant[2] <= time.monotonic() or grant[3]:
            raise ValueError('grant unavailable')
        # Atomic only within one event loop; a real shared provider requires a DB transaction.
        grant[3] = True
        self.active[grant_id] = time.monotonic() + Limits().lifetime
        return grant_id

    async def revalidate(self, target):
        if self.revoked or target in self.closed or self.active[target] <= time.monotonic():
            raise ValueError('revoked')

    async def open(self, target):
        await self.revalidate(target)
        # Test harness owns this loopback-only route; no request destination is accepted.
        return await asyncio.open_connection('127.0.0.1', self.route)

    async def close(self, target):
        if target not in self.closed:
            self.closed.append(target)


class ProcessFixtureProvider(FixtureProvider):
    """A second backend carries the same bytes through a fixed local subprocess."""
    def __init__(self):
        super().__init__()
        self.processes = {}

    async def open(self, target):
        await self.revalidate(target)
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-u', '-c',
            'import os\nwhile data := os.read(0, 32768): os.write(1, data)',
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        self.processes[target] = process
        return process.stdout, process.stdin

    async def close(self, target):
        await super().close(target)
        process = self.processes.pop(target, None)
        if process is not None:
            if process.returncode is None:
                process.kill()
            await process.wait()

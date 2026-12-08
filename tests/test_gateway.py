import asyncio
from dataclasses import replace
import json
import unittest
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed
from vm_ssh_relay import Gateway, Limits, server
from vm_ssh_relay.gateway import redemption
from examples.fixture_provider import FixtureProvider, ProcessFixtureProvider


class GatewayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.connections = set()
        async def echo(reader, writer):
            self.connections.add(writer)
            try:
                while data := await reader.read(32768):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                self.connections.discard(writer)
        self.echo = await asyncio.start_server(echo, '127.0.0.1', 0)
        self.provider = FixtureProvider()
        self.provider.route = self.echo.sockets[0].getsockname()[1]
        self.limits = replace(Limits(), operation=.1, revalidate=.03, admission=.2, write=.2, idle=2, lifetime=3)
        self.gateway = Gateway(self.provider, self.limits)
        self.server = await serve(self.gateway, '127.0.0.1', 0, max_size=32768, max_queue=8, compression=None)
        self.uri = f'ws://127.0.0.1:{self.server.sockets[0].getsockname()[1]}'

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.echo.close()
        await self.echo.wait_closed()
        for writer in list(self.connections):
            writer.close()
        self.assertEqual(0, self.gateway.connections)
        self.assertEqual({}, self.gateway.identities)

    def connect(self, token='fixture-alice'):
        return connect(self.uri, additional_headers={'Authorization': 'Bearer ' + token})

    async def ready(self, socket, request=None):
        request = request or self.provider.issue()
        await socket.send(json.dumps(request))
        result = json.loads(await socket.recv())
        self.assertEqual({'type': 'ready', 'grantId': request['grantId']}, result)
        return request

    async def test_two_backend_binary_roundtrips_and_cleanup(self):
        for backend in (self.provider, ProcessFixtureProvider()):
            self.provider = self.gateway.provider = backend
            async with self.connect() as socket:
                request = await self.ready(socket)
                data = bytes(range(256)) * 128
                await socket.send(data)
                actual = b''
                while len(actual) < len(data):
                    actual += await socket.recv()
                self.assertEqual(data, actual)
            for _ in range(30):
                if request['grantId'] in backend.closed:
                    break
                await asyncio.sleep(.01)
            self.assertIn(request['grantId'], backend.closed)

    async def test_unknown_identity_and_cross_identity_grant_denied(self):
        async with self.connect('bad') as socket:
            with self.assertRaises(ConnectionClosed):
                await socket.recv()
        request = self.provider.issue('bob')
        async with self.connect() as socket:
            await socket.send(json.dumps(request))
            with self.assertRaises(ConnectionClosed):
                await socket.recv()
        self.assertFalse(self.provider.grants[request['grantId']][3])

    async def test_single_use_concurrent_redemption(self):
        request = self.provider.issue()
        async def attempt():
            async with self.connect() as socket:
                await socket.send(json.dumps(request))
                try:
                    return json.loads(await socket.recv())['type'] == 'ready'
                except ConnectionClosed:
                    return False
        self.assertEqual(1, sum(await asyncio.gather(attempt(), attempt())))

    async def test_wrong_token_expired_grant_and_arbitrary_destination_denied(self):
        request = self.provider.issue()
        self.provider.grants[request['grantId']][2] = 0
        for invalid in (request, dict(self.provider.issue(), grantToken='wrong'),
                        dict(self.provider.issue(), host='169.254.169.254')):
            async with self.connect() as socket:
                await socket.send(json.dumps(invalid))
                with self.assertRaises(ConnectionClosed):
                    await socket.recv()

    async def test_binary_before_redemption_and_repeated_text_denied(self):
        async with self.connect() as socket:
            await socket.send(b'premature')
            with self.assertRaises(ConnectionClosed):
                await socket.recv()
        async with self.connect() as socket:
            await self.ready(socket)
            await socket.send('{}')
            with self.assertRaises(ConnectionClosed):
                await socket.recv()

    async def test_revocation_and_revalidation_timeout_close_stream(self):
        for timeout in (False, True):
            self.provider.revoked = False
            async with self.connect() as socket:
                request = await self.ready(socket)
                if timeout:
                    async def stuck(target):
                        await asyncio.sleep(30)
                    self.provider.revalidate = stuck
                else:
                    self.provider.revoked = True
                with self.assertRaises(ConnectionClosed):
                    await asyncio.wait_for(socket.recv(), .7)
            self.assertIn(request['grantId'], self.provider.closed)

    async def test_identity_capacity_and_handshake_deadline(self):
        async with self.connect() as first, self.connect() as second:
            await self.ready(first)
            await self.ready(second)
            async with self.connect() as third:
                with self.assertRaises(ConnectionClosed):
                    await third.recv()
        async with self.connect() as socket:
            with self.assertRaises(ConnectionClosed):
                await asyncio.wait_for(socket.recv(), .7)

    async def test_global_capacity_includes_unauthenticated_connections(self):
        self.gateway.limits = replace(self.limits, sessions=1)
        async with self.connect() as first:
            # Ensure first has reached application admission before opening another.
            for _ in range(20):
                if self.gateway.connections == 1:
                    break
                await asyncio.sleep(.005)
            async with self.connect('fixture-bob') as second:
                with self.assertRaises(ConnectionClosed):
                    await second.recv()
            await self.ready(first)

    async def test_idle_and_absolute_lifetime(self):
        for changed in ({'idle': .04}, {'lifetime': .06}):
            self.gateway.limits = replace(self.limits, **changed)
            async with self.connect() as socket:
                request = await self.ready(socket)
                with self.assertRaises(ConnectionClosed):
                    await asyncio.wait_for(socket.recv(), .5)
            self.assertIn(request['grantId'], self.provider.closed)

    async def test_data_keeps_stream_active_but_heartbeats_and_empty_frames_do_not(self):
        self.assertEqual((Limits().idle, Limits().lifetime), (900, 7200))
        self.gateway.limits = replace(self.limits, idle=.2)
        async with self.connect() as socket:
            request = await self.ready(socket)
            for _ in range(7):
                await asyncio.sleep(.04)
                await socket.send(b'ssh')
                self.assertEqual(await socket.recv(), b'ssh')

            async def heartbeat_only():
                while True:
                    await (await socket.ping())
                    await socket.send(b'')
                    await asyncio.sleep(.02)

            with self.assertRaises(ConnectionClosed):
                await asyncio.wait_for(heartbeat_only(), 1)
        self.assertIn(request['grantId'], self.provider.closed)

    async def test_established_lifetime_starts_after_admission(self):
        self.gateway.limits = replace(self.limits, admission=1, lifetime=.1)
        async with self.connect() as socket:
            await asyncio.sleep(.15)
            await self.ready(socket)
            await socket.send(b'ssh')
            self.assertEqual(await socket.recv(), b'ssh')
            with self.assertRaises(ConnectionClosed):
                await asyncio.wait_for(socket.recv(), .5)

    async def test_incoming_frame_rate_bound(self):
        self.gateway.limits = replace(self.limits, frames_per_second=1)
        async with self.connect() as socket:
            await self.ready(socket)
            # Send a burst; at most two can straddle a monotonic second boundary.
            for _ in range(4):
                await socket.send(b'x')
            with self.assertRaises(ConnectionClosed):
                while True:
                    await asyncio.wait_for(socket.recv(), .5)

    async def test_open_failure_invalidates_consumed_grant(self):
        async def failed(target):
            raise OSError('unavailable')
        self.provider.open = failed
        request = self.provider.issue()
        async with self.connect() as socket:
            await socket.send(json.dumps(request))
            with self.assertRaises(ConnectionClosed):
                await socket.recv()
        self.assertIn(request['grantId'], self.provider.closed)

    async def test_oversized_frame_denied(self):
        async with self.connect() as socket:
            await self.ready(socket)
            await socket.send(b'x' * 32769)
            with self.assertRaises(ConnectionClosed):
                await socket.recv()


class ParserTest(unittest.TestCase):
    def test_duplicate_unknown_and_trailing_json_denied(self):
        for value in ('{"grantId":"a","grantId":"b","grantToken":"x"}', '{} {}', 'null', '[]',
                      '{"grantId":"x","grantToken":"x","port":22}'):
            with self.assertRaises((ValueError, TypeError, AttributeError)):
                redemption(value)

    def test_server_requires_tls_and_origin_policy(self):
        with self.assertRaises(ValueError):
            server(FixtureProvider(), host='127.0.0.1', port=0, origins=[], ssl=None)

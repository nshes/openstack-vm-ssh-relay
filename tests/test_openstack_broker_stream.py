import asyncio
from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from examples.fixture_provider import FixtureProvider
from vm_ssh_relay import Gateway, Limits
from vm_ssh_relay import openstack_broker as broker


ROUTE = dict(project='fixture-project', router='fixture-project-router',
             instance='12345678-1234-4234-8234-123456789abc', private_ip='10.23.0.4')


class BrokerStreamTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.binary = self.root / 'stub-broker'
        self.arguments = self.root / 'arguments.json'
        self.pidfile = self.root / 'pid'
        self.writers = []
        # Only tests replace this private constant; production exposes no command option.
        self.command = patch.object(broker, '_COMMAND', (str(self.binary),))
        self.command.start()
        self.addCleanup(self.command.stop)

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
            self.assertIsNotNone(writer._process.returncode)
            with self.assertRaises(ProcessLookupError):
                os.kill(writer._process.pid, 0)

    def stub(self, body):
        self.binary.write_text(
            f'#!{sys.executable}\n'
            'import argparse, json, os, signal, sys, time\n'
            'from pathlib import Path\n'
            'parser = argparse.ArgumentParser()\n'
            'for name in ("project", "router", "instance", "target"):\n'
            '    parser.add_argument("--" + name, required=True)\n'
            'parser.add_argument("--mode", required=True, choices=["raw"])\n'
            'parser.add_argument("--connect-timeout", required=True, choices=["20"])\n'
            'args = parser.parse_args()\n'
            f'Path({str(self.arguments)!r}).write_text(json.dumps(vars(args)))\n'
            f'Path({str(self.pidfile)!r}).write_text(str(os.getpid()))\n'
            + body)
        self.binary.chmod(0o700)

    async def open(self):
        reader, writer = await broker.open_raw(**ROUTE)
        self.writers.append(writer)
        return reader, writer

    async def started(self):
        async with asyncio.timeout(1):
            while not self.pidfile.exists():
                await asyncio.sleep(.005)

    def assert_reaped(self):
        with self.assertRaises(ProcessLookupError):
            os.kill(int(self.pidfile.read_text()), 0)

    async def test_fixed_arguments_and_binary_roundtrip(self):
        greeting = b'SSH-2.0-fixture\r\n' + bytes(range(256))
        self.stub(f'sys.stdout.buffer.write({greeting!r}); sys.stdout.buffer.flush()\n'
                  'while data := os.read(0, 32768):\n'
                  '    sys.stdout.buffer.write(data); sys.stdout.buffer.flush()\n')
        reader, writer = await self.open()
        self.assertIsInstance(reader, asyncio.StreamReader)
        self.assertEqual(greeting[:1], await asyncio.wait_for(reader.read(1), 1))
        self.assertEqual(greeting[1:], await asyncio.wait_for(reader.readexactly(len(greeting) - 1), 1))
        data = bytes(range(256)) * 128
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 1)
        self.assertEqual(data, await asyncio.wait_for(reader.readexactly(len(data)), 1))
        self.assertEqual(dict(project=ROUTE['project'], router=ROUTE['router'],
                              instance=ROUTE['instance'], target=ROUTE['private_ip'],
                              mode='raw', connect_timeout='20'),
                         json.loads(self.arguments.read_text()))
        writer.close()
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
        await writer.wait_closed()

    async def test_failed_broker_is_rejected_before_returning_a_stream(self):
        self.stub('sys.stderr.write("private broker diagnostics")\nsys.exit(7)\n')
        with self.assertRaisesRegex(ConnectionError, '^SSH transport unavailable$'):
            await self.open()
        self.assert_reaped()

    async def test_eof_before_peer_data_rejects_and_reaps_running_child(self):
        self.stub('os.close(1)\ntime.sleep(30)\n')
        with self.assertRaises(ConnectionError):
            await self.open()
        self.assert_reaped()

    async def test_eof_with_running_child_is_closed_and_reaped(self):
        self.stub('os.write(1, b"ready")\nos.close(1)\ntime.sleep(30)\n')
        reader, writer = await self.open()
        self.assertEqual(b'ready', await asyncio.wait_for(reader.readexactly(5), 1))
        self.assertEqual(b'', await asyncio.wait_for(reader.read(1), 1))
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
        self.assertIsNotNone(writer._process.returncode)

    async def test_blocked_child_is_killed_even_if_wait_closed_is_cancelled(self):
        self.stub('signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                  'sys.stdout.buffer.write(b"ready"); sys.stdout.buffer.flush()\n'
                  'time.sleep(30)\n')
        reader, writer = await self.open()
        self.assertEqual(b'ready', await asyncio.wait_for(reader.readexactly(5), 1))
        writer.write(b'x' * (1024 * 1024))
        draining = asyncio.create_task(writer.drain())
        await asyncio.sleep(.02)
        self.assertFalse(draining.done())
        draining.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await draining
        writer.close()
        waiting = asyncio.create_task(writer.wait_closed())
        await asyncio.sleep(.02)
        waiting.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await waiting
        await asyncio.wait_for(writer.wait_closed(), 2)
        self.assertEqual(-signal.SIGKILL, writer._process.returncode)

    async def test_full_stdout_does_not_block_close(self):
        self.stub('signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                  'while True: os.write(1, b"x" * 32768)\n')
        reader, writer = await self.open()
        self.assertEqual(b'x', await asyncio.wait_for(reader.read(1), 1))
        await asyncio.sleep(.05)
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
        self.assertIsNotNone(writer._process.returncode)

    async def test_cancelled_before_transfer_reaps_child(self):
        self.stub('time.sleep(30)\n')
        opening = asyncio.create_task(broker.open_raw(**ROUTE))
        await self.started()
        self.assertFalse(opening.done())
        opening.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(opening, 2)
        self.assert_reaped()

    async def test_idle_startup_expires_and_reaps_child(self):
        self.stub('signal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(30)\n')
        with patch.object(broker, '_OPEN_TIMEOUT', .2):
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(broker.open_raw(**ROUTE), 2)
        self.assert_reaped()

    async def test_gateway_never_reports_ready_for_denied_or_idle_startup(self):
        for body in ('sys.exit(7)\n', 'time.sleep(30)\n'):
            with self.subTest(body=body):
                self.pidfile.unlink(missing_ok=True)
                self.stub(body)
                provider = FixtureProvider()
                request = provider.issue()

                async def open_target(target):
                    return await self.open()

                provider.open = open_target
                socket = SimpleNamespace(
                    request=SimpleNamespace(headers={'Authorization': 'Bearer fixture-alice'}),
                    recv=AsyncMock(return_value=json.dumps(request)),
                    send=AsyncMock(), close=AsyncMock())
                gateway = Gateway(provider, replace(Limits(), admission=.2))
                await asyncio.wait_for(gateway(socket), 2)
                socket.send.assert_not_awaited()
                self.assertIn(request['grantId'], provider.closed)
                self.assertEqual(0, gateway.connections)
                self.assert_reaped()

    async def test_missing_binary_fails_without_a_stream(self):
        with self.assertRaises(FileNotFoundError):
            await broker.open_raw(**ROUTE)

    async def test_invalid_routes_are_rejected_before_exec(self):
        invalid = (
            dict(project='x;id'), dict(project='--help'), dict(router='x\n-y'),
            dict(instance=ROUTE['instance'].upper()), dict(instance='vm-name'),
            dict(private_ip='010.23.0.4'), dict(private_ip='127.0.0.1'),
            dict(private_ip='169.254.169.254'), dict(private_ip='0.0.0.0'),
            dict(private_ip='224.0.0.1'), dict(private_ip='8.8.8.8'),
            dict(private_ip='::1'), dict(private_ip='10.23.0.4;id'),
        )
        with patch.object(broker.asyncio, 'create_subprocess_exec') as spawn:
            for change in invalid:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    await broker.open_raw(**(ROUTE | change))
            for option in ('mode', 'command', 'port', 'user', 'key'):
                with self.subTest(option=option), self.assertRaises(TypeError):
                    await broker.open_raw(**(ROUTE | {option: 'client-selected'}))
            spawn.assert_not_called()


class FixedCommandTest(unittest.TestCase):
    def test_production_command_is_fixed(self):
        self.assertEqual(('/usr/bin/sudo', '-n', '/usr/local/sbin/openstack-portal-ssh-broker'),
                         broker._COMMAND)

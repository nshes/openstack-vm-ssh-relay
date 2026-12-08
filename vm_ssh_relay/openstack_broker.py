"""Raw SSH transport for an already-authorized, provider-owned OpenStack route."""
import asyncio
import ipaddress
import re
import uuid


_COMMAND = ('/usr/bin/sudo', '-n', '/usr/local/sbin/openstack-portal-ssh-broker')
_OPEN_TIMEOUT = 25
_STOP_TIMEOUT = .5


class _BrokerWriter:
    def __init__(self, process):
        self._process = process
        self._closing = None

    def write(self, data):
        self._process.stdin.write(data)

    async def drain(self):
        await self._process.stdin.drain()

    def close(self):
        if self._closing is None:
            self._process.stdin.close()
            self._closing = asyncio.create_task(self._stop())
            self._closing.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)

    async def wait_closed(self):
        self.close()
        # Gateway deadlines/cancellation must not cancel the bounded child cleanup.
        await asyncio.shield(self._closing)

    async def _stop(self):
        process = self._process
        try:
            if process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(process.wait(), _STOP_TIMEOUT)
            except TimeoutError:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
        finally:
            # StreamReader has no close(); close pipes even when stdout backpressure blocks wait().
            process.stdout._transport.close()
        await asyncio.wait_for(process.wait(), _STOP_TIMEOUT)


async def open_raw(*, project: str, router: str, instance: str,
                   private_ip: str) -> tuple[asyncio.StreamReader, _BrokerWriter]:
    """Use only inventory read by the trusted provider after authorization.

    This validates argument shapes, not ownership, route policy or host-key pins.
    The provider must revalidate those and revoke its lease in close(target).
    Wait for peer data before returning; the SSH server must send its identification
    without waiting for the client banner. Gateway admission can expire sooner.
    The returned writer owns the subprocess; Gateway closes it on every exit.
    """
    if any(not isinstance(name, str) or not re.fullmatch(r'(?!-)[A-Za-z0-9._-]{1,120}', name)
           for name in (project, router)):
        raise ValueError('invalid broker route name')
    if not isinstance(instance, str) or str(uuid.UUID(instance)) != instance:
        raise ValueError('canonical instance UUID required')
    address = ipaddress.IPv4Address(private_ip)
    if (str(address) != private_ip or not address.is_private
            or address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_multicast):
        raise ValueError('private guest IPv4 required')

    process = None
    try:
        async with asyncio.timeout(_OPEN_TIMEOUT):
            process = await asyncio.create_subprocess_exec(
                *_COMMAND, '--project', project, '--router', router,
                '--instance', instance, '--target', private_ip,
                '--mode', 'raw', '--connect-timeout', '20',
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, limit=32768)
            first = await process.stdout.read(1)
            if not first:
                raise ConnectionError('SSH transport unavailable')
            # StreamReader has no unread(); restore the byte ahead of any later peer bytes.
            process.stdout._buffer[:0] = first
        return process.stdout, _BrokerWriter(process)
    except BaseException:
        if process is not None:
            writer = _BrokerWriter(process)
            writer.close()
            await writer.wait_closed()
        raise

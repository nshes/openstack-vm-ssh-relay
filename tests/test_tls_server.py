import asyncio
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from vm_ssh_relay import server
from examples.fixture_provider import ProcessFixtureProvider


@unittest.skipUnless(shutil.which('openssl'), 'openssl needed for local TLS fixture')
class TlsServerTest(unittest.IsolatedAsyncioTestCase):
    async def test_native_bearer_browser_origin_and_fixed_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', str(root / 'key'), '-out', str(root / 'cert'), '-days', '1',
                            '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'],
                           check=True, capture_output=True)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(root / 'cert', root / 'key')
            trusted = ssl.create_default_context(cafile=str(root / 'cert'))
            provider = ProcessFixtureProvider()
            async with server(provider, host='127.0.0.1', port=0,
                              origins=['https://console.example.invalid'], ssl=tls) as listener:
                base = f'wss://localhost:{listener.sockets[0].getsockname()[1]}'
                credentials = {'Authorization': 'Bearer fixture-alice'}
                for origin in (None, 'https://console.example.invalid'):
                    async with connect(base + '/ws/local-ssh', ssl=trusted, origin=origin,
                                       additional_headers=credentials) as socket:
                        request = provider.issue()
                        await socket.send(json.dumps(request))
                        self.assertEqual('ready', json.loads(await socket.recv())['type'])
                        provider.grants[request['grantId']][2] = 0  # Admission expiry isn't session revocation.
                        await provider.revalidate(request['grantId'])
                        await socket.send(b'SSH-2.0-fixture\r\n')
                        self.assertEqual(b'SSH-2.0-fixture\r\n', await socket.recv())
                for path, origin, headers, status in (
                        ('/ws/local-ssh', None, {}, 401),
                        ('/ws/local-ssh', 'https://evil.example.invalid', credentials, 403),
                        ('/wrong', None, credentials, 404)):
                    with self.subTest(path=path, origin=origin), self.assertRaises(InvalidStatus) as caught:
                        async with connect(base + path, ssl=trusted, origin=origin, additional_headers=headers):
                            self.fail('must reject upgrade')
                    self.assertEqual(status, caught.exception.response.status_code)
                async with connect(base + '/ws/local-ssh', ssl=trusted,
                                   additional_headers={'Authorization': 'Bearer invalid'}) as socket:
                    with self.assertRaises(ConnectionClosed):
                        await asyncio.wait_for(socket.recv(), 1)

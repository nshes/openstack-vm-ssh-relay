import base64
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import http.server
import threading
import sqlite3
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

spec = importlib.util.spec_from_file_location('guest_lease', Path(__file__).with_name('guest_key_lease.py'))
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


def key(algorithm='ssh-ed25519'):
    material = bytes(32 if algorithm == 'ssh-ed25519' else 1344)
    blob = struct.pack('>I', len(algorithm)) + algorithm.encode() + struct.pack('>I', len(material)) + material
    return base64.b64encode(blob).decode()


class GuestLeaseTest(unittest.TestCase):
    def test_installer_accepts_old_and_canonical_sshd_option_names(self):
        import install_guest_key_lease as installer
        expected = {'pubkeyauthentication': 'yes',
                    'authorizedkeyscommand': '/usr/local/libexec/CaseSensitive %u %t %k %C',
                    'authorizedkeyscommanduser': 'portal-ssh-lease'}
        for names in (tuple(expected), ('PubkeyAuthentication', 'AuthorizedKeysCommand',
                                       'AuthorizedKeysCommandUser')):
            output = ''.join(f'{name} {value}\n' for name, value in zip(names, expected.values()))
            with self.subTest(names=names), patch.object(installer, 'run', return_value=output):
                self.assertEqual(expected, installer.effective('/fixture/sshd', 'ubuntu'))

    def test_key_algorithm_and_wire_format(self):
        for algorithm in guest.SUPPORTED:
            self.assertRegex(guest.public_key(algorithm, key(algorithm)), r'^[a-f0-9]{64}$')
        for algorithm, encoded in [('ssh-rsa', key()), ('ssh-mldsa44-ed25519', key()),
                                   ('ssh-ed25519', key()[:-4]), ('ssh-ed25519', key() + '\n')]:
            with self.assertRaises((ValueError, struct.error)):
                guest.public_key(algorithm, encoded)

    def test_fixed_https_origin(self):
        self.assertEqual('https://lease.example.invalid', guest.origin('https://lease.example.invalid/'))
        for value in ['http://host', 'https://user@host', 'https://host/a', 'https://host:444',
                      'https://host/?x=1', 'https://host/#x']:
            with self.assertRaises(ValueError):
                guest.origin(value)

    def test_expiry_username_and_shape_fail_closed(self):
        now = 1800000000
        valid = {'grantId': str(uuid.uuid4()), 'username': 'ubuntu',
                 'expiresAt': dt.datetime.fromtimestamp(now + 30, dt.timezone.utc).isoformat()}
        self.assertEqual(now + 30, guest.lease(valid, 'ubuntu', now)[1])
        for value in [dict(valid, username='root'), dict(valid, extra=True),
                      dict(valid, expiresAt='2027-01-15T08:00:00'), dict(valid, grantId='not-a-uuid')]:
            with self.assertRaises(ValueError):
                guest.lease(value, 'ubuntu', now)
        for expiry in [now - 1, now, now + 60.01]:
            value = dict(valid, expiresAt=dt.datetime.fromtimestamp(expiry, dt.timezone.utc).isoformat())
            with self.assertRaises(ValueError):
                guest.lease(value, 'ubuntu', now)

    def test_one_connection_repeated_probes_restart_and_tuple_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            os.chmod(path, 0o700)
            old_mask = os.umask(0o077)
            self.addCleanup(os.umask, old_mask)
            args = (path, 'grant', 'digest', '10.0.0.2 1234 10.0.0.1 22', 'boot:1:100', 130, 100)
            guest.bind(*args)
            guest.bind(*args)  # separate DB connection, like each sshd key probe.
            for index, value in [(2, 'different-key'), (3, '10.0.0.2 1235 10.0.0.1 22'), (4, 'boot:1:101')]:
                changed = list(args)
                changed[index] = value
                with self.assertRaisesRegex(ValueError, 'already bound'):
                    guest.bind(*changed)
            # Restarting the helper does not clear this durable row.
            with sqlite3.connect(path / 'bindings.sqlite3') as db:
                self.assertEqual(1, db.execute('select count(*) from bindings').fetchone()[0])
            guest.bind(path, 'new-grant', 'new-digest', 'tuple', 'process', 160, 130)
            with sqlite3.connect(path / 'bindings.sqlite3') as db:
                self.assertEqual([('new-grant',)], db.execute('select grant_id from bindings').fetchall())

    def test_concurrent_connections_only_one_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            old_mask = os.umask(0o077)
            self.addCleanup(os.umask, old_mask)
            def attempt(number):
                try:
                    guest.bind(path, 'grant', 'digest', f'tuple-{number}', f'process-{number}', 130, 100)
                    return True
                except ValueError:
                    return False
            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertEqual(1, sum(pool.map(attempt, range(8))))

    def test_untrusted_state_and_non_sshd_parent_rejected(self):
        with self.assertRaises(ValueError):
            guest.sshd_identity()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            path.chmod(0o755)
            with self.assertRaises(ValueError):
                guest.bind(path, 'grant', 'digest', 'tuple', 'process', 130, 100)

    def test_connection_tuple_canonicalization(self):
        self.assertEqual('::1 1234 ::1 22', guest.connection_tuple('0:0:0:0:0:0:0:1 1234 ::1 22'))
        for value in ['1.1.1.1 0 2.2.2.2 22', '1.1.1.1 65536 2.2.2.2 22', 'missing']:
            with self.assertRaises(ValueError):
                guest.connection_tuple(value)

    def test_redirect_refused_and_no_proxy(self):
        with self.assertRaises(ValueError):
            guest.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://other')
        with patch.object(guest.urllib.request, 'build_opener') as build:
            build.return_value.open.side_effect = ValueError('offline')
            with self.assertRaises(ValueError):
                guest.lookup('https://lease.example.invalid', str(uuid.uuid4()), 'a' * 64)
            self.assertEqual({}, build.call_args.args[0].proxies)
            self.assertEqual(2, build.return_value.open.call_args.kwargs['timeout'])


class GuestHttpsTest(unittest.TestCase):
    def test_trusted_tls_get_only_bounded_body_and_redirect_denial(self):
        if not shutil.which('openssl'):
            self.skipTest('openssl required for disposable TLS certificate')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', str(root / 'key'), '-out', str(root / 'cert'), '-days', '1',
                '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'],
                check=True, capture_output=True)
            class Handler(http.server.BaseHTTPRequestHandler):
                status = 200
                body = b'{"grantId":"fixture","username":"ubuntu","expiresAt":"fixture"}'
                paths = []
                def do_GET(self):
                    self.paths.append(self.path)
                    self.send_response(self.status)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Location', 'https://example.invalid/')
                    self.end_headers()
                    self.wfile.write(self.body)
                def log_message(self, *_):
                    pass
            server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / 'cert', root / 'key')
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f'https://localhost:{server.server_port}'
            trusted = ssl.create_default_context(cafile=str(root / 'cert'))
            try:
                with self.assertRaises(Exception):
                    guest.lookup(base, 'vm', 'digest')  # untrusted fixture cert rejected
                with patch.object(guest.ssl, 'create_default_context', return_value=trusted), \
                        patch.dict(os.environ, {'HTTPS_PROXY': 'http://127.0.0.1:1'}):
                    self.assertEqual('ubuntu', guest.lookup(base, 'vm', 'digest')['username'])
                    self.assertEqual(['/api/v2/instances/vm/ssh-key-leases/digest'], Handler.paths)
                    Handler.status = 302
                    with self.assertRaises(ValueError):
                        guest.lookup(base, 'vm', 'digest')
                    Handler.status, Handler.body = 200, b' ' * 2049
                    with self.assertRaisesRegex(ValueError, 'oversized'):
                        guest.lookup(base, 'vm', 'digest')
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


@unittest.skipUnless(os.environ.get('PORTAL_LEASE_SSHD_PROOF') == '1' and os.geteuid() == 0,
                     'explicit disposable root/loopback sshd proof only')
class GuestSshdProof(unittest.TestCase):
    def test_real_sshd_repeats_probe_but_denies_second_connection(self):
        """Only the lease HTTP lookup is stubbed; real helper, key, monitor, SQLite and SSH."""
        account = pwd.getpwnam(os.environ.get('SUDO_USER', 'nobody'))
        if account.pw_uid == 0 or account.pw_shell.endswith('nologin'):
            self.skipTest('run sudo from an existing non-root login account')
        helper_user = pwd.getpwnam('nobody')
        sshd = shutil.which('sshd') or '/usr/sbin/sshd'
        with tempfile.TemporaryDirectory(prefix='portal-lease-proof-', dir='/run') as directory:
            root = Path(directory)
            root.chmod(0o755)
            state = root / 'state'
            state.mkdir(mode=0o700)
            os.chown(state, helper_user.pw_uid, helper_user.pw_gid)
            for name in ['host', 'identity']:
                subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(root / name)], check=True)
            (root / 'instance-id').write_text(str(uuid.uuid4()))
            (root / 'config.json').write_text(json.dumps({'username': account.pw_name, 'origin': 'https://lease.example.invalid'}))
            (root / 'lease.json').write_text(json.dumps({'grantId': str(uuid.uuid4()), 'username': account.pw_name,
                'expiresAt': dt.datetime.fromtimestamp(time.time() + 50, dt.timezone.utc).isoformat()}))
            shutil.copyfile(Path(__file__).with_name('guest_key_lease.py'), root / 'guest.py')
            runner = root / 'helper'
            runner.write_text('#!/usr/bin/python3 -I\nimport importlib.util, pathlib, json, sys\n'
                f"root=pathlib.Path({str(root)!r})\n"
                "s=importlib.util.spec_from_file_location('guest',root/'guest.py'); g=importlib.util.module_from_spec(s); s.loader.exec_module(g)\n"
                "g.CONFIG=root/'config.json'; g.OPENSTACK['identity_file']=str(root/'instance-id'); g.STATE=root/'state'\n"
                "g.lookup=lambda *_: json.loads((root/'lease.json').read_text())\n"
                "import traceback\noriginal=g.authorize\ndef checked(*args):\n try: return original(*args)\n except Exception:\n  traceback.print_exc(); raise\ng.authorize=checked\nsys.exit(g.main())\n")
            runner.chmod(0o755)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            config = root / 'sshd.conf'
            config.write_text(f'Port {port}\nListenAddress 127.0.0.1\nHostKey {root}/host\n'
                f'PidFile {root}/sshd.pid\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
                f'PermitRootLogin no\nAllowUsers {account.pw_name}\nAuthorizedKeysFile none\n'
                f'AuthorizedKeysCommand {runner} %u %t %k %C\nAuthorizedKeysCommandUser nobody\n'
                'StrictModes yes\nLogLevel VERBOSE\n')
            log = (root / 'sshd.log').open('w+')
            daemon = subprocess.Popen([sshd, '-D', '-e', '-f', str(config)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.05)
                args = ['ssh', '-F', '/dev/null', '-p', str(port), '-i', str(root / 'identity'),
                        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'BatchMode=yes',
                        '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                        '-o', 'ConnectTimeout=3', f'{account.pw_name}@127.0.0.1', '/bin/true']
                first = subprocess.run(args, capture_output=True, timeout=10)
                log.flush()
                log.seek(0)
                self.assertEqual(0, first.returncode, first.stderr.decode() + log.read())
                second = subprocess.run(args, capture_output=True, timeout=10)
                self.assertNotEqual(0, second.returncode)
                with sqlite3.connect(state / 'bindings.sqlite3') as db:
                    self.assertEqual(1, db.execute('select count(*) from bindings').fetchone()[0])
            finally:
                daemon.terminate()
                daemon.wait(timeout=5)
                log.close()


@unittest.skipUnless(os.environ.get('PORTAL_LEASE_SSHD_PROOF') == '1' and os.geteuid() == 0,
                     'explicit isolated root filesystem fixture only')
class GuestInstallerProof(unittest.TestCase):
    def test_install_idempotence_and_reload_failure_restore_files(self):
        import install_guest_key_lease as installer
        from types import SimpleNamespace
        service = pwd.getpwnam('nobody')
        target = pwd.getpwnam(os.environ['SUDO_USER'])
        helper_account = SimpleNamespace(pw_uid=service.pw_uid, pw_gid=service.pw_gid,
                                         pw_shell='/usr/sbin/nologin', pw_dir='/nonexistent')
        with tempfile.TemporaryDirectory(prefix='portal-lease-install-proof-', dir='/run') as directory:
            root = Path(directory)
            root.chmod(0o755)
            paths = {'SSHD_CONFIG': root / 'sshd_config', 'DROPIN': root / 'dropin',
                     'HELPER': root / 'libexec/helper', 'CONFIG': root / 'config.json',
                     'STATE': root / 'state'}
            paths['SSHD_CONFIG'].write_text('# existing fixture configuration\n')
            before = {'authorizedkeyscommand': 'none', 'authorizedkeyscommanduser': 'none',
                      'pubkeyauthentication': 'yes', 'authorizedkeysfile': '.ssh/authorized_keys'}
            expected = dict(before, authorizedkeyscommand=str(paths['HELPER']) + ' %u %t %k %C',
                            authorizedkeyscommanduser=installer.ACCOUNT)
            original_read = Path.read_text
            def read_text(path, *args, **kwargs):
                if str(path) == '/var/lib/cloud/data/instance-id':
                    return '11111111-1111-1111-1111-111111111111'
                return original_read(path, *args, **kwargs)
            with patch.multiple(installer, **paths), patch.object(installer, 'trusted_file'), patch.object(installer, 'instance_identity'), \
                    patch.object(installer.pwd, 'getpwnam', side_effect=lambda name: helper_account if name == installer.ACCOUNT else target), \
                    patch.object(installer.os, 'getgrouplist', return_value=[service.pw_gid]), \
                    patch.object(installer.subprocess, 'run', return_value=SimpleNamespace(returncode=0)), \
                    patch.object(Path, 'read_text', read_text), patch.object(installer, 'run') as run, \
                    patch.object(installer, 'effective') as effective:
                effective.side_effect = [before, expected]
                previous_mask = os.umask(0o077)
                try:
                    installer.install(target.pw_name, 'https://lease.example.invalid', '/fixture/sshd')
                finally:
                    os.umask(previous_mask)
                self.assertEqual(0o755, paths['HELPER'].parent.stat().st_mode & 0o777)
                snapshots = {p: p.read_bytes() for p in paths.values() if p.is_file()}
                effective.side_effect = [expected, expected]
                installer.install(target.pw_name, 'https://lease.example.invalid', '/fixture/sshd')
                self.assertEqual(snapshots, {p: p.read_bytes() for p in snapshots})
                effective.side_effect = [expected, expected]
                failed = False
                def reload_once(*args):
                    nonlocal failed
                    if args[:2] == ('systemctl', 'reload') and not failed:
                        failed = True
                        raise subprocess.CalledProcessError(1, args)
                    return ''
                run.side_effect = reload_once
                with self.assertRaises(subprocess.CalledProcessError):
                    installer.install(target.pw_name, 'https://lease.example.invalid', '/fixture/sshd')
                self.assertTrue(failed)
                self.assertEqual(snapshots, {p: p.read_bytes() for p in snapshots})


if __name__ == '__main__':
    unittest.main()

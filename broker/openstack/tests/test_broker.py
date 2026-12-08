"""Standalone broker policy fixtures; no privilege, OpenStack or network calls."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTANCE = '00000000-0000-4000-8000-000000000010'
ROUTER = '00000000-0000-4000-8000-000000000020'
PROJECT = 'a' * 32


class BrokerPolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        (self.root / 'openrc').write_text('')
        ca = self.root / 'ca'
        ca.mkdir()
        (ca / 'portal-ssh-ca-alice').touch()
        self.env = os.environ | {
            'PROJECT_ID': PROJECT, 'ROUTER_ID': ROUTER, 'SERVER_UUID': INSTANCE,
            'SERVER_OWNER': PROJECT, 'ROUTER_OWNER': PROJECT,
            'ARGV_LOG': str(self.root / 'argv'), 'KEY_LOG': str(self.root / 'keylog'), 'PIN_LOG': str(self.root / 'pinlog'),
            'SUDO_USER': 'portal-web', 'MISSING_NS': '', 'BAD_PROXY': '',
        }
        capture_pin = '''
for arg in sys.argv:
    if arg.startswith('UserKnownHostsFile='):
        with open(arg.split('=',1)[1]) as pin:
            open(os.environ['PIN_LOG'],'w').write(pin.read())
'''
        commands = {
            'id': '#!/bin/sh\nprintf "0\\n"\n',
            'openstack': '''#!/usr/bin/env python3
import json,os,sys
if sys.argv[1:3]==['project','show']: print(os.environ['PROJECT_ID'])
elif sys.argv[1:3]==['server','show']: print(json.dumps({'id':os.environ['SERVER_UUID'],'project_id':os.environ['SERVER_OWNER'],'addresses':json.loads(os.environ.get('SERVER_ADDRESSES','\"tenant=10.40.1.20\"'))}))
elif sys.argv[1:3]==['router','show']: print(json.dumps({'id':os.environ['ROUTER_ID'],'project_id':os.environ['ROUTER_OWNER']}))
else: sys.exit(70)
''',
            'ip': '''#!/usr/bin/env python3
import json,os,sys
if sys.argv[1:3]==['netns','list']:
    if not os.environ.get('MISSING_NS'): print('qrouter-'+os.environ['ROUTER_ID'])
elif sys.argv[1:3]==['netns','exec']:
    open(os.environ['ARGV_LOG'],'w').write(json.dumps(sys.argv[1:]))
else: sys.exit(70)
''' + capture_pin,
            'ssh-keygen': '''#!/usr/bin/env python3
import json,os,pathlib,sys
with open(os.environ['KEY_LOG'],'a') as out: out.write(json.dumps(sys.argv[1:])+'\\n')
if '-t' in sys.argv:
    p=pathlib.Path(sys.argv[sys.argv.index('-f')+1]); p.touch(); pathlib.Path(str(p)+'.pub').touch()
elif '-y' in sys.argv:
    print(os.environ.get('CA_TYPE','ssh-mldsa44-ed25519')+' fixture')
''',
            'install': '#!/bin/sh\nfor arg do :; done\nmkdir -p -- "$arg"\n',
            'ssh': '''#!/usr/bin/env python3
import json,os,sys
open(os.environ['ARGV_LOG'],'w').write(json.dumps(sys.argv[1:]))
''' + capture_pin,
        }
        for name, body in commands.items():
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)
        policy = self.root / 'policy.py'
        values = {'OPENRC': str(self.root / 'openrc'), 'OPENSTACK_BIN': str(self.bin / 'openstack'),
                  'KNOWN_HOSTS': str(self.root / 'known_hosts'), 'CA_ROOT': str(ca),
                  'SESSION_ROOT': str(self.root / 'sessions'), 'HYBRID_BIN': str(self.root / 'hybrid')}
        policy.write_text('import os,sys,pathlib\n' +
                          'if sys.argv[1]=="shell": print(' + repr('\n'.join(k+'='+shlex.quote(v) for k,v in values.items())) + ')\n' +
                          'elif sys.argv[1]=="proxy":\n if os.environ.get("BAD_PROXY"): sys.exit(1)\n print(os.environ.get("PROXY_COMMAND",""))\n' +
                          'elif sys.argv[1]=="read-pin":\n' +
                          ' if not os.environ.get("VERIFIED_PIN"): sys.exit("untrusted host key path")\n' +
                          ' print(os.environ["VERIFIED_PIN"])\n' +
                          'elif sys.argv[1]=="hybrid-required":\n' +
                          ' if os.environ.get("BAD_MARKER"): sys.exit(1)\n' +
                          ' print(int((pathlib.Path('+repr(str(ca))+')/"mldsa44-ed25519/required"/(sys.argv[2]+".enabled")).exists()))\n' +
                          'elif sys.argv[1] in ("private-key","stage-legacy-key"):\n' +
                          ' if os.environ.get("BAD_CREDENTIAL"): sys.exit(1)\n' +
                          ' if sys.argv[1]=="stage-legacy-key": pathlib.Path(sys.argv[3]).write_text("fixture-private-key")\n')
        text = (ROOT / 'openstack-portal-ssh-broker').read_text()
        text = text.replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'PATH='+shlex.quote(str(self.bin))+':/usr/sbin:/usr/bin:/sbin:/bin')
        text = text.replace('/usr/local/libexec/openstack-portal-ssh/broker_policy.py', str(policy))
        text = text.replace('KEYGEN=/usr/bin/ssh-keygen', 'KEYGEN='+shlex.quote(str(self.bin / 'ssh-keygen')))
        text = text.replace('SSH_BIN=/usr/bin/ssh', 'SSH_BIN='+shlex.quote(str(self.bin / 'ssh')))
        self.script = self.root / 'broker'
        self.script.write_text(text)
        self.args = ['--mode', 'raw', '--project', 'alice', '--router', 'alice-router',
                     '--instance', INSTANCE, '--target', '10.40.1.20']

    def run_broker(self, args=None, **environment):
        return subprocess.run(['bash', str(self.script), *(self.args if args is None else args)],
                              env=self.env | environment, capture_output=True, timeout=5)

    def mode(self, mode):
        args = self.args.copy()
        args[1] = mode
        return args

    def test_raw_fixed_transport_never_loads_guest_credentials(self):
        result = self.run_broker()
        self.assertEqual(0, result.returncode, result.stderr.decode())
        args = json.loads((self.root / 'argv').read_text())
        self.assertEqual(['netns', 'exec', 'qrouter-'+ROUTER, '/usr/bin/python3', '-I', '-c'], args[:6])
        self.assertIn('socket.create_connection((sys.argv[1],22)', args[6])
        self.assertEqual(['10.40.1.20', '20'], args[7:])
        self.assertFalse((self.root / 'sessions').exists())
        self.assertFalse((self.root / 'keylog').exists())
        self.assertEqual(b'', result.stdout)

    def test_denies_wrong_owner_identity_address_and_extra_controls(self):
        for env in ({'SERVER_OWNER': 'b'*32}, {'ROUTER_OWNER': 'b'*32}, {'SERVER_UUID': ROUTER}):
            self.assertNotEqual(0, self.run_broker(**env).returncode)
        for extra in (['--port','443'], ['--command','id'], ['--key','/tmp/key'], ['--user','ubuntu'],
                      ['--remote-path','/home/ubuntu/a'], ['--certificate-only'], ['--connect-timeout','0']):
            self.assertNotEqual(0, self.run_broker(self.args+extra).returncode)
        for target in ('127.0.0.1', '169.254.169.254', '10.40.1.21'):
            self.assertNotEqual(0, self.run_broker(self.args[:-1]+[target]).returncode)
        self.assertFalse((self.root / 'argv').exists())

    def test_only_actual_osc_and_nova_address_values_authorize_target(self):
        for addresses in ({'private':['10.40.1.20', '2001:db8::1']},
                          {'private':[{'addr':'10.40.1.20', 'version':4, 'OS-EXT-IPS:type':'fixed'}]},
                          'tenant=10.40.1.20',
                          'tenant=10.40.1.21, 10.40.1.20; public=203.0.113.10'):
            result = self.run_broker(SERVER_ADDRESSES=json.dumps(addresses))
            self.assertEqual(0, result.returncode, result.stderr.decode())

    def test_ip_like_network_name_or_metadata_never_authorizes_target(self):
        for addresses in ({'10.40.1.20':['10.40.1.21']},
                          {'private':[{'addr':'10.40.1.21', 'metadata':'10.40.1.20'}]},
                          '10.40.1.20=10.40.1.21', 'tenant=10.40.1.21 metadata=10.40.1.20',
                          'tenant=prefix10.40.1.20suffix', {'private':[{'metadata':'10.40.1.20'}]}):
            result = self.run_broker(SERVER_ADDRESSES=json.dumps(addresses))
            self.assertNotEqual(0, result.returncode)
            self.assertIn(b'instance project or target address does not match', result.stderr)
        self.assertFalse((self.root / 'argv').exists())

    def test_option_shaped_inventory_identifiers_are_denied(self):
        for option in ('--project', '--router', '--instance'):
            args = self.args.copy()
            args[args.index(option)+1] = '--help'
            result = self.run_broker(args)
            self.assertNotEqual(0, result.returncode)
            self.assertIn(b'invalid ', result.stderr)
        self.assertFalse((self.root / 'argv').exists())

    def test_caller_privilege_split(self):
        relay = self.run_broker(SUDO_USER='portal-relay')
        self.assertEqual(0, relay.returncode, relay.stderr.decode())
        (self.root / 'argv').unlink()
        for mode in ('host-key', 'terminal', 'probe', 'upload', 'download', 'hostname'):
            self.assertEqual(77, self.run_broker(self.mode(mode), SUDO_USER='portal-relay').returncode)
        for user in ('portal-api', 'unapproved-service'):
            self.assertEqual(77, self.run_broker(SUDO_USER=user).returncode)
        result = self.run_broker(self.mode('host-key'), SUDO_USER='portal-api')
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b'untrusted host key path', result.stderr)
        self.assertFalse((self.root / 'argv').exists())
        self.assertFalse((self.root / 'keylog').exists())

    def test_missing_namespace_and_invalid_configured_proxy_fail_closed(self):
        self.assertNotEqual(0, self.run_broker(MISSING_NS='1').returncode)
        result = self.run_broker(BAD_PROXY='1')
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b'configured router SSH proxy is invalid', result.stderr)
        self.assertFalse((self.root / 'argv').exists())

    def test_browser_modes_verify_router_ownership(self):
        for mode in ('terminal', 'probe', 'upload', 'download', 'hostname'):
            args = self.mode(mode) + ['--certificate-only']
            if mode in ('upload', 'download'):
                args += ['--remote-path', '/home/ubuntu/file']
            if mode == 'hostname':
                args += ['--hostname', 'guest-name']
            result = self.run_broker(args, ROUTER_OWNER='b'*32)
            self.assertNotEqual(0, result.returncode)
            self.assertIn(b'router does not belong to project', result.stderr)
        self.assertFalse((self.root / 'argv').exists())

    def test_browser_certificate_options_cleanup_and_fixed_operations(self):
        for mode, expected in (('terminal', None), ('probe', 'printf portal-ssh-certificate-ok'),
                               ('upload', 'head -c 104857600'), ('download', 'cat -- '),
                               ('hostname', 'sudo -n hostnamectl set-hostname -- guest-name')):
            with self.subTest(mode=mode):
                args = self.mode(mode) + ['--certificate-only']
                if mode in ('upload', 'download'):
                    args += ['--remote-path', '/home/ubuntu/a;touch bad']
                if mode == 'hostname':
                    args += ['--hostname', 'guest-name']
                result = self.run_broker(args)
                self.assertEqual(0, result.returncode, result.stderr.decode())
                argv = json.loads((self.root / 'argv').read_text())
                self.assertIn('ubuntu@10.40.1.20', argv)
                self.assertIn('StrictHostKeyChecking=accept-new', argv)
                if expected:
                    self.assertIn(expected, argv[-1])
                if mode in ('upload', 'download'):
                    self.assertIn("'/home/ubuntu/a;touch bad'", argv[-1])
                logs = [json.loads(line) for line in (self.root / 'keylog').read_text().splitlines()]
                signed = [row for row in logs if '-s' in row][-1]
                self.assertIn('clear', signed)
                self.assertIn('-30s:+120s', signed)
                self.assertEqual(mode == 'terminal', 'permit-pty' in signed)
                self.assertEqual([], list((self.root / 'sessions').iterdir()))

    def test_browser_rejects_escaping_path_and_arbitrary_user(self):
        for args in (self.mode('upload')+['--remote-path','/home/ubuntu/../../etc/passwd'],
                     self.mode('probe')+['--user','root'], self.mode('hostname')+['--hostname','a;id']):
            self.assertNotEqual(0, self.run_broker(args).returncode)
        self.assertFalse((self.root / 'argv').exists())

    def test_alias_uses_uuid_credential_policy_without_persistent_key(self):
        marker = self.root / 'ca' / 'mldsa44-ed25519' / 'required'
        marker.mkdir(parents=True)
        (marker / (INSTANCE+'.enabled')).touch()
        args = self.mode('probe')
        args[args.index(INSTANCE)] = 'my-server'
        result = self.run_broker(args)
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b'hybrid OpenSSH binaries are not installed', result.stderr)
        self.assertFalse((self.root / 'argv').exists())

    def hybrid_fixture(self):
        ca = self.root / 'ca' / 'mldsa44-ed25519'
        (ca / 'required').mkdir(parents=True)
        (ca / 'required' / (INSTANCE+'.enabled')).touch()
        (ca / 'portal-ssh-ca-alice').touch()
        binary = self.root / 'hybrid'
        binary.mkdir()
        for name in ('ssh', 'ssh-keygen'):
            (binary / name).write_bytes((self.bin / name).read_bytes())
            (binary / name).chmod(0o755)
        self.env['VERIFIED_PIN'] = 'ssh-mldsa44-ed25519 fixture-verified-pin'

    def test_marked_browser_modes_pin_uuid_and_force_hybrid_without_fallback(self):
        self.hybrid_fixture()
        for mode in ('terminal', 'probe', 'upload', 'download', 'hostname'):
            with self.subTest(mode=mode):
                args = self.mode(mode)
                args[args.index(INSTANCE)] = 'server-alias'
                if mode in ('upload', 'download'):
                    args += ['--remote-path', '/home/ubuntu/file']
                if mode == 'hostname':
                    args += ['--hostname', 'guest-name']
                result = self.run_broker(args)
                self.assertEqual(0, result.returncode, result.stderr.decode())
                argv = json.loads((self.root / 'argv').read_text())
                for option in ('StrictHostKeyChecking=yes', 'GlobalKnownHostsFile=/dev/null',
                               'HostKeyAlias='+INSTANCE, 'HostKeyAlgorithms=ssh-mldsa44-ed25519',
                               'CASignatureAlgorithms=ssh-mldsa44-ed25519',
                               'KexAlgorithms=mlkem768x25519-sha256', 'IdentityAgent=none',
                               'ClearAllForwardings=yes', 'PermitLocalCommand=no',
                               'PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519'):
                    self.assertIn(option, argv)
                self.assertNotIn('StrictHostKeyChecking=accept-new', argv)
                self.assertNotIn('/home/portal-web/ssh/portal-key-alice', argv)
                self.assertEqual(INSTANCE+' '+self.env['VERIFIED_PIN']+'\n', (self.root / 'pinlog').read_text())
                logs = [json.loads(line) for line in (self.root / 'keylog').read_text().splitlines()]
                self.assertEqual('mldsa44-ed25519', [row for row in logs if '-t' in row][-1][2])
                self.assertEqual([], list((self.root / 'sessions').iterdir()))
        self.assertFalse((self.root / 'known_hosts').exists())

    def test_marked_browser_denies_missing_classical_pin_wrong_ca_and_unsafe_credentials(self):
        self.hybrid_fixture()
        for env in ({'VERIFIED_PIN':''}, {'VERIFIED_PIN':'ssh-ed25519 fixture'},
                    {'CA_TYPE':'ssh-ed25519'}, {'BAD_CREDENTIAL':'1'}, {'BAD_MARKER':'1'}):
            with self.subTest(env=env):
                result = self.run_broker(self.mode('probe'), **env)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse((self.root / 'argv').exists())
                self.assertEqual([], list((self.root / 'sessions').glob('*')))

    def test_hybrid_marker_does_not_give_raw_mode_guest_credentials(self):
        self.hybrid_fixture()
        result = self.run_broker(VERIFIED_PIN='', SUDO_USER='portal-relay')
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertFalse((self.root / 'keylog').exists())

    def test_marked_remote_browser_route_retains_strict_guest_pin(self):
        self.hybrid_fixture()
        result = self.run_broker(self.mode('probe'), MISSING_NS='1', PROXY_COMMAND='fixture-reviewed-proxy')
        self.assertEqual(0, result.returncode, result.stderr.decode())
        argv = json.loads((self.root / 'argv').read_text())
        self.assertIn('ProxyCommand=fixture-reviewed-proxy', argv)
        self.assertIn('StrictHostKeyChecking=yes', argv)
        self.assertIn('HostKeyAlias='+INSTANCE, argv)
        self.assertEqual(INSTANCE+' '+self.env['VERIFIED_PIN']+'\n', (self.root / 'pinlog').read_text())

    def test_unmarked_legacy_key_is_staged_and_unsafe_source_is_denied(self):
        (self.root / 'ca' / 'portal-ssh-ca-alice').unlink()
        args = self.mode('probe')+['--key','/home/portal-web/ssh/portal-key-alice']
        result = self.run_broker(args)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        argv = json.loads((self.root / 'argv').read_text())
        self.assertNotIn('/home/portal-web/ssh/portal-key-alice', argv)
        self.assertTrue(any(value.endswith('/legacy-key') for value in argv))
        self.assertIn('StrictHostKeyChecking=accept-new', argv)
        self.assertEqual([], list((self.root / 'sessions').iterdir()))
        (self.root / 'argv').unlink()
        result = self.run_broker(args, BAD_CREDENTIAL='1')
        self.assertNotEqual(0, result.returncode)
        self.assertFalse((self.root / 'argv').exists())
        self.assertEqual([], list((self.root / 'sessions').iterdir()))

    def test_config_cannot_be_selected_by_caller_environment_or_argument(self):
        malicious = self.root / 'untrusted-openrc'
        malicious.write_text('touch '+shlex.quote(str(self.root / 'executed')))
        result = self.run_broker(KOLLA_ROOT=str(self.root), KOLLA_OPENRC=str(malicious),
                                 OPENRC=str(malicious), POLICY=str(malicious))
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertFalse((self.root / 'executed').exists())
        self.assertNotEqual(0, self.run_broker(self.args+['--config',str(malicious)]).returncode)

    def test_remote_path_uses_pinned_fixed_proxy_without_local_namespace(self):
        # The real command generator is tested separately; this executable records argv only.
        command = shlex.join([str(self.bin / 'ssh'), 'guest-proxy', ROUTER, '10.40.1.20'])
        result = self.run_broker(MISSING_NS='1', PROXY_COMMAND=command)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(['guest-proxy', ROUTER, '10.40.1.20'], json.loads((self.root / 'argv').read_text()))

    def test_readonly_wrapper_rejects_raw_and_arbitrary_options(self):
        wrapper = (ROOT / 'openstack-portal-ssh-host-key').read_text()
        wrapper = wrapper.replace('/usr/local/sbin/openstack-portal-ssh-broker', str(self.bin / 'ssh'))
        path = self.root / 'wrapper'
        path.write_text(wrapper)
        good = subprocess.run(['bash', str(path), *self.mode('host-key')], env=self.env, capture_output=True)
        self.assertEqual(0, good.returncode)
        passed = json.loads((self.root / 'argv').read_text())
        self.assertEqual(['--mode','host-key'], passed[:2])
        (self.root / 'argv').unlink()
        for invalid in (self.args, self.mode('host-key')+['--key','private'],
                        self.mode('host-key')+['--mode','raw'], self.mode('host-key')+['--target']):
            result = subprocess.run(['bash', str(path), *invalid], env=self.env, capture_output=True)
            self.assertNotEqual(0, result.returncode)
            self.assertFalse((self.root / 'argv').exists())


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Root-owned configuration and fixed remote-hop policy for the OpenStack broker."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import struct
import subprocess
import sys
import uuid

CONFIG = Path('/etc/openstack-portal/broker.json')
LEGACY_KEY_DIRECTORY = Path('/home/portal-web/ssh')
DEFAULTS = {
    'openrc': '/etc/openstack-portal/openrc',
    'openstack': '/usr/bin/openstack',
    'knownHosts': '/var/lib/openstack-portal/known_hosts',
    'caRoot': '/etc/openstack-portal/ssh-ca',
    'sessionRoot': '/run/openstack-portal/ssh-sessions',
    'hostKeyDirectory': '/etc/openstack-portal/instance-host-keys',
    'hybridBinDirectory': '/opt/openstack-portal-openssh/bin',
    'enrollmentHosts': [],
    'routerSshProxies': {},
}


def secure_root_path(path, *, directory=False, private=False, missing=False):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or any(ord(c) < 32 for c in str(path)):
        raise ValueError('invalid administrative path')
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            if missing:
                return path
            raise
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022:
            raise ValueError('untrusted administrative path')
        if part != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError('invalid administrative parent')
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError('invalid administrative file type')
    if private and info.st_mode & 0o077:
        raise ValueError('administrative file must be private')
    return path


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate configuration key')
        result[key] = value
    return result


def load_config():
    config = dict(DEFAULTS)
    try:
        CONFIG.lstat()
    except FileNotFoundError:
        pass
    else:
        secure_root_path(CONFIG, private=True)
        if CONFIG.stat().st_size > 65536:
            raise ValueError('broker configuration too large')
        data = json.loads(CONFIG.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
        if not isinstance(data, dict) or set(data) - set(DEFAULTS):
            raise ValueError('unsupported broker configuration')
        config.update(data)
    for name in set(DEFAULTS) - {'enrollmentHosts', 'routerSshProxies'}:
        value = config[name]
        if not isinstance(value, str) or not value:
            raise ValueError('invalid administrative path')
        if name in ('openrc', 'openstack'):
            secure_root_path(value, private=name == 'openrc')
            if name == 'openstack' and not os.access(value, os.X_OK):
                raise ValueError('OpenStack CLI is not executable')
        else:
            secure_root_path(value, directory=name != 'knownHosts', missing=True)
    hosts = config['enrollmentHosts']
    if (not isinstance(hosts, list) or len(hosts) > 256
            or any(not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,252}', host) for host in hosts)):
        raise ValueError('invalid enrollment host allowlist')
    proxies = config['routerSshProxies']
    if not isinstance(proxies, dict) or len(proxies) > 256:
        raise ValueError('invalid router proxy map')
    for router, entry in proxies.items():
        if str(uuid.UUID(router)) != router:
            raise ValueError('invalid router identity')
        if not isinstance(entry, dict) or set(entry) != {'host', 'user', 'privateKey', 'knownHosts'} or entry['user'] != 'root':
            raise ValueError('unsupported router proxy')
        address = ipaddress.IPv4Address(entry['host'])
        if (str(address) != entry['host'] or address.is_unspecified or address.is_loopback
                or address.is_link_local or address.is_multicast):
            raise ValueError('invalid router proxy host')
        for name in ('privateKey', 'knownHosts'):
            value = entry[name]
            if not isinstance(value, str) or '%' in value:
                raise ValueError('invalid router proxy path')
            secure_root_path(value, private=True)
    return config


def router_proxy_command(config, router, target):
    if str(uuid.UUID(router)) != router or str(ipaddress.IPv4Address(target)) != target:
        raise ValueError('invalid router transport target')
    entry = config['routerSshProxies'].get(router)
    if entry is None:
        return ''
    return shlex.join([
        '/usr/bin/ssh', '-F', '/dev/null', '-T', '-S', 'none', '-i', entry['privateKey'],
        '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'UserKnownHostsFile=' + entry['knownHosts'],
        '-o', 'HostKeyAlias=openstack-portal-guest-proxy', '-o', 'UpdateHostKeys=no',
        '-o', 'VerifyHostKeyDNS=no', '-o', 'ClearAllForwardings=yes',
        '-o', 'PermitLocalCommand=no', '-o', 'RequestTTY=no', '-o', 'ConnectTimeout=5',
        '-o', 'ConnectionAttempts=1', '-o', 'LogLevel=ERROR',
        'root@' + entry['host'], 'guest-proxy', router, target,
    ])


def read_pin(config, instance):
    if str(uuid.UUID(instance)) != instance:
        raise ValueError('canonical instance UUID required')
    path = secure_root_path(Path(config['hostKeyDirectory']) / (instance + '.pub'))
    if path.stat().st_size > 8192:
        raise ValueError('invalid host key file')
    lines = path.read_text(encoding='ascii').splitlines()
    if len(lines) != 1:
        raise ValueError('exactly one verified host key is required')
    fields = lines[0].split()
    if len(fields) < 2 or fields[0] not in ('ssh-mldsa44-ed25519', 'ssh-ed25519', 'ssh-rsa',
                                         'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
        raise ValueError('unsupported host key')
    decode_public_key(fields[0], fields[1])
    keygen = Path(config['hybridBinDirectory']) / 'ssh-keygen' if fields[0] == 'ssh-mldsa44-ed25519' else Path('/usr/bin/ssh-keygen')
    secure_root_path(keygen)
    subprocess.run([str(keygen), '-l', '-f', str(path)], check=True, timeout=5,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return fields[0] + ' ' + fields[1]


def decode_public_key(kind, encoded):
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob).decode('ascii') != encoded:
        raise ValueError('noncanonical host key encoding')
    if len(blob) < 4:
        raise ValueError('invalid host key encoding')
    length = struct.unpack('>I', blob[:4])[0]
    if blob[4:4+length] != kind.encode('ascii'):
        raise ValueError('invalid host key encoding')
    payload = blob[4+length:]
    sizes = {'ssh-ed25519': 32, 'ssh-mldsa44-ed25519': 1344}
    if kind in sizes and (len(payload) != sizes[kind]+4
                          or payload[:4] != struct.pack('>I', sizes[kind])):
        raise ValueError('invalid host key encoding')
    return blob


def hybrid_required(config, instance):
    if str(uuid.UUID(instance)) != instance:
        raise ValueError('canonical instance UUID required')
    path = Path(config['caRoot']) / 'mldsa44-ed25519/required' / (instance + '.enabled')
    secure_root_path(path, missing=True)
    return path.exists()


def stage_legacy_key(project, destination):
    if not re.fullmatch(r'[A-Za-z0-9._][A-Za-z0-9._-]{0,119}', project):
        raise ValueError('invalid project')
    path = LEGACY_KEY_DIRECTORY / ('portal-key-' + project)
    owner = pwd.getpwnam('portal-web').pw_uid
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Pin each directory FD: account-owned parents cannot race a symlink into root SSH.
        for index, part in enumerate(path.parts[1:], 1):
            directory = index < len(path.parts)-1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if (info.st_uid not in (0, owner) or info.st_mode & 0o022
                    or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
                raise ValueError('untrusted legacy credential path')
        if info.st_mode & 0o037:
            raise ValueError('legacy credential must be private')
        with os.fdopen(os.dup(fd), 'rb') as source:
            content = source.read(65537)
        if len(content) > 65536:
            raise ValueError('legacy credential too large')
    finally:
        os.close(fd)
    destination = Path(destination)
    secure_root_path(destination.parent, directory=True, private=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(content)


def main():
    config = load_config()
    if sys.argv[1:] == ['shell']:
        names = {'OPENRC': 'openrc', 'OPENSTACK_BIN': 'openstack', 'KNOWN_HOSTS': 'knownHosts',
                 'CA_ROOT': 'caRoot', 'SESSION_ROOT': 'sessionRoot', 'HYBRID_BIN': 'hybridBinDirectory'}
        for name, key in names.items():
            print(name + '=' + shlex.quote(config[key]))
    elif len(sys.argv) == 4 and sys.argv[1] == 'proxy':
        print(router_proxy_command(config, *sys.argv[2:]))
    elif len(sys.argv) == 3 and sys.argv[1] == 'read-pin':
        print(read_pin(config, sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == 'stage-legacy-key':
        stage_legacy_key(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == 'private-key':
        secure_root_path(sys.argv[2], private=True)
    elif len(sys.argv) == 3 and sys.argv[1] == 'hybrid-required':
        print(int(hybrid_required(config, sys.argv[2])))
    elif sys.argv[1:] == ['hybrid-tools']:
        for name in ('ssh', 'ssh-keygen'):
            path = secure_root_path(Path(config['hybridBinDirectory']) / name)
            if not os.access(path, os.X_OK):
                raise ValueError('hybrid OpenSSH tool is not executable')
    else:
        raise ValueError('unsupported policy operation')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, struct.error, subprocess.SubprocessError):
        sys.stderr.write('broker policy denied\n')
        raise SystemExit(1)

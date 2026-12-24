#!/usr/bin/env python3
"""Root-owned configuration and transport policy for the OpenStack broker."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys
import uuid

CONFIG = Path('/etc/openstack-vm-ssh/broker.json')
DEFAULTS = {
    'openrc': '/etc/openstack-vm-ssh/openrc',
    'openstack': '/usr/bin/openstack',
    'projectRouters': {},
    'hostKeyDirectory': '/etc/openstack-vm-ssh/instance-host-keys',
    'hybridBinDirectory': '/opt/openstack-vm-openssh/bin',
    'enrollmentHosts': [],
    'routerSshProxies': {},
    'ovnRelayPorts': {},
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


def is_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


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
    for name in ('openrc', 'openstack', 'hostKeyDirectory', 'hybridBinDirectory'):
        value = config[name]
        if not isinstance(value, str) or not value:
            raise ValueError('invalid administrative path')
        if name in ('openrc', 'openstack'):
            secure_root_path(value, private=name == 'openrc')
            if name == 'openstack' and not os.access(value, os.X_OK):
                raise ValueError('OpenStack CLI is not executable')
        else:
            secure_root_path(value, directory=True, missing=True)
    routers = config['projectRouters']
    if not isinstance(routers, dict) or len(routers) > 1024:
        raise ValueError('invalid project router map')
    for project, router in routers.items():
        if (not re.fullmatch(r'[A-Za-z0-9._][A-Za-z0-9._-]{0,119}', project)
                or not is_uuid(router)):
            raise ValueError('invalid project router')
    hosts = config['enrollmentHosts']
    if (not isinstance(hosts, list) or len(hosts) > 256
            or any(not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,252}', host) for host in hosts)):
        raise ValueError('invalid enrollment host allowlist')
    proxies = config['routerSshProxies']
    if not isinstance(proxies, dict) or len(proxies) > 256:
        raise ValueError('invalid router proxy map')
    ovn = config['ovnRelayPorts']
    if not isinstance(ovn, dict) or len(ovn) > 1024:
        raise ValueError('invalid OVN relay map')
    for router, port in ovn.items():
        if (router not in routers.values() or router in proxies
                or not is_uuid(port)):
            raise ValueError('invalid or conflicting OVN relay port')
    if len(set(ovn.values())) != len(ovn):
        raise ValueError('OVN relay ports must be dedicated')
    for router, entry in proxies.items():
        if not is_uuid(router):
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


def run_json(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=5)
    return json.loads(result.stdout, object_pairs_hook=unique_keys)


def compute_port(cli, port_id, project):
    if not is_uuid(port_id):
        raise ValueError('invalid Neutron port ID')
    port = run_json(cli, 'port', 'show', port_id, '-f', 'json', '-c', 'id', '-c', 'network_id',
                    '-c', 'project_id', '-c', 'device_id', '-c', 'device_owner',
                    '-c', 'mac_address', '-c', 'status', '-c', 'fixed_ips')
    if (port['id'] != port_id or port['project_id'] != project or port['status'] != 'ACTIVE'
            or not re.fullmatch(r'compute:[^\s]+', port['device_owner'])
            or not is_uuid(port['device_id']) or not is_uuid(port['network_id'])
            or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', port['mac_address'])
            or not isinstance(port['fixed_ips'], list)):
        raise ValueError('unverified compute port')
    return port


def ovn_interface(source, mac, target):
    interfaces = run_json('/usr/sbin/ip', '-j', 'address', 'show')
    matches = [(link['ifname'], addr['prefixlen']) for link in interfaces
               if link.get('address') == mac and {'UP', 'LOWER_UP'} <= set(link['flags'])
               and 'LOOPBACK' not in link['flags']
               for addr in link['addr_info'] if addr['family'] == 'inet' and addr['local'] == source]
    (device, prefix), = matches
    network = ipaddress.IPv4Interface(f'{source}/{prefix}').network
    dest = ipaddress.IPv4Address(target)
    if (dest not in network or dest in (network.network_address, network.broadcast_address)
            or any(addr.get('local') == target for link in interfaces for addr in link.get('addr_info', []))):
        raise ValueError('guest must be a distinct on-link address')
    path, = run_json('/usr/sbin/ip', '-j', '-4', 'route', 'get', target, 'from', source, 'oif', device)
    if (path['dev'] != device or path['dst'] != target or path['from'] != source
            or path.get('type', 'unicast') != 'unicast'
            or {'gateway', 'via', 'nexthops', 'encap'} & path.keys()):
        raise ValueError('indirect or ambiguous OVN route')
    return device


def ovn_command(cli, project, router_info, relay_id, instance, target, timeout):
    relay = compute_port(cli, relay_id, project)
    fixed, = [addr for addr in relay['fixed_ips'] if ipaddress.ip_address(addr['ip_address']).version == 4]
    source, subnet = fixed['ip_address'], fixed['subnet_id']
    network = relay['network_id']
    if (relay['device_id'] == instance or source == target or not is_uuid(subnet)
            or not ipaddress.IPv4Address(source).is_private
            or not any(item['subnet_id'] == subnet for item in router_info['interfaces_info'])):
        raise ValueError('invalid relay attachment')
    # A Nova address alone cannot identify the intended logical switch.
    row, = run_json(cli, 'port', 'list', '--network', network, '--device-id', instance,
                    '--fixed-ip', 'ip-address=' + target, '-f', 'json', '-c', 'ID')
    guest = compute_port(cli, row['ID'], project)
    if (guest['device_id'] != instance or guest['network_id'] != network
            or not any(addr['subnet_id'] == subnet and addr['ip_address'] == target
                       for addr in guest['fixed_ips'])):
        raise ValueError('unverified guest attachment')
    device = ovn_interface(source, relay['mac_address'], target)
    return shlex.join(['/usr/bin/python3', '-I', str(Path(__file__).with_name('route.py')),
                       'ovn', target, timeout, source, device])


def transport_command(config, project, router_info, target, instance, timeout):
    router = router_info['id']
    if config['projectRouters'].get(project) != router or router_info['project_id'] != project:
        raise ValueError('router not approved for project')
    if not is_uuid(router) or str(ipaddress.IPv4Address(target)) != target:
        raise ValueError('invalid router transport target')
    if router in config['ovnRelayPorts']:
        return ovn_command(config['openstack'], project, router_info,
                           config['ovnRelayPorts'][router], instance, target, timeout)
    entry = config['routerSshProxies'].get(router)
    if entry is None:
        return 'qrouter'
    return shlex.join([
        '/usr/bin/ssh', '-F', '/dev/null', '-T', '-S', 'none', '-i', entry['privateKey'],
        '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'UserKnownHostsFile=' + entry['knownHosts'],
        '-o', 'HostKeyAlias=openstack-vm-guest-proxy', '-o', 'UpdateHostKeys=no',
        '-o', 'VerifyHostKeyDNS=no', '-o', 'ClearAllForwardings=yes',
        '-o', 'PermitLocalCommand=no', '-o', 'RequestTTY=no', '-o', 'ConnectTimeout=5',
        '-o', 'ConnectionAttempts=1', '-o', 'LogLevel=ERROR',
        'root@' + entry['host'], 'guest-proxy', router, target,
    ])


def read_pin(config, instance):
    if not is_uuid(instance):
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


def main():
    config = load_config()
    if sys.argv[1:] == ['shell']:
        names = {'OPENRC': 'openrc', 'OPENSTACK_BIN': 'openstack'}
        for name, key in names.items():
            print(name + '=' + shlex.quote(config[key]))
    elif len(sys.argv) == 7 and sys.argv[1] == 'transport':
        print(transport_command(config, sys.argv[2], json.loads(sys.argv[3], object_pairs_hook=unique_keys),
                                *sys.argv[4:]))
    elif len(sys.argv) == 3 and sys.argv[1] == 'read-pin':
        print(read_pin(config, sys.argv[2]))
    else:
        raise ValueError('unsupported policy operation')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, struct.error, subprocess.SubprocessError):
        sys.stderr.write('broker policy denied\n')
        raise SystemExit(1)

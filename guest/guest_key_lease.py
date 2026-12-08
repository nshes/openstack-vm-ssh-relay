#!/usr/bin/python3 -I
"""Opt-in Linux sshd AuthorizedKeysCommand; stdout is an authorization boundary."""
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import ssl
import stat
import struct
import sys
import time
import urllib.parse
import urllib.request
import uuid

CONFIG = Path('/etc/portal-ssh-lease.json')
STATE = Path('/var/lib/portal-ssh-lease')
SUPPORTED = {'ssh-ed25519', 'ssh-mldsa44-ed25519'}


def trusted_file(path):
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022:
            raise ValueError('untrusted configuration')
    if not path.is_file():
        raise ValueError('not a file')


def origin(value):
    p = urllib.parse.urlsplit(value)
    if (p.scheme != 'https' or not p.hostname or p.username or p.password
            or p.query or p.fragment or p.path not in ('', '/')
            or p.port not in (None, 443) or not re.fullmatch(r'[A-Za-z0-9.-]+', p.hostname)):
        raise ValueError('HTTPS origin required')
    return 'https://' + p.hostname.lower()


def public_key(algorithm, encoded):
    if algorithm not in SUPPORTED or len(encoded) > 4096:
        raise ValueError('unsupported key')
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob).decode() != encoded:
        raise ValueError('noncanonical key')
    size = struct.unpack('>I', blob[:4])[0]
    if blob[4:4 + size] != algorithm.encode() or size != len(algorithm):
        raise ValueError('key algorithm mismatch')
    # sshd has already decoded the offered key; still reject malformed blobs here.
    payload = blob[4 + size:]
    if algorithm == 'ssh-ed25519':
        if len(payload) != 36 or payload[:4] != struct.pack('>I', 32):
            raise ValueError('invalid Ed25519 key')
    elif len(payload) != 1348 or payload[:4] != struct.pack('>I', 1344):
        raise ValueError('invalid hybrid key')
    return hashlib.sha256(blob).hexdigest()


def connection_tuple(value):
    fields = value.split()
    if len(fields) != 4:
        raise ValueError('connection tuple missing')
    result = []
    for address, port in zip(fields[::2], fields[1::2]):
        result.extend((str(ipaddress.ip_address(address)), str(int(port))))
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError('invalid port')
    return ' '.join(result)


def sshd_identity():
    """The privileged per-connection monitor invokes AuthorizedKeysCommand.

    A PID alone can be recycled. Boot ID and kernel process start ticks distinguish
    a later connection, even after daemon restart and reuse of the same TCP tuple.
    /proc restrictions that hide the monitor fail closed.
    """
    pid = os.getppid()
    proc = Path('/proc') / str(pid)
    info = proc.stat()
    raw = (proc / 'stat').read_text()
    end = raw.rindex(')')
    name, fields = raw[raw.index('(') + 1:end], raw[end + 2:].split()
    if (name not in ('sshd', 'sshd-session', 'sshd-auth')
            or info.st_uid not in (0, os.geteuid())
            or b'[priv]' not in (proc / 'cmdline').read_bytes()):
        raise ValueError('not a per-connection monitor')
    if info.st_uid != 0:
        # OpenSSH temporarily switches the monitor's euid to the helper account.
        # Its root listener parent distinguishes it from a service-user process.
        parent = Path('/proc') / fields[1]
        if (parent.stat().st_uid != 0 or (parent / 'comm').read_text().strip() != 'sshd'
                or b'[listener]' not in (parent / 'cmdline').read_bytes()):
            raise ValueError('untrusted sshd ancestry')
    start = fields[19]  # proc stat field 22; fields[0] is field 3.
    if not start.isdecimal():
        raise ValueError('invalid process identity')
    boot = str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    return f'{boot}:{pid}:{start}'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('redirect refused')


# Default adapter preserves the OpenStack portal lease endpoint and cloud-init UUID.
OPENSTACK = {'identity_file': '/var/lib/cloud/data/instance-id', 'identity_format': 'uuid',
             'lease_path': '/api/v2/instances/{instance}/ssh-key-leases/{digest}'}


def provider_config(config):
    adapter = config.get('provider', OPENSTACK)
    if not isinstance(adapter, dict) or set(adapter) != set(OPENSTACK):
        raise ValueError('invalid provider adapter')
    path = Path(adapter['identity_file'])
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('absolute trusted identity path required')
    if adapter['identity_format'] not in ('uuid', 'opaque'):
        raise ValueError('unsupported identity format')
    template = adapter['lease_path']
    if (not isinstance(template, str) or not template.startswith('/') or template.startswith('//')
            or template.count('{instance}') != 1 or template.count('{digest}') != 1
            or not re.fullmatch(r'/[A-Za-z0-9_/{.}-]+', template)
            or '..' in template or '{' in template.replace('{instance}', '').replace('{digest}', '')):
        raise ValueError('fixed same-origin lease path required')
    return adapter


def instance_identity(adapter):
    path = Path(adapter['identity_file'])
    trusted_file(path)
    instance = path.read_text().strip()
    if adapter['identity_format'] == 'uuid':
        if str(uuid.UUID(instance)) != instance:
            raise ValueError('canonical instance UUID required')
    elif not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', instance):
        raise ValueError('invalid opaque instance identity')
    return instance


def lookup(base, instance, digest, path=OPENSTACK['lease_path']):
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(
        base + path.format(instance=urllib.parse.quote(instance, safe=''), digest=digest),
        headers={'Accept': 'application/json',
                 'User-Agent': 'VM-SSH-Key-Lease/0.1.1'})
    with opener.open(request, timeout=2) as response:
        if response.status != 200 or response.headers.get_content_type() != 'application/json':
            raise ValueError('lease unavailable')
        body = response.read(2049)
        if len(body) > 2048:
            raise ValueError('oversized lease')
    return json.loads(body)


def lease(value, username, now):
    if not isinstance(value, dict) or set(value) != {'grantId', 'expiresAt', 'username'}:
        raise ValueError('invalid lease')
    grant = str(uuid.UUID(value['grantId']))
    if value['grantId'] != grant or value['username'] != username:
        raise ValueError('incorrect lease identity')
    expires = dt.datetime.fromisoformat(value['expiresAt'].replace('Z', '+00:00'))
    if expires.tzinfo is None or expires.utcoffset() != dt.timedelta(0):
        raise ValueError('UTC expiry required')
    expiry = expires.timestamp()
    if not now < expiry <= now + 60:
        raise ValueError('lease expired or too long')
    return grant, expiry


def bind(directory, grant, digest, connection, process, expiry, now):
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ValueError('unsafe state directory')
    database = directory / 'bindings.sqlite3'
    if database.exists() or database.is_symlink():
        info = database.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('unsafe state database')
    with sqlite3.connect(database, timeout=1) as db:
        db.execute('pragma synchronous=FULL')
        db.execute('begin immediate')
        db.execute('create table if not exists bindings '
                   '(grant_id text primary key, digest text not null, connection text not null, '
                   'process text not null, expiry real not null)')
        db.execute('delete from bindings where expiry <= ?', (now,))
        row = db.execute('select digest, connection, process, expiry from bindings where grant_id=?',
                         (grant,)).fetchone()
        expected = (digest, connection, process, expiry)
        if row is None:
            db.execute('insert into bindings values (?, ?, ?, ?, ?)', (grant, *expected))
        elif row != expected:
            raise ValueError('lease already bound')


def authorize(username, algorithm, encoded, connection):
    trusted_file(CONFIG)
    config = json.loads(CONFIG.read_text())
    if set(config) not in ({'origin', 'username'}, {'origin', 'username', 'provider'}) or username != config['username']:
        raise ValueError('user not enabled')
    base = origin(config['origin'])
    adapter = provider_config(config)
    instance = instance_identity(adapter)
    digest = public_key(algorithm, encoded)
    connection = connection_tuple(connection)
    process = sshd_identity()
    grant, expiry = lease(lookup(base, instance, digest, adapter['lease_path']), username, time.time())
    bind(STATE, grant, digest, connection, process, expiry, time.time())
    # OpenSSH's UTC format has second precision; round down, never extend validity.
    expires = dt.datetime.fromtimestamp(expiry, dt.timezone.utc)
    if time.time() >= int(expiry):
        raise ValueError('lease expired')
    return f'restrict,expiry-time="{expires:%Y%m%d%H%M%SZ}" {algorithm} {encoded}'


def main():
    os.umask(0o077)
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError()))
    signal.alarm(5)
    try:
        if len(sys.argv) != 5:
            raise ValueError('sshd arguments required')
        print(authorize(*sys.argv[1:]))
    except Exception:
        # No offered keys, API responses or diagnostics escape to sshd logs.
        return 1
    finally:
        signal.alarm(0)
    return 0


if __name__ == '__main__':
    sys.exit(main())

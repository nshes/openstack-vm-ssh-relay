#!/usr/bin/env python3
"""Explicit guest-owner opt-in. Run on the guest, never on the portal host."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import tempfile

from guest_key_lease import origin, trusted_file, provider_config, instance_identity, OPENSTACK

SSHD_CONFIG = Path('/etc/ssh/sshd_config')
DROPIN = Path('/etc/ssh/portal-key-lease.conf')
HELPER = Path('/usr/local/libexec/portal-ssh-key-lease')
CONFIG = Path('/etc/portal-ssh-lease.json')
STATE = Path('/var/lib/portal-ssh-lease')
ACCOUNT = 'portal-ssh-lease'
INCLUDE = '\n# Owner-enabled one-connection portal SSH leases\nInclude /etc/ssh/portal-key-lease.conf\n'


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=15).stdout


def effective(sshd, username):
    output = run(sshd, '-T', '-C', f'user={username},host=localhost,addr=127.0.0.1')
    return {name.lower(): value for line in output.splitlines() if ' ' in line
            for name, value in [line.split(' ', 1)]}


def atomic_write(path, content, mode):
    fd, name = tempfile.mkstemp(prefix='.portal-lease-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def install(username, portal, sshd, provider=None):
    if os.geteuid() != 0:
        raise ValueError('Run explicitly as root on the chosen guest.')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', username) or username == ACCOUNT:
        raise ValueError('Choose an existing non-root login user.')
    user = pwd.getpwnam(username)
    if user.pw_uid == 0 or user.pw_shell.endswith(('/nologin', '/false')):
        raise ValueError('Choose an existing non-root login user.')
    portal = origin(portal)
    config = {'origin': portal, 'username': username}
    if provider is not None:
        config['provider'] = provider
    adapter = provider_config(config)
    instance_file = Path(adapter['identity_file'])
    instance_identity(adapter)
    trusted_file(SSHD_CONFIG)
    run(sshd, '-t')
    before = effective(sshd, username)
    command = str(HELPER) + ' %u %t %k %C'
    if before.get('authorizedkeyscommand') not in ('none', command):
        raise ValueError('Custom AuthorizedKeysCommand is already configured; refusing to replace it.')
    if before.get('pubkeyauthentication') != 'yes':
        raise ValueError('Public-key authentication must already be enabled.')
    service = next((s for s in ('ssh.service', 'sshd.service')
                    if subprocess.run(['systemctl', 'is-active', '--quiet', s],
                                      timeout=10).returncode == 0), None)
    if service is None:
        raise ValueError('No active systemd SSH service; install manually after review.')
    original = SSHD_CONFIG.read_text()
    if str(DROPIN) in original and not original.endswith(INCLUDE):
        raise ValueError('Custom lease Include location; review manually.')
    for path in (DROPIN, HELPER, CONFIG):
        if path.exists() or path.is_symlink():
            trusted_file(path)
    if CONFIG.exists() and json.loads(CONFIG.read_text()) != config:
        raise ValueError('An existing opt-in has a different user/origin; disable it before changing scope.')
    created_user = False
    try:
        account = pwd.getpwnam(ACCOUNT)
    except KeyError:
        run('useradd', '--system', '--no-create-home', '--home-dir', '/nonexistent',
            '--shell', '/usr/sbin/nologin', ACCOUNT)
        account = pwd.getpwnam(ACCOUNT)
        created_user = True
    if account.pw_uid == 0 or account.pw_shell not in ('/usr/sbin/nologin', '/sbin/nologin'):
        raise ValueError('Unsafe existing service account.')
    if account.pw_dir != '/nonexistent' or os.getgrouplist(ACCOUNT, account.pw_gid) != [account.pw_gid]:
        raise ValueError('Dedicated service account must have no home or supplementary groups.')
    run('runuser', '-u', ACCOUNT, '--', 'test', '-r', str(instance_file))
    STATE.mkdir(mode=0o700, exist_ok=True)
    info = STATE.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077
            or info.st_uid not in (0, account.pw_uid)):
        raise ValueError('Unsafe lease state directory.')
    os.chown(STATE, account.pw_uid, account.pw_gid)
    if not HELPER.parent.exists():
        HELPER.parent.mkdir(mode=0o755, parents=True)
        HELPER.parent.chmod(0o755)  # Owner's restrictive umask must not hide the executable.
    for path in [*reversed(HELPER.parent.parents), HELPER.parent]:
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('Unsafe helper directory.')
    paths = (HELPER, CONFIG, DROPIN, SSHD_CONFIG)
    backup = {p: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode)) if p.exists() else None
              for p in paths}
    try:
        atomic_write(HELPER, Path(__file__).with_name('guest_key_lease.py').read_bytes(), 0o755)
        atomic_write(CONFIG, (json.dumps(config) + '\n').encode(), 0o644)
        block = (f'# Managed by install_guest_key_lease.py; preserves AuthorizedKeysFile.\n'
                 f'Match User {username}\n'
                 f'    AuthorizedKeysCommand {command}\n'
                 f'    AuthorizedKeysCommandUser {ACCOUNT}\n')
        atomic_write(DROPIN, block.encode(), 0o644)
        atomic_write(SSHD_CONFIG, (original if original.endswith(INCLUDE) else original + INCLUDE).encode(),
                     backup[SSHD_CONFIG][1])
        run('runuser', '-u', ACCOUNT, '--', 'test', '-r', str(HELPER))
        run('runuser', '-u', ACCOUNT, '--', 'test', '-r', str(CONFIG))
        run(sshd, '-t')
        after = effective(sshd, username)
        if after.get('authorizedkeyscommand') != command or after.get('authorizedkeyscommanduser') != ACCOUNT:
            raise ValueError('Existing Match/Include policy prevents scoped activation.')
        expected = dict(before, authorizedkeyscommand=command, authorizedkeyscommanduser=ACCOUNT)
        if after != expected:
            raise ValueError('Unexpected SSH policy change; review existing Match/Include settings.')
        run('systemctl', 'reload', service)
    except BaseException:
        for path, snapshot in backup.items():
            if snapshot is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, *snapshot)
        run(sshd, '-t')
        run('systemctl', 'reload', service)
        if created_user:
            run('userdel', ACCOUNT)
        raise
    print(f'Enabled one-connection leases for {username} on this guest from {portal}.')
    print('Existing authorized_keys and sessions are preserved. No portal/guest SSH probe was performed.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user', required=True, help='existing guest SSH login user, e.g. ubuntu')
    parser.add_argument('--origin', required=True, help='trusted HTTPS lease service origin')
    parser.add_argument('--identity-file', default=OPENSTACK['identity_file'])
    parser.add_argument('--identity-format', choices=('uuid', 'opaque'), default='uuid')
    parser.add_argument('--lease-path', default=OPENSTACK['lease_path'])
    args = parser.parse_args()
    sshd = shutil.which('sshd')
    if not sshd:
        parser.error('sshd is required')
    if os.geteuid() != 0:
        parser.error('root is required on the chosen guest')
    # Serialize concurrent owner installs; this is not the helper binding lock.
    fd = os.open('/run/portal-ssh-lease-install.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.user, args.origin, sshd, {'identity_file': args.identity_file,
                'identity_format': args.identity_format, 'lease_path': args.lease_path})
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()

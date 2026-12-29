#!/usr/bin/env python3
"""Remove only the panel-owned inactive host engine; retain its private data."""
import fcntl
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

STATE = Path('/var/lib/wgpanel-content-protection')
LIB = Path('/usr/local/lib/wgpanel-content-protection')
SYSTEMD = Path('/etc/systemd/system')
TIMERS = ('wgpanel-content-watchdog.timer', 'wgpanel-content-sources.timer', 'wgpanel-doh-library.timer')
SERVICES = ('wgpanel-content-watchdog.service', 'wgpanel-content-sources.service', 'wgpanel-doh-library.service')
RESOLVERS = ('wgpanel-content-resolver.service', *(f'wgpanel-content-resolver@{port}.service' for port in range(1053, 1057)))
FILES = ('AdGuardHome', 'engine.py', 'engine_base.py', 'content_protection_peers.py', 'content_protection_categories.py', 'content_protection_adguard.py', 'content_protection_sources.py', 'content_protection_doh.py', 'adguard_host_preflight.py', 'fetch_adguard_release.py')


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=60, env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'}).stdout


def trusted(path, directory=False, optional=False):
    try: mode = path.lstat()
    except FileNotFoundError:
        if optional: return False
        raise
    if mode.st_uid or mode.st_mode & 0o022 or not (stat.S_ISDIR(mode.st_mode) if directory else stat.S_ISREG(mode.st_mode)):
        raise RuntimeError(f'Unsafe managed path: {path}')
    return True


def inactive(unit):
    result=subprocess.run(['systemctl','show',unit,'-p','LoadState','-p','ActiveState'],text=True,capture_output=True,timeout=30)
    data = dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    if data.get('LoadState')=='not-found' and data.get('ActiveState')=='inactive': return
    if result.returncode or data.get('ActiveState') not in ('inactive','failed'):
        raise RuntimeError(f'Service is active or unknown: {unit}')


def main():
    if os.geteuid() != 0: raise RuntimeError('Host root required')
    fd=os.open('/run/wgpanel-adguard-setup.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        meta=os.fstat(fd)
        if meta.st_uid or meta.st_mode&0o077 or not stat.S_ISREG(meta.st_mode): raise RuntimeError('Unsafe maintenance lock')
        deadline=time.monotonic()+12
        while True:
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); break
            except BlockingIOError:
                if time.monotonic()>=deadline: raise RuntimeError('Another maintenance or protection operation is in progress')
                time.sleep(.15)
        uninstall()
    finally: os.close(fd)

def uninstall():
    print('[1/4] Checking panel-owned installation and inactive protection',flush=True)
    for directory in (STATE, LIB, SYSTEMD):
        for parent in (directory,*directory.parents): trusted(parent,directory=True)
    if STATE.stat().st_mode & 0o077: raise RuntimeError('Unsafe state directory')
    
    if not any(trusted(LIB/name,optional=True) for name in ('engine.py','AdGuardHome')):
        raise RuntimeError('Panel-managed engine not found')
    for name in FILES: trusted(LIB/name,optional=True)
    units=TIMERS+SERVICES+('wgpanel-content-resolver.service','wgpanel-content-resolver@.service')
    for name in units: trusted(SYSTEMD/name,optional=True)
    fd=os.open(STATE/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        meta=os.fstat(fd)
        if meta.st_uid or not stat.S_ISREG(meta.st_mode) or meta.st_mode&0o022: raise RuntimeError('Unsafe engine lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        p=STATE/'state.json'
        if trusted(p,optional=True):
            state=json.loads(p.read_text())
            if not isinstance(state,dict) or state.get('active') or state.get('pending'): raise RuntimeError('Disable protection and resolve pending verification first')
        tables=json.loads(run('nft','-j','list','tables'))['nftables']
        if any(x.get('table',{}).get('name')=='wgpanel_dns_protection' for x in tables): raise RuntimeError('Protection firewall table still exists; use Disable protection first')
        for unit in RESOLVERS+SERVICES: inactive(unit)
        print('[2/4] Disabling panel-managed maintenance timers',flush=True)
        for unit in TIMERS:
            if (SYSTEMD/unit).exists(): run('systemctl','disable','--now',unit)
        for unit in RESOLVERS+SERVICES+TIMERS: inactive(unit)
        print('[3/4] Removing only known panel-owned engine files and systemd units',flush=True)
        for name in units: (SYSTEMD/name).unlink(missing_ok=True)
        for name in FILES: (LIB/name).unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        print('[4/4] Uninstalled. Saved blocklists, state, service accounts and other host packages retained.',flush=True)
    finally: os.close(fd)


if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('Uninstall stopped: '+str(exc),file=sys.stderr,flush=True);sys.exit(1)

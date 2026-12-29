"""Local-only, fixed-command AdGuard installer. No user supplied shell arguments."""
import fcntl
import json
import os
import re
import stat
import subprocess
from pathlib import Path

UNIT = 'wgpanel-adguard-setup.service'
ROOT = Path(__file__).absolute().parents[1]
FILES = ('scripts/uninstall_adguard.py','scripts/setup_adguard.sh','scripts/install_content_protection.sh',
         'scripts/adguard_host_preflight.py','scripts/fetch_adguard_release.py',
         'scripts/content_protection.py','scripts/content_protection_engine.py',
         'scripts/content_protection_adguard.py','scripts/content_protection_peers.py',
         'scripts/content_protection_categories.py','scripts/content_protection_sources.py',
         'scripts/content_protection_doh.py',
         *('systemd/'+x for x in ('wgpanel-content-resolver@.service','wgpanel-content-watchdog.service','wgpanel-content-watchdog.timer','wgpanel-content-sources.service','wgpanel-content-sources.timer','wgpanel-doh-library.service','wgpanel-doh-library.timer')))
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','DEBIAN_FRONTEND':'noninteractive'}

def run(args, timeout=12):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, env=ENV)

def check_source(root=ROOT):
    if os.geteuid()!=0: raise RuntimeError('Panel must run as host root. Use the terminal installer on this host.')
    if not Path('/run/systemd/system').is_dir(): raise RuntimeError('Host systemd is required.')
    paths=set()
    for file in FILES:
        p=root/file
        for x in (p,*p.parents): paths.add(x)
        if not p.is_file(): raise RuntimeError('Installer source is incomplete: '+file)
    for p in paths:
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
            raise RuntimeError('Unsafe installer path: '+str(p)+'. Source and ancestors must be root-owned, not symlinks, and not writable by group/others. For a reviewed installation, run sudo python3 scripts/repair_source_permissions.py from the panel directory; unsafe ancestors must be corrected separately.')

def status(include_logs=True):
    r=run(['/usr/bin/systemctl','show',UNIT,'--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,InvocationID,Description'])
    props=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
    installed=any(Path('/usr/local/lib/wgpanel-content-protection',name).is_file() for name in ('engine.py','AdGuardHome'))
    if props.get('LoadState')=='not-found': return {'ok':True,'state':'idle','logs':'','installed':installed,'operation':'install','invocation_id':''}
    if r.returncode or not props.get('ActiveState'): raise RuntimeError('Cannot inspect installer service')
    active=props.get('ActiveState'); sub=props.get('SubState')
    state='running' if active in ('activating','deactivating','reloading') or (active=='active' and sub!='exited') else 'success' if active=='active' and sub=='exited' and props.get('Result')=='success' and props.get('ExecMainStatus')=='0' else 'failed' if active=='failed' or props.get('Result') not in (None,'success') else 'idle'
    invocation=props.get('InvocationID',''); logs=''
    if include_logs and re.fullmatch(r'[0-9a-f]{32}',invocation) and invocation!='0'*32:
        try:
            j=run(['/usr/bin/journalctl','--no-pager','-o','short-iso','-n','250','_SYSTEMD_INVOCATION_ID='+invocation])
            logs=j.stdout[-24000:] if not j.returncode else 'Setup journal unavailable (journalctl exit '+str(j.returncode)+').'
        except (OSError,subprocess.SubprocessError): logs='Setup journal unavailable; service status is still available.'
    return {'ok':True,'state':state,'logs':logs,'result':props.get('Result',''),'invocation_id':invocation if re.fullmatch(r'[0-9a-f]{32}',invocation) else '', 'installed':installed,'operation':'uninstall' if props.get('Description')=='WGPanel AdGuard uninstall' else 'install'}

def ensure_inactive():
    p=Path('/var/lib/wgpanel-content-protection/state.json')
    if not p.exists() and not p.is_symlink(): return
    for x in (p,p.parent):
        m=x.lstat()
        if stat.S_ISLNK(m.st_mode) or m.st_uid!=0 or m.st_mode&0o022: raise RuntimeError('Unsafe protection state path')
    if not p.is_file(): raise RuntimeError('Unsafe protection state file')
    state=json.loads(p.read_text())
    if not isinstance(state,dict) or state.get('active') or state.get('pending'): raise RuntimeError('Disable active protection and resolve pending verification before maintenance.')


def describe():
    """Read-only readiness check; start() repeats all security checks under lock."""
    state=status()
    if state['state']=='running':
        return dict(state,can_start=False,can_remove=False,blocked_reason='AdGuard maintenance is already running.')
    try:
        check_source()
        ensure_inactive()
    except (OSError,ValueError,RuntimeError) as exc:
        return dict(state,can_start=False,can_remove=False,blocked_reason=str(exc)[:500])
    return dict(state,can_start=True,can_remove=state['installed'],blocked_reason='')


def start(operation="install"):
    if operation not in ("install","uninstall"): raise ValueError("Invalid operation")
    check_source()
    fd=os.open('/run/wgpanel-adguard-setup.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if s.st_uid!=0 or s.st_mode&0o077 or not stat.S_ISREG(s.st_mode): raise RuntimeError('Unsafe installer lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        previous=status()
        if previous['state']=='running': return previous
        ensure_inactive()
        if operation=='uninstall' and not previous.get('installed'): raise RuntimeError('Panel-managed AdGuard is not installed.')
        
        if previous['state'] in ('success','failed'):
            run(['/usr/bin/systemctl','stop',UNIT]); run(['/usr/bin/systemctl','reset-failed',UNIT])
        r=run(['/usr/bin/systemd-run','--unit='+UNIT,'--description=WGPanel AdGuard '+operation,'--no-block','--property=Type=oneshot','--property=RemainAfterExit=yes','--property=TimeoutStartSec=20min','--property=UMask=0022','--working-directory='+str(ROOT),'--setenv=PATH='+ENV['PATH'],'--setenv=DEBIAN_FRONTEND=noninteractive',*( ['/usr/bin/python3',str(ROOT/'scripts/uninstall_adguard.py')] if operation=='uninstall' else ['/bin/sh',str(ROOT/'scripts/setup_adguard.sh')] )])
        if r.returncode: raise RuntimeError('Could not start installer service: '+r.stderr[-400:])
        return {'ok':True,'state':'running','logs':'Operation requested. Waiting for systemd…','operation':operation,'installed':previous.get('installed',False),'can_start':False,'can_remove':False}
    finally: os.close(fd)

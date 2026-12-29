"""Opt-in migration of ONE native standalone Telegram service.
No generic privileged command runner. The other root services are unchanged.
"""
import json
import hashlib
import hmac
import os
import re
import pwd
import grp
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from panel_core.host_maintenance import NATIVE_ROOT, native_available, _root_fd
from panel_core.privilege_audit import process_metadata
from panel_core.bot_isolation import isolated_origin

ROOT = NATIVE_ROOT
UNIT = 'wg-panel-bot.service'
JOB = 'wg-nova-bot-migration.service'
SYSTEM = Path('/etc/systemd/system')
CONFIG = Path('/etc/wgpanel')
ENV = CONFIG/'nova-admin-bot-138.env'
DROP = SYSTEM/(UNIT+'.d')/'zz-nova-isolation.conf'
JOURNAL = CONFIG/'nova-bot-migration.json'
FIELDS = ('LoadState','ActiveState','MainPID','User','Group','Type','ExecStart','WorkingDirectory','FragmentPath','DropInPaths','DynamicUser','NoNewPrivileges','ProtectSystem','PrivateDevices')
TERMINAL = ('idle','verified','rolled_back','failed','recovery_required')


class PreflightRefusal(RuntimeError):
    
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def source_refusal(path, reason):
    rel = Path(path).relative_to(ROOT).as_posix()
    
    from panel_core.source_repair_inventory import SHIPPED_PATHS
    if rel in SHIPPED_PATHS or (rel.split('/')[0] == 'venv' and re.fullmatch(r'[A-Za-z0-9_./+-]{1,240}',rel)):
        location = rel
    else:
        location = 'installation tree (non-code path)'
    exc=PreflightRefusal('source_permissions', f'{reason}: {location}. Review permissions or run security_migration.py source-check over SSH.')
    exc.source_path=rel  
    return exc



def ctl(*args, timeout=20):
    r=subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True,timeout=timeout,check=False)
    if r.returncode: raise RuntimeError('Systemd operation failed.')
    return r.stdout


def unit_info(unit=UNIT):
    try:
        raw=ctl('show',unit,'--property='+','.join(FIELDS))
        return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    except (OSError,RuntimeError,subprocess.TimeoutExpired): return {}


def trusted_file(path, *, private=False, limit=1024*1024):
    path=Path(path)
    with _root_fd(path.parent): pass
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_gid!=0 or s.st_nlink!=1 or s.st_mode&(0o7077 if private else 0o7022) or s.st_size>limit:
            raise RuntimeError('Untrusted maintenance file.')
        with os.fdopen(os.dup(fd),'rb') as f: return f.read(limit+1)
    finally: os.close(fd)


def make_dir(path):
    path=Path(path)
    with _root_fd(path.parent): pass
    try: path.mkdir(mode=0o700)
    except FileExistsError: pass
    with _root_fd(path): pass


def atomic_file(path, data, mode=0o600):
    with _root_fd(path.parent): pass
    if path.exists() or path.is_symlink(): trusted_file(path,private=True)
    fd,tmp=tempfile.mkstemp(prefix='.nova-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally: Path(tmp).unlink(missing_ok=True)


def record_data():
    try:
        data=json.loads(trusted_file(JOURNAL,private=True))
        
        if not isinstance(data,dict):raise ValueError('Invalid migration record.')
        return data
    except FileNotFoundError:return {}


def write_state(state, message, *, owned=None, clear=False):
    previous={} if clear else record_data()
    payload={'state':state,'message':message,'updated':time.time()}
    if owned is not None:payload['owned']=owned
    elif 'owned' in previous:payload['owned']=previous['owned']
    atomic_file(JOURNAL,json.dumps(payload).encode())


def state():
    try:
        data=json.loads(trusted_file(JOURNAL,private=True))
        if data.get('state') not in (*TERMINAL,'queued','applying','rolling_back'): raise ValueError()
        return {k:data[k] for k in ('state','message','updated')}
    except FileNotFoundError:return {'state':'idle','message':'No migration started.'}
    except (OSError,ValueError,RuntimeError,KeyError,TypeError):return {'state':'recovery_required','message':'Migration record cannot be verified. Review over SSH.'}


def active_job():
    return unit_info(JOB).get('ActiveState') in ('active','activating','deactivating','reloading')


def stock_unit(info):
    return (info.get('LoadState')=='loaded' and info.get('ActiveState')=='active' and info.get('User','') in ('','root') and info.get('Group','') in ('','root')
            and info.get('Type')=='simple' and info.get('DynamicUser','no')=='no'
            and info.get('WorkingDirectory')==str(ROOT)
            and f'argv[]={ROOT}/venv/bin/python {ROOT}/telegram_bot.py ;' in info.get('ExecStart','')
            and info.get('FragmentPath')==str(SYSTEM/UNIT)
            and set(info.get('DropInPaths','').split()) <= {str(DROP.parent/'override.conf')})


def status(root,instance, *, inspect=False):
    if not native_available(root,instance):return {'available':False,'state':'unsupported','message':'Native installation required.'}
    
    s=state();info=unit_info();busy=active_job()
    if s['state'] in ('queued','applying','rolling_back') and not busy:
        
        if time.time()-s.get('updated',0)>10:
            try: changed=bool(record_data().get('owned')) or DROP.exists() or ENV.exists()
            except (OSError,ValueError,RuntimeError):changed=True
            s.update(state='recovery_required' if changed else 'failed',message='Migration interrupted. Restore the previous service before retrying.' if changed else 'Maintenance stopped before service changes. Scan and retry.')
    s['busy']=busy or (s['state'] in ('queued','applying','rolling_back'))
    s['available']=False  
    try: owned=record_data().get('owned',{})
    except (OSError,ValueError,RuntimeError):owned={}
    if owned:s['available']=False
    if s['state']=='verified':
        try: proc=process_metadata(int(info.get('MainPID') or 0))
        except ValueError:proc=None
        if not (proc and proc['effective_uid']!=0 and proc['effective_capabilities']==0 and proc['bounding_capabilities']==0 and proc['no_new_privs'] and info.get('ActiveState')=='active' and info.get('ProtectSystem')=='strict' and info.get('PrivateDevices')=='yes' and DROP.is_file() and ENV.is_file()):
            s.update(state='recovery_required',message='Isolated service no longer matches verified state. Review or restore.')
    s['can_rollback']=not s['busy'] and s['state'] in ('verified','recovery_required','failed') and bool(owned)
    if s['state']=='idle' and not s['available']:s['message']='Standalone standard administrator bot is not eligible.'
    if inspect and not s['busy'] and not owned and s['state'] in ('idle','failed','rolled_back'):
        diagnostic=diagnose()
        s['preflight']=diagnostic
        s['available']=bool(s['available'] and diagnostic['ready'])
        if not diagnostic['ready']:s['message']=diagnostic['message']
        elif s['state']=='failed':s['message']='Preflight passed. Migration can be reviewed again.'
    return s



ALLOWED={'Unit':{'Description','After','Wants','Requires'},'Service':{'Type','User','Group','WorkingDirectory','EnvironmentFile','ExecStart','Restart','RestartSec','TimeoutStopSec','LimitNOFILE','UMask','CPUAccounting','MemoryAccounting','TasksAccounting','IOAccounting','NoNewPrivileges'},'Install':{'WantedBy'}}

def check_unit_file(path, *, override=False):
    section='';seen=set()
    for line in trusted_file(path).decode('utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith(('#',';')):continue
        if line.startswith('[') and line.endswith(']'):section=line[1:-1];continue
        key,sep,value=line.partition('=');key=key.strip()
        if not sep or line.endswith('\\') or (key in seen and key!='Environment') or (override and (section!='Service' or key!='Environment')) or (not override and key not in ALLOWED.get(section,set())):
            raise RuntimeError('Custom service configuration requires offline review.')
        seen.add(key)
        if not override and key=='EnvironmentFile' and value.strip()!=str(ROOT/'.env'):raise RuntimeError('Custom service environment requires offline review.')
    return True


def source_issues():
    """Yield the same path-specific refusals used by migration. No contents read."""
    with _root_fd(ROOT):pass
    ignored={'instance','.git','backups','restore_snapshots','update_backups','.panel-update-backups','__pycache__','.pytest_cache','.mypy_cache','node_modules'}
    count=0
    def walk_error(exc):
        raise PreflightRefusal('source_permissions','Cannot inspect the entire executable tree. Review source access over SSH.')
    for folder,dirs,files in os.walk(ROOT,followlinks=False,onerror=walk_error):
        base=Path(folder)
        dirs[:]=sorted(d for d in dirs if not (base==ROOT and d in ignored))
        for name in dirs+sorted(files):
            p=base/name;count+=1
            if count>250000:raise RuntimeError('Executable tree exceeds review limit.')
            s=p.lstat()
            if s.st_uid!=0:
                yield source_refusal(p,'Non-root ownership');continue
            if stat.S_ISLNK(s.st_mode):
                if not p.is_relative_to(ROOT/'venv'):
                    yield source_refusal(p,'Unexpected symbolic link');continue
                try:
                    target=p.resolve(strict=True)
                    if not (target.is_relative_to(ROOT/'venv') or target.is_relative_to(Path('/usr/bin'))):
                        yield source_refusal(p,'Unexpected virtual environment link');continue
                    with _root_fd(target if target.is_dir() else target.parent):pass
                    t=target.stat()
                    if t.st_uid!=0 or t.st_mode&0o7022:
                        yield source_refusal(p,'Unsafe virtual environment link target')
                except (OSError,RuntimeError,ValueError):
                    yield source_refusal(p,'Virtual environment link target could not be verified')
            elif not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)) or s.st_mode&0o7022 or (stat.S_ISREG(s.st_mode) and s.st_nlink!=1):
                yield source_refusal(p,f'Unsafe type, link count or mode {stat.S_IMODE(s.st_mode):04o}')


def safe_source():
    for issue in source_issues():raise issue


def source_check():
    """Root SSH diagnostic; exact path metadata stays out of web responses."""
    if not native_available(ROOT,ROOT/'instance'):
        return {'ready':False,'complete':False,'issues':[],'message':'Native root maintenance required.'}
    issues=[]
    try:
        for issue in source_issues():
            if len(issues)>=50:
                return {'ready':False,'complete':False,'issues':issues,'message':'First 50 findings; repeat after review.'}
            issues.append({'path':issue.source_path,'reason':str(issue).split(': ',1)[0]})
    except (OSError,RuntimeError,ValueError):
        return {'ready':False,'complete':False,'issues':issues,'message':'Source inspection incomplete. Review installation ancestors and access.'}
    return {'ready':not issues,'complete':True,'issues':issues,'message':'Read-only source metadata inspection. No contents or credentials read.'}


def bot_env(info):
    pid=int(info['MainPID']);p=process_metadata(pid)
    if not p or p['effective_uid']!=0:raise RuntimeError('Existing service identity could not be verified.')
    raw=(Path('/proc')/str(pid)/'environ').read_bytes()
    values=dict(item.decode('utf-8').split('=',1) for item in raw.split(b'\0') if b'=' in item)
    if values.get('USE_PANEL_SESSION','0')!='0' or values.get('WG_ADMIN_BOT_ISOLATED')=='1':raise PreflightRefusal('bot_auth','Existing bot authentication is not supported. The pilot requires API-key authentication, not administrator password login.')
    try: cfg=json.loads(trusted_file(ROOT/'instance/telegram_settings.json'))
    except FileNotFoundError: cfg={}
    if not isinstance(cfg,dict):raise PreflightRefusal('bot_settings','Telegram settings are not a valid object. Review bot configuration.')
    from panel_core.telegram_token_storage import decode_settings
    cfg = decode_settings(cfg, values)
    env={'PANEL_BASE_URL':values.get('PANEL_BASE_URL') or values.get('PANEL',''),
         'PANEL_API_KEY':values.get('PANEL_API_KEY') or values.get('API_KEY',''),
         'TG_BOT_TOKEN':values.get('TG_BOT_TOKEN') or values.get('TELEGRAM_BOT_TOKEN') or cfg.get('bot_token',''),
         'WG_ADMIN_BOT_LANGUAGE':'fa' if cfg.get('language')=='fa' else 'en'}
    if values.get('PANEL_INTERNAL_BASE_URL'):env['PANEL_INTERNAL_BASE_URL']=values['PANEL_INTERNAL_BASE_URL']
    for name,value in env.items():
        if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_:.@/+=,\[\]~-]{1,2048}',value):
            raise PreflightRefusal('bot_credentials', f'{name} is missing or not supported by the isolated service. Review bot setup; no credential values are shown.')
    try: isolated_origin(env['PANEL_BASE_URL'])
    except ValueError:raise PreflightRefusal('bot_origin','Bot API destination must use verified HTTPS or loopback HTTP. Review PANEL_BASE_URL in bot setup.') from None
    if 'PANEL_INTERNAL_BASE_URL' in env:
        try: origin=isolated_origin(env['PANEL_INTERNAL_BASE_URL'])
        except ValueError:raise PreflightRefusal('bot_origin','Internal bot API origin is invalid. Review PANEL_INTERNAL_BASE_URL.') from None
        if origin[1] not in ('localhost','127.0.0.1','::1'):raise PreflightRefusal('bot_origin','Internal bot API must use loopback.')
    
    return ''.join(f'{k}={v}\n' for k,v in env.items()).encode()


def profile():
    
    from scripts.security_bot import profile as full_profile
    text=full_profile(ROOT).replace('EnvironmentFile=/etc/wgpanel/admin-bot.env','EnvironmentFile='+str(ENV))
    section=text.split('[Service]\n',1)[1].split('[Install]',1)[0]
    lines=[l for l in section.splitlines() if not l.startswith(('Type=','ExecStart=','Restart=','RestartSec=','WorkingDirectory='))]
    return ('[Service]\nEnvironment=\nEnvironmentFile=\nPassEnvironment=\n'+'\n'.join(lines)+'\n').encode()


def heartbeat(pid, since):
    try:
        h=json.loads(trusted_file(ROOT/'instance/telegram_heartbeat.json'))
        return int(h['pid'])==pid and since-1<=float(h['ts'])<=time.time()+5
    except (OSError,ValueError,RuntimeError,KeyError,TypeError):return False


def wait_ready(isolated, since, timeout=55):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        info=unit_info();pid=int(info.get('MainPID') or 0);p=process_metadata(pid)
        if info.get('ActiveState')=='active' and p and heartbeat(pid,since):
            if isolated:
                if p['effective_uid']!=0 and p['effective_capabilities']==0 and p['bounding_capabilities']==0 and p['no_new_privs'] and info.get('ProtectSystem')=='strict' and info.get('PrivateDevices')=='yes':return True
            elif p['effective_uid']==0:return True
        time.sleep(1)
    return False


def rollback():
    owned=record_data().get('owned')
    if not isinstance(owned,dict) or set(owned)!= {'env','drop'}:raise RuntimeError('No owned migration files.')
    for label,path in (('env',ENV),('drop',DROP)):
        if path.exists() or path.is_symlink():
            actual=hashlib.sha256(trusted_file(path,private=True)).hexdigest()
            if not hmac.compare_digest(actual,owned[label]):raise RuntimeError('Migration file changed; offline review required.')
    write_state('rolling_back','Restoring the previous administrator bot service.')
    ctl('stop',UNIT,timeout=75)
    DROP.unlink(missing_ok=True);ENV.unlink(missing_ok=True)
    ctl('daemon-reload');since=time.time();ctl('start',UNIT,timeout=35)
    if not wait_ready(False,since):raise RuntimeError('Previous bot service could not be verified.')
    write_state('rolled_back','Previous bot service restored and heartbeat verified.',clear=True)


def migration_preflight():
    """Read-only eligibility check; returns private environment only to the executor."""
    info=unit_info()
    prior=record_data()
    if prior.get('owned'):raise PreflightRefusal('recovery_required','Previous migration must be restored first.')
    if not stock_unit(info) or DROP.exists() or DROP.is_symlink() or ENV.exists() or ENV.is_symlink():raise PreflightRefusal('service_layout','Administrator bot is inactive, non-standard, or has existing isolation files. Review its unit configuration.')
    try:
        check_unit_file(SYSTEM/UNIT)
        for path in info.get('DropInPaths','').split():check_unit_file(Path(path),override=True)
    except (OSError,RuntimeError,ValueError):raise PreflightRefusal('service_layout','Administrator bot unit or override is not compatible with the standard profile. Review systemd configuration.') from None
    for lookup in (pwd.getpwnam,grp.getgrnam):
        try:lookup('wgpanel-admin-bot')
        except KeyError:continue
        raise PreflightRefusal('existing_identity','Dedicated service identity already exists. Review prior isolation state.')
    if Path('/var/lib/wgpanel-admin-bot').exists() or Path('/var/lib/private/wgpanel-admin-bot').exists():raise PreflightRefusal('existing_identity','Existing isolated service runtime directory requires review.')
    try: safe_source()
    except PreflightRefusal:raise
    except (OSError,RuntimeError,ValueError):raise PreflightRefusal('source_permissions','Executable tree or its ancestors failed permission verification. Review source access over SSH.') from None
    if not heartbeat(int(info['MainPID']),time.time()-180):raise PreflightRefusal('heartbeat','Administrator bot heartbeat is stale, missing or cannot be verified. Check bot health before migration.')
    try:env=bot_env(info)
    except PreflightRefusal:raise
    except (OSError,RuntimeError,ValueError,TypeError,KeyError):raise PreflightRefusal('bot_settings','Cannot verify the running bot credentials or settings file. Review its configuration over SSH.') from None
    if unit_info()!=info:raise PreflightRefusal('service_changed','Administrator bot changed during preflight. Scan again.')
    return env


def diagnostic_failure(exc):
    if isinstance(exc,PreflightRefusal):return {'ready':False,'code':exc.code,'message':str(exc)}
    return {'ready':False,'code':'unverified','message':'Migration prerequisites could not be verified. Review the service and recovery record over SSH.'}


def diagnose():
    return {'ready':False,'code':'root_policy','message':'New non-root migrations are disabled; use the root service policy.'}

def _legacy_diagnose():
    if not native_available(ROOT,ROOT/'instance'):
        return {'ready':False,'code':'unsupported','message':'Native root maintenance required.'}
    try:
        if active_job():raise PreflightRefusal('busy','A service maintenance operation is running.')
        migration_preflight()
        return {'ready':True,'code':'ready','message':'Migration preflight passed. No service changes made.'}
    except (OSError,RuntimeError,ValueError,TypeError,KeyError) as exc:
        return diagnostic_failure(exc)


def execute(action):
    if action == 'apply': raise RuntimeError('New non-root migrations are disabled; use the root service policy.')
    if not native_available(ROOT,ROOT/'instance'):raise RuntimeError('Native root maintenance required.')
    from scripts.deployment import deployment_lock
    make_dir(CONFIG)
    with deployment_lock(ROOT):
        if action=='rollback':
            try:rollback()
            except Exception:write_state('recovery_required','Rollback could not be verified. Use SSH recovery.');raise
            return
        if action!='apply':raise ValueError('Unknown migration action.')
        created=False
        try:
            env=migration_preflight()
            make_dir(DROP.parent)
            
            override=profile()
            owned={'env':hashlib.sha256(env).hexdigest(),'drop':hashlib.sha256(override).hexdigest()}
            write_state('applying','Preparing isolated administrator bot.',owned=owned)
            created=True;atomic_file(ENV,env)
            atomic_file(DROP,override)
            ctl('daemon-reload');since=time.time();ctl('restart',UNIT,timeout=75)
            if not wait_ready(True,since):raise RuntimeError('Isolated service heartbeat or confinement could not be verified.')
            write_state('verified','Administrator bot restarted as non-root; fresh panel heartbeat verified.')
        except Exception as exc:
            if created:
                try:rollback()
                except Exception:write_state('recovery_required','Migration failed and rollback was not verified. Use SSH recovery.')
            elif not record_data().get('owned'):
                
                write_state('failed',diagnostic_failure(exc)['message'],clear=True)
            raise RuntimeError('Bot migration did not complete.') from None


def start(root,instance,action):
    if action != 'rollback': raise RuntimeError('Only recovery of previous non-root migrations is supported.')
    s=status(root,instance)
    if (action=='apply' and not s.get('available')) or (action=='rollback' and not s.get('can_rollback')) or action not in ('apply','rollback'):
        raise RuntimeError('Migration is not available in the current state.')
    make_dir(CONFIG)
    write_state('queued','Waiting for native maintenance service.',clear=action=='apply')
    try:
        p=subprocess.run(['/usr/bin/systemd-run','--unit='+JOB.removesuffix('.service'),'--collect','--property=Type=exec','--property=RuntimeMaxSec=420','--property=UMask=0077','--property=WorkingDirectory='+str(ROOT),str(ROOT/'venv/bin/python'),str(ROOT/'scripts/security_migration.py'),action],capture_output=True,timeout=15,check=False)
        if p.returncode:raise RuntimeError('Could not start maintenance service.')
    except (OSError,RuntimeError,subprocess.TimeoutExpired):
        
        if not active_job():write_state('recovery_required' if action=='rollback' else 'failed','Maintenance service could not be started.')
        raise RuntimeError('Maintenance start not confirmed.') from None
    return {'state':'queued','busy':True,'message':'Administrator bot migration started.'}

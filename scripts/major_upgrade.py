"""Protocol 9 native, signed PostgreSQL major migration.

The caller holds the deployment lock and has authenticated the target archive.
No automatic database rollback is allowed after writer admission.
"""
from __future__ import annotations
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

from scripts import deployment as d, signed_release, security_state
from scripts import root_service_migrate as units
from scripts.root_service_policy import read_unit, write_unit, verify_effective, verify_venv, directives, expected_command
from scripts.permission_policy import trusted_root, secure_standard_network_configs

PROTOCOL = 9
STATE = 'major-upgrade.json'
ROLLBACK_FLOOR = 'major-upgrade-rollback-floor.json'
FENCE = 'major-upgrade.blocked'
GUARD = '89-wgpanel-major-upgrade.conf'
SYSTEM = Path('/etc/systemd/system')
TERMINAL = {'completed', 'rolled-back', 'cancelled'}
RECOVERABLE = {'prepared','blocked','quiesced','staged','installing','cutover','recovering','review-before-admission'}
REQUIRED_WORKERS = set(d.WORKER_UNITS) - {'wg-panel-bot.service'}


def state_path(root): return Path(root)/'instance'/STATE

def fence_path(root): return Path(root)/'instance'/FENCE


def atomic(path, data, *, exclusive=False):
    from panel_core.backup_storage import atomic_write
    atomic_write(Path(path), io.BytesIO(data), exclusive=exclusive)


def read_state(root):
    from panel_core.backup_storage import open_file
    try:
        with open_file(state_path(root), private=True, limit=2*1024*1024) as stream:
            state = json.load(stream)
    except FileNotFoundError:
        return {}
    if (not isinstance(state,dict) or state.get('protocol')!=PROTOCOL or
            not re.fullmatch(r'[a-f0-9]{24}',str(state.get('reference','')))):
        raise RuntimeError('Invalid major-upgrade journal; offline review required.')
    return state


def write_state(root,state,phase,**extra):
    next_state = dict(state, **extra, phase=phase, at=int(time.time()))
    atomic(state_path(root),json.dumps(next_state,sort_keys=True,indent=2).encode())
    state.update(next_state)


def require_idle(root):
    state=read_state(root)
    if (state and (state.get('phase') not in TERMINAL or state.get('recovery_restart_pending')) or
            fence_path(root).exists() or fence_path(root).is_symlink()):
        raise RuntimeError('Outstanding major-upgrade recovery; inspect the private journal before updating or restoring.')


def rollback_allowed(state):
    return (state.get('phase') in RECOVERABLE and state.get('admitted') is False
            and not state.get('admission_intent'))


def require_durable_recovery(root,state):
    """Never trust a stale caller journal or an ambiguous admission write."""
    durable=read_state(root)
    if (not rollback_allowed(state) or not rollback_allowed(durable) or
            durable.get('reference')!=state.get('reference')):
        raise RuntimeError('Durable journal does not permit pre-admission recovery.')
    from panel_core.backup_storage import open_file
    try:
        with open_file(Path(root)/'instance'/ROLLBACK_FLOOR,private=True,limit=4096) as stream:
            floor=json.load(stream)
    except FileNotFoundError:
        return
    if not isinstance(floor,dict) or type(floor.get('admission_at')) not in (int,float):
        raise RuntimeError('Invalid major rollback boundary.')
    if floor.get('reference')==state.get('reference'):
        raise RuntimeError('Durable admission boundary prohibits rollback.')


def rollback_generation(root):
    from panel_core.backup_storage import open_file
    try:
        with open_file(Path(root)/'instance'/ROLLBACK_FLOOR,private=True,limit=4096) as stream:
            raw=stream.read()
    except FileNotFoundError:
        return None
    floor=json.loads(raw)
    if not isinstance(floor,dict) or type(floor.get('admission_at')) not in (int,float):
        raise RuntimeError('Invalid major rollback boundary.')
    return hashlib.sha256(raw).hexdigest()


def check_code_rollback(root,archive,*,verify_digest=False):
    d.require_update_idle(root, 'panel')
    generation=rollback_generation(root)
    from scripts.panel_update import verify_snapshot_integrity
    metadata=verify_snapshot_integrity(archive, verify_digest=verify_digest,
                                       required=generation is not None)
    if generation is not None and metadata.get('major_generation') != generation:
        raise RuntimeError('Code-only rollback across a major migration is prohibited.')


def guard_path(name):
    if name not in set(units.PANEL_ROLES)|{d.WATCHDOG}:
        raise RuntimeError('Unsupported maintenance unit.')
    return SYSTEM/(name+'.d')/GUARD


def guard_text(root):
    return '# WGPanel major migration protocol 9\n[Unit]\nConditionPathExists=!'+str(fence_path(root))+'\n'


def install_guards(root,names):
    for name in names:
        path=guard_path(name)
        path.parent.mkdir(mode=0o755,exist_ok=True)
        with trusted_root(path.parent): pass
        if path.exists() or path.is_symlink():
            if read_unit(path)[0]!=guard_text(root): raise RuntimeError('Unexpected maintenance guard.')
        else: write_unit(path,guard_text(root))
    d.systemctl('daemon-reload')
    for name in names:
        result=d.systemctl('show',name,'--property=DropInPaths','--value',timeout=15)
        if str(guard_path(name)) not in result.stdout.split(): raise RuntimeError('Maintenance guard not loaded.')


def release_guards(root,names):
    
    for name in names:
        path=guard_path(name)
        if path.exists() or path.is_symlink():
            if read_unit(path)[0]!=guard_text(root): raise RuntimeError('Maintenance guard changed.')
            path.unlink()
    d.systemctl('daemon-reload')
    fence_path(root).unlink(missing_ok=True)
    sync_dir(fence_path(root).parent)


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): h.update(block)
    return h.hexdigest()


def copy_private(src,dst):
    from panel_core.backup_storage import open_file,atomic_write
    with open_file(Path(src)) as stream: atomic_write(Path(dst),stream,exclusive=True)


def checked_env(root):
    from dotenv import dotenv_values
    from panel_core.backup_storage import open_file
    with open_file(root/'.env',private=True,limit=1024*1024) as stream: raw=stream.read()
    keys=('DATABASE_URL','FLASK_SECRET_KEY','FERNET_KEY','WG_FIELD_ENCRYPTION_KEY','WG_RESELLER_ENCRYPTION_KEY',
          'WG_RESELLER_PREVIOUS_KEYS','WG_RESELLER_LEGACY_SECRET','WG_BACKUP_ENCRYPTION_KEY','WG_BACKUP_PREVIOUS_KEYS')
    env=dotenv_values(root/'.env',interpolate=False)
    for name in keys:
        if (len(re.findall(rb'(?m)^\s*(?:export\s+)?'+name.encode()+rb'\s*=',raw))>1 or '${' in str(env.get(name) or '')):
            raise RuntimeError('Duplicate/interpolated sensitive setting requires review: '+name)
    return raw,env


def replace_env(raw,name,value):
    if any(c in value for c in ('\n','\r','\x00',"'",'\\')):
        raise RuntimeError('Unsupported generated environment value.')
    result=b''.join(line for line in raw.splitlines(keepends=True)
                    if not re.match(rb'^\s*(?:export\s+)?'+name.encode()+rb'\s*=',line))
    return result+(b'' if not result or result.endswith(b'\n') else b'\n')+name.encode()+b"='"+value.encode()+b"'\n"


ADMIN_BOT = 'wg-panel-bot.service'


def admin_bot_restart_plan(root, env, active, start_after):
    """Keep the bot in the writer fence; omit it from startup only if no token.

    Disabled or inactive services are never enabled by this helper. The validated
    service definitions disallow token overrides outside the standard .env.
    Malformed settings are not treated as an empty token.
    """
    if ADMIN_BOT not in active and ADMIN_BOT not in start_after:
        return list(active),list(start_after),None
    if env.get('PANEL_INSTANCE_PATH') not in (None,'',str(root/'instance')):
        raise RuntimeError('Custom administrator bot settings location requires review.')
    if any(str(env.get(k) or '').strip() for k in ('TG_BOT_TOKEN','TELEGRAM_BOT_TOKEN')):
        return list(active),list(start_after),None
    from panel_core.telegram_token_storage import load_settings
    if load_settings(root/'instance/telegram_settings.json',env).get('bot_token','').strip():
        return list(active),list(start_after),None
    return ([n for n in active if n!=ADMIN_BOT], [n for n in start_after if n!=ADMIN_BOT],
            'Administrator bot has no token; intentionally omitted from restart and readiness.')


def record_failure(job, filename, exc, state):
    """Private diagnostics without credentials, SQL values, argv, or locals.

    Record literal project RuntimeError/ValueError message prefixes plus exact
    code locations. Never serialize arbitrary exception text from dependencies.
    """
    import ast, traceback
    frames=traceback.extract_tb(exc.__traceback__)
    trace=[{'file':Path(f.filename).name,'line':f.lineno,'function':f.name} for f in frames]
    message=None
    if frames and type(exc) in (RuntimeError,ValueError):
        frame=frames[-1]
        try:
            path=Path(frame.filename).resolve()
            path.relative_to(Path(__file__).resolve().parents[1])
            tree=ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Raise) and node.lineno<=frame.lineno<=node.end_lineno and isinstance(node.exc,ast.Call) and node.exc.args:
                    arg=node.exc.args[0]
                    while isinstance(arg,ast.BinOp) and isinstance(arg.op,ast.Add): arg=arg.left
                    if isinstance(arg,ast.Constant) and isinstance(arg.value,str):
                        message=arg.value[:500];break
        except (OSError,ValueError,SyntaxError): pass
    payload={'exception':type(exc).__name__,'phase':state.get('phase'),
             'checkpoint':state.get('checkpoint'),'message_prefix':message,'trace':trace[-30:]}
    atomic(job/filename,json.dumps(payload,indent=2).encode())


def start_panel_services(root, services, readiness, job, state):
    """The primary panel and workers define recovery/cutover readiness.

    A configured administrator bot is attempted independently. Its failure is
    recorded, but cannot undo successful recovery or strand the core journal.
    No optional failure is hidden and no bot token is created or changed.
    """
    required=[name for name in services if name!=ADMIN_BOT]
    d.start_services(root,required,readiness=readiness,wait=180)
    if ADMIN_BOT in services:
        try:
            d.start_services(root,[ADMIN_BOT],wait=45)
        except Exception as exc:
            state['optional_bot_warning']='Administrator Telegram bot startup could not be verified; inspect its service.'
            try: record_failure(job,'optional-bot-failure.json',exc,state)
            except Exception: pass
    return state.get('optional_bot_warning') or state.get('optional_bot')


def service_plan(root, *, legacy_recognized=None):
    from scripts import easy_postgres_migrate as discovery
    from scripts.legacy_upgrade import require_auxiliary_review
    preserved=require_auxiliary_review(legacy_recognized,root)
    active,entries=units.build_plan(root,'panel',allow_combined=True,allow_legacy_host=True)
    installed={e['unit'] for e in entries}
    combined=next((e for e in entries if e.get('combined')),None)
    missing=REQUIRED_WORKERS-installed
    new_units=[]
    start_after=list(active)
    if combined:
        workspace=combined['unit']
        if installed&(REQUIRED_WORKERS-{workspace}):
            raise RuntimeError('Combined and independent worker definitions coexist; reconcile partial migration first.')
        enabled=d.systemctl('is-enabled',workspace,check=False,timeout=15).stdout.strip()
        if enabled not in ('enabled','disabled'):
            raise RuntimeError('Legacy worker enablement is nonstandard; review first.')
        for name in sorted(missing):
            path=SYSTEM/name
            if path.exists() or path.is_symlink() or units.service_info(name).get('LoadState')!='not-found':
                raise RuntimeError('Missing worker has unexpected service definition: '+name)
            if d.systemctl('is-enabled',name,check=False,timeout=15).stdout.strip() not in ('','not-found'):
                raise RuntimeError('Missing worker has unexpected enablement: '+name)
            role=units.PANEL_ROLES[name]
            content=worker_unit(root,role)
            new_units.append({'unit':name,'role':role,'content':content,'enable':enabled=='enabled'})
            if workspace in active: start_after.append(name)
    elif missing:
        raise RuntimeError('Missing independent workers without a recognized combined worker require reviewed preparation.')
    known,timers=discovery.discover_managed_units()
    allowed=set(units.PANEL_ROLES)|{d.WATCHDOG}|set(preserved)
    own_cgroup = Path('/proc/self/cgroup').read_text()
    extra={n for n in known+timers if n not in allowed and not re.fullmatch(r'wgpanel-awg-awg[a-z0-9_-]{1,11}\.service',n)
           and not (re.fullmatch(r'wg-panel-update-panel-[0-9a-f]{12}\.service',n) and ('/'+n) in own_cgroup)}
    if extra: raise RuntimeError('Additional panel-managed units require review: '+', '.join(sorted(extra)))
    for e in entries:
        if e['role']=='watchdog': continue
        info=d.systemctl('show',e['unit'],'--property=Environment,EnvironmentFiles',timeout=15).stdout
        for line in info.splitlines():
            if line.startswith('Environment=') and re.search(r'(?:^|[\s=])"?(?:DATABASE_URL|FLASK_SECRET_KEY|FERNET_KEY|WG_FIELD_ENCRYPTION_KEY|WG_RESELLER_[A-Z_]+|WG_BACKUP_[A-Z_]+)=',line):
                raise RuntimeError('Sensitive systemd environment override requires review: '+e['unit'])
            if line.startswith('EnvironmentFiles=') and re.findall(r'/[^\s()]+',line)!=[str(root/'.env')]:
                raise RuntimeError('Custom service environment file requires review: '+e['unit'])
    names=sorted(installed|({d.WATCHDOG} if d.unit_info(d.WATCHDOG).get('LoadState')=='loaded' else set()))
    if d.unit_info('wg-reseller-watchdog.service').get('ActiveState') in ('active','activating'):
        raise RuntimeError('Watchdog is executing; retry after completion.')
    for name in names:
        if guard_path(name).exists() or guard_path(name).is_symlink(): raise RuntimeError('Existing maintenance guard requires review.')
    return active,entries,names,new_units,start_after


def worker_unit(root,role):
    return ('[Unit]\nDescription=WG Panel independent '+role+' worker\nAfter=network-online.target wg-panel.service\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory='+str(root)+'\nEnvironmentFile='+str(root/'.env')+'\nEnvironment=PYTHONUNBUFFERED=1\nExecStart='+expected_command(role,root)+'\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=60\nKillMode=mixed\n'+directives(role,root)+'\n\n[Install]\nWantedBy=multi-user.target\n')


def check_upgrade_space(root,data_dir,size):
    """Check both filesystems; the database cluster may be on a separate volume."""
    root, data_dir = Path(root), Path(data_dir)
    if not data_dir.is_absolute() or not data_dir.is_dir() or type(size) is not int or size < 0:
        raise RuntimeError('Cannot verify PostgreSQL staging storage.')
    minimum = 512 * 1024**2
    if root.stat().st_dev == data_dir.stat().st_dev:
        if shutil.disk_usage(root).free < max(minimum, size*3):
            raise RuntimeError('Insufficient estimated shared staging/recovery storage.')
    elif (shutil.disk_usage(root).free < max(minimum, size*2) or
          shutil.disk_usage(data_dir).free < max(minimum, size*2)):
        raise RuntimeError('Insufficient estimated PostgreSQL or recovery-volume storage.')


def preflight(root,source,metadata,*,runtime_wheels=None):
    from panel_core.backup_encryption import configured_password
    from scripts import postgres_restore as pg
    from sqlalchemy import text,inspect
    if os.geteuid()!=0 or Path('/.dockerenv').exists() or os.getenv('WG_CONTAINER_ROLE'):
        raise RuntimeError('Major migration requires standard native root/systemd maintenance.')
    if not re.fullmatch(r'/[A-Za-z0-9_./+-]+',str(root)):
        raise RuntimeError('Unsupported installation path.')
    require_idle(root)
    pg.ROOT=root
    pg.UNIT='wg-maintenance-restore-'+hashlib.sha256(os.fsencode(root)).hexdigest()[:20]+'.service'
    if pg.blocked() or pg.active(): raise RuntimeError('An active or interrupted PostgreSQL restore requires review.')
    if any(not shutil.which(n) for n in ('systemd-run','psql','pg_dump','pg_restore','runuser')):
        raise RuntimeError('PostgreSQL client and systemd tools are required.')
    installed=signed_release.version_tuple((root/'VERSION').read_text().strip().lstrip('vV'))
    target=signed_release.version_tuple(metadata['version'])
    if metadata.get('source')=='reviewed-local' and target<=installed:
        raise RuntimeError('Local candidate must be newer than the intact installed code. Restore the pre-overlay source or VPS snapshot first.')
    if installed[0] not in (3,4) or target[0]!=4:
        raise RuntimeError('Protocol 9 supports native v3/v4 to v4 upgrades only.')
    for name in ('major_upgrade.py','upgrade_schema.py'):
        if (source/'scripts'/name).read_bytes()!=(Path(__file__).parent/name).read_bytes():
            raise RuntimeError('Target migration protocol differs; use its independently verified bridge.')
    if any(d.protected(part) for p in source.rglob('*') for part in p.relative_to(source).parts):
        raise RuntimeError('Signed source contains protected runtime entries.')
    d.validate_source(source,'panel')
    d.validate_destinations(source,root)
    from scripts.legacy_upgrade import require_source, require_auxiliary_review
    recognized=require_source(root,source)
    require_auxiliary_review(recognized,root)
    d.require_trusted_parent(root.parent)
    verify_venv(root/'venv')
    interpreter = sys.executable if runtime_wheels is not None else str(root/'venv/bin/python')
    result=subprocess.run([interpreter,'-I','-B',str(source/'scripts/upgrade_schema.py'),'dependencies'],cwd=source,capture_output=True,timeout=90)
    if result.returncode:
        raise RuntimeError('Target locked dependencies are not satisfied; prepare a reviewed fresh venv from the signed target and retry.')
    raw,env=checked_env(root)
    if not env.get('FLASK_SECRET_KEY') or not env.get('FERNET_KEY'):
        raise RuntimeError('Original Flask and Fernet keys are required; do not generate replacements.')
    from scripts.install_native import backup_password
    backup_password(existing=env)
    if configured_password() is None:
        raise RuntimeError('Backup password initialization could not be verified.')
    if any(env.get(k) or os.environ.get(k) for k in ('PGHOST','PGHOSTADDR','PGPORT','PGSERVICE','PGSERVICEFILE','PGOPTIONS','PGDATABASE','PGUSER')):
        raise RuntimeError('Ambiguous PostgreSQL routing overrides require review.')
    if env.get('WIREGUARD_CONF_PATH','/etc/wireguard/').rstrip('/') not in ('/etc/wireguard','/etc/amnezia/amneziawg'):
        raise RuntimeError('Custom network configuration directory requires reviewed maintenance.')
    url=pg.configured_url()
    engine=pg.engine_for(url)
    try:
        with engine.connect() as conn:
            oid=str(conn.execute(text('SELECT oid FROM pg_database WHERE datname=current_database()')).scalar_one())
            role,privileged,owner=conn.execute(text("SELECT current_user, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls, (SELECT datdba FROM pg_database WHERE datname=current_database())=oid FROM pg_roles WHERE rolname=current_user")).one()
            if role!=url.username or privileged or not owner or oid!=pg.database_oid(url,url.database):
                raise RuntimeError('Local restricted PostgreSQL database owner required; review privileges first.')
            tables=set(inspect(conn).get_table_names(schema='public'))
            if not {'admin_account','peer','interface_config','subscription'}<=tables:
                raise RuntimeError('Legacy PostgreSQL schema is unsupported or incomplete.')
    finally: engine.dispose()
    active,entries,names,new_units,start_after=service_plan(root,legacy_recognized=recognized)
    if any((e.get('legacy_host') or {}).get('private_bot_state') for e in entries):
        if env.get('PANEL_INSTANCE_PATH') not in (None,'',str(root/'instance')) or env.get('WG_ADMIN_BOT_PRIVATE_STATE') not in (None,'','1'):
            raise RuntimeError('Legacy bot private-state profile conflicts with existing environment settings.')
    readiness=d.readiness_config(root,'panel')
    if not d.readiness_ok(readiness): raise RuntimeError('Current authenticated readiness is unavailable.')
    size=int(pg.admin_sql(url,"SELECT pg_database_size('"+url.database+"');"))
    data_dir=Path(pg.admin_sql(url,'SHOW data_directory;'))
    check_upgrade_space(root,data_dir,size)
    return url,oid,tables,active,entries,names,readiness,raw,env,new_units,start_after


def snapshot(root,job,state,entries):
    from scripts.panel_update import backup_code
    from panel_core.backup_storage import directory
    
    d.repair_source_permissions(root)
    with directory(job,create=True,private=True): pass
    backup_code(root,job/'code.tar.gz')
    with (job/'code.tar.gz').open('rb') as snapshot_file: os.fsync(snapshot_file.fileno())
    sync_dir(job)
    for e in entries:
        if e['previous'] is not None:
            atomic(job/(e['unit']+'.previous'),e['previous'].encode(),exclusive=True)
    for e in entries:
        host=e.get('legacy_host')
        if host:
            text,_=read_unit(Path(host['path']))
            if hashlib.sha256(text.encode()).hexdigest()!=host['sha256']:
                raise RuntimeError('Legacy host-security override changed before snapshot: '+e['unit'])
            atomic(job/(e['unit']+'.legacy-host.previous'),text.encode(),exclusive=True)
    state['legacy_host_overrides']={e['unit']:e['legacy_host'] for e in entries if e.get('legacy_host')}
    for e in entries:
        bot=e.get('bot_override')
        if bot:
            content,_=read_unit(Path(bot['path']))
            if units._inspect_bot_override(Path(bot['path']),allow_repair=bool(e.get('legacy_host')))!=bot:
                raise RuntimeError('Bot override changed before snapshot.')
            atomic(job/(e['unit']+'.bot-override.previous'),content.encode(),exclusive=True)
    state['bot_overrides']={e['unit']:e['bot_override'] for e in entries if e.get('bot_override')}
    state['code_sha256']=digest(job/'code.tar.gz')
    state['before']=[str(p) for p in sorted(d.code_files(root))]
    state['profiles']=[{'unit':e['unit'],'role':e['role'],'previous':e['previous'] is not None,
                        'profile_sha256':hashlib.sha256(e['profile'].encode()).hexdigest()} for e in entries]
    write_state(root,state,'prepared')


def snapshot_private(root,job,state,raw):
    security_state.apply(root)
    if checked_env(root)[0]!=raw:
        raise RuntimeError('Environment changed during preflight; retry from the current configuration.')
    atomic(job/'original.env',raw,exclusive=True)
    state['env_sha256']=digest(job/'original.env')
    for name in ('deployment_files_panel.json','update_source_panel.json','telegram_settings.json'):
        path=root/'instance'/name
        if path.exists() or path.is_symlink(): copy_private(path,job/name)
    for folder in (Path('/etc/wireguard'),Path('/etc/amnezia/amneziawg')):
        secure_standard_network_configs(folder)
        if folder.is_dir():
            for path in sorted(folder.glob('*.conf')):
                copy_private(path,job/'network'/folder.name/path.name)
    write_state(root,state,'quiesced')


def writer_names(state):
    return list(state['names'])+[e['unit'] for e in state.get('new_units',[]) if (SYSTEM/e['unit']).exists()]


def all_names(state):
    return list(state['names'])+[e['unit'] for e in state.get('new_units',[])]


def no_writers(root,state,url,guard_pid=None):
    from scripts import postgres_restore as pg
    for name in writer_names(state):
        if d.unit_info(name).get('ActiveState') not in ('inactive','failed'):
            raise RuntimeError('Writer unit is not stopped: '+name)
    if guard_pid is None:
        pg.verify_no_sessions(url,url.database)
    else:
        if pg.admin_sql(url,"SELECT count(*) FROM pg_stat_activity WHERE datname='"+url.database+"' AND pid<>"+str(int(guard_pid))+';')!='0':
            raise RuntimeError('Additional PostgreSQL sessions remain.')


def require_preserved(before,after):
    old_counts,old_sequences=before; new_counts,new_sequences=after
    for table,count in old_counts.items():
        if table not in new_counts or new_counts[table]<count or (table!='short_link' and new_counts[table]!=count):
            raise RuntimeError('Staged migration changed existing table row count: '+table)
    for sequence,position in old_sequences.items():
        if (sequence not in new_sequences or new_sequences[sequence][0]<position[0] or
                (new_sequences[sequence][0]==position[0] and position[1] and not new_sequences[sequence][1])):
            raise RuntimeError('Staged migration regressed an existing sequence.')


def compare_rows(table, columns, old_rows, new_rows, old_key, new_key):
    """Compare original values without logging any customer information."""
    from panel_core.field_encryption import FIELDS,unseal
    encrypted={col:field for field,(name,col,*_) in FIELDS.items() if name==table}
    def normalized(row,key):
        return tuple(unseal(value,encrypted[col],key) if col in encrypted else value
                     for col,value in zip(columns,row))
    sentinel=object()
    current=iter(new_rows)
    for row in old_rows:
        other=next(current,sentinel)
        if other is sentinel or normalized(row,old_key)!=normalized(other,new_key):
            raise RuntimeError('Staged migration changed existing row values: '+table)
    if table!='short_link' and next(current,sentinel) is not sentinel:
        raise RuntimeError('Staged migration added unexpected rows: '+table)


def compare_database_rows(original,staged,tables,old_key,new_key):
    from scripts import postgres_restore as pg
    from sqlalchemy import inspect,text
    old=pg.engine_for(original); new=pg.engine_for(staged)
    try:
        with old.connect() as a,new.connect() as b:
            ia,ib=inspect(a),inspect(b)
            q=old.dialect.identifier_preparer.quote_identifier
            for table in sorted(tables):
                cols=[c['name'] for c in ia.get_columns(table,schema='public')]
                target={c['name'] for c in ib.get_columns(table,schema='public')}
                if set(cols)-target: raise RuntimeError('Existing database columns missing: '+table)
                pk=ia.get_pk_constraint(table,schema='public').get('constrained_columns') or []
                
                exclude={'peer':{'address_host'},'subscription':{'token_digest'},'short_link':{'token_digest'}}.get(table,set())
                cols=[c for c in cols if c not in exclude]
                if not pk:
                    if a.execute(text('SELECT count(*) FROM public.'+q(table))).scalar_one():
                        raise RuntimeError('Nonempty table without stable primary key requires review: '+table)
                    continue
                sql=text('SELECT '+', '.join(q(c) for c in cols)+' FROM public.'+q(table)+' ORDER BY '+', '.join(q(c) for c in pk))
                with a.execution_options(stream_results=True,yield_per=128).execute(sql) as left, b.execution_options(stream_results=True,yield_per=128).execute(sql) as right:
                    compare_rows(table,cols,left,right,old_key,new_key)
    finally:
        old.dispose(); new.dispose()


def copy_dump(path,target):
    
    
    from panel_core.backup_storage import checked,atomic_write
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        checked(stream.fileno(),private=True)
        atomic_write(target,stream,exclusive=True)


def clone_database(root,source,job,state,url,tables,raw,env,guard_pid):
    from scripts import postgres_restore as pg
    from panel_core.postgres_backup import postgres_dump
    from panel_core.field_encryption import configured_key,generate_key,verify_database
    from sqlalchemy import text
    staging=state['staging']; staged=url.set(database=staging)
    if pg.database_oid(url,staging) or pg.database_oid(url,state['recovery']):
        raise RuntimeError('Recovery database name collision.')
    state['checkpoint']='clone-inventory'
    before=pg.data_inventory(url,tables)
    engine=pg.engine_for(url)
    try:
        with engine.connect() as conn:
            if 'rp_provision_job' in tables and conn.execute(text("SELECT count(*) FROM rp_provision_job WHERE state='running'")).scalar():
                raise RuntimeError('Running provisioning jobs require reconciliation before migration.')
            verify_database(conn,configured_key(env))
    finally: engine.dispose()
    no_writers(root,state,url,guard_pid)
    state['checkpoint']='clone-dump'
    with postgres_dump(url,timeout=1800) as dump: copy_dump(dump,job/'recovery.dump')
    pg.inspect_dump(job/'recovery.dump')
    state['dump_sha256']=digest(job/'recovery.dump')
    write_state(root,state,'quiesced')
    pg.admin_sql(url,'CREATE DATABASE '+pg.sql_ident(staging)+' OWNER '+pg.sql_ident(url.username)+' TEMPLATE template0;')
    state['staged_oid']=pg.database_oid(url,staging)
    write_state(root,state,'quiesced')
    state['checkpoint']='clone-restore'
    pg.run_pg_restore(staged,job/'recovery.dump')
    if pg.database_defaults(url,staging)!=pg.database_defaults(url,url.database):
        raise RuntimeError('Custom database defaults or grants require reviewed DBA migration.')
    if pg.data_inventory(staged,tables)!=before:
        raise RuntimeError('Staged database inventory differs from the recovery snapshot.')
    new_raw=raw if configured_key(env) is not None else replace_env(raw,'WG_FIELD_ENCRYPTION_KEY',generate_key())
    new_raw=replace_env(new_raw,'WG_ENCRYPT_ADMIN_TELEGRAM_TOKEN','1')
    new_raw=replace_env(new_raw,'WG_BACKUP_ENCRYPTION_REQUIRED','1')
    new_raw=replace_env(new_raw,'WG_DB_REQUIRE_RESTRICTED_ROLE','1')
    state['checkpoint']='clone-schema-prepare'
    stage=job/'target'
    shutil.copytree(source,stage); stage.chmod(0o700)
    (stage/'instance').mkdir(mode=0o700)
    if (root/'instance/short_links.json').exists():
        copy_private(root/'instance/short_links.json',stage/'instance/short_links.json')
    atomic(job/'next.env',new_raw,exclusive=True)
    atomic(stage/'.env',replace_env(new_raw,'DATABASE_URL',staged.render_as_string(hide_password=False)),exclusive=True)
    schema_unit='wg-major-schema-'+state['reference']+'.service'
    cmd=['systemd-run','--unit='+schema_unit,'--property=RuntimeMaxSec=1800','--wait','--collect','--quiet','--pipe','--property=Type=exec',
         '--property=User=root','--property=Group=root','--property=UMask=0077',
         '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=read-only',
         '--property=PrivateTmp=yes','--property=PrivateDevices=yes','--property=CapabilityBoundingSet=',
         '--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6','--property=IPAddressDeny=any',
         '--property=IPAddressAllow=localhost','--property=LimitCORE=0',
         '--property=InaccessiblePaths=-/run/systemd/private -/run/dbus/system_bus_socket -/run/docker.sock',
         '--property=ReadWritePaths='+str(stage),'--working-directory='+str(stage),'--',
         str(root/'venv/bin/python'),'-I','-B',str(stage/'scripts/upgrade_schema.py'),'schema',staging]
    try:
        state['checkpoint']='clone-schema-run'
        p=subprocess.run(cmd,capture_output=True,timeout=1830)
    except BaseException:
        d.systemctl('stop',schema_unit,check=False,timeout=60)
        raise
    if p.returncode:
        atomic(job/'schema-error.log',p.stdout[-65536:]+p.stderr[-65536:],exclusive=True)
        raise RuntimeError('Staged schema migration failed; inspect private recovery log.')
    state['checkpoint']='clone-schema-check'
    signature,oid=pg.check_database(staged)
    if oid!=state['staged_oid']: raise RuntimeError('Staging database identity changed.')
    state['checkpoint']='clone-counts'
    require_preserved(before,pg.data_inventory(staged,set(signature[0])))
    from dotenv import dotenv_values
    next_env=dotenv_values(job/'next.env',interpolate=False)
    engine=pg.engine_for(staged)
    try:
        with engine.connect() as conn:
            counts=verify_database(conn,configured_key(next_env))
            if any(v['total']!=v['encrypted'] for v in counts.values()):
                raise RuntimeError('Staged credential encryption verification failed.')
    finally: engine.dispose()
    state['checkpoint']='clone-row-compare'
    compare_database_rows(url,staged,tables,configured_key(env),configured_key(next_env))
    state['checkpoint']='clone-network-and-keys'
    pg.validate_network_and_keys(staged,url,environment=next_env)
    no_writers(root,state,url,guard_pid)
    pg.verify_no_sessions(url,staging)
    write_state(root,state,'staged')
    return next_env


def clear_source_caches(root):
    from scripts.permission_policy import _child,mount_id
    def clean(fd, path, mount, cache=False):
        for name in os.listdir(fd):
            if not cache and d.protected(name) and name!='__pycache__' and not name.endswith(('.pyc','.pyo')):
                continue
            child,info,isdir=_child(fd,name,path/name,mount)
            try:
                if isdir:
                    clean(child,path/name,mount,cache or name=='__pycache__')
                    if cache or name=='__pycache__': os.rmdir(name,dir_fd=fd)
                elif cache or name.endswith(('.pyc','.pyo')):
                    if not name.endswith(('.pyc','.pyo')): raise RuntimeError('Unexpected source cache content.')
                    os.unlink(name,dir_fd=fd)
            finally: os.close(child)
    with trusted_root(root) as fd: clean(fd,root,mount_id(fd))


def install_source(root,source,job,state,entries,next_env,new_units):
    from panel_core.telegram_token_storage import load_settings,save_settings
    from scripts.legacy_upgrade import verify_retirement_snapshot, retirement_paths, retained_source, file_hash
    verify_retirement_snapshot(root,source,job/'code.tar.gz',state)
    for e in entries:
        if e.get('legacy_host'):
            host=e['legacy_host']
            actual=units.inspect_legacy_host_override(Path(host['path']),e['role'],root)
            if actual!=host or state.get('legacy_host_overrides',{}).get(e['unit'])!=host:
                raise RuntimeError('Legacy host-security override changed during maintenance: '+e['unit'])
    for e in entries:
        bot=e.get('bot_override')
        if bot and (units._inspect_bot_override(Path(bot['path']),allow_repair=bool(e.get('legacy_host')))!=bot
                    or state.get('bot_overrides',{}).get(e['unit'])!=bot
                    or digest(job/(e['unit']+'.bot-override.previous'))!=bot['sha256']):
            raise RuntimeError('Bot override changed during maintenance.')
    write_state(root,state,'installing',source_mutated=True)
    clear_source_caches(root)
    incoming=d.select_scope(source,'panel')
    before={Path(p) for p in state['before']}
    keep=retained_source(state.get('legacy_auxiliary',{}),state.get('legacy_retirement',{}))
    d.overlay(source,root,remove=retirement_paths(before,incoming,state.get('legacy_auxiliary',{}),state.get('legacy_retirement',{})),include=incoming)
    for relative in keep:
        if file_hash(root,relative)!=state['legacy_retirement'][str(relative)]:
            raise RuntimeError('Retained broker credential changed during source installation.')
    if any((e.get('legacy_host') or {}).get('private_bot_state') for e in entries):
        from panel_core.backup_storage import directory
        with directory(root/'instance/admin-bot-state',create=True,private=True): pass
    atomic(root/'.env',(job/'next.env').read_bytes())
    token=root/'instance/telegram_settings.json'
    if token.exists(): save_settings(token,load_settings(token,next_env),next_env,force=True)
    for e in entries:
        bot=e.get('bot_override')
        if bot and bot['mode'] & 0o077:
            
            
            write_unit(Path(bot['path']),(job/(e['unit']+'.bot-override.previous')).read_text(),mode=0o600)
        path=e['path']; path.parent.mkdir(mode=0o755,exist_ok=True)
        if e['previous'] is None: write_unit(path,e['profile'])
    for e in new_units:
        guard=guard_path(e['unit'])
        guard.parent.mkdir(mode=0o755,exist_ok=True)
        with trusted_root(guard.parent): pass
        if guard.exists() or guard.is_symlink(): raise RuntimeError('Unexpected new worker maintenance override.')
        write_unit(guard,guard_text(root))
        if (SYSTEM/e['unit']).exists() or (SYSTEM/e['unit']).is_symlink(): raise RuntimeError('New worker definition unexpectedly appeared.')
        write_unit(SYSTEM/e['unit'],e['content'])
    install_guards(root,writer_names(state))
    for e in entries+new_units:
        verify_effective(e['unit'],e['role'],root,private_bot_state=bool((e.get('legacy_host') or {}).get('private_bot_state')))
    d.validate_source(root,'panel')
    d.save_manifest(root,'panel',incoming)


def restore_metadata(root,job,name):
    path=root/'instance'/name; saved=job/name
    if saved.exists(): atomic(path,saved.read_bytes())
    else: path.unlink(missing_ok=True)


def allow_connections(url,name,allowed):
    from scripts import postgres_restore as pg
    pg.admin_sql(url,'ALTER DATABASE '+pg.sql_ident(name)+' ALLOW_CONNECTIONS '+('true' if allowed else 'false')+';')


def database_closed(url,name):
    from scripts import postgres_restore as pg
    pg.sql_ident(name)
    return pg.admin_sql(url,"SELECT datallowconn FROM pg_database WHERE datname='"+name+"';")=='f'


def reverse_cutover(url,state):
    from scripts import postgres_restore as pg
    current=pg.database_oid(url,url.database)
    if current==state['original_oid']:
        if state.get('staged_oid') and pg.database_oid(url,state['staging'])==state['staged_oid']:
            allow_connections(url,state['staging'],False)
            pg.verify_no_sessions(url,state['staging'])
        allow_connections(url,url.database,False)
        pg.verify_no_sessions(url,url.database)
        return
    if (not state.get('staged_oid') or current!=state['staged_oid'] or
            pg.database_oid(url,state['recovery'])!=state['original_oid'] or pg.database_oid(url,state['staging'])):
        raise RuntimeError('Database identities are ambiguous; automatic rollback prohibited.')
    if not all(database_closed(url,n) for n in (url.database,state['recovery'])):
        raise RuntimeError('Database writer fence is missing; automatic rollback prohibited.')
    pg.verify_no_sessions(url,url.database,state['recovery'])
    live,stage,old=(pg.sql_ident(x) for x in (url.database,state['staging'],state['recovery']))
    pg.admin_sql(url,"BEGIN; SET LOCAL lock_timeout='10s'; ALTER DATABASE "+live+' RENAME TO '+stage+'; ALTER DATABASE '+old+' RENAME TO '+live+'; ALTER DATABASE '+live+' ALLOW_CONNECTIONS false; ALTER DATABASE '+stage+' ALLOW_CONNECTIONS false; COMMIT;')
    if pg.database_oid(url,url.database)!=state['original_oid']:
        raise RuntimeError('Original database identity was not restored.')


def recover(root,state,job,url,readiness):
    from scripts import panel_update as update,postgres_restore as pg
    require_durable_recovery(root,state)
    if digest(job/'code.tar.gz')!=state['code_sha256']:
        raise RuntimeError('Recovery source snapshot integrity failed.')
    if state.get('source_mutated') and digest(job/'original.env')!=state['env_sha256']:
        raise RuntimeError('Recovery environment integrity failed.')
    if not fence_path(root).exists(): atomic(fence_path(root),state['reference'].encode(),exclusive=True)
    from panel_core.backup_storage import open_file
    with open_file(fence_path(root),private=True,limit=64) as stream:
        if stream.read()!=state['reference'].encode(): raise RuntimeError('Maintenance fence reference changed.')
    d.systemctl('stop','wg-major-schema-'+state['reference']+'.service',check=False,timeout=60)
    install_guards(root,writer_names(state))
    d.stop_services(writer_names(state))
    no_writers(root,state,url)
    write_state(root,state,'recovering')
    reverse_cutover(url,state)
    from scripts.runtime_upgrade import recover_runtime
    recover_runtime(root,job,state)
    if state.get('source_mutated'):
        clear_source_caches(root)
        update.restore_backup(root,job/'code.tar.gz',remove=d.code_files(root)-{Path(p) for p in state['before']})
        atomic(root/'.env',(job/'original.env').read_bytes())
        for name in ('deployment_files_panel.json','update_source_panel.json','telegram_settings.json'):
            restore_metadata(root,job,name)
        for profile in state['profiles']:
            path=SYSTEM/(profile['unit']+'.d')/units.DROP_NAME
            if profile['previous']: write_unit(path,(job/(profile['unit']+'.previous')).read_text())
            elif path.exists() or path.is_symlink():
                if hashlib.sha256(read_unit(path)[0].encode()).hexdigest()!=profile['profile_sha256']:
                    raise RuntimeError('Root service override changed; review required.')
                path.unlink()
        for item in state.get('new_units',[]):
            path=SYSTEM/item['unit']
            if path.exists() or path.is_symlink():
                if hashlib.sha256(read_unit(path)[0].encode()).hexdigest()!=item['sha256']:
                    raise RuntimeError('New worker definition changed; review required.')
                path.unlink()
    d.systemctl('daemon-reload')
    if pg.database_oid(url,url.database)!=state['original_oid']:
        raise RuntimeError('Original database identity is not verified.')
    
    
    write_state(root,state,'rolled-back',recovery_restart_pending=True)
    allow_connections(url,url.database,True)
    release_guards(root,all_names(state))
    state['checkpoint']='original-service-readiness'
    start_panel_services(root,state['active'],readiness,job,state)
    write_state(root,state,'rolled-back',recovery_restart_pending=False)


def execute(root,source,status,metadata,*,runtime_wheels=None):
    from scripts.legacy_upgrade import adguard_maintenance_lock
    with adguard_maintenance_lock():
        return _execute_locked(root,source,status,metadata,runtime_wheels=runtime_wheels)


def _execute_locked(root,source,status,metadata,*,runtime_wheels=None):
    from scripts import postgres_restore as pg,panel_update as update
    from sqlalchemy import text
    root=Path(root); source=Path(source)
    status.set(stage='preflight',percent=35,message='Checking PostgreSQL, trusted services, recovery keys and target dependencies.')
    url,oid,tables,active,entries,names,readiness,raw,env,new_units,start_after=preflight(root,source,metadata, runtime_wheels=runtime_wheels)
    from scripts.legacy_upgrade import require_source, require_auxiliary_review
    legacy_retirement=require_source(root,source)
    legacy_auxiliary=require_auxiliary_review(legacy_retirement,root)
    active,start_after,optional_bot=admin_bot_restart_plan(root,env,active,start_after)
    reference=secrets.token_hex(12)
    job=root/'instance/major-upgrades'/reference
    state={'protocol':PROTOCOL,'reference':reference,'original_oid':oid,'database':url.database,
           'staging':'wg_upgrade_'+reference,'recovery':'wg_preupgrade_'+reference,
           'names':names,'active':active,'start_after':start_after,'admitted':False,'release_sha256':metadata['sha256'],
           'legacy_retirement':legacy_retirement,'legacy_auxiliary':legacy_auxiliary,
           'optional_bot':optional_bot,'checkpoint':'snapshot',
           'new_units':[{'unit':e['unit'],'sha256':hashlib.sha256(e['content'].encode()).hexdigest(),'enable':e['enable']} for e in new_units]}
    with pg.migration_lock():
        try:
            snapshot(root,job,state,entries)
            status.set(stage='stop',percent=43,message='Stopping panel writers; VPN interfaces remain running.',backup=str(job))
            state['checkpoint']='quiesce'
            atomic(fence_path(root),reference.encode(),exclusive=True)
            write_state(root,state,'blocked')
            install_guards(root,names)
            d.stop_services(names)
            no_writers(root,state,url)
            snapshot_private(root,job,state,raw)
            state['checkpoint']='runtime'
            if runtime_wheels is not None:
                from scripts.runtime_upgrade import remember_runtime,install_into
                status.set(stage='dependencies',percent=48,message='Installing verified target wheels in a new private runtime; previous runtime retained.')
                remember_runtime(root,job,state,lambda: write_state(root,state,'quiesced'))
                install_into(root/'venv',source,'panel',runtime_wheels)
            status.set(stage='database',percent=52,message='Cloning PostgreSQL and migrating the isolated copy.')
            engine=pg.engine_for(url)
            try:
                with engine.begin() as guard:
                    guard.execute(text("SET LOCAL lock_timeout='10s'"))
                    guard.execute(text("SET LOCAL idle_in_transaction_session_timeout='0'"))
                    quote=engine.dialect.identifier_preparer.quote_identifier
                    
                    guard.execute(text('LOCK TABLE '+', '.join('public.'+quote(n) for n in sorted(tables))+' IN SHARE MODE'))
                    pid=guard.execute(text('SELECT pg_backend_pid()')).scalar_one()
                    no_writers(root,state,url,pid)
                    state['checkpoint']='clone'
                    next_env=clone_database(root,source,job,state,url,tables,raw,env,pid)
                    status.set(stage='install',percent=72,message='Installing signed source, secure permissions and root service profiles.')
                    state['checkpoint']='source-install'
                    install_source(root,source,job,state,entries,next_env,new_units)
                    no_writers(root,state,url,pid)
                    pg.verify_no_sessions(url,state['staging'])
                    
                    
                    write_state(root,state,'cutover',database_fence_started=True)
                    allow_connections(url,state['staging'],False)
                    allow_connections(url,url.database,False)
            finally: engine.dispose()
            no_writers(root,state,url)
            pg.verify_no_sessions(url,state['staging'])
            state['checkpoint']='database-cutover'
            pg.swap_databases(url,state['staging'],state['recovery'])
            if pg.database_oid(url,url.database)!=state['staged_oid'] or pg.database_oid(url,state['recovery'])!=oid:
                raise RuntimeError('Database identity after cutover not verified.')
            update.write_update_source(root,'panel',metadata)
            
            admission_at=time.time()
            
            state['admission_intent']=True
            write_state(root,state,'admission-pending',admission_intent=True)
            atomic(root/'instance'/ROLLBACK_FLOOR,json.dumps({'admission_at':admission_at,'release_sha256':metadata['sha256'],'reference':reference}).encode())
            write_state(root,state,'writers-may-start',admitted=True,admission_at=admission_at)
            allow_connections(url,url.database,True)
            for item in new_units:
                if item['enable']: d.systemctl('enable',item['unit'])
            release_guards(root,all_names(state))
            status.set(status='restarting',stage='restart',percent=90,message='Checking new services and workers; original database retained.')
            state['checkpoint']='new-service-readiness'
            warning=start_panel_services(root,start_after,d.readiness_config(root,'panel'),job,state)
            write_state(root,state,'completed')
            status.set(status='completed',stage='completed',percent=100,message='Major upgrade completed; authenticated readiness and required worker checks passed. Retain recovery copies.'+(' '+warning if warning else ''),completed_at=update.utc())
            return True
        except BaseException as exc:
            
            if job.is_dir():
                try:
                    atomic(job/'failure-type.txt',type(exc).__name__.encode())
                    record_failure(job,'migration-failure.json',exc,state)
                except Exception: pass
            if rollback_allowed(state):
                try:
                    recover(root,state,job,url,readiness)
                    status.set(status='rollback_completed',stage='rollback_completed',percent=100,message='Major upgrade stopped before writer admission; original database and code recovered.'+(' '+(state.get('optional_bot_warning') or state.get('optional_bot')) if (state.get('optional_bot_warning') or state.get('optional_bot')) else ''),completed_at=update.utc())
                except BaseException as recovery_exc:
                    try: record_failure(job,'recovery-failure.json',recovery_exc,state)
                    except Exception: pass
                    if state.get('phase')=='rolled-back':
                        write_state(root,state,'review-after-recovery',admitted=True)
                    else: write_state(root,state,'review-before-admission')
                    status.set(status='rollback_failed',stage='rollback_failed',percent=100,message='Recovery requires SSH review. Preserve the private journal and databases.',completed_at=update.utc())
            elif state.get('admitted') or state.get('admission_intent'):
                write_state(root,state,'review-after-admission',admitted=True)
                status.set(status='rollback_failed',stage='rollback_failed',percent=100,message='New writers may have accepted data. Do not roll back automatically; recover forward using SSH.',completed_at=update.utc())
            else:
                status.set(status='failed',stage='failed',percent=100,message='Snapshot or preflight failed before deployment. Original database was not changed.',completed_at=update.utc())
            return False


def recovery_cli(root,action):
    from scripts import postgres_restore as pg
    root=Path(root).absolute()
    if os.geteuid()!=0: raise RuntimeError('Run reviewed recovery as root.')
    if action=='inspect': print(json.dumps(read_state(root),indent=2)); return
    with d.deployment_lock(root),pg.migration_lock():
        state=read_state(root)
        if not rollback_allowed(state): raise RuntimeError('Pre-admission recovery is not permitted for this journal.')
        job=root/'instance/major-upgrades'/state['reference']
        pg.ROOT=root
        url=pg.configured_url()
        if url.database!=state['database']: raise RuntimeError('Database configuration changed; review required.')
        recover(root,state,job,url,d.readiness_config(root,'panel'))
        from scripts.panel_update import Status
        Status(root/'instance/update_status.json').set(status='rollback_completed',stage='rollback_completed',percent=100,message='Reviewed pre-admission recovery completed.')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('inspect','recover-before-start'))
    parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args()
    recovery_cli(args.root,args.action)

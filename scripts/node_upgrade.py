"""Native node upgrade: private recovery, dependency replacement and root policy.
Does not restart WireGuard/AWG interface units or change configuration contents.
"""
import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from scripts import deployment as d, root_service_migrate as units
from scripts import runtime_upgrade as runtime, security_state
from scripts.root_service_policy import read_unit,write_unit,verify_effective
from scripts.permission_policy import trusted_root,repair_source,secure_standard_network_configs
from scripts.major_upgrade import atomic,digest,sync_dir

STATE='node-upgrade.json'
FENCE='node-upgrade.blocked'
GUARD='89-wgpanel-node-upgrade.conf'
UNIT='wg-node-agent.service'


def state_path(root): return Path(root)/'instance'/STATE

def fence(root): return Path(root)/'instance'/FENCE

def guard(): return units.SYSTEM/(UNIT+'.d')/GUARD


def read_state(root):
    from panel_core.backup_storage import open_file
    try:
        with open_file(state_path(root),private=True,limit=2*1024*1024) as f: value=json.load(f)
    except FileNotFoundError: return {}
    if not isinstance(value,dict) or not re.fullmatch(r'[a-f0-9]{24}',str(value.get('reference',''))):
        raise RuntimeError('Invalid node upgrade journal.')
    return value


def save(root,state,phase,**extra):
    next_state=dict(state,phase=phase,**extra)
    atomic(state_path(root),json.dumps(next_state,sort_keys=True).encode());state.update(next_state)


def require_idle(root):
    state=read_state(root)
    if (state and state.get('phase') not in ('completed','rolled-back') or fence(root).exists() or fence(root).is_symlink()):
        raise RuntimeError('Interrupted node upgrade requires recovery review.')


def guard_text(root): return '[Unit]\nConditionPathExists=!'+str(fence(root))+'\n'


def install_guard(root):
    path=guard();path.parent.mkdir(mode=0o755,exist_ok=True)
    with trusted_root(path.parent): pass
    if path.exists() or path.is_symlink():
        if read_unit(path)[0]!=guard_text(root): raise RuntimeError('Unexpected node maintenance override.')
    else: write_unit(path,guard_text(root))
    d.systemctl('daemon-reload')
    if str(path) not in d.systemctl('show',UNIT,'--property=DropInPaths','--value').stdout.split():
        raise RuntimeError('Node maintenance guard was not loaded.')


def release_guard(root):
    path=guard()
    if path.exists() or path.is_symlink():
        if read_unit(path)[0]!=guard_text(root): raise RuntimeError('Node maintenance override changed.')
        path.unlink()
    d.systemctl('daemon-reload')
    fence(root).unlink(missing_ok=True);sync_dir(fence(root).parent)


def rollback_allowed(root,state):
    durable=read_state(root)
    return bool(durable and durable.get('reference')==state.get('reference') and
                durable.get('phase') in ('prepared','blocked','installing','recovering') and
                not durable.get('admitted') and not state.get('admission_intent'))


def recover(root,state,job):
    from scripts import panel_update as update
    if not rollback_allowed(root,state): raise RuntimeError('Node writer admission may have occurred; recover forward.')
    if digest(job/'node_code.tar.gz')!=state['code_sha256']: raise RuntimeError('Node snapshot checksum mismatch.')
    if not fence(root).exists(): atomic(fence(root),state['reference'].encode(),exclusive=True)
    install_guard(root);d.stop_services([UNIT]);save(root,state,'recovering')
    runtime.recover_runtime(root,job,state)
    if state.get('source_mutated'):
        from scripts.major_upgrade import clear_source_caches
        clear_source_caches(root)
        before={Path(p) for p in state['before']}
        update.restore_backup(root,job/'node_code.tar.gz',remove=d.code_files(root)-before)
        d.save_manifest(root,'node',{Path(p) for p in state['old_manifest']})
    path=units.SYSTEM/(UNIT+'.d')/units.DROP_NAME
    if not state['profile_preexisting'] and (path.exists() or path.is_symlink()):
        if hashlib.sha256(read_unit(path)[0].encode()).hexdigest()!=state['profile_sha256']:
            raise RuntimeError('Node service override changed.')
        path.unlink()
    
    
    save(root,state,'recovery-admission',admitted=True)
    release_guard(root)
    d.start_services(root,[UNIT],readiness=d.readiness_config(root,'node'),wait=180)
    save(root,state,'rolled-back')


def execute(root,source,status,metadata,*,runtime_wheels=None):
    from scripts import panel_update as update
    from scripts.major_upgrade import clear_source_caches
    from panel_core.backup_storage import directory
    root=Path(root);source=Path(source)
    require_idle(root)
    d.validate_source(source,'node');d.validate_destinations(source,root)
    services,entries=units.build_plan(root,'node')
    if services!=[UNIT] or len(entries)!=1 or entries[0]['unit']!=UNIT:
        raise RuntimeError('Standard standalone node service required.')
    entry=entries[0]
    if guard().exists() or guard().is_symlink(): raise RuntimeError('Existing node maintenance override requires review.')
    readiness=d.readiness_config(root,'node')
    if not d.readiness_ok(readiness): raise RuntimeError('Current node authenticated readiness unavailable.')
    d.repair_private(root/'agent',deep=False)
    repair_source(root,d.protected)
    ref=secrets.token_hex(12);job=root/'instance/node-upgrades'/ref
    with directory(job,create=True,private=True): pass
    before=d.code_files(root); incoming=d.select_scope(source,'node')
    old_manifest=d.load_manifest(root,'node')
    
    
    retired={Path(p) for p in security_state.RETIRED_PATHS}
    obsolete={p for p in before-incoming if p.parts[0] in ('agent','scripts','panel_core')}
    if obsolete-(old_manifest|retired):
        raise RuntimeError('Untracked obsolete node source requires review.')
    update.backup_code(root,job/'node_code.tar.gz')
    state={'reference':ref,'code_sha256':digest(job/'node_code.tar.gz'),'before':[str(p) for p in sorted(before)],
           'old_manifest':[str(p) for p in sorted(old_manifest)],'profile_preexisting':entry['previous'] is not None,
           'profile_sha256':hashlib.sha256(entry['profile'].encode()).hexdigest(),'admitted':False}
    save(root,state,'prepared')
    try:
        atomic(fence(root),ref.encode(),exclusive=True);install_guard(root)
        save(root,state,'blocked');d.stop_services(services)
        for path in (Path('/etc/wireguard'),Path('/etc/amnezia/amneziawg')): secure_standard_network_configs(path)
        if runtime_wheels is not None:
            status.set(stage='dependencies',percent=50,message='Installing target node Python dependencies; old runtime retained.')
            runtime.remember_runtime(root,job,state,lambda: save(root,state,'blocked'),relative='agent/venv')
            runtime.install_into(root/'agent/venv',source,'node',runtime_wheels)
        save(root,state,'installing',source_mutated=True)
        clear_source_caches(root)
        d.overlay(source,root,remove=obsolete,include=incoming)
        if entry['previous'] is None: write_unit(entry['path'],entry['profile'])
        d.systemctl('daemon-reload');verify_effective(UNIT,'node',root/'agent')
        d.validate_source(root,'node');d.save_manifest(root,'node',incoming)
        update.write_update_source(root,'node',metadata)
        
        state['admission_intent']=True;save(root,state,'writers-may-start',admitted=True)
        release_guard(root)
        status.set(status='restarting',stage='restart',percent=90,message='Checking node agent; existing VPN interfaces were not stopped.')
        d.start_services(root,services,readiness=d.readiness_config(root,'node'),wait=180)
        save(root,state,'completed')
        status.set(status='completed',stage='completed',percent=100,message='Node upgrade completed; authenticated readiness passed.',completed_at=update.utc())
        return True
    except BaseException:
        try:
            recover(root,state,job)
            status.set(status='rollback_completed',stage='rollback_completed',percent=100,message='Node upgrade failed before admission; previous source/runtime recovered.')
        except BaseException:
            status.set(status='rollback_failed',stage='rollback_failed',percent=100,message='Node upgrade needs reviewed recovery; keep journal and VPN interfaces running.')
        return False


def recovery_cli(root,action):
    root=Path(root).absolute()
    if os.geteuid()!=0: raise SystemExit('Root recovery required.')
    if action=='inspect':
        state=read_state(root)
        print(json.dumps({k:state.get(k) for k in ('reference','phase','admitted')},indent=2));return
    with d.deployment_lock(root):
        state=read_state(root)
        if not rollback_allowed(root,state): raise RuntimeError('No verified pre-admission node recovery is available.')
        job=root/'instance/node-upgrades'/state['reference']
        recover(root,state,job)
        print('Previous node source/runtime recovered; verify connectivity.')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('inspect','recover-before-start'));p.add_argument('--root',type=Path,required=True)
    a=p.parse_args();recovery_cli(a.root,a.action)

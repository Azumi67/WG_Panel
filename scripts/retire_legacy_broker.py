#!/usr/bin/env python3
"""Post-upgrade retirement of the exact reviewed experimental counter broker.

Default: check only. --apply: detach two exact known dependency overrides, stop
only the broker and socket, and archive their unit definitions and credential
source. No panel/database/network-interface restarts. A completed major
migration, verified current readiness and exact known files are required.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts import deployment as d, legacy_upgrade as l, major_upgrade as m
from scripts import root_service_migrate as units
from scripts.root_service_policy import read_unit, write_unit

HOSTS = ('wg-panel.service','wg-monitor.service')
HOST_HASH = '3670d61ea3c1efa5c6640bc3664baa0ce0a4597c164ab3817bacff96256da753'
BROKERS = (l.BROKER_SOCKET,l.BROKER_UNIT)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def detach(text):
    """Only the two known dependency lines; preserve every hardening line."""
    lines=text.splitlines(keepends=True)
    targets={key+'='+l.BROKER_SOCKET for key in ('Wants','After')}
    matches=[line.strip() for line in lines if line.strip() in targets]
    if len(matches)!=2 or set(matches)!=targets:
        raise RuntimeError('Expected exact legacy broker dependency pair.')
    result=''.join(line for line in lines if line.strip() not in targets)
    if l.BROKER_SOCKET in result or l.BROKER_UNIT in result:
        raise RuntimeError('Other legacy broker dependency remains.')
    return result


def info(name):
    fields=('LoadState','ActiveState','UnitFileState','NeedDaemonReload','RequiredBy','WantedBy','BoundBy',
            'ConsistsOf','RequisiteOf','UpheldBy','PartOf','BindsTo','PropagatesStopTo','StopPropagatedFrom',
            'TriggeredBy','Triggers','Conflicts','ConflictedBy')
    raw=l.run_systemctl('show',name,'--property='+','.join(fields))
    return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)


def verify_dependencies(name, data, *, detached=False):
    if data.get('LoadState')!='loaded' or data.get('UnitFileState')!='static' or data.get('NeedDaemonReload')!='no':
        raise RuntimeError('Broker service definition or enablement requires review: '+name)
    allowed=set(BROKERS)| (set() if detached else set(HOSTS))
    for key in ('RequiredBy','WantedBy','BoundBy','ConsistsOf','RequisiteOf','UpheldBy','PartOf','BindsTo',
                'PropagatesStopTo','StopPropagatedFrom','TriggeredBy','Triggers','Conflicts','ConflictedBy'):
        values=set(data.get(key,'').split())
        if key in ('Conflicts','ConflictedBy'):
            
            values.discard('shutdown.target')
        if values-allowed:
            raise RuntimeError('Unexpected broker dependency: '+name+' '+key)
        if key in ('PartOf','BindsTo','PropagatesStopTo','StopPropagatedFrom','Conflicts','ConflictedBy') and values:
            raise RuntimeError('Broker may propagate stop to another unit: '+name+' '+key)


def scan_unit_references(allowed):
    
    
    for base in (Path('/etc/systemd/system'),Path('/run/systemd/system'),Path('/run/systemd/transient'),Path('/run/systemd/generator'),Path('/run/systemd/generator.early'),Path('/run/systemd/generator.late'),Path('/usr/lib/systemd/system')):
        if not base.is_dir(): continue
        for path in base.rglob('*'):
            if path in allowed: continue
            if path.is_symlink():
                if any(name in str(path) or name in os.readlink(path) for name in BROKERS):
                    raise RuntimeError('Unexpected broker unit link: '+str(path))
                continue
            if not path.is_file() or path.suffix not in ('.service','.socket','.timer','.conf','.target','.path'): continue
            if path.stat().st_size>1024*1024: raise RuntimeError('Oversized systemd file requires review: '+str(path))
            raw=path.read_bytes()
            if any(name.encode() in raw for name in BROKERS):
                raise RuntimeError('Unexpected local broker reference: '+str(path))


def plan(root):
    m.require_idle(root)
    state=m.read_state(root)
    if state.get('phase')!='completed' or (root/'VERSION').read_text().strip() not in ('4.0.2','5.0.0'):
        raise RuntimeError('Complete and verify a supported coordinated upgrade before retiring legacy services.')
    if not d.readiness_ok(d.readiness_config(root,'panel')):
        raise RuntimeError('Authenticated panel readiness is unavailable.')
    for name in ('wg-panel.service','wg-monitor.service','wg-provision.service','wg-reseller-worker.service','wg-plan-shop.service'):
        if d.unit_info(name).get('ActiveState')!='active': raise RuntimeError('Required service not active: '+name)
    recognized={l.BROKER_SOURCE:l.LEGACY_HASHES[l.BROKER_SOURCE]}
    current=l.require_auxiliary_review(recognized,root)
    if l.retained_source(current,recognized)!={Path(l.BROKER_SOURCE)}:
        raise RuntimeError('Exact reviewed credential-backed broker is not present.')
    
    
    for rel in d.code_files(root):
        if rel.suffix not in ('.py','.sh','.service','.conf') or rel.parts[0] in ('tests','scripts') or rel==Path(l.BROKER_SOURCE): continue
        if any(marker in (root/rel).read_bytes() for marker in (b'network_counters_client',b'wgpanel-network-counters',b'scripts/network_broker.py')):
            raise RuntimeError('Runtime still references legacy broker: '+str(rel))
    changes=[]
    for name in HOSTS:
        path=units.SYSTEM/(name+'.d')/units.LEGACY_HOST_DROP
        text,mode=read_unit(path)
        if sha(text.encode())!=HOST_HASH: raise RuntimeError('Legacy dependency override differs from reviewed configuration: '+name)
        units.inspect_legacy_host_override(path,units.PANEL_ROLES[name],root)
        changes.append((path,text.encode(),detach(text).encode(),mode))
    active=[]
    for name in BROKERS:
        data=info(name); verify_dependencies(name,data)
        if data.get('ActiveState')=='active': active.append(name)
        elif data.get('ActiveState')!='inactive': raise RuntimeError('Broker is transitioning: '+name)
        path=units.SYSTEM/name
        text,mode=read_unit(path)
        if sha(text.encode())!=current[name]['unit_sha256']: raise RuntimeError('Broker unit changed: '+name)
        changes.append((path,text.encode(),None,mode))
    scan_unit_references({path for path,_,_,_ in changes})
    from panel_core.backup_storage import open_file
    src=root/l.BROKER_SOURCE
    with open_file(src,limit=l.MAX_FILE) as stream: raw=stream.read()
    if sha(raw)!=recognized[l.BROKER_SOURCE]: raise RuntimeError('Broker source changed.')
    changes.append((src,raw,None,0o644))
    return changes,active,state['reference']


def apply(root, changes, active, reference):
    from panel_core.backup_storage import directory
    job=root/'instance/major-upgrades'/reference/'broker-retirement'
    if os.path.lexists(job): raise RuntimeError('A prior broker retirement record exists; inspect it before retrying.')
    with directory(job,create=True,private=True): pass
    
    
    records=[]
    for i,(path,old,new,mode) in enumerate(changes):
        m.atomic(job/str(i),old,exclusive=True)
        records.append({'path':str(path),'sha256':sha(old),'replacement_sha256':sha(new) if new is not None else None,'mode':mode,'backup':str(i)})
    def phase(value): m.atomic(job/'state.json',json.dumps({'phase':value,'active_before':active,'files':records},indent=2).encode())
    phase('prepared')
    def verify_original(path,old):
        if not path.is_file() or path.is_symlink() or path.read_bytes()!=old: raise RuntimeError('Broker cleanup path changed: '+str(path))
    try:
        for path,old,new,mode in changes:
            verify_original(path,old)
            if new is not None: write_unit(path,new.decode(),mode=mode)
        phase('detached')
        d.systemctl('daemon-reload')
        for name in BROKERS: verify_dependencies(name,info(name),detached=True)
        d.systemctl('stop',*BROKERS)
        for name in BROKERS:
            if info(name).get('ActiveState')!='inactive': raise RuntimeError('Broker did not stop: '+name)
        phase('stopped')
        for path,old,new,mode in changes:
            if new is None:
                verify_original(path,old); path.unlink(); m.sync_dir(path.parent)
        d.systemctl('daemon-reload')
        if not d.readiness_ok(d.readiness_config(root,'panel')): raise RuntimeError('Panel readiness failed after broker cleanup.')
        phase('completed')
    except BaseException:
        
        
        try:
            for path,old,new,mode in changes:
                current=path.read_bytes() if path.exists() and not path.is_symlink() else None
                if path.is_symlink() or current not in (old,new): raise RuntimeError('Changed retirement path requires SSH review: '+str(path))
                if current!=old:
                    if path==root/l.BROKER_SOURCE:
                        m.atomic(path,old); os.chmod(path,mode)
                    else: write_unit(path,old.decode(),mode=mode)
            d.systemctl('daemon-reload')
            if active: d.systemctl('start',*active)
            phase('restored')
        except BaseException:
            phase('review-required')
        raise
    return job


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=ROOT)
    g=p.add_mutually_exclusive_group();g.add_argument('--check-only',action='store_true');g.add_argument('--apply',action='store_true')
    a=p.parse_args(); root=a.root.absolute()
    with d.deployment_lock(root):
        changes,active,ref=plan(root)
        print(json.dumps({'ready_to_retire':True,'active_broker_units':active,'paths':[str(x[0]) for x in changes]},indent=2),flush=True)
        if a.apply: print('Legacy broker retired. Original files retained at '+str(apply(root,changes,active,ref)))

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError) as exc: sys.exit('Broker retirement refused: '+str(exc))

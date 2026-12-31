#!/usr/bin/env python3
"""Run the target's migration coordinator after the source has been authenticated.
This executable is invoked from the signed updater or
from the independently reviewed local bootstrap. Not a public web entry point.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SOURCE))
from scripts import deployment as d
from scripts import runtime_upgrade as runtime


def dispatch(root, source, status, metadata, scope):
    """Called under the existing updater lock, after signature/digest validation."""
    
    source=Path(source); root=Path(root)
    with tempfile.TemporaryDirectory(prefix='.wg-upgrade-input-',dir=root.parent) as temp:
        data=Path(temp)/'metadata.json'
        data.write_text(json.dumps(metadata),encoding='utf-8');data.chmod(0o600)
        cmd=['/usr/bin/python3','-I','-B',str(source/'scripts/automatic_upgrade.py'),
             '--root',str(root),'--scope',scope,'--status',str(status),'--metadata',str(data),'--parent-locked']
        return subprocess.run(cmd,check=False,env=runtime.clean_env()).returncode==0


def check_metadata(data, root, scope="panel"):
    from scripts.signed_release import version_tuple,check_floor
    import re
    if data.get('source') not in ('signed-release','reviewed-local') or not re.fullmatch(r'[0-9a-f]{64}',str(data.get('sha256',''))):
        raise RuntimeError('Authenticated target metadata required.')
    installed=version_tuple((root/'VERSION').read_text().strip().lstrip('vV'))
    target=version_tuple((SOURCE/'VERSION').read_text().strip().lstrip('vV'))
    if target!=version_tuple(data['version']) or target<installed:
        raise RuntimeError('Target version mismatch or downgrade refused.')
    if data['source']=='reviewed-local' and target<=installed:
        raise RuntimeError('Local test requires an intact older installation; restore the pre-overlay VPS snapshot first.')
    if scope=='panel':
        from scripts.major_upgrade import check_upgrade_versions
        check_upgrade_versions(installed,target,data['source'])
    if data['source']=='signed-release': check_floor(root,data)
    else:
        from scripts.signed_release import read_trusted,floor_path
        previous=read_trusted(floor_path(root),4096,missing=True,owner=os.geteuid())
        if previous is not None and target<version_tuple(json.loads(previous)['version']):
            raise RuntimeError('Local candidate is below the authenticated release floor.')


def prepare_and_run(root,scope,status_path,metadata_path,*,parent_locked):
    from scripts.panel_update import Status
    from scripts.root_service_policy import verify_venv
    metadata=json.loads(metadata_path.read_text())
    check_metadata(metadata,root,scope)
    if not parent_locked:
        with d.deployment_lock(root):
            d.require_update_idle(root,scope)
            from scripts import signed_release
            if metadata['source']=='signed-release': signed_release.record_floor(root,metadata)
            return prepare_and_run(root,scope,status_path,metadata_path,parent_locked=True)
    
    
    if not d.lock_active(root): raise RuntimeError('Deployment lock required.')
    
    
    d.require_update_idle(root,scope)
    d.repair_private(root,deep=False)
    status=Status(status_path)
    try:
        status.set(status='running',stage='preparation',percent=32,major=(scope=='panel'),message='Checking native packages and target Python dependencies; services remain running.')
        d.validate_source(SOURCE,scope)
        d.require_trusted_parent(root.parent)
        venv=root/('venv' if scope=='panel' else 'agent/venv')
        
        verify_venv(venv)
        runtime.ensure_os(scope)
        with tempfile.TemporaryDirectory(prefix='.wg-upgrade-runtime-',dir=root.parent) as temp:
            work=Path(temp)
            try:
                runtime.check_runtime(venv,SOURCE,scope)
                candidate=venv; wheels=None
            except (subprocess.CalledProcessError,subprocess.TimeoutExpired):
                status.set(stage='dependencies',percent=34,message='Downloading target wheels in a separate private environment; live runtime unchanged.')
                candidate,wheels=runtime.prepare(SOURCE,scope,work)
            cmd=[str(candidate/'bin/python'),'-I','-B',str(SOURCE/'scripts/automatic_upgrade.py'),
                 '--root',str(root),'--scope',scope,'--status',str(status_path),'--metadata',str(metadata_path),'--execute']
            if wheels: cmd+=['--wheels',str(wheels)]
            result=subprocess.run(cmd,env=runtime.clean_env(),check=False)
            if result.returncode:
                
                try: current=json.loads(status_path.read_text())
                except (OSError,ValueError): current={}
                if current.get('status') not in ('failed','rollback_failed','rollback_completed'):
                    status.set(status='failed',stage='failed',percent=100,message='Upgrade did not complete; inspect the maintenance journal before retrying.')
            return result.returncode
    except Exception as exc:
        status.set(status='failed',stage='failed',percent=100,message='Automatic preparation failed; see private service logs.',failure_detail=type(exc).__name__)
        return 1


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True); p.add_argument('--scope',choices=('panel','node'),required=True)
    p.add_argument('--status',type=Path,required=True);p.add_argument('--metadata',type=Path,required=True)
    p.add_argument('--parent-locked',action='store_true');p.add_argument('--execute',action='store_true');p.add_argument('--wheels',type=Path)
    a=p.parse_args()
    root=a.root.absolute()
    if os.geteuid()!=0 or Path('/.dockerenv').exists(): raise SystemExit('Native root maintenance required.')
    expected=root/'instance'/('update_status.json' if a.scope=='panel' else 'node_update_status.json')
    if a.status.absolute()!=expected: raise SystemExit('Invalid update status location.')
    if a.execute:
        from scripts.panel_update import Status
        if not d.lock_active(root): raise SystemExit('Deployment lock required.')
        data=json.loads(a.metadata.read_text());check_metadata(data,root,a.scope)
        if data['source']=='signed-release':
            from scripts import signed_release
            signed_release.record_floor(root,data)
        if a.scope=='panel':
            from scripts.major_upgrade import execute
        else:
            from scripts.node_upgrade import execute
        status=Status(a.status)
        status.set(status='running',major=(a.scope=='panel'),stage='preflight',percent=35,message='Verifying migration prerequisites.')
        try: return 0 if execute(root,SOURCE,status,data,runtime_wheels=a.wheels) else 1
        except Exception as exc:
            status.set(status='failed',stage='failed',percent=100,message='Upgrade preflight refused; original services unchanged.',failure_detail=str(exc) if type(exc) is RuntimeError else type(exc).__name__)
            return 1
    return prepare_and_run(root,a.scope,a.status,a.metadata,parent_locked=a.parent_locked)


if __name__=='__main__': raise SystemExit(main())

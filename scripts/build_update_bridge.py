#!/usr/bin/env python3
"""Prepare a code-compatible, publisher-signed v4.0.0 -> v5.0.0 bridge.
Run on the actual clean v4.0.0 Git checkout. Does not publish or sign anything.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

PREVIOUS_COMMIT='3d654e3ec791634247410deebd9cdc3dc4ae3428'
OLD_BLOBS={'app.py':'998ae1af1fc62d5269f8685d5537eb7e63b02b63','scripts/panel_update.py':'d4fb0f656347898b1605316cc3201afda3727efa',
           'scripts/signed_release.py':'4595e8eab99bd4ed8ec5d5ef7899e0b0e2c16090',
           'static/js/panel-update.js':'0c71da9eeec6da1b0e550879dba77da679b1185f',
           'VERSION':'fcdb2e109f68cff5600955a73908885fe8599bb4'}


def git_blob(data): return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def replace_once(text,before,after):
    if text.count(before)!=1: raise RuntimeError('Historical source changed; refuse to guess bridge patch.')
    return text.replace(before,after,1)


def patch_bridge(tree,bridge='4.0.1',target='5.0.0',*,verify=True):
    tree=Path(tree)
    if (bridge,target)!=('4.0.1','5.0.0'):
        raise ValueError('This reviewed bridge is restricted to v4.0.1 -> v5.0.0.')
    if verify:
        for path,sha in OLD_BLOBS.items():
            if git_blob((tree/path).read_bytes())!=sha: raise RuntimeError('Not the exact published v4.0.0 source: '+path)
    p=tree/'scripts/panel_update.py';text=p.read_text()
    text=replace_once(text,"    args = ap.parse_args()\n    root = Path(args.root).resolve()",f"    args = ap.parse_args()\n    if args.target == 'latest': args.target = 'v{target}'\n    if args.target != 'v{target}': raise SystemExit('Bridge accepts only the signed v{target} migration target.')\n    root = Path(args.root).resolve()")
    anchor="""                signed_release.record_floor(root,data)
                stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d_%H%M%S')
                backup = root/'instance'/'update_backups'/f'{args.scope}_{stamp}.tar.gz'
                if not apply_staged(root,source,args.scope,status,backup,preferred=args.service,metadata=metadata):
                    raise SystemExit(1)
"""
    dispatch=f"""                if data['tag'] != 'v{target}' or not (source/'scripts/automatic_upgrade.py').is_file():
                    raise RuntimeError('Expected the authenticated v{target} migration coordinator.')
                input_path=tmp/'automatic-upgrade.json'
                input_path.write_text(json.dumps(metadata),encoding='utf-8')
                input_path.chmod(0o600)
                status.set(status='running',stage='preparation',percent=32,message='Preparing the authenticated target migration.')
                result=subprocess.run(['/usr/bin/python3','-I','-B',str(source/'scripts/automatic_upgrade.py'),
                    '--root',str(root),'--scope',args.scope,'--status',str(args.status),'--metadata',str(input_path),'--parent-locked'],
                    env={{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LANG':'C.UTF-8'}},check=False)
                if result.returncode: raise SystemExit(1)
                return
"""
    text=replace_once(text,anchor,dispatch)
    compile(text,str(p),'exec');p.write_text(text)
    p=tree/'scripts/signed_release.py';text=p.read_text()
    text=replace_once(text,'        data = authenticated_manifest(root,repo)\n',f"        data = authenticated_manifest(root,repo,'v{target}')\n")
    compile(text,str(p),'exec');p.write_text(text)
    p=tree/'static/js/panel-update.js';text=p.read_text()
    text=replace_once(text,'if (elapsed >= 120)', 'if (elapsed >= 7200)')
    text=text.replace('state.finalStatusPolls >= 12','state.finalStatusPolls >= 300').replace('state.finalStatusPolls < 12','state.finalStatusPolls < 300')
    text=text.replace('The panel did not reconnect within two minutes.','The migration has not reconnected yet. Do not retry until its status is verified.')
    
    
    text=text.replace('A rollback backup will be created, the new code will be validated, and the panel service will restart automatically.',
                      'This signed security upgrade may migrate PostgreSQL and install dependencies automatically. Keep an independent recovery backup and allow a maintenance window; do not stop the updater.')
    text=text.replace('Update completed.', 'Bridge or migration completed. Refresh to check the installed version.')
    p.write_text(text)
    p=tree/'app.py';text=p.read_text()
    text=replace_once(text,'    from backend.launcher import launch\n    launch(_backend_context)',
        '    from scripts.bridge_autoupgrade import schedule\n    schedule()\n    from backend.launcher import launch\n    launch(_backend_context)')
    compile(text,str(p),'exec');p.write_text(text)
    (tree/'scripts/bridge_autoupgrade.py').write_bytes(Path(__file__).with_name('bridge_autoupgrade_template.py').read_bytes())
    (tree/'VERSION').write_text(bridge+'\n')
    (tree/'UPGRADE-BRIDGE.json').write_text(json.dumps({'schema':1,'target':'v'+target,'previous_commit':PREVIOUS_COMMIT},indent=2)+'\n')
    return ['VERSION','app.py','scripts/panel_update.py','scripts/signed_release.py','scripts/bridge_autoupgrade.py','static/js/panel-update.js','UPGRADE-BRIDGE.json']


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--tree',type=Path,required=True,help='Separate clean git worktree at the exact v4.0.0 commit')
    p.add_argument('--bridge-version',default='4.0.1');p.add_argument('--target-version',default='5.0.0')
    a=p.parse_args();tree=a.tree.resolve()
    def git(*args): return subprocess.check_output(['git','-C',str(tree),*args],text=True).strip()
    if git('rev-parse','HEAD')!=PREVIOUS_COMMIT or git('status','--porcelain','--untracked-files=all'):
        raise SystemExit('Use a clean dedicated worktree of the exact published v4.0.0 commit.')
    for path in patch_bridge(tree,a.bridge_version,a.target_version): print(path)
    print('Review and commit only these bridge files, build a normalized release ZIP, then sign with the existing publisher key.')


if __name__=='__main__': main()

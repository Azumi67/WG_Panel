"""One automatic continuation after the original v4 updater commits the signed bridge."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
BRIDGE='4.0.1'
TARGET='v5.0.0'
REPO='Azumi67/WG_Panel'
ATTEMPT='bridge-auto-attempt.json'


def _trusted_dir(path):
    st=Path(path).lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
        raise RuntimeError('Unsafe bridge directory.')


def _trusted_root(root):
    for directory in (root,*root.parents,root/'scripts',root/'instance'):
        _trusted_dir(directory)
    for name in ('VERSION','UPGRADE-BRIDGE.json','scripts/bridge_autoupgrade.py',
                 'scripts/panel_update.py','scripts/deployment.py','scripts/signed_release.py'):
        st=(root/name).lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_nlink!=1:
            raise RuntimeError('Unsafe bridge source.')


def _load(root, filename, limit=65536):
    from scripts.signed_release import read_trusted,unique_object
    raw=read_trusted(root/'instance'/filename,limit,missing=True,owner=0)
    return json.loads(raw,object_pairs_hook=unique_object) if raw is not None else None


def accepted_bridge(root):
    """Check original updater's durable post-readiness success and authenticated floor."""
    floor=_load(root,'signed_release_floor.json')
    source=_load(root,'update_source_panel.json')
    status=_load(root,'update_status.json')
    if not all(isinstance(item,dict) for item in (floor,source,status)): return False
    return (floor.get('version')==BRIDGE and type(floor.get('sequence')) is int
        and floor['sequence']>0 and source.get('version')==BRIDGE
        and source.get('source')=='signed-release' and source.get('target')=='v'+BRIDGE
        and source.get('repo')==REPO and source.get('release_sequence')==floor['sequence']
        and source.get('release_sha256')==floor.get('sha256')
        and isinstance(source.get('revision'),str) and len(source['revision'])==40
        and status.get('status')=='completed' and status.get('stage')=='completed'
        and status.get('revision')==source['revision'] and status.get('percent')==100)


def claim(root):
    path=root/'instance'/ATTEMPT
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd,'w') as stream:
        json.dump({'bridge':BRIDGE,'target':TARGET,'time':time.time()},stream)
        stream.flush();os.fsync(stream.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return True


def schedule():
    """Called only by the native panel main entry point; never block readiness."""
    if os.geteuid()!=0 or not os.environ.get('INVOCATION_ID') or os.getenv('DOCKER_MODE','').lower() in ('true','1','yes','on'):
        return
    try:
        from pathlib import Path
        cgroup=Path('/proc/self/cgroup').read_text()
        if not any(line.rstrip().endswith('/'+unit) for unit in
            ('wg-panel.service','WG_Panel.service','wg_panel.service','wgpanel.service')
            for line in cgroup.splitlines()):
            return
        _trusted_root(ROOT)
        if (ROOT/'VERSION').read_text().strip()!=BRIDGE or os.path.lexists(ROOT/'instance'/ATTEMPT): return
        unit='wgpanel-bridge-'+hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:20]
        result=subprocess.run(['/usr/bin/systemd-run','--no-block','--collect','--unit='+unit,
            '--property=Type=exec','--property=Restart=no','/usr/bin/python3','-I','-B',str(Path(__file__).resolve())],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8,check=False)
        if result.returncode:
            print('[WG Panel bridge] Automatic continuation not scheduled; use Update Center to continue.',flush=True)
    except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
        print('[WG Panel bridge] Automatic continuation unavailable; use Update Center to continue.',flush=True)


def run(root=ROOT,wait_seconds=300):
    if os.geteuid()!=0: raise RuntimeError('Bridge continuation requires root.')
    _trusted_root(root)
    sys.path.insert(0,str(root))
    from scripts import deployment
    deadline=time.monotonic()+wait_seconds
    while time.monotonic()<deadline:
        if (root/'VERSION').read_text().strip()!=BRIDGE: return 0
        if os.path.lexists(root/'instance'/ATTEMPT): return 0
        if not deployment.lock_active(root):
            # Recheck after acquiring the old deployment guard. A manual click may
            # race with us, so the real updater also takes that same guard.
            try:
                with deployment.deployment_lock(root):
                    if (root/'VERSION').read_text().strip()!=BRIDGE: return 0
                    if accepted_bridge(root):
                        if not claim(root): return 0
                        break
            except RuntimeError as exc:
                if 'already running' not in str(exc) and 'older updater' not in str(exc): raise
        time.sleep(2)
    else:
        print('[WG Panel bridge] Original update not confirmed; no migration started. Use Update Center after review.',flush=True)
        return 1
    # The claim is durable, not a bypass of the deployment lock. Do not retry on
    # every boot; a failed step remains visible for explicit manual retry.
    from scripts import panel_update
    sys.argv=['panel_update.py','--root',str(root),'--repo',REPO,'--scope','panel',
              '--status',str(root/'instance'/'update_status.json'),'--target',TARGET]
    panel_update.main()
    return 0


if __name__=='__main__':
    raise SystemExit(run())

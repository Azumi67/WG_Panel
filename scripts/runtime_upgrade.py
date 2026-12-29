"""Prepare native dependencies without changing the running service's venv.
The signed target supplies the hash-locked primary requirements. The existing
PostgreSQL driver range is separately resolved to wheels; see release notes.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.root_service_policy import verify_venv
from scripts.permission_policy import trusted_root

PYTHON = '/usr/bin/python3'
BASE_PACKAGES = ('python3', 'python3-venv', 'ca-certificates', 'openssl')
PANEL_PACKAGES = ('postgresql-client',)
NODE_PACKAGES = ()


def clean_env():
    return {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin', 'HOME':'/root', 'LANG':'C.UTF-8',
            'DEBIAN_FRONTEND':'noninteractive', 'PIP_CONFIG_FILE':'/dev/null',
            'PIP_DISABLE_PIP_VERSION_CHECK':'1', 'PYTHONDONTWRITEBYTECODE':'1'}


def run(cmd, timeout=1800):
    
    subprocess.run([str(x) for x in cmd], env=clean_env(), check=True, timeout=timeout)


def package_installed(name):
    result = subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Status}',name],
                            capture_output=True, text=True, env=clean_env(), timeout=20)
    return result.returncode == 0 and result.stdout == 'install ok installed'


def ensure_os(scope, *, fresh=False):
    if scope not in ('panel','node'): raise ValueError('Unknown installation role.')
    if not Path('/usr/bin/apt-get').is_file(): raise RuntimeError('Native Debian/Ubuntu installation required.')
    packages = list(BASE_PACKAGES)
    if scope == 'panel': packages += PANEL_PACKAGES
    if fresh:
        packages += ['wireguard-tools','iptables','nftables','iproute2']
        if scope == 'panel': packages += ['postgresql']
    
    
    if not fresh and scope == 'panel' and all(shutil.which(x,path=clean_env()['PATH']) for x in ('psql','pg_dump','pg_restore')):
        packages.remove('postgresql-client')
    missing = [p for p in packages if not package_installed(p)]
    if missing:
        run(['/usr/bin/apt-get','update','-o','Acquire::Retries=3'], 900)
        run(['/usr/bin/apt-get','install','-y','--no-install-recommends','-o','Dpkg::Options::=--force-confold',*missing])
    return missing


def requirements(source, scope):
    source=Path(source)
    if scope=='panel': return source/'requirements.txt', source/'requirements-postgres.txt'
    if scope=='node': return source/'agent/requirements.txt', None
    raise ValueError('Unknown installation role.')


def dependency_check(source, scope):
    from importlib.metadata import version
    try: from packaging.requirements import Requirement
    except ImportError: from pip._vendor.packaging.requirements import Requirement
    for path in filter(None,requirements(source,scope)):
        for line in path.read_text().splitlines():
            line=line.strip()
            if not line or line.startswith(('#','--')): continue
            req=Requirement(line.rstrip('\\').strip())
            if req.marker and not req.marker.evaluate(): continue
            if not req.specifier.contains(version(req.name), prereleases=True):
                raise RuntimeError('Target dependency version mismatch: '+req.name)
            if req.name.lower()=='psycopg' and 'binary' in req.extras and version('psycopg-binary')!=version('psycopg'):
                raise RuntimeError('PostgreSQL driver binary mismatch.')
    run([sys.executable,'-I','-m','pip','check'],60)


def check_runtime(venv, source, scope):
    verify_venv(venv)
    run([Path(venv)/'bin/python','-I','-B',Path(source)/'scripts/runtime_upgrade.py','check',scope],90)


def prepare(source, scope, work):
    """Download once, install candidate in a private independent environment."""
    work=Path(work); wheels=work/'wheels'; venv=work/'venv'
    with trusted_root(work): pass
    wheels.mkdir(mode=0o700)
    run([PYTHON,'-I','-m','venv',venv])
    verify_venv(venv)
    pip=[venv/'bin/python','-I','-m','pip']
    primary,extra=requirements(source,scope)
    run([*pip,'download','--index-url','https://pypi.org/simple','--only-binary=:all:',
         '--require-hashes','--dest',wheels,'-r',primary])
    if extra is not None:
        
        
        run([*pip,'download','--index-url','https://pypi.org/simple','--only-binary=:all:',
             '--no-deps','--dest',wheels,'-r',extra])
        version=driver_version(wheels)
        run([*pip,'download','--index-url','https://pypi.org/simple','--only-binary=:all:',
             '--no-deps','--dest',wheels,'psycopg-binary=='+version])
    install_into(venv,source,scope,wheels,create=False)
    return venv,wheels


def driver_version(wheels):
    matches=[re.fullmatch(r'psycopg-([0-9]+(?:\.[0-9]+){2})-.*\.whl',p.name) for p in Path(wheels).glob('psycopg-*.whl')]
    if len(matches)!=1 or matches[0] is None: raise RuntimeError('Expected exactly one PostgreSQL driver wheel.')
    return matches[0][1]


def install_into(venv,source,scope,wheels,*,create=True):
    venv=Path(venv); wheels=Path(wheels)
    with trusted_root(wheels): pass
    if create:
        if venv.exists() or venv.is_symlink(): raise RuntimeError('New runtime path must be absent.')
        run([PYTHON,'-I','-m','venv',venv])
    verify_venv(venv)
    pip=[venv/'bin/python','-I','-m','pip']
    primary,extra=requirements(source,scope)
    opts=['--no-index','--find-links',wheels,'--only-binary=:all:']
    run([*pip,'install',*opts,'--require-hashes','-r',primary])
    if extra is not None:
        run([*pip,'install',*opts,'--no-deps','-r',extra,'psycopg-binary=='+driver_version(wheels)])
    check_runtime(venv,source,scope)


def remember_runtime(root, job, state, persist, *, relative='venv'):
    """Journal original inode before any rename. Both old and new stay local."""
    old=Path(root)/relative; saved=Path(job)/'venv'
    verify_venv(old)
    if saved.exists() or saved.is_symlink(): raise RuntimeError('Existing runtime recovery path.')
    info=old.stat()
    state['runtime_original']={'relative':relative,'device':info.st_dev,'inode':info.st_ino}
    persist()
    old.rename(saved)
    sync_dirs(old.parent,saved.parent)


def sync_dirs(*paths):
    for path in paths:
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)


def recover_runtime(root,job,state):
    original=state.get('runtime_original')
    if original is None: return
    if original.get('relative') not in ('venv','agent/venv'): raise RuntimeError('Invalid runtime recovery journal.')
    old=Path(root)/original['relative']; saved=Path(job)/'venv'
    def is_original(path):
        if not path.exists() or path.is_symlink(): return False
        info=path.stat()
        return (info.st_dev,info.st_ino)==(original['device'],original['inode'])
    if is_original(old) and not saved.exists(): return  
    if not is_original(saved): raise RuntimeError('Original virtual environment identity cannot be verified.')
    
    
    if old.exists() or old.is_symlink():
        if old.is_symlink() or not old.is_dir(): raise RuntimeError('Unexpected replacement runtime.')
        failed=Path(job)/'failed-runtime'; failed.mkdir(mode=0o700,exist_ok=True)
        target=failed/'venv'
        if target.exists() or target.is_symlink(): raise RuntimeError('Previous failed runtime already retained.')
        old.rename(target); sync_dirs(old.parent,target.parent)
    saved.rename(old); sync_dirs(old.parent,saved.parent)
    verify_venv(old)


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('action',choices=['check']);p.add_argument('scope',choices=['panel','node'])
    a=p.parse_args(); dependency_check(Path(__file__).resolve().parents[1],a.scope)

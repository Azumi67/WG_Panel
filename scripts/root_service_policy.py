"""Root-only native service profiles and offline executable metadata checks.

A clean metadata scan is NOT proof of code provenance. Rebuild a previously
writable environment from reviewed dependencies instead of chmod'ing it.
"""
import argparse
import os
import re
import stat
import sys
from pathlib import Path


try:
    from scripts.permission_policy import trusted_root, _child, mount_id, MAX_ENTRIES
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from permission_policy import trusted_root, _child, mount_id, MAX_ENTRIES

ROLES = ('panel', 'bot', 'workspace', 'shop', 'provision', 'monitor', 'node', 'watchdog', 'update')
SYSTEM_PYTHON = '/usr/bin/python3'


def safe_path(path):
    path = Path(os.path.abspath(path))
    if not re.fullmatch(r'/[A-Za-z0-9_./+-]+', str(path)) or path == Path('/'):
        raise ValueError('Unsupported systemd path; use a simple absolute installation path.')
    return path


def _safe_mode(st, label):
    if st.st_mode & 0o022:
        raise RuntimeError('Writable executable environment entry: '+str(label))


def _system_python(target):
    
    if target.parent != Path('/usr/bin') or not re.fullmatch(r'python3(?:\.\d+)?', target.name):
        raise RuntimeError('Unsupported external virtual environment interpreter.')
    with trusted_root(target.parent):
        link = target.lstat()
        if link.st_uid != 0 or link.st_gid != 0:
            raise RuntimeError('Untrusted distribution Python alias.')
        if target.is_symlink():
            raw = Path(os.readlink(target))
            if raw.is_absolute():
                if raw.parent != target.parent: raise RuntimeError('External distribution Python alias.')
            elif len(raw.parts) != 1: raise RuntimeError('External distribution Python alias.')
            if not re.fullmatch(r'python3(?:\.\d+)?', raw.name): raise RuntimeError('Unexpected distribution Python alias.')
            target = target.parent/raw.name
            if target.is_symlink(): raise RuntimeError('Nested distribution Python aliases require review.')
    real = target
    if real.parent != Path('/usr/bin') or not re.fullmatch(r'python3(?:\.\d+)?', real.name):
        raise RuntimeError('Unsupported external virtual environment interpreter.')
    with trusted_root(real.parent) as fd:
        child, st, is_dir = _child(fd, real.name, real, mount_id(fd))
        try:
            _safe_mode(st, real)
            if is_dir or not st.st_mode & 0o100:
                raise RuntimeError('Invalid distribution Python interpreter.')
        finally:
            os.close(child)
    return real


def verify_venv(venv):
    """Root-owned, non-writable venv; standard interpreter/lib64 links only."""
    venv = safe_path(venv)
    count = 0
    with trusted_root(venv) as rootfd:
        mid = mount_id(rootfd)
        def scan(fd, rel, depth=0):
            nonlocal count
            if depth > 40:
                raise RuntimeError('Virtual environment traversal depth exceeded.')
            for name in sorted(os.listdir(fd)):
                count += 1
                if count > MAX_ENTRIES:
                    raise RuntimeError('Virtual environment entry limit exceeded.')
                item = rel/name
                before = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(before.st_mode):
                    if before.st_uid != 0 or before.st_gid != 0:
                        raise RuntimeError('Untrusted virtual environment link owner: '+str(item))
                    dest = os.readlink(name, dir_fd=fd)
                    if item == Path('lib64') and dest == 'lib':
                        lib, st, directory = _child(rootfd, 'lib', 'lib', mid)
                        try:
                            _safe_mode(st, 'lib')
                            if not directory: raise RuntimeError('Invalid lib64 alias.')
                        finally: os.close(lib)
                        continue
                    if item.parent == Path('bin') and re.fullmatch(r'python(?:3(?:\.\d+)?)?', name):
                        raw = Path(dest)
                        if not raw.is_absolute() and len(raw.parts) != 1:
                            raise RuntimeError('Unexpected interpreter alias path.')
                        target = raw if raw.is_absolute() else venv/'bin'/raw
                        if target.parent == venv/'bin' and re.fullmatch(r'python(?:3(?:\.\d+)?)?', target.name):
                            if target == venv/item or not target.is_file(): raise RuntimeError('Invalid Python alias.')
                            
                        else:
                            _system_python(target)
                        continue
                    raise RuntimeError('Unexpected virtual environment link: '+str(item))
                child, st, directory = _child(fd, name, item, mid)
                try:
                    _safe_mode(st, item)
                    if directory: scan(child, item, depth+1)
                finally: os.close(child)
        scan(rootfd, Path('.'))
        for name in ('pyvenv.cfg', 'bin/python'):
            if not (venv/name).is_file(): raise RuntimeError('Incomplete virtual environment: '+name)
        if not os.access(venv/'bin/python', os.X_OK): raise RuntimeError('Virtual environment Python is not executable.')
        
        cfg = (venv/'pyvenv.cfg').read_text(encoding='utf-8')
        values = {}
        for line in cfg.splitlines():
            if '=' not in line: continue
            key, value = (part.strip() for part in line.split('=',1))
            key = key.lower()
            if key in values: raise RuntimeError('Duplicate virtual environment configuration field.')
            values[key] = value
        if values.get('include-system-site-packages','').lower() != 'false':
            raise RuntimeError('Virtual environment must not inherit system site packages.')
        if values.get('home') != '/usr/bin':
            raise RuntimeError('Use the distribution Python (/usr/bin/python3) for native virtual environments.')
    return count


def directives(role, root, *, preflight=True):
    if role not in ROLES: raise ValueError('Unknown root service role.')
    root = safe_path(root)
    install = root.parent if role == 'node' else root
    venv = root/'venv'
    lines = ['User=root','Group=root','DynamicUser=no','UMask=0077',
             'NoNewPrivileges=yes','Environment=PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1',
             'UnsetEnvironment=PYTHONPATH PYTHONHOME PYTHONUSERBASE LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT GCONV_PATH',
             'LimitCORE=0','CPUAccounting=yes','MemoryAccounting=yes','TasksAccounting=yes','IOAccounting=yes']
    if preflight:
        lines.append(f'ExecStartPre={SYSTEM_PYTHON} -I -S {install}/scripts/root_service_policy.py check-venv {venv}')
    if role in ('bot','watchdog'):
        lines += ['PrivateTmp=yes','PrivateDevices=yes','ProtectSystem=full','ProtectHome=read-only', f'ReadOnlyPaths={root}',
                  f'ReadWritePaths=-{root}/instance','ProtectKernelTunables=yes','ProtectKernelModules=yes',
                  'ProtectKernelLogs=yes','ProtectControlGroups=yes','RestrictSUIDSGID=yes',
                  'CapabilityBoundingSet=','AmbientCapabilities=',
                  'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK',
                  'InaccessiblePaths=-/run/systemd/private -/run/dbus/system_bus_socket -/run/docker.sock -/run/podman/podman.sock']
    elif role in ('workspace','shop'):
        
        
        lines += ['ProtectKernelLogs=yes','RestrictSUIDSGID=yes']
    return '\n'.join(lines)


def write_unit(path, content, *, mode=0o644):
    """Atomic root-owned unit write; never follow a linked destination."""
    import tempfile
    path = Path(path)
    with trusted_root(path.parent) as fd:
        try:
            child, st, directory = _child(fd, path.name, path, mount_id(fd))
        except FileNotFoundError: pass
        else:
            try:
                if directory: raise RuntimeError('Unit destination is a directory.')
                _safe_mode(st, path)
            finally: os.close(child)
        temp_fd, temp = tempfile.mkstemp(prefix='.wg-unit-', dir=path.parent)
        try:
            with os.fdopen(temp_fd, 'w', encoding='utf-8') as stream:
                os.fchmod(stream.fileno(), mode)
                stream.write(content); stream.flush(); os.fsync(stream.fileno())
            os.replace(Path(temp).name, path.name, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally: Path(temp).unlink(missing_ok=True)



def read_unit(path):
    """Read root-managed service metadata without following links."""
    path = Path(path)
    with trusted_root(path.parent) as parent:
        fd, st, directory = _child(parent, path.name, path, mount_id(parent))
        try:
            _safe_mode(st, path)
            if directory or st.st_size > 1024*1024:
                raise RuntimeError('Unsupported service definition file.')
            with os.fdopen(os.dup(fd), 'r', encoding='utf-8') as stream:
                return stream.read(), stat.S_IMODE(st.st_mode)
        finally: os.close(fd)


def service_info(unit):
    import subprocess
    fields = ('LoadState','ActiveState','User','Group','DynamicUser','UMask',
              'NoNewPrivileges','WorkingDirectory','ExecStart','ExecStartPre',
              'FragmentPath','DropInPaths','ProtectSystem','PrivateDevices',
              'CapabilityBoundingSet','ReadOnlyPaths','ReadWritePaths','RuntimeDirectory','RuntimeDirectoryMode')
    result = subprocess.run(['/usr/bin/systemctl','show',unit,'--property='+','.join(fields)],
                            capture_output=True,text=True,timeout=20)
    values = dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    if result.returncode and values.get('LoadState')!='not-found': raise RuntimeError('Cannot inspect service: '+unit)
    return values


def expected_command(role, root):
    root = safe_path(root)
    python = str(root/'venv/bin/python')
    if role in ('panel','bot','node','watchdog'):
        entry = {'panel':'app.py','bot':'telegram_bot.py','node':'node_agent.py',
                 'watchdog':'reseller_portal/watchdog.py'}[role]
        return python+' '+str(root/entry)
    if role in ('workspace','shop','provision','monitor'):
        return python+' -m reseller_portal.worker --role '+('workspace-bots' if role=='workspace' else role)
    raise ValueError('Unsupported persistent service role.')


def verify_effective(unit, role, root, *, info=None, private_bot_state=False):
    root = safe_path(root)
    info = service_info(unit) if info is None else info
    command = expected_command(role, root)
    guard = str((root.parent if role=='node' else root)/'scripts/root_service_policy.py')
    if (info.get('LoadState')!='loaded' or info.get('User')!='root' or info.get('Group')!='root'
            or info.get('DynamicUser')!='no' or info.get('UMask')!='0077' or info.get('NoNewPrivileges')!='yes'
            or info.get('WorkingDirectory')!=str(root)
            or 'argv[]='+command+' ;' not in info.get('ExecStart','')
            or guard+' check-venv '+str(root/'venv')+' ;' not in info.get('ExecStartPre','')):
        raise RuntimeError('Effective unit differs from the root policy: '+unit+' (review overrides).')
    if role in ('bot','watchdog'):
        writable={value.lstrip('-') for value in info.get('ReadWritePaths','').split()}
        required=str(root/'instance')
        if private_bot_state:
            import hashlib
            spool='wgpanel-tg-restore-'+hashlib.sha256(os.fsencode(root/'instance')).hexdigest()[:24]
            required=str(root/'instance/admin-bot-state')
            if (role!='bot' or writable!={required} or info.get('ProtectSystem')!='strict'
                    or info.get('RuntimeDirectory')!=spool or info.get('RuntimeDirectoryMode')!='0700'):
                raise RuntimeError('Effective legacy bot private state or restore spool differs: '+unit)
        if (info.get('ProtectSystem') not in ('full','strict') or info.get('PrivateDevices')!='yes'
                or info.get('CapabilityBoundingSet')!='' or str(root) not in info.get('ReadOnlyPaths','').split()
                or required not in writable):
            raise RuntimeError('Effective service sandbox differs from the root policy: '+unit)
    return True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('check-venv','preview'))
    p.add_argument('path', type=Path)
    p.add_argument('--role', choices=ROLES, default='panel')
    a=p.parse_args()
    try:
        if a.action=='preview': print('[Service]\n'+directives(a.role,a.path))
        else:
            count = verify_venv(a.path)
            
            
            env = a.path.absolute().parent/'.env'
            if env.exists() or env.is_symlink():
                with trusted_root(env.parent) as parent:
                    fd, st, directory = _child(parent, env.name, env, mount_id(parent))
                    try:
                        if directory or st.st_mode & 0o077:
                            raise RuntimeError('Service environment must be a private root-owned regular file.')
                    finally: os.close(fd)
            print('Virtual environment metadata verified:', count, 'entries')
    except (OSError,RuntimeError,ValueError) as exc:
        p.exit(1, 'Root runtime check refused: '+str(exc)+'\n')

if __name__=='__main__': main()

"""Shared native filesystem policy. Metadata repair is not code authentication.
Only operate on an independently authenticated/reviewed installation. Never follow
links, cross mounts, change ownership, or touch a database server's data directory.
"""
import errno
import os
import stat
from contextlib import contextmanager
from pathlib import Path

SOURCE_DIR_MODE = 0o755
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_ENTRIES = 100000


def source_file_mode(path, mode=0):
    return 0o755 if Path(path).suffix == '.sh' or mode & 0o111 else 0o644


def source_directory_mode(mode):
    return (stat.S_IMODE(mode) & SOURCE_DIR_MODE) | 0o700


def mount_id(fd):
    with open('/proc/self/fdinfo/' + str(fd), encoding='ascii') as stream:
        for line in stream:
            if line.startswith('mnt_id:'):
                return int(line.split(':', 1)[1])
    raise RuntimeError('Cannot verify mount identity.')


def _validate(fd, label, *, directory, mount=None):
    st = os.fstat(fd)
    if (st.st_uid != 0 or st.st_gid != 0 or st.st_mode & 0o7000
            or not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
            or (mount is not None and mount_id(fd) != mount)):
        raise RuntimeError('Unsafe ownership, link, mount or file type: ' + str(label))
    for attr in ('system.posix_acl_access', 'system.posix_acl_default'):
        try:
            os.getxattr(fd, attr)
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
        else:
            raise RuntimeError('Extended ACL requires offline review: ' + str(label))
    return st


def _mode(fd, mode, *, check=False):
    current = stat.S_IMODE(os.fstat(fd).st_mode)
    if current == mode:
        return 0
    if check:
        raise RuntimeError('Permission verification failed.')
    os.fchmod(fd, mode)
    if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
        raise RuntimeError('Permission repair could not be verified.')
    return 1


@contextmanager
def trusted_root(root, *, repair_root=False):
    if os.geteuid() != 0:
        raise PermissionError('Root maintenance required.')
    root = Path(os.path.abspath(root))
    if root == Path('/'):
        raise ValueError('Installation root cannot be /')
    fd = os.open('/', DIR_FLAGS)
    try:
        for index, part in enumerate(root.parts[1:]):
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            final = index == len(root.parts) - 2
            st = _validate(fd, root if final else part, directory=True)
            if final and repair_root:
                _mode(fd, source_directory_mode(st.st_mode))
            elif st.st_mode & 0o022:
                raise RuntimeError('Writable installation ancestor: ' + part)
        yield fd
    finally:
        os.close(fd)


def _child(parent, name, label, mount):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    directory = stat.S_ISDIR(before.st_mode)
    if not directory and not stat.S_ISREG(before.st_mode):
        raise RuntimeError('Unexpected link or special file: ' + str(label))
    fd = os.open(name, DIR_FLAGS if directory else FILE_FLAGS, dir_fd=parent)
    try:
        st = _validate(fd, label, directory=directory, mount=mount)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise RuntimeError('Entry changed during inspection: ' + str(label))
        return fd, st, directory
    except BaseException:
        os.close(fd)
        raise


def _walk(fd, prefix, mount, counts, *, private, protected, check=False, depth=0):
    if depth > 40:
        raise RuntimeError('Permission traversal depth exceeded.')
    for name in sorted(os.listdir(fd)):
        if protected(name):
            continue
        label = prefix / name
        child, st, directory = _child(fd, name, label, mount)
        try:
            counts['entries'] += 1
            if counts['entries'] > MAX_ENTRIES:
                raise RuntimeError('Permission traversal limit exceeded.')
            
            mode = ((PRIVATE_DIR_MODE if directory else PRIVATE_FILE_MODE | (st.st_mode & 0o100 if label.suffix in ('.sh', '.py') else 0)) if private
                    else (source_directory_mode(st.st_mode) if directory else source_file_mode(label, st.st_mode)))
            counts['changed'] += _mode(child, mode, check=check)
            counts['directories' if directory else 'files'] += 1
            if directory:
                _walk(child, label, mount, counts, private=private, protected=protected, check=check, depth=depth+1)
        finally:
            os.close(child)


def _counts():
    return dict(entries=0, changed=0, directories=0, files=0)


def repair_source(root, protected):
    """Offline repair only. Do not run against unreviewed legacy executable code."""
    with trusted_root(root, repair_root=True) as fd:
        counts = _counts()
        counts['directories'] = 1
        _walk(fd, Path('.'), mount_id(fd), counts, private=False, protected=protected)
        return counts


def repair_private(root, *, check=False, deep=True):
    """Repair known panel-owned state; refuse custom ownership/mounts and links.
    No database data directory, venv, TLS target, or external configuration path.
    Caller serializes deep maintenance with service shutdown/deployment.
    """
    counts = _counts()
    with trusted_root(root) as fd:
        mount = mount_id(fd)
        directories = ('instance', 'backups', 'restore_snapshots', '.panel-update-backups', 'update_backups', 'logs')
        env_backups = tuple(name for name in os.listdir(fd) if name.startswith('.env.') and name not in ('.env.example', '.env.sample'))
        for name in ('.env', *directories, *env_backups):
            try:
                child, st, directory = _child(fd, name, name, mount)
            except FileNotFoundError:
                continue
            try:
                if directory != (name in directories):
                    raise RuntimeError('Unexpected private entry type: ' + name)
                counts['changed'] += _mode(child, PRIVATE_DIR_MODE if directory else PRIVATE_FILE_MODE, check=check)
                counts['directories' if directory else 'files'] += 1
                if directory and deep:
                    
                    _walk(child, Path(name), mount, counts, private=True,
                          protected=lambda n: n in {'db', 'pgdata', 'postgres', 'postgresql', 'venv', '.venv'}, check=check)
            finally:
                os.close(child)
    return counts


def secure_standard_network_configs(path):
    """Explicit native maintenance of a standard WG/AWG config directory only."""
    path = Path(path)
    if path not in (Path('/etc/wireguard'), Path('/etc/amnezia/amneziawg')):
        raise ValueError('Custom network configuration directory requires manual review.')
    if not path.exists() and not path.is_symlink():
        return 0
    changed = 0
    with trusted_root(path.parent) as parent:
        fd, _, directory = _child(parent, path.name, path, mount_id(parent))
        try:
            if not directory:
                raise RuntimeError('Network configuration path is not a directory.')
            changed += _mode(fd, PRIVATE_DIR_MODE)
            for name in sorted(os.listdir(fd)):
                if not name.endswith('.conf'):
                    continue
                item, _, is_dir = _child(fd, name, path/name, mount_id(fd))
                try:
                    if is_dir:
                        raise RuntimeError('Configuration is not a regular file.')
                    changed += _mode(item, PRIVATE_FILE_MODE)
                finally:
                    os.close(item)
        finally:
            os.close(fd)
    return changed

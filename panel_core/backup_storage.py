"""Descriptor-based private backup I/O. No following links, including ancestors."""
import errno
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

CHUNK = 1024 * 1024
MAX_TOTAL = 2 * 1024**3
MAX_SMALL = 16 * 1024**2
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def checked(fd, *, directory=False, private=False):
    info = os.fstat(fd)
    if (info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o7022
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            or private and info.st_mode & 0o077):
        raise ValueError('Unsafe backup storage ownership, permissions, link or type.')
    for attr in ('system.posix_acl_access', 'system.posix_acl_default'):
        try:
            os.getxattr(fd, attr)
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
        else:
            raise ValueError('Backup storage ACL requires administrator review.')
    return info


@contextmanager
def directory(path, *, create=False, private=False):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path == Path('/'):
        raise ValueError('Invalid backup storage directory.')
    fd = os.open('/', _DIR)
    try:
        for index, part in enumerate(path.parts[1:]):
            last = index == len(path.parts) - 2
            try:
                child = os.open(part, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            
            
            prefix = Path(*path.parts[:index+2])
            info = os.fstat(fd)
            if not last and prefix in (Path('/tmp'), Path('/var/tmp')) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
                continue
            checked(fd, directory=True, private=private and last)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_file(path, *, private=False, limit=MAX_TOTAL):
    path = Path(path)
    with directory(path.parent) as parent:
        fd = os.open(path.name, _READ, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            info = checked(stream.fileno(), private=private)
            if info.st_size > limit:
                raise ValueError('Backup file exceeds size limit.')
            yield stream


def check_destination(path, *, missing=True):
    path = Path(path)
    with directory(path.parent) as parent:
        try:
            fd = os.open(path.name, _READ, dir_fd=parent)
        except FileNotFoundError:
            if missing:
                return False
            raise
        try:
            checked(fd)
            return True
        finally:
            os.close(fd)


def atomic_write(path, source, *, limit=MAX_TOTAL, exclusive=False):
    path = Path(path)
    with directory(path.parent, create=True) as parent:
        try:
            old = os.open(path.name, _READ, dir_fd=parent)
        except FileNotFoundError:
            pass
        else:
            try:
                checked(old)
                if exclusive:
                    raise FileExistsError('Backup already exists.')
            finally:
                os.close(old)
        name = '.restore-' + secrets.token_hex(16)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb') as target:
                os.fchmod(target.fileno(), 0o600)
                total = 0
                while chunk := source.read(CHUNK):
                    total += len(chunk)
                    if total > limit:
                        raise ValueError('Backup write exceeds size limit.')
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
            if exclusive:
                os.link(name, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(name, dir_fd=parent)
            else:
                os.replace(name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass


def add_file(archive, path, member, *, limit=MAX_SMALL, private=False):
    """Copy a bounded regular file from a checked descriptor, not a path reopen."""
    import zipfile
    with open_file(path, private=private, limit=limit) as source:
        info = zipfile.ZipInfo(member)
        info.create_system = 3
        info.external_attr = (stat.S_IFREG | 0o600) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        total = 0
        with archive.open(info, 'w', force_zip64=True) as target:
            while chunk := source.read(CHUNK):
                total += len(chunk)
                if total > limit:
                    raise ValueError('Backup source grew beyond size limit.')
                target.write(chunk)

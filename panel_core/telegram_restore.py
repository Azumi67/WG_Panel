import fcntl
import hashlib
import os
import re
import secrets
import stat
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from io import BytesIO

MAX_SIZE = 20 * 1024 * 1024
TTL = 900
MAX_PENDING = 4
REFERENCE = re.compile(r'[a-f0-9]{48}')
RUNTIME = Path('/run')


def spool(instance):
    digest = hashlib.sha256(os.fsencode(Path(instance).resolve())).hexdigest()[:24]
    path = RUNTIME / ('wgpanel-tg-restore-' + digest)
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RuntimeError('Unsafe Telegram restore storage.')
    return path


@contextmanager
def locked(instance):
    path = spool(instance)
    fd = os.open(path / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield path
    finally:
        os.close(fd)


def purge(path, now):
    count = 0
    for entry in path.iterdir():
        if not REFERENCE.fullmatch(entry.name) and not entry.name.startswith('.upload-'):
            continue
        info = entry.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RuntimeError('Unsafe Telegram restore entry.')
        if now - info.st_mtime >= TTL:
            entry.unlink()
        else:
            count += 1
    return count


def cleanup(instance):
    with locked(instance) as path:
        purge(path, time.time())


def stage(instance, data):
    if not 0 < len(data) <= MAX_SIZE or not zipfile.is_zipfile(BytesIO(data)):
        raise ValueError('Select a valid ZIP backup no larger than 20 MiB.')
    with locked(instance) as path:
        if purge(path, time.time()) >= MAX_PENDING:
            raise RuntimeError('Too many pending backup uploads. Open an existing restore or try again after expiry.')
        reference = secrets.token_hex(24)
        tmp = None
        try:
            with NamedTemporaryFile(dir=path, prefix='.upload-', delete=False) as handle:
                tmp = Path(handle.name)
                os.fchmod(handle.fileno(), 0o600)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path / reference)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
        return reference


def consume(instance, reference):
    if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
        raise FileNotFoundError
    with locked(instance) as path:
        purge(path, time.time())
        target = path / reference
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= MAX_SIZE:
                raise RuntimeError('Unsafe Telegram restore entry.')
            data = handle.read(MAX_SIZE + 1)
            if len(data) != info.st_size:
                raise RuntimeError('Telegram archive changed while reading.')
        target.unlink()
        return data

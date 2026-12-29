"""Read legacy %q-generated secret files as data, never as shell programs."""
import os
import shlex
import stat
import sys
from pathlib import Path

ALLOWED = {
    'docker-secrets.env': frozenset(('FLASK_SECRET_KEY','FERNET_KEY','API_KEY','SETUP_TOKEN','WG_FIELD_ENCRYPTION_KEY')),
    'docker-agent-secrets.env': frozenset(('API_KEY',)),
}


def secure_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o7022:
            raise RuntimeError('Unsafe container instance ownership or permissions.')
        os.fchmod(fd, 0o700)
    finally: os.close(fd)


def read_saved(path):
    path = Path(path)
    allowed = ALLOWED.get(path.name)
    if allowed is None: raise ValueError('Unsupported container secret file.')
    secure_directory(path.parent)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError: return {}
    with os.fdopen(fd, 'r', encoding='utf-8') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1 or info.st_mode & 0o7077 or info.st_size > 65536:
            raise RuntimeError('Unsafe persisted container secret file.')
        data = f.read(65537)
    if len(data) > 65536: raise ValueError('Container secret file exceeds size limit.')
    values = {}
    for line in data.splitlines():
        if not line: continue
        name, sep, raw = line.partition('=')
        if not sep or name not in allowed or name in values or raw.startswith("$'"):
            raise ValueError('Unsupported persisted secret format; review it offline.')
        parts = shlex.split(raw, comments=False, posix=True)
        if len(parts) != 1 or any(ord(c)<32 or ord(c)==127 for c in parts[0]):
            raise ValueError('Unsupported persisted secret value; review it offline.')
        values[name] = parts[0]
    return values


def main():
    try:
        if len(sys.argv) != 3 or sys.argv[1] not in ('read','directory'):
            raise ValueError('Invalid container secret reader arguments.')
        if sys.argv[1] == 'directory': secure_directory(Path(sys.argv[2]))
        else:
            for key, value in read_saved(Path(sys.argv[2])).items():
                print(key+'='+value)
    except (OSError, UnicodeError, ValueError, RuntimeError):
        
        print('Unsafe container state or unsupported secret file; review offline.', file=sys.stderr)
        return 78
    return 0

if __name__ == '__main__': raise SystemExit(main())

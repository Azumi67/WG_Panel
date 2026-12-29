"""Read-only local controller comparison, using the installer's fixed copy map.
Does not imply that one copy is newer, and never downloads or installs anything.
"""
import hashlib
import os
import stat
from pathlib import Path

COPY_MAP = {
    'content_protection.py': 'engine_base.py',
    'content_protection_engine.py': 'engine.py',
    'content_protection_peers.py': 'content_protection_peers.py',
    'content_protection_categories.py': 'content_protection_categories.py',
    'content_protection_adguard.py': 'content_protection_adguard.py',
    'content_protection_sources.py': 'content_protection_sources.py',
    'content_protection_doh.py': 'content_protection_doh.py',
    'adguard_host_preflight.py': 'adguard_host_preflight.py',
    'fetch_adguard_release.py': 'fetch_adguard_release.py',
}
LIMIT = 2 * 1024 * 1024


def fingerprint(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
            raise ValueError('Unsupported file')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            data = f.read(LIMIT + 1)
        after = os.fstat(fd)
        if len(data) != before.st_size or len(data) > LIMIT or before.st_mtime_ns != after.st_mtime_ns:
            raise ValueError('File changed during read')
        return hashlib.sha256(data).digest()
    finally:
        os.close(fd)


def compare_controller(source=None, installed=None):
    source = Path(source) if source is not None else Path(__file__).resolve().parents[1] / 'scripts'
    installed = Path(installed) if installed is not None else Path('/usr/local/lib/wgpanel-content-protection')
    try:
        if source.is_symlink() or installed.is_symlink():
            return 'unknown'
        if not installed.is_dir():
            return 'not_installed'
        if not (installed / 'engine.py').exists():
            return 'unknown'
        expected = {dest: fingerprint(source / src) for src, dest in COPY_MAP.items()}
        different = False
        for dest, digest in expected.items():
            try:
                different |= fingerprint(installed / dest) != digest
            except FileNotFoundError:
                different = True
        return 'different' if different else 'matching'
    except (OSError, ValueError):
        return 'unknown'

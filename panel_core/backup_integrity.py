import hashlib
import hmac
import json
import os
import re
import stat
import zipfile
import zlib
from pathlib import Path

MANIFEST = 'meta/integrity.json'
MAX_TOTAL = 2 * 1024**3
MAX_SMALL = 16 * 1024**2
MAX_ENTRIES = 10000
CHUNK = 1024**2


def _members(archive):
    infos = archive.infolist()
    if not infos or len(infos) > MAX_ENTRIES:
        raise ValueError('Invalid backup entry count.')
    seen = {}
    total = 0
    for info in infos:
        name = info.filename
        if (not name or '\\' in name or ':' in name or name.startswith('/') or
                any(part in ('', '.', '..') for part in name.rstrip('/').split('/')) or
                any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name) or name != info.orig_filename):
            raise ValueError('Unsafe backup entry path.')
        folded = name.rstrip('/').casefold()
        if folded in seen:
            raise ValueError('Duplicate backup entry.')
        seen[folded] = info.is_dir()
        mode = stat.S_IFMT(info.external_attr >> 16)
        if (mode not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG) or info.flag_bits & 1
                or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise ValueError('Unsupported backup entry type.')
        if info.is_dir():
            if info.file_size:
                raise ValueError('Invalid backup directory entry.')
            continue
        if name.startswith(('db/', 'instance/', 'wg/')) and name.count('/') != 1:
            raise ValueError('Unexpected nested backup entry.')
        total += info.file_size
        if total > MAX_TOTAL or info.file_size > (MAX_TOTAL if name.startswith('db/') else MAX_SMALL):
            raise ValueError('Backup exceeds inspection size limits.')
        yield info
    for name in seen:
        parts = name.split('/')
        if any(seen.get('/'.join(parts[:i])) is False for i in range(1, len(parts))):
            raise ValueError('Backup file conflicts with a directory.')


def _digest(archive, info):
    digest = hashlib.sha256()
    size = 0
    with archive.open(info) as source:
        while True:
            data = source.read(CHUNK)
            if not data:
                break
            size += len(data)
            if size > info.file_size:
                raise ValueError('Invalid backup entry length.')
            digest.update(data)
    if size != info.file_size:
        raise ValueError('Invalid backup entry length.')
    return {'size': size, 'sha256': digest.hexdigest()}


def add_integrity(archive):
    entries = {i.filename: _digest(archive, i) for i in _members(archive)}
    if MANIFEST in entries:
        raise ValueError('Backup already has an integrity manifest.')
    manifest = json.dumps({'version': 1, 'entries': entries}, separators=(',', ':')).encode()
    if (len(archive.infolist()) >= MAX_ENTRIES or len(manifest) > MAX_SMALL
            or sum(item['size'] for item in entries.values()) + len(manifest) > MAX_TOTAL):
        raise ValueError('Backup exceeds inspection size limits including integrity manifest.')
    archive.writestr(MANIFEST, manifest)


def strict_json(source):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate backup JSON key.')
            result[key] = value
        return result
    def invalid(_value):
        raise ValueError('Invalid backup JSON number.')
    def finite_float(value):
        import math
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('Invalid backup JSON number.')
        return number
    return json.load(source, object_pairs_hook=pairs, parse_constant=invalid, parse_float=finite_float)


def verify_archive(archive):
    try:
        entries = {i.filename: _digest(archive, i) for i in _members(archive) if i.filename != MANIFEST}
        if MANIFEST not in archive.namelist():
            return 'legacy-crc-checked'
        with archive.open(MANIFEST) as source:
            manifest = strict_json(source)
        if not isinstance(manifest, dict) or type(manifest.get('version')) is not int or manifest.get('version') != 1 or not isinstance(manifest.get('entries'), dict):
            raise ValueError('Invalid backup integrity manifest.')
        expected = manifest['entries']
        if set(expected) != set(entries):
            raise ValueError('Backup integrity manifest does not match archive contents.')
        for name, actual in entries.items():
            item = expected[name]
            if (not isinstance(item, dict) or type(item.get('size')) is not int or item.get('size') != actual['size'] or
                    not isinstance(item.get('sha256'), str) or
                    not re.fullmatch(r'[0-9a-f]{64}', item['sha256']) or
                    not hmac.compare_digest(item['sha256'], actual['sha256'])):
                raise ValueError('Backup checksum verification failed.')
        return 'sha256-checked'
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, NotImplementedError, UnicodeError, zlib.error) as exc:
        raise ValueError('Backup archive is damaged or unreadable.') from exc


def destination(root, tail):
    from panel_core.backup_storage import check_destination
    root = Path(root)
    if (not tail or Path(tail).name != tail or tail in ('.', '..') or '\\' in tail
            or ':' in tail or any(ord(c) < 32 or ord(c) == 127 for c in tail)):
        raise ValueError('Unsafe restore destination.')
    dest = root / tail
    
    if root.exists() or root.is_symlink():
        check_destination(dest)
    return dest


from panel_core.backup_storage import atomic_write


def validate_restore_files(archive):
    from panel_core.awg_backup import inspect as inspect_awg
    try:
        inspect_awg(archive)
        from panel_core.node_awg_backup import inspect_panel
        inspect_panel(archive)
    except (RuntimeError, TypeError, KeyError, UnicodeError) as exc:
        raise ValueError('Invalid AWG backup configuration.') from exc
    for info in _members(archive):
        if info.filename.startswith('instance/'):
            name = info.filename
            if not name.endswith(('.json', '.jsonl')):
                raise ValueError('Unsupported instance restore file.')
            with archive.open(info) as source:
                if name.endswith('.json'):
                    strict_json(source)
                else:
                    for line in source:
                        if line.strip():
                            import io
                            strict_json(io.BytesIO(line))


def validate_sqlite(path):
    import sqlite3
    from contextlib import closing
    try:
        with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as connection:
            if connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise ValueError('SQLite backup integrity check failed.')
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {'peer', 'interface_config'}.issubset(tables):
                raise ValueError('SQLite backup is not a WG Panel database.')
    except sqlite3.Error as exc:
        raise ValueError('SQLite backup cannot be read.') from exc

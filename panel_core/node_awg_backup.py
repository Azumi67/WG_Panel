"""Collect and validate node AWG snapshots independently of the local catalog."""
import json
import re
from io import BytesIO
from zipfile import ZipFile, ZIP_DEFLATED
from agent import awg_interfaces as awg, protocols
from panel_core import awg_backup, backup_integrity

META = 'meta/node-awg.json'
TEST_FILES = ('config.json', 'private.key')


def validate_test(name, files):
    record = json.loads(files['config.json'])
    if not isinstance(record, dict) or set(record) != {'name', 'address', 'port', 'generation'}:
        raise ValueError('Invalid AWG test record.')
    clean = awg.validate(record)
    if clean['name'] != name or record['generation'] not in protocols.RELEASES:
        raise ValueError('Invalid AWG test interface identity.')
    if not awg_backup.key_valid(files['private.key'].decode('ascii').strip()):
        raise ValueError('Invalid AWG test interface key.')
    return record


def collect(archive):
    """Caller holds deployment and node operation locks. Test peers are ephemeral."""
    if not (protocols.ROOT/'interfaces').exists():
        archive.writestr(META, json.dumps({'version': 1, 'test_interfaces': []}))
        return
    if protocols.job_active():
        raise RuntimeError('AWG maintenance in progress.')
    if any(awg.directory().glob('.delete-*')) or any(awg.directory().glob('.customer-operation-*')):
        raise RuntimeError('Interrupted AWG deletion requires review.')
    awg_backup.collect(archive)
    tests = []
    for record in awg.records():
        if record.get('managed'):
            continue
        name = record['name']
        files = {f: awg_backup.private_bytes(awg.directory()/name/f) for f in TEST_FILES}
        validate_test(name, files)
        for f, raw in files.items():
            archive.writestr(f'awg-test/{name}/{f}', raw)
        tests.append({'name': name, 'generation': record['generation'], 'runtime_peers_included': False})
    archive.writestr(META, json.dumps({'version': 1, 'test_interfaces': tests}))


def inspect(archive):
    managed = awg_backup.inspect(archive)
    names = set(archive.namelist())
    members = {n for n in names if n.startswith('awg-test/')}
    if META not in names:
        if members or managed:
            raise ValueError('Missing node AWG inventory.')
        return {'supported': False, 'managed': [], 'test': []}
    meta = json.loads(archive.read(META))
    if not isinstance(meta, dict) or meta.get('version') != 1 or not isinstance(meta.get('test_interfaces'), list):
        raise ValueError('Invalid node AWG inventory.')
    seen = {row['name'] for row in managed}
    expected = set(); tests = []
    for row in meta['test_interfaces']:
        if not isinstance(row, dict) or row.get('runtime_peers_included') is not False:
            raise ValueError('Invalid node AWG test inventory.')
        name = awg.name_of(row.get('name'))
        paths = {f: f'awg-test/{name}/{f}' for f in TEST_FILES}
        if name in seen or not set(paths.values()) <= members:
            raise ValueError('Duplicate or incomplete node AWG test interface.')
        record = validate_test(name, {f: archive.read(path) for f, path in paths.items()})
        if record['generation'] != row.get('generation'):
            raise ValueError('Node AWG test generation mismatch.')
        seen.add(name); expected.update(paths.values())
        tests.append({'name': name, 'generation': record['generation'], 'runtime_peers_included': False})
    if expected != members:
        raise ValueError('Unexpected node AWG test archive entries.')
    return {'supported': True, 'managed': managed, 'test': tests}


def members(archive):
    return [n for n in archive.namelist() if n in (META, awg_backup.META) or n.startswith(('awg/', 'awg-test/'))]


def copy_to_panel(source, destination, node_id):
    result = inspect(source)
    if result['supported']:
        for name in members(source):
            destination.writestr(f'nodes/{int(node_id)}/{name}', source.read(name))
    return result


def inspect_panel(archive):
    groups = {}
    for name in archive.namelist():
        match = re.fullmatch(r'nodes/([1-9][0-9]*)/(.+)', name)
        if match and (match[2] in (META, awg_backup.META) or match[2].startswith(('awg/', 'awg-test/'))):
            groups.setdefault(int(match[1]), []).append((name, match[2]))
    result = []
    for node_id, entries in sorted(groups.items()):
        # Reuse the existing strict AWG archive validator with paths relative to the node.
        buf = BytesIO()
        with ZipFile(buf, 'w', ZIP_DEFLATED) as nested:
            for path, relative in entries:
                nested.writestr(relative, archive.read(path))
        with ZipFile(buf) as nested:
            data = inspect(nested)
        result.append(dict(data, node_id=node_id, restore_mode='offline_review'))
    return result

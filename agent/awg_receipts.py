import hashlib
import json
import re
import stat

from agent import awg_interfaces as awg
from panel_core.awg_backup import private_bytes

CAPABILITY = 'awg-mutation-receipt-v1'
MUTATIONS = ('add', 'enable', 'disable', 'delete')


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{32}', value):
        raise ValueError('Invalid AWG operation identifier.')
    return value


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def path(record):
    return awg.directory()/awg.name_of(record['name'])/'.last-customer-operation.json'


def read(record):
    try:
        raw = private_bytes(path(record))
    except FileNotFoundError:
        return None
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get('state') not in ('pending','confirmed'):
        raise RuntimeError('Invalid AWG operation receipt; offline review required.')
    identifier(value.get('id'))
    return value


def history_path(record, operation_id, create=False):
    folder = path(record).parent/'.customer-receipt-history'
    if create:
        try:
            folder.mkdir(mode=0o700)
            awg.sync_directory(folder.parent)
        except FileExistsError:
            pass
    try:
        info = folder.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError('Unsafe AWG operation history directory.')
    return folder/identifier(operation_id)


def retired(record, operation_id):
    item = history_path(record, operation_id)
    if item is None:
        return False
    try:
        previous = json.loads(private_bytes(item))
    except FileNotFoundError:
        return False
    if not isinstance(previous,dict) or previous.get('id') != operation_id:
        raise RuntimeError('Invalid AWG operation history; offline review required.')
    return True


def write(record, value):
    previous = read(record)
    if previous and previous['id'] != value['id']:
        target = history_path(record, previous['id'], create=True)
        content = json.dumps(previous, sort_keys=True, allow_nan=False)+'\n'
        try:
            awg.put(target, content, 0o600)
        except FileExistsError:
            if private_bytes(target).decode() != content:
                raise RuntimeError('AWG operation history conflict; offline review required.')
    awg.atomic_replace(path(record), json.dumps(value, sort_keys=True, allow_nan=False)+'\n', 0o600)


def lookup(record, operation_id, digest, verify):
    identifier(operation_id)
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('Invalid AWG operation fingerprint.')
    row = read(record)
    if not row or row['id'] != operation_id or row.get('digest') != digest:
        return {'state':'unknown'}
    result = row.get('result')
    if not isinstance(result, dict) or not row.get('state_digest') or verify(result) != row['state_digest']:
        return {'state':'unknown'}
    if row['state'] == 'pending':
        try:
            write(record, dict(row, state='confirmed'))
        except OSError:
            return {'state':'unknown'}
    return {'state':'confirmed','operation_id':operation_id,'result':result}


def execute(record, data, apply, verify, preflight=None):
    import uuid
    operation_id = identifier(data['operation_id']) if 'operation_id' in data else uuid.uuid4().hex
    digest = fingerprint(data)
    previous = read(record)
    if previous and previous['id'] == operation_id:
        result = lookup(record, operation_id, digest, verify)
        if result['state'] == 'confirmed':
            return result['result']
        raise RuntimeError('AWG operation outcome uncertain; do not replay.')
    if previous and previous['state'] == 'pending':
        raise RuntimeError('Previous AWG operation outcome uncertain; offline reconciliation required.')
    if retired(record, operation_id):
        raise RuntimeError('AWG operation was superseded; do not replay. Offline reconciliation required.')
    if preflight is not None:
        preflight(record, data)
    row = {'id':operation_id,'digest':digest,'state':'pending'}
    write(record,row)
    response = apply(record,data)
    state_digest = verify(response)
    if not state_digest:
        raise RuntimeError('AWG mutation state could not be confirmed.')
    candidate = dict(row, result=response, state_digest=state_digest)
    write(record, candidate)
    write(record, dict(candidate, state='confirmed'))
    return response

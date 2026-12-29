"""Private, controller-local deployment journal, consumed by the provision service.
Interrupted mutations are never replayed. The host controller owns rollback."""
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ACTIONS = frozenset(('apply', 'master-pause', 'master-resume', 'disable', 'rollback', 'confirm', 'clear-paused','policy-pause','policy-resume','policy-discard'))
ACTIVE = frozenset(('queued', 'running'))
MAX_WAIT = 300
MAX_RECORDS = 128
ID = re.compile(r'[a-f0-9]{32}')
HOST = re.compile(r'(?:local|[1-9][0-9]{0,9})')


class Busy(ValueError):
    pass


def directory(instance):
    path = Path(instance) / 'adguard-operations'
    path.mkdir(mode=0o700, exist_ok=True, parents=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise RuntimeError('Unsafe AdGuard operation directory.')
    return path


@contextmanager
def lock(path, name, *, nonblocking=False):
    fd = os.open(path / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise RuntimeError('Unsafe AdGuard operation lock.')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        except BlockingIOError:
            raise Busy('Another protection operation is running. Refresh before retrying.') from None
        yield
    finally:
        os.close(fd)


def write(path, row):
    fd, tmp = tempfile.mkstemp(prefix='.operation-', dir=path)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(row, stream, separators=(',', ':'), allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path / (row['id'] + '.json'))
        fd = os.open(path, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def read(path, jid):
    if not ID.fullmatch(str(jid)):
        raise ValueError('Invalid operation identifier.')
    try:
        fd = os.open(path / (jid + '.json'), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 512*1024:
            raise RuntimeError('Unsafe operation record.')
        row = json.load(stream)
    if row.get('id') != jid:
        raise RuntimeError('Invalid operation record.')
    return row


def records(path):
    return [read(path, p.stem) for p in path.glob('*.json') if ID.fullmatch(p.stem)]


def public(row):
    return {k: row[k] for k in ('id', 'host', 'action', 'state', 'stage', 'message', 'created', 'updated')} if row else None


def latest(instance, host=None, jid=None):
    path = directory(instance)
    with lock(path, 'journal.lock'):
        if jid:
            return public(read(path, jid))
        rows = [r for r in records(path) if r and (host is None or r['host'] == host)]
        # Active work takes priority over history, including after reload.
        return public(max(rows, key=lambda r: (r['state'] in ACTIVE, r['created']), default=None))


def removal_intent(action, payload):
    """Panel-only acknowledgement of the exact policy and saved definition."""
    if 'remove_policy' not in payload:
        return None
    intent = payload['remove_policy']
    if action not in ('apply', 'disable', 'clear-paused', 'policy-discard') or not isinstance(intent, dict) or set(intent) != {'name', 'definition'}:
        raise ValueError('Invalid policy removal request.')
    name, definition = intent['name'], intent['definition']
    if not isinstance(name, str) or not name.strip() or len(name) > 60 or name != name.strip() or any(ord(c) < 32 for c in name):
        raise ValueError('Invalid policy removal name.')
    if definition is not None and (not isinstance(definition, dict) or set(definition) != {'id', 'revision'}
        or definition.get('id') != hashlib.sha256(name.casefold().encode()).hexdigest()[:48]
        or not isinstance(definition.get('revision'), str) or not re.fullmatch(r'[a-f0-9]{64}', definition['revision'])):
        raise ValueError('Invalid saved policy revision.')
    if action == 'policy-discard':
        if payload.get('name') != name:
            raise ValueError('Paused policy identity changed.')
    else:
        profiles = payload.get('profiles')
        if not isinstance(profiles, list) or (action != 'apply' and profiles) or any(
            not isinstance(profile, dict) or not isinstance(profile.get('name'), str) or profile['name'].strip().casefold() == name.casefold()
            for profile in profiles
        ):
            raise ValueError('Removal request still contains the selected policy.')
    return intent


def removal_confirmed(intent, result):
    if result.get('version') != 5 or result.get('pending_until') or result.get('ready') is not True:
        return False
    for field in ('profiles', 'paused_profiles', 'individual_paused'):
        rows = result.get(field)
        if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get('name'), str)
            or row['name'].strip().casefold() == intent['name'].casefold() for row in rows):
            return False
    return True


def submit(instance, jid, host, action, payload, actor, target):
    if not ID.fullmatch(jid) or not HOST.fullmatch(host) or action not in ACTIONS or not isinstance(payload, dict):
        raise ValueError('Invalid protection operation.')
    removal_intent(action, payload)
    raw = json.dumps([host, action, payload, actor, target], sort_keys=True, separators=(',', ':'), allow_nan=False)
    if len(raw.encode()) > 68*1024:
        raise ValueError('Protection request exceeds the operation limit.')
    digest = hashlib.sha256(raw.encode()).hexdigest()
    path = directory(instance)
    with lock(path, 'journal.lock'):
        previous = read(path, jid)
        if previous:
            if previous['digest'] != digest:
                raise Busy('Operation identifier already used. Check the original operation.')
            return public(previous)
        rows = records(path)
        if any(r['host'] == host and r['state'] in ACTIVE for r in rows):
            raise Busy('This host already has a pending operation. Check its status.')
        # Bounded history; keep active records and recent terminal results.
        terminal = sorted((r for r in rows if r['state'] not in ACTIVE), key=lambda r:r['updated'])
        while terminal and (len(rows) >= MAX_RECORDS or terminal[0]['updated'] < time.time()-86400):
            old = terminal.pop(0)
            (path / (old['id']+'.json')).unlink()
            rows.remove(old)
        if len(rows) >= MAX_RECORDS:
            raise Busy('Protection queue is full. Check existing operations.')
        now = time.time()
        row = dict(id=jid, host=host, action=action, payload=payload, actor=actor, target=target,
                   digest=digest, state='queued', stage='queued', message='Waiting for the protection worker.',
                   created=now, updated=now)
        write(path, row)
        return public(row)


def update(path, row, state, stage, message):
    row.update(state=state, stage=stage, message=message, updated=time.time())
    if state not in ACTIVE:
        for key in ('payload', 'actor', 'target'):
            row.pop(key, None)
    write(path, row)


def recover(path):
    with lock(path, 'journal.lock'):
        for row in records(path):
            if row['state'] == 'running':
                update(path, row, 'review', 'interrupted', 'Worker interrupted. Check host status and recover any staged deployment before retrying.')


def claim(path):
    with lock(path, 'journal.lock'):
        for row in sorted(records(path), key=lambda r:r['created']):
            if row['state'] != 'queued':
                continue
            if time.time()-row['created'] > MAX_WAIT:
                update(path, row, 'rejected', 'expired', 'Request expired before starting. Refresh and submit again.')
                continue
            update(path, row, 'running', 'authorization', 'Rechecking administrator and host authorization.')
            return row
    return None


def actor_snapshot(account, app, session):
    from panel_core.auth_security import session_valid, session_binding
    if not account or not session_valid(session, account, app.secret_key):
        raise ValueError('Administrator session expired.')
    # Store a hash of the binding, not reusable session credentials.
    return {'id': account.id, 'binding': hashlib.sha256(session_binding(account, app.secret_key).encode()).hexdigest(),
            'until': session['admin_until']}


def actor_valid(account, app, actor):
    from panel_core.auth_security import session_binding
    return bool(account and account.id == actor['id'] and time.time() < actor['until'] and
                hashlib.sha256(session_binding(account, app.secret_key).encode()).hexdigest() == actor['binding'])


def target_identity(host):
    from models import Node
    from urllib.parse import urlsplit
    if host == 'local':
        return 'local'
    node = Node.query.filter_by(id=int(host), enabled=True).first()
    if not node or urlsplit(node.base_url).scheme != 'https':
        raise ValueError('Select an enabled, verified HTTPS node.')
    return hashlib.sha256(json.dumps([node.id, node.base_url, node.api_key], separators=(',', ':')).encode()).hexdigest()


def run(app, stop):
    from models import db, AdminAccount
    from routes.content_protection import _target
    from routes.adguard_policy_definitions import verify_removal_definition
    from reseller_portal.worker_supervision import pulse
    path = directory(app.instance_path)
    # Provision-role single-process lock plus dedicated journal consumer lock.
    with lock(path, 'consumer.lock', nonblocking=True):
        recover(path)
        while not stop.is_set():
            row = None
            try:
                pulse()
                row = claim(path)
                if row:
                    with app.test_request_context('/api/content-protection/'+row['action']):
                        try:
                            account = AdminAccount.query.first()
                            valid = actor_valid(account, app, row['actor']) and target_identity(row['host']) == row['target']
                            db.session.remove()
                            if not valid:
                                with lock(path, 'journal.lock'):
                                    update(path, row, 'rejected', 'authorization', 'Administrator or selected host changed. No deployment started.')
                            else:
                                with lock(path, 'journal.lock'):
                                    update(path, row, 'running', 'host', 'Controller is validating and applying the requested change. Waiting for its result.')
                                intent = removal_intent(row['action'], row['payload'])
                                if intent:
                                    try:
                                        verify_removal_definition(row['host'], intent)
                                    except ValueError as exc:
                                        with lock(path, 'journal.lock'):
                                            update(path, row, 'rejected', 'authorization', str(exc))
                                        continue
                                    finally:
                                        db.session.remove()
                                payload = {k:v for k,v in row['payload'].items() if k != 'remove_policy'}
                                response, code = _target(row['action'], payload, row['host'], operation_id=row['id'])
                                result = response.get_json(silent=True) or {}
                                ok = code == 200 and result.get('ok') is True and not result.get('pending_until')
                                message = ('Controller reported completion. Refresh host status.' if ok else
                                           'Controller did not confirm completion. Refresh host status and review before retrying. '+str(result.get('error',''))[:240])
                                if intent and ok:
                                    if not removal_confirmed(intent, result):
                                        ok = False
                                        message = 'Host removal was not confirmed. The saved definition was retained. Refresh before retrying.'
                                    else:
                                        try:
                                            verify_removal_definition(row['host'], intent, delete=True)
                                            message = 'Policy and saved definition removed. Host status confirmed.'
                                        except ValueError:
                                            ok = False
                                            message = 'Host assignment removed. The saved definition changed during removal and was retained. Refresh to review it.'
                                with lock(path, 'journal.lock'):
                                    update(path, row, 'completed' if ok else 'review', 'reported', message)
                        finally:
                            db.session.remove()
            except Exception as exc:
                app.logger.warning('AdGuard operation worker: %s', type(exc).__name__)
                if row:
                    try:
                        with lock(path, 'journal.lock'):
                            update(path, row, 'review', 'uncertain', 'Operation result unavailable. Verify host status before retrying.')
                    except Exception:
                        # Fail the supervised worker: startup recovery must handle this journal.
                        raise
            stop.wait(1 if row else 2)

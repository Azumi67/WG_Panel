"""Last-confirmed named assignment references; no host writes or automatic replay.

A reference is pinned to a saved definition revision and the actual owned
configuration identity. Host observation remains the authority for live state.
"""
import hashlib
import json
from collections import defaultdict
from models import db, Peer
from .models import Ownership, Setting
from . import service as s
from routes.adguard_policy_definitions import definition_revision


def reference(ident, value):
    return {'id': ident, 'revision': definition_revision(value), 'name': value['name']}


def check_reference(account, ref, preset, categories):
    from .adguard_templates import resolve
    if not isinstance(ref, dict) or set(ref) != {'id', 'revision', 'name'}:
        raise ValueError('Invalid policy reference.')
    value = resolve(account, ref['id'])
    if reference(ref['id'], value) != ref or value['preset'] != preset or sorted(value['categories']) != sorted(categories):
        raise ValueError('Saved protection changed. Review the current definition and submit again.')
    return value


def membership_key(account_id, peer_id):
    return f'ag10:member:{account_id}:{peer_id}'


def identity(ownership, peer):
    iface = peer.iface
    if not iface:
        return None
    payload = [ownership.id, ownership.account_id, peer.id, peer.public_key,
               iface.id, iface.public_key, iface.name, iface.node_id]
    return hashlib.sha256(json.dumps(payload, separators=(',', ':')).encode()).hexdigest()


def remember(account, groups, ref):
    """Called only after all selected hosts confirm an assignment.

    Clear references for explicit preset changes, including Inherit. Never infer
    a name from a preset (several templates can have identical filters).
    """
    items = {x['configuration_id']: x for rows in groups.values() for x in rows}
    if not items:
        return
    pairs = (db.session.query(Ownership, Peer).join(Peer, Peer.id == Ownership.peer_id)
             .filter(Ownership.account_id == account.id, Ownership.deleted.is_(False),
                     Peer.id.in_(items)).all())
    if len(pairs) != len(items):
        raise ValueError('Protection membership targets changed after application.')
    for own, peer in pairs:
        token = identity(own, peer)
        if token is None or peer.public_key != items[peer.id]['public_key'] or peer.iface_id != items[peer.id]['interface_id']:
            raise ValueError('Protection membership identity changed after application.')
        key = membership_key(account.id, peer.id)
        if ref is None:
            row = db.session.get(Setting, key)
            if row is not None:
                db.session.delete(row)
        else:
            s.put(key, {**ref, 'identity': token})


def require_members(account, groups, ref):
    """Reconciliation may not silently take over newly added or reassigned peers."""
    items = {x['configuration_id']: x for rows in groups.values() for x in rows}
    pairs = (db.session.query(Ownership, Peer).join(Peer, Peer.id == Ownership.peer_id)
             .filter(Ownership.account_id == account.id, Ownership.deleted.is_(False),
                     Peer.id.in_(items)).all())
    if not items or len(pairs) != len(items):
        raise ValueError('Membership changed. Refresh the template and review its customers.')
    for own, peer in pairs:
        row = s.setting(membership_key(account.id, peer.id))
        if not isinstance(row, dict) or row.get('id') != ref['id'] or row.get('identity') != identity(own, peer):
            raise ValueError('Membership changed. Refresh the template and review its customers.')


def summarize_memberships(pairs, saved, definitions):
    """Pure grouping: never expand a partially linked subscription implicitly."""
    grouped = defaultdict(list)
    for own, peer in pairs:
        target = ('subscriptions', own.subscription_id) if own.subscription_id else ('peers', peer.id)
        row = saved.get(peer.id)
        grouped[target].append(row if isinstance(row, dict) and row.get('identity') == identity(own, peer) else None)
    result = defaultdict(lambda: {'configurations': 0, 'targets': [], 'partial': 0, 'outdated': 0})
    for (kind, ident), rows in grouped.items():
        ids = {row.get('id') for row in rows if row and row.get('id') in definitions}
        for pid in ids:
            linked = [row for row in rows if row and row.get('id') == pid]
            entry = result[pid]
            entry['configurations'] += len(linked)
            revision = definition_revision(definitions[pid])
            entry['outdated'] += sum(row.get('revision') != revision for row in linked)
            if len(linked) == len(rows):
                entry['targets'].append({'kind': kind, 'id': ident})
            else:
                entry['partial'] += 1
    return dict(result)


def summaries(account, definitions):
    if not definitions:
        return {}
    permissions = set(account.spec.get('permissions', []))
    allowed = account.spec.get('interfaces', [])
    pairs = (db.session.query(Ownership, Peer).join(Peer, Peer.id == Ownership.peer_id)
             .filter(Ownership.account_id == account.id, Ownership.deleted.is_(False)).order_by(Peer.id).limit(5001).all())
    if len(pairs) > 5000:
        return None  
    pairs = [(o,p) for o,p in pairs if ('subscriptions' if o.subscription_id else 'peers') in permissions]
    
    lookup = {membership_key(account.id,p.id):p.id for o,p in pairs if p.iface_id in allowed}
    values = {}
    keys = list(lookup)
    for start in range(0,len(keys),500):
        for row in Setting.query.filter(Setting.key.in_(keys[start:start+500])).all():
            values[lookup[row.key]] = row.value
    return summarize_memberships(pairs, values, definitions)

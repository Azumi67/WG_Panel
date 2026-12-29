"""Exclusive reseller grants. Account specs are authoritative; no destructive migration.
All grant writers must serialize with claim_lock() until their DB transaction commits.
Existing conflicting grants are visible to admins and cannot provision or delegate.
"""
import hashlib
import time
from collections import defaultdict
from sqlalchemy import text
from models import db, InterfaceConfig, Peer
from .models import Account, Ownership


def claim_lock():
    dialect = db.engine.dialect.name
    if dialect == 'postgresql':
        key = int.from_bytes(hashlib.sha256(b'wg-reseller-exclusive-interfaces-v1').digest()[:8], 'big', signed=True)
        deadline = time.monotonic() + 5
        while not db.session.execute(text('SELECT pg_try_advisory_xact_lock(:key)'), {'key': key}).scalar():
            if time.monotonic() >= deadline:
                raise ValueError('Interface assignment is busy. Refresh and retry.')
            time.sleep(.05)
    elif dialect == 'sqlite':
        conn = db.session.connection()
        if not conn.connection.driver_connection.in_transaction:
            conn.exec_driver_sql('BEGIN IMMEDIATE')
    else:
        raise ValueError('Exclusive interface assignment requires PostgreSQL or SQLite.')


def identity(iface):
    
    node = iface.node_id or None
    name = iface.name
    prefix, sep, suffix = name.partition(':')
    if node and sep and prefix == 'n'+str(node):
        name = suffix
    return (node, name)


def inventory():
    interfaces = {i.id: i for i in InterfaceConfig.query.all()}
    owners = defaultdict(dict)
    accounts = db.session.query(Account.id, Account.username, Account.spec).filter(Account.state != 'deleted').all()
    for aid, username, spec in accounts:
        for iid in (spec or {}).get('interfaces', []):
            if iid in interfaces:
                owners[identity(interfaces[iid])][aid] = username
    
    rows = (db.session.query(Ownership.account_id, Peer.iface_id, Account.username)
            .join(Peer, Peer.id == Ownership.peer_id).join(Account, Account.id == Ownership.account_id)
            .filter(Ownership.deleted.is_(False), Account.state != 'deleted').distinct().all())
    for aid, iid, username in rows:
        if iid in interfaces:
            owners[identity(interfaces[iid])][aid] = username
    return interfaces, owners


def conflicts(interface_ids, account_id=None):
    interfaces, owners = inventory()
    result = []
    for iid in sorted(set(interface_ids)):
        iface = interfaces.get(iid)
        if not iface:
            raise ValueError('A selected interface is no longer available.')
        other = {aid: name for aid, name in owners[identity(iface)].items() if aid != account_id}
        if other:
            result.append((iface.name, other))
    return result


def ensure_available(interface_ids, account_id=None, *, admin=False):
    found = conflicts(interface_ids, account_id)
    if found:
        if admin:
            detail = '; '.join(name + ' → ' + ', '.join(f'{user} (#{aid})' for aid,user in sorted(owners.items())) for name,owners in found)
            raise ValueError('Interface already assigned to another reseller: ' + detail + '. Choose a free interface or resolve the existing assignment first.')
        raise ValueError('An interface is reserved for another reseller or has conflicting ownership. Contact the administrator.')


def options(account_id=None):
    interfaces, owners = inventory()
    return [dict(id=i.id, name=i.name, node_id=i.node_id, owners=owners[identity(i)],
                 other=any(aid != account_id for aid in owners[identity(i)]),
                 conflict=len(owners[identity(i)]) > 1)
            for i in sorted(interfaces.values(), key=lambda x: (x.node_id or 0, x.name))]


def update_grants(account, ids):
    claim_lock()
    ids = sorted(set(ids))
    if not ids:
        raise ValueError('Select at least one interface for the reseller.')
    ensure_available(ids, account.id, admin=True)
    owned = (db.session.query(Peer.iface_id).join(Ownership, Ownership.peer_id == Peer.id)
             .filter(Ownership.account_id == account.id, Ownership.deleted.is_(False)).distinct().all())
    if any(iid not in ids for iid, in owned):
        raise ValueError('An interface still contains this reseller’s customers. Migrate or remove them before releasing the interface.')
    if ids != sorted(set(account.spec.get('interfaces', []))):
        from . import renewal
        for iid in set(account.spec.get('interfaces',[]))-set(ids):
            from .service import put
            put(f'reseller_adguard_default:{account.id}:{iid}',{})
        renewal.remember(account, interfaces=ids)
        account.spec = {**account.spec, 'interfaces': ids}
        account.session_version += 1

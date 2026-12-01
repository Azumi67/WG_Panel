from contextlib import contextmanager


@contextmanager
def deletion_guard():
    from models import db
    from reseller_portal import service
    db.session.rollback()
    if db.engine.dialect.name == 'postgresql':
        from reseller_portal.network_locks import postgres_network_operation
        lock = postgres_network_operation(db.engine, interface_ids=None, wait_seconds=15)
    else:
        lock = service._operation_lock('reseller-transaction.lock', wait_seconds=15)
    with lock:
        try:
            yield
        except BaseException:
            db.session.rollback()
            raise


def annotate_inventory(result):
    from models import InterfaceConfig, Peer, SubscriptionPeer, db
    from panel_core.awg_runtime import is_awg_iface
    from sqlalchemy import func
    rows = [r for r in result.get('interfaces', []) if r.get('managed')]
    names = [r['name'] for r in rows]
    interfaces = {i.name:i.id for i in InterfaceConfig.query.filter(InterfaceConfig.name.in_(names)).all() if is_awg_iface(i)} if names else {}
    ids = list(interfaces.values())
    counts = dict(db.session.query(Peer.iface_id,func.count(Peer.id)).filter(Peer.iface_id.in_(ids)).group_by(Peer.iface_id).all()) if ids else {}
    links = dict(db.session.query(Peer.iface_id,func.count(SubscriptionPeer.id)).join(SubscriptionPeer,SubscriptionPeer.peer_id==Peer.id).filter(Peer.iface_id.in_(ids)).group_by(Peer.iface_id).all()) if ids else {}
    for row in rows:
        row['peer_count'] = counts.get(interfaces.get(row['name']),0)
        row['subscription_link_count'] = links.get(interfaces.get(row['name']),0)


def prepare_catalog_delete(iface):
    from models import db, Peer, Subscription, SubscriptionPeer
    from reseller_portal.models import Account, Plan, Order, CustomerProfile, ProvisionJob
    from reseller_portal.queue_scheduler import EXECUTION_STATES
    iid = iface.id
    # A paid/pending order must not silently change its purchased entitlement.
    if any(iid in (order.spec or {}).get('interfaces',[]) for order in Order.query.filter_by(state='pending').all()):
        raise RuntimeError('A pending reseller purchase includes this interface. Resolve that order before deleting the interface.')
    # A worker may be between external staging and database commit. Do not delete underneath it.
    if ProvisionJob.query.filter(ProvisionJob.state.in_(EXECUTION_STATES)).first():
        raise RuntimeError('A provisioning operation is running. Retry after it completes.')
    peers = Peer.query.filter_by(iface_id=iid).all()
    peer_ids = [p.id for p in peers]
    links = SubscriptionPeer.query.filter(SubscriptionPeer.peer_id.in_(peer_ids)).all() if peer_ids else []
    subscription_ids = {link.subscription_id for link in links}

    def finalize():
        try:
            # Use ORM deletion so short links, events, subscription links and reseller ownership/usage hooks run.
            for peer in peers:
                db.session.delete(peer)
            db.session.flush()
            for sid in subscription_ids:
                sub = db.session.get(Subscription,sid)
                if sub and not SubscriptionPeer.query.filter_by(subscription_id=sid).first():
                    sub.enabled = False
            for cls in (Account, Plan):
                for obj in cls.query.with_for_update().all():
                    spec = dict(obj.spec or {})
                    if iid not in spec.get('interfaces',[]):
                        continue
                    spec['interfaces'] = [i for i in spec['interfaces'] if i != iid]
                    obj.spec = spec
                    if cls is Plan and not spec['interfaces']:
                        obj.active = False
            for profile in CustomerProfile.query.with_for_update().all():
                options = dict(profile.options or {})
                if iid in options.get('interfaces',[]):
                    options['interfaces'] = [i for i in options['interfaces'] if i != iid]
                    profile.options = options
            db.session.delete(iface)
            db.session.commit()
        except BaseException:
            db.session.rollback()
            raise
    return finalize

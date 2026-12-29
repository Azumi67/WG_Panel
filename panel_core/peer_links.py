import secrets


def add_new_peer_link(session, peer, model):
    if not peer.id:
        raise ValueError('Persist the peer before creating its portal link.')
    link = model(peer_id=peer.id, token=secrets.token_urlsafe(32))
    session.add(link)
    return link


def repair_missing_peer_links(db, peer_model, link_model, batch_size=250, max_batches=None):
    created = 0
    cursor = 0
    batches = 0
    while max_batches is None or batches < max_batches:
        try:
            rows = (db.session.query(peer_model.id).outerjoin(link_model, link_model.peer_id == peer_model.id)
                    .filter(link_model.id.is_(None), peer_model.id > cursor)
                    .order_by(peer_model.id).limit(batch_size).all())
            if not rows:
                db.session.rollback()
                return created
            for (peer_id,) in rows:
                cursor = peer_id
                peer = db.session.get(peer_model, peer_id, with_for_update={'skip_locked': True} if max_batches is not None else True)
                if peer is not None and not db.session.query(link_model.id).filter_by(peer_id=peer_id).first():
                    add_new_peer_link(db.session, peer, link_model)
                    created += 1
            db.session.commit()
            batches += 1
        except Exception:
            db.session.rollback()
            raise
    return created


def run_repair(app, stop):
    from models import db, Peer, ShortLink
    from reseller_portal.worker_supervision import pulse
    while not stop.is_set():
        pulse()
        with app.app_context():
            try:
                count = repair_missing_peer_links(db, Peer, ShortLink, batch_size=100, max_batches=1)
                if count:
                    app.logger.info('Missing public peer links repaired: %s', count)
            except Exception as exc:
                count = 0
                app.logger.warning('Public link repair deferred: %s', type(exc).__name__)
            finally:
                db.session.remove()
        stop.wait(2 if count else 300)


def resolve_peer_identity(session, model, peer_id, expected_key=None, expected_iface=None):
    if expected_key is not None and (not isinstance(expected_key, str) or not expected_key or len(expected_key) > 128):
        return None
    if expected_iface is not None and (type(expected_iface) is not int or expected_iface < 1):
        return None
    peer = session.get(model, peer_id)
    if peer is not None and (expected_key is None or peer.public_key == expected_key) and (expected_iface is None or peer.iface_id == expected_iface):
        return peer
    if expected_key is None or expected_iface is None:
        return None
    matches = session.query(model).filter_by(public_key=expected_key, iface_id=expected_iface).limit(2).all()
    return matches[0] if len(matches) == 1 else None


def ensure_peer_link(session, peer_model, link_model, peer_id, expected_key=None, expected_iface=None, *, commit=True):
    peer = session.query(peer_model).filter_by(id=peer_id).with_for_update().populate_existing().first()
    if peer is None or (expected_key is not None and peer.public_key != expected_key) or (expected_iface is not None and peer.iface_id != expected_iface):
        return None
    rows = session.query(link_model).filter_by(peer_id=peer_id).order_by(link_model.id.asc()).all()
    for row in rows:
        if isinstance(row.token, str) and row.token.strip():
            return row
    if rows:
        rows[0].token = secrets.token_urlsafe(32)
        link = rows[0]
    else:
        link = add_new_peer_link(session, peer, link_model)
    if commit:
        session.commit()
    else:
        session.flush()
    return link

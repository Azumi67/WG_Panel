import secrets


def add_new_peer_link(session, peer, model):
    if not peer.id:
        raise ValueError('Persist the peer before creating its portal link.')
    link = model(peer_id=peer.id, token=secrets.token_urlsafe(32))
    session.add(link)
    return link

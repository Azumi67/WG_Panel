#!/usr/bin/env python3
"""Report or repair missing public peer links; no existing token is modified."""
import argparse
from sqlalchemy import select


def run(*, apply=False, limit=250):
    import app as panel
    from models import Peer, ShortLink, db
    from panel_core.peer_links import add_new_peer_link
    with panel.app.app_context():
        missing=(db.session.query(Peer.id).outerjoin(ShortLink, ShortLink.peer_id==Peer.id)
                 .filter(ShortLink.id.is_(None)).order_by(Peer.id.asc()).limit(limit).all())
        ids=[id for (id,) in missing]
        if not apply:
            print(f'Dry run: {len(ids)} missing peer links in first {limit} examined records; no changes made.')
            return
        created=0
        try:
            for id in ids:
                peer=db.session.get(Peer,id,with_for_update=True)
                if peer is None or db.session.query(ShortLink.id).filter(ShortLink.peer_id==id).first():
                    continue
                add_new_peer_link(db.session,peer,ShortLink)
                created+=1
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        print(f'Created {created} missing peer links; existing tokens preserved.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true',help='Write missing link rows (default: dry run)')
    parser.add_argument('--limit',type=int,default=250,help='Maximum rows to repair in a run (1-1000)')
    args=parser.parse_args()
    if not 1<=args.limit<=1000: parser.error('--limit must be between 1 and 1000')
    run(apply=args.apply,limit=args.limit)

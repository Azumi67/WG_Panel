"""Read-only bounded financial directory queries; no financial mutations."""
from models import db
from sqlalchemy import literal, cast, String, or_, and_, func, union_all
from types import SimpleNamespace
from .models import Account, CommerceRequest, Order, WalletHold

def automatic_order():
    return and_(Order.payment_ref.startswith('wallet:order:'), func.coalesce(Order.spec['_auto_wallet'].as_boolean(), False), func.coalesce(Account.state == 'active', False), WalletHold.query.filter(WalletHold.order_id==Order.id, WalletHold.account_id==Order.account_id, WalletHold.state=='reserved').exists())


def automatic_request():
    return and_(CommerceRequest.kind == 'addon', func.coalesce(CommerceRequest.spec['automatic'].as_boolean(), False), Account.state=='active')


def payment_index(state,kind,q,page,queue='all',focus=None,auto_enabled=True):
    
    rq=db.session.query(literal('request').label('source'),CommerceRequest.id.label('id'),CommerceRequest.created_at.label('created')).join(Account,Account.id==CommerceRequest.account_id)
    oq=db.session.query(literal('order').label('source'),Order.id.label('id'),Order.created_at.label('created')).outerjoin(Account,Account.id==Order.account_id)
    if state=='history':
        rq=rq.filter(CommerceRequest.state.in_(('approved','rejected')))
        oq=oq.filter(Order.state.in_(('approved','rejected','cancelled')))
    elif state!='all':
        rq=rq.filter(CommerceRequest.state==state)
        oq=oq.filter(Order.state==state)
    if state=='pending':
        oq=oq.filter(Order.payment_ref.isnot(None))
        if queue in ('manual','automatic'):
            op, rp = (automatic_order(), automatic_request()) if auto_enabled else (literal(False), literal(False))
            oq=oq.filter(op if queue=='automatic' else ~op)
            rq=rq.filter(rp if queue=='automatic' else ~rp)
    if focus:
        source, ident = focus
        rq=rq.filter(CommerceRequest.id==ident) if source=='request' else rq.filter(literal(False))
        oq=oq.filter(Order.id==ident) if source=='order' else oq.filter(literal(False))
    if kind=='plans':rq=rq.filter(literal(False))
    elif kind in ('deposits','resources'):
        oq=oq.filter(literal(False))
        rq=rq.filter(CommerceRequest.kind==('deposit' if kind=='deposits' else 'addon'))
    if q:
        pattern='%'+q.replace('!','!!').replace('%','!%').replace('_','!_')+'%'
        rq=rq.filter(or_(Account.username.ilike(pattern,escape='!'),CommerceRequest.reference.ilike(pattern,escape='!'),cast(CommerceRequest.id,String).ilike(pattern,escape='!')))
        oq=oq.filter(or_(Account.username.ilike(pattern,escape='!'),Order.telegram_id.ilike(pattern,escape='!'),Order.payment_ref.ilike(pattern,escape='!'),cast(Order.id,String).ilike(pattern,escape='!')))
    directory=union_all(rq.statement,oq.statement).subquery()
    return paginate_index(directory,page)


def paginate_index(directory,page):
    query=db.session.query(directory.c.source,directory.c.id,directory.c.created)
    total=query.count()
    pages=(total+19)//20
    page=min(max(1,page),max(1,pages))
    items=query.order_by(directory.c.created.desc(),directory.c.source,directory.c.id.desc()).offset((page-1)*20).limit(20).all()
    return SimpleNamespace(items=items,total=total,page=page,pages=pages,has_prev=page>1,has_next=page<pages,prev_num=page-1,next_num=page+1)




def reservation_index(aid, kind, page):
    plans=db.session.query(literal('order').label('source'), WalletHold.order_id.label('id'), WalletHold.created_at.label('created')).filter(WalletHold.account_id==aid,WalletHold.state=='reserved')
    resources=db.session.query(literal('request').label('source'),CommerceRequest.id.label('id'),CommerceRequest.created_at.label('created')).filter(CommerceRequest.account_id==aid,CommerceRequest.kind=='addon',CommerceRequest.state=='pending')
    counts={'plans':plans.count(),'resources':resources.count()}
    if kind=='plans': resources=resources.filter(literal(False))
    elif kind=='resources': plans=plans.filter(literal(False))
    index=paginate_index(union_all(plans.statement,resources.statement).subquery(),page)
    order_ids=[x.id for x in index.items if x.source=='order']
    request_ids=[x.id for x in index.items if x.source=='request']
    os={h.order_id:(h,o) for h,o in db.session.query(WalletHold,Order).join(Order,Order.id==WalletHold.order_id).filter(WalletHold.account_id==aid,WalletHold.state=='reserved',WalletHold.order_id.in_(order_ids)).all()}
    rs={x.id:x for x in CommerceRequest.query.filter_by(account_id=aid,kind='addon',state='pending').filter(CommerceRequest.id.in_(request_ids)).all()}
    rows=[]
    for x in index.items:
        if x.source=='order' and x.id in os:
            h,o=os[x.id]; rows.append(SimpleNamespace(source=x.source,id=x.id,title=o.spec.get('plan_name') or 'Plan purchase',amount=h.amount,currency=h.currency,created=h.created_at,automatic=bool(o.spec.get('_auto_wallet'))))
        elif x.source=='request' and x.id in rs:
            a=rs[x.id]; names={'traffic_gib':'Extra traffic (GiB)','peers':'Peer slots','subscriptions':'Subscription slots'}
            rows.append(SimpleNamespace(source=x.source,id=x.id,title=names.get(a.spec.get('product'),'Resource purchase')+' · '+str(a.spec.get('quantity','')),amount=a.amount,currency=a.currency,created=a.created_at,automatic=bool(a.spec.get('automatic'))))
    return index,rows,counts

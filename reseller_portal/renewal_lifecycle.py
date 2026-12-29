from datetime import datetime, timedelta
from sqlalchemy import or_
from .models import Order

GIB=1024**3

def renewal_status(account, at=None):
    """Use approved account orders only; the initial purchase predates account creation."""
    at=at or datetime.utcnow()
    spec=account.spec or {}
    days=max(1,int(spec.get('days',30)))
    window=min(max(0,int(spec.get('renewal_window_days',7))),days-1)
    maximum=max(0,int(spec.get('renewal_max',0)))
    history=Order.query.filter_by(account_id=account.id,state='approved')
    marked=Order.spec['_renewal'].as_boolean().is_(True)
    unmarked=Order.spec['_renewal'].as_boolean().is_(None)
    if account.created_at is not None:
        history=history.filter(or_(marked,unmarked & (Order.created_at>=account.created_at)))
    else:
        history=history.filter(marked)
    count=history.count()
    last=history.order_by(Order.reviewed_at.desc().nullslast(),Order.id.desc()).first()
    opens=account.expires_at-timedelta(days=window)
    exhausted=account.used_bytes>=int(spec.get('traffic_gib',1))*GIB
    reason=''
    if account.state!='active':
        reason='Account is unavailable for renewal.'
    elif maximum and count>=maximum:
        reason='Renewal limit reached. Contact your administrator.'
    elif at<opens and not exhausted:
        reason='Renewal opens near the current plan expiry. Schedule at expiry or wait until the displayed date.'
    return dict(allowed=not reason,reason=reason,count=count,last=last.reviewed_at if last else None,
                opens=opens,window=window,maximum=maximum,exhausted=exhausted)



import hashlib
import hmac
import time
from flask import abort, current_app, g, request, session, redirect, url_for
from flask_login import UserMixin
from models import db, AdminAccount
from sqlalchemy import func
from .team_policy import GRANTS, LEGACY, PAGES, allowed, normalize, RULES

class TeamPermissions(db.Model):
    __tablename__ = 'rp_staff_permissions'
    staff_id = db.Column(db.Integer, db.ForeignKey('rp_staff_account.id'), primary_key=True)
    grants = db.Column(db.JSON, nullable=False)

class TeamTelegramIdentity(db.Model):
    """Separate optional binding; old staff records require no schema rewrite."""
    __tablename__ = 'rp_staff_telegram_identity'
    staff_id = db.Column(db.Integer, db.ForeignKey('rp_staff_account.id'), primary_key=True)
    telegram_id = db.Column(db.String(19), nullable=False, unique=True)


# Explicitly supported bot endpoints, separate from the broader web team policy.
BOT_ACTIONS = frozenset({
    ('tg_team_access','GET'), ('stats_mini','GET'), ('api_nodes','GET'),
    ('panel_peers','GET'), ('api_subscriptions','GET'),
    ('api_enable','POST'), ('api_disable','POST'), ('reset_data','POST'), ('api_reset_timer','POST'),
    ('api_subscription_enable','POST'), ('api_subscription_disable','POST'),
    ('api_subscription_reset_data','POST'), ('api_subscription_reset_timer','POST'),
    ('api_delete','DELETE'), ('api_subscription_delete','DELETE'),
    ('api_shortlink','GET'), ('api_shortlink_by_public_key','GET'), ('api_subscription_shortlink','GET'),
})


def telegram_identity(uid):
    from panel_core.telegram_security import valid_id
    if not valid_id(uid):
        return None
    return TeamTelegramIdentity.query.filter_by(telegram_id=str(uid)).first()


def telegram_team(uid):
    from .staff_accounts import StaffAccount
    identity = telegram_identity(uid)
    if not identity:
        return None
    row = db.session.get(StaffAccount, identity.staff_id)
    if not row or not row.enabled or row.owner_id is not None or not grants_for(row):
        return None
    return row


def telegram_allowed(row, endpoint, method, args):
    """Fail closed for unsupported endpoints, reseller-owned or linked peer mutations."""
    if (endpoint,method) not in BOT_ACTIONS:
        return False
    if endpoint == 'tg_team_access':
        return True
    if RULES.get((endpoint,method)) not in grants_for(row):
        return False
    from .models import Ownership
    from models import Peer, Subscription, SubscriptionPeer
    if endpoint == 'api_shortlink_by_public_key':
        raw = str(args.get('public_key',''))
        if not raw.isascii() or not raw.isdecimal() or len(raw)>10:
            return False
        args = {'pid':int(raw)}
    if 'pid' in args:
        pid=args['pid']
        if db.session.get(Peer,pid) is None or Ownership.query.filter_by(peer_id=pid,deleted=False).first():
            return False
        # Linked configuration controls can mutate the parent subscription.
        if method != 'GET' and SubscriptionPeer.query.filter_by(peer_id=pid).first():
            return False
    if 'sid' in args:
        sid=args['sid']
        if db.session.get(Subscription,sid) is None:
            return False
        if Ownership.query.filter_by(subscription_id=sid,deleted=False).first():
            return False
        peer_ids=db.session.query(SubscriptionPeer.peer_id).filter_by(subscription_id=sid)
        if Ownership.query.filter(Ownership.deleted.is_(False),Ownership.peer_id.in_(peer_ids)).first():
            return False
        if method!='GET' and SubscriptionPeer.query.filter(SubscriptionPeer.peer_id.in_(peer_ids),SubscriptionPeer.subscription_id!=sid).first():
            return False
        if method=='DELETE' and request.args.get('delete_peers')!='false':
            return False
    return True


class TeamUser(UserMixin):
    is_admin = False
    is_superuser = False
    def __init__(self,row):
        self.id = 'team:'+str(row.id)
        self.username = row.username

def grants_for(row):
    if row.owner_id is not None:
        return []
    policy=db.session.get(TeamPermissions,row.id)
    try:
        # Old summary-only roles must be explicitly reassigned before granting real workspace access.
        return normalize(policy.grants if policy else LEGACY.get(row.role, []))
    except ValueError:
        return []

def binding(row):
    key=current_app.secret_key
    if isinstance(key,str):key=key.encode()
    return hmac.new(key, (str(row.id)+':'+str(row.owner_id)+':'+row.password_hash).encode(), hashlib.sha256).hexdigest()

def active_team():
    from .staff_accounts import StaffAccount
    if not session.get('staff_id') or session.get('rp_id') or session.get('admin_binding'):
        return None
    row=db.session.get(StaffAccount,session.get('staff_id'))
    until=session.get('staff_until')
    if not row or row.owner_id is not None or not row.enabled or row.version!=session.get('staff_version') or type(until) is not int or until<=time.time():
        return None
    if session.get('_user_id')!='team:'+str(row.id) or not hmac.compare_digest(binding(row),str(session.get('staff_binding',''))):
        return None
    if not current_app.testing and not request.is_secure:
        return None
    return row

def load_team(user_id):
    row=active_team()
    return TeamUser(row) if row and user_id=='team:'+str(row.id) else None

def landing(row):
    grants=grants_for(row)
    for grant,endpoint,_,_ in PAGES:
        if grant in grants and endpoint in current_app.view_functions:
            return url_for(endpoint)
    return None

def start_team(username,password,login_user):
    from .staff_accounts import StaffAccount
    from .request_guard import reserve
    from . import service as s
    from werkzeug.security import check_password_hash
    if not current_app.testing and not request.is_secure:
        return None
    name=username.lower()
    if AdminAccount.query.filter(func.lower(AdminAccount.username)==name).first():return None
    if len(password)>256:
        return None
    db.session.rollback()
    if not reserve([('team-login-name:'+hashlib.sha256(name.encode()).hexdigest(),30,900)]):
        abort(429)
    row=StaffAccount.query.filter_by(username=name,owner_id=None).first()
    if not row:return None
    if not check_password_hash(row.password_hash,password) or not row.enabled:return None
    # Refresh the row after expensive password verification to catch concurrent resets.
    rid,revision,oldhash=row.id,row.version,row.password_hash
    db.session.rollback()
    row=db.session.get(StaffAccount,rid,with_for_update=True,populate_existing=True)
    if not row or not row.enabled or row.owner_id is not None or row.version!=revision or row.password_hash!=oldhash or row.username!=name:return None
    target=landing(row)
    if not target:return None
    from .shield import check_team_factor
    if not check_team_factor(row):
        db.session.rollback()
        return None
    identity=TeamUser(row)
    state=dict(staff_id=row.id,staff_version=row.version,staff_binding=binding(row),staff_until=int(time.time())+3600)
    s.audit(identity.id,'team_login',row.username)
    db.session.commit()
    session.clear()
    session.update(state)
    login_user(identity,remember=False)
    return redirect(target,code=303)

def request_allowed():
    return bool(getattr(g,'team_account',None) and allowed(g.team_grants,request.endpoint or '',request.method))

def guard():
    row=active_team()
    if not row:
        session.clear()
        if request.endpoint in ('login','static','reseller.static'):return None
        if request.method in ('GET','HEAD') and not request.path.startswith('/api/'):
            return redirect(url_for('login'))
        abort(401)
    g.team_account=row
    g.team_grants=grants_for(row)
    if not g.team_grants:
        session.clear()
        abort(403)
    if not request_allowed():abort(403)
    # Explicit CSRF even on API requests carrying a controller credential.
    if request.method not in ('GET','HEAD','OPTIONS') and current_app.config.get('WTF_CSRF_ENABLED',True):
        current_app.extensions['csrf'].protect()
    if request.endpoint=='reseller.staff_home':
        return redirect(landing(row) or url_for('login'))
    if request.endpoint=='reseller.staff_logout' and request.method=='POST':
        from flask_login import logout_user
        logout_user();session.clear()
        return redirect(url_for('login'),code=303)
    return None

def template_context():
    row=getattr(g,'team_account',None)
    grants=getattr(g,'team_grants',[])
    return dict(team_mode=bool(row), team_grants=grants, team_pages=[(endpoint,label,icon) for grant,endpoint,label,icon in PAGES if grant in grants and endpoint in current_app.view_functions])

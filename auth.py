from functools import wraps
import time
from flask import request, jsonify, current_app, abort, g, session, make_response
from flask_login import current_user
from panel_core.controller_credentials import authenticate, parse_header, policy, required_scope, recent_login, without_exports
from panel_core.auth_security import ADMIN_SESSION_SECONDS


def is_admin_session():
    return bool(not session.get('rp_id') and current_user.is_authenticated and
                (getattr(current_user,'is_admin',False) or getattr(current_user,'is_superuser',False)))


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated: abort(401)
        if not is_admin_session(): abort(403)
        return fn(*args, **kwargs)
    return wrapper


def recent_admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not is_admin_session():
            return jsonify(error='admin_session_required',message='Sign in as the administrator.'),403
        if not recent_login(session.get('admin_until'),time.time(),session_seconds=ADMIN_SESSION_SECONDS):
            return jsonify(error='recent_admin_login_required',message='Sign out and sign in again, then retry this sensitive operation within 15 minutes.'),403
        return fn(*args, **kwargs)
    return wrapper


def require_api_key_or_login(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get('rp_id'): abort(403)
        if current_user.is_authenticated:
            if not is_admin_session():
                from reseller_portal.team_access import request_allowed
                if not request_allowed():abort(403)
            return fn(*args, **kwargs)
        value=parse_header(request.headers)
        if not value: return jsonify(error='Unauthorized'),401
        config=current_app.config
        try:
            policies=policy(config.get('WG_CONTROLLER_API_CREDENTIALS',''),config.get('WG_LEGACY_API_EXTRA_SCOPES',''),config.get('WG_LEGACY_API_ENABLED','1'))
        except (ValueError,TypeError,AttributeError):
            current_app.logger.error('Invalid controller API credential policy; API access denied.')
            return jsonify(error='controller_api_policy_invalid'),503
        principal=authenticate(value,(config.get('API_KEY') or '').strip(),policies,request.remote_addr)
        if principal is None: return jsonify(error='Unauthorized'),401
        if principal[0] != 'controller:legacy' and not request.is_secure:
            from panel_core.security_foundation import local_api_transport
            from urllib.parse import urlsplit
            provenance=request.environ.get('werkzeug.proxy_fix.orig') or {}
            host=urlsplit(request.host_url).hostname
            
            
            
            if not isinstance(provenance,dict) or provenance.get('forwarded') or not local_api_transport(request.remote_addr,provenance.get('REMOTE_ADDR'),host,True,bool(request.headers.get('Cookie'))):
                return jsonify(error='https_required'),403
        scope=required_scope(fn.__name__,request.method)
        if scope is None or scope not in principal[1]:
            return jsonify(error='insufficient_scope',message='This operation requires an administrator session or an explicitly scoped controller credential.'),403
        from pathlib import Path
        from panel_core.telegram_security import ACTOR_HEADER, BOT_SCOPE, actor_allowed, actor_required
        actor_id=request.headers.get(ACTOR_HEADER)
        if actor_id is not None or (BOT_SCOPE in principal[1] and actor_required(fn.__name__,request.method,request.args,principal[1])):
            path=Path(current_app.instance_path)/'telegram_admins.json'
            is_actor_admin=actor_allowed(path,actor_id)
            if BOT_SCOPE in principal[1] and principal[0]!='controller:legacy':
                from reseller_portal.team_access import telegram_identity, telegram_team, telegram_allowed, grants_for
                identity=telegram_identity(actor_id)
                if identity is not None:
                    # An overlapping ID is never elevated to administrator.
                    team=telegram_team(actor_id)
                    from panel_core.telegram_token_storage import runtime_config
                    try:running,revision,token=runtime_config(Path(current_app.instance_path)/'telegram_settings.json')
                    except Exception:running,token=False,''
                    if not running or not token or is_actor_admin or not team or not telegram_allowed(team,fn.__name__,request.method,request.view_args or {}):
                        return jsonify(error='telegram_team_not_authorized'),403
                    g.team_account=team
                    g.team_grants=grants_for(team)
                    g.telegram_team_actor=True
                elif not is_actor_admin:
                    return jsonify(error='telegram_actor_not_authorized'),403
            elif not is_actor_admin:
                return jsonify(error='telegram_actor_not_authorized'),403
            g.telegram_actor_id=actor_id
        g.controller_api_principal=principal[0]
        g.controller_api_scope=scope
        result=fn(*args, **kwargs)
        family=scope.split('.',1)[0]
        if family in ('peers','subscriptions') and family+'.export' not in principal[1]:
            response=make_response(result)
            if response.is_json:
                data=response.get_json(silent=True)
                if isinstance(data,(dict,list)):
                    response.set_data(current_app.json.dumps(without_exports(data,family)))
            return response
        return result
    return wrapper


require_api_key = require_api_key_or_login

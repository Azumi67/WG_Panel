"""Configuration for opt-in standalone administrator bot isolation."""
import os
from pathlib import Path
from urllib.parse import urlsplit


def isolated_origin(value):
    p = urlsplit(value or '')
    if (p.scheme not in ('http','https') or not p.hostname or p.username or p.password
        or p.query or p.fragment or p.path not in ('','/') or any(c.isspace() for c in value)):
        raise ValueError('Use an explicit panel origin without credentials or path.')
    if p.scheme == 'http' and p.hostname not in ('127.0.0.1','::1','localhost'):
        raise ValueError('Isolated bot requires HTTPS or loopback HTTP.')
    return (p.scheme,p.hostname,p.port or (443 if p.scheme=='https' else 80))


def isolated_config(env=None, *, uid=None):
    env=os.environ if env is None else env
    if env.get('WG_ADMIN_BOT_ISOLATED')!='1':return None
    if (os.geteuid() if uid is None else uid)==0:raise ValueError('Isolated bot must not run as root.')
    if not env.get('PANEL_API_KEY','').strip() or not env.get('TG_BOT_TOKEN','').strip():raise ValueError('Isolated bot requires dedicated service environment credentials.')
    if env.get('USE_PANEL_SESSION','0')!='0':raise ValueError('Isolated bot does not support administrator password login.')
    origin=isolated_origin(env.get('PANEL_BASE_URL',''))
    if env.get('PANEL_INTERNAL_BASE_URL'):isolated_origin(env['PANEL_INTERNAL_BASE_URL'])
    state=Path(env.get('PANEL_INSTANCE_PATH',''))
    if state != Path('/var/lib/wgpanel-admin-bot'):raise ValueError('Isolated bot requires its dedicated state directory.')
    return origin


def bound_session(origin):
    """Requests session restricted to one origin. No redirect or forward proxy."""
    import requests
    expected=isolated_origin(origin)
    class BoundSession(requests.Session):
        def request(self, method, url, **kwargs):
            parsed=urlsplit(url)
            if isolated_origin(parsed.scheme+'://'+parsed.netloc)!=expected:
                raise ValueError('Unexpected API destination.')
            if kwargs.get('verify') is False or kwargs.get('proxies') or kwargs.get('cert'):
                raise ValueError('TLS verification and direct connections are required.')
            kwargs['allow_redirects']=False
            response=super().request(method,url,**kwargs)
            if 300<=response.status_code<400:
                response.close()
                raise RuntimeError('Credential transport redirect refused.')
            return response
    session=BoundSession();session.trust_env=False
    return session

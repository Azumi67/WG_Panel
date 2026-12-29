"""Browser security policy. No database or application startup side effects."""
import ipaddress
import re
from urllib.parse import urlsplit

SAFE_METHODS = frozenset(('GET', 'HEAD', 'OPTIONS', 'TRACE'))
PRIVATE_PREFIXES = ('/u/', '/s/', '/api/u/', '/r/', '/api/bot-apps/')
NONCE_ENDPOINTS = frozenset(('login', 'register', 'reseller.login', 'reseller.password_setup',
                             'user_peer_page', 'subscription_public_page'))


def csp_nonce():
    
    from flask import g
    import secrets
    if not getattr(g, '_wg_web_nonce', None):
        g._wg_web_nonce = secrets.token_urlsafe(24)
    return g._wg_web_nonce


def same_origin_next(target, origin):
    from urllib.parse import urljoin
    if (not isinstance(target, str) or not target or len(target) > 4096
            or target != target.strip() or target.startswith('//') or '\\' in target
            or any(ord(c) < 32 or ord(c) == 127 for c in target)):
        return False
    try:
        expected = urlsplit(origin)
        raw = urlsplit(target)
        if raw.scheme and not (raw.scheme in ('http', 'https') and raw.netloc and '://' in target):
            return False
        candidate = urlsplit(urljoin(origin, target))
        return (candidate.scheme in ('http','https') and candidate.scheme == expected.scheme
                and candidate.netloc == expected.netloc and not candidate.username and not candidate.password)
    except ValueError:
        return False


def same_origin_header(origin, expected):
    """Validate an optional browser Origin without trusting X-Forwarded-Host."""
    if origin is None:
        return True
    try:
        supplied, target = urlsplit(origin), urlsplit(expected)
        if (supplied.scheme not in ('http', 'https') or supplied.path or supplied.query or supplied.fragment
                or supplied.username or supplied.password or not supplied.netloc):
            return False
        a, ap = authority(supplied.netloc)
        b, bp = authority(target.netloc)
        default = 443 if supplied.scheme == 'https' else 80
        return supplied.scheme == target.scheme and a.lower() == b.lower() and (ap or default) == (bp or default)
    except (ValueError, TypeError):
        return False


def explicit_api_credential(headers):
    """A header selects API authentication; it does NOT establish authorization."""
    authorization = (headers.get('Authorization') or '').split(None, 1)
    return bool((len(authorization) == 2 and authorization[0].lower() == 'bearer'
                 and authorization[1].strip()) or (headers.get('X-API-KEY') or '').strip())


def csrf_required(method, path, browser_session, blueprint=None, header_credential=False):
    if method.upper() in SAFE_METHODS:
        return False
    
    
    if path.startswith('/api/') and header_credential:
        if blueprint == 'bot_apps':
            return False
        if not browser_session:
            return False
    return True


def authority(value):
    """Validate an HTTP host[:port], including bracketed IPv6."""
    if (not isinstance(value, str) or not value or len(value) > 300
            or any(ord(c) < 33 or ord(c) > 126 for c in value)
            or any(c in value for c in '/\\?#@%')):
        raise ValueError('Invalid host')
    try:
        if not re.fullmatch(r'(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?', value):
            raise ValueError()
        parsed = urlsplit('http://' + value)
        host, port = parsed.hostname, parsed.port
        if not host or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise ValueError()
        if port is not None and not 1 <= port <= 65535:
            raise ValueError()
        if ':' in host:
            ipaddress.IPv6Address(host)
            if not value.startswith('['):
                raise ValueError()
            result = '[' + host + ']'
        else:
            if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', x)
                       for x in host.rstrip('.').split('.')):
                raise ValueError()
            result = host
        if value.endswith(':'):
            raise ValueError()
        return result, port
    except (ValueError, UnicodeError):
        raise ValueError('Invalid host') from None


def https_location(domain, request_host, port, path, allowed_hosts=()):
    
    
    if not domain:
        candidate, _ = authority(request_host)
        if candidate.lower() not in {str(x).lower() for x in (allowed_hosts or ()) if not str(x).startswith('.')}:
            raise ValueError('Canonical HTTPS domain required')
        domain = candidate
    host, supplied_port = authority(domain)
    port = int(port or supplied_port or 443)
    if not 1 <= port <= 65535 or not path.startswith('/') or any(c in path for c in '\r\n\\'):
        raise ValueError('Invalid HTTPS destination')
    return 'https://' + host + (':' + str(port) if port != 443 else '') + path


def trusted_hosts(value):
    if not value.strip():
        return None
    result = []
    for item in value.split(','):
        item = item.strip()
        if not item:
            continue
        suffix = item.startswith('.')
        host, port = authority(item[1:] if suffix else item)
        if port is not None or (suffix and (':' in host or '.' not in host)):
            raise ValueError('Invalid WG_TRUSTED_HOSTS entry')
        result.append(('.' if suffix else '') + host)
    if not result:
        raise ValueError('Empty WG_TRUSTED_HOSTS allowlist')
    return result


def apply_headers(response, path, *, endpoint=None, secure=False, csp_mode='compatible', nonce=None):
    """Preserve stricter route-specific policies and preview framing."""
    h = response.headers
    p = path.lower()
    preview = p.startswith('/preview/')
    h.setdefault('X-Content-Type-Options', 'nosniff')
    h.setdefault('X-Frame-Options', 'SAMEORIGIN' if preview else 'DENY')
    
    
    if p.startswith(('/u/', '/s/', '/api/u/', '/api/bot-apps/')):
        h['Referrer-Policy'] = 'no-referrer'
    elif p.startswith('/r/'):
        h['Referrer-Policy'] = 'same-origin'
    else:
        h.setdefault('Referrer-Policy', 'same-origin')
    h.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
    static = endpoint in ('static', 'reseller.static') and p.startswith(('/static/', '/reseller-assets/'))
    if not static:
        h['Cache-Control'] = 'private, no-store, no-cache, must-revalidate, max-age=0'
        h['Pragma'] = 'no-cache'
        h['Expires'] = '0'
        response.vary.add('Cookie')
        response.vary.add('Authorization')
    if response.mimetype == 'text/html':
        
        
        if 'Content-Security-Policy' not in h:
            policy = ("object-src 'none'; base-uri 'none'; form-action 'self'; "
                      "frame-ancestors 'none'; script-src 'self' 'unsafe-inline'; "
                      "frame-src 'self' blob: data:")
            if endpoint in NONCE_ENDPOINTS and nonce and re.fullmatch(r'[A-Za-z0-9_-]{32}', nonce):
                policy = ("default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
                          "frame-ancestors 'none'; frame-src 'none'; "
                          "script-src 'self' 'nonce-" + nonce + "'; script-src-attr 'none'; "
                          "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://flagcdn.com; "
                          "font-src 'self' data:; connect-src 'self'")
            if secure:
                policy += '; upgrade-insecure-requests' 
            h['Content-Security-Policy'] = policy
        if csp_mode == 'report-only':
            
            
            h.setdefault('Content-Security-Policy-Report-Only',
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; "
                         "base-uri 'none'; frame-src 'self' blob: data:; form-action 'self'")
    return response

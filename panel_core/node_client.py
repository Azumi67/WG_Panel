
from __future__ import annotations
import json
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit, unquote
import requests
import os
from panel_core.node_transport import DirectNodeAdapter, resolve_public


_active_transport = ContextVar('node_http_transport', default=None)


@contextmanager
def session_scope():
    """One transport per operation; never carry cookies across node requests."""
    existing = _active_transport.get()
    if existing is not None:
        yield
        return
    with _new_session() as transport:
        token = _active_transport.set(transport)
        try:
            yield
        finally:
            _active_transport.reset(token)


def _new_session():
    transport = requests.Session()
    
    transport.trust_env = False
    for scheme in ('http://', 'https://'):
        transport.mount(scheme, DirectNodeAdapter(max_retries=0))
    
    
    transport.verify = (os.environ.get('WG_NODE_CA_BUNDLE') or
                        os.environ.get('REQUESTS_CA_BUNDLE') or
                        os.environ.get('CURL_CA_BUNDLE') or True)
    return transport


@contextmanager
def _sender():
    with session_scope():
        transport = _active_transport.get()
        transport.cookies.clear()
        yield transport


def validate_base_url(base_url):
    base = str(base_url or '').strip().rstrip('/')
    if not base or '\\' in base or any(ord(c)<33 or ord(c)==127 for c in base):
        raise ValueError('Invalid node URL.')
    parsed = urlsplit(base)
    if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError('Invalid node URL.')
    if parsed.port == 0:
        raise ValueError('Invalid node port.')
    if '%' in parsed.netloc or any(part in ('.','..') for part in unquote(parsed.path).split('/')) or '%' in parsed.path:
        raise ValueError('Invalid node URL path.')
    return base


def _url(base_url: str, path: str, *, check_dns=True) -> str:
    base = validate_base_url(base_url)
    parsed = urlsplit(base)
    from panel_core.security_foundation import https_required
    if parsed.scheme != 'https' and https_required('WG_REQUIRE_NODE_HTTPS'):
        raise requests.RequestException('Node HTTPS is required.')
    if check_dns:
        try:
            resolve_public(parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))
        except (OSError, ValueError):
            raise requests.RequestException('Node destination is unavailable or not permitted.') from None
    rel = str(path or '').lstrip('/')
    route = urlsplit(rel)
    decoded = unquote(route.path)
    if (route.scheme or route.netloc or route.fragment or '%' in decoded or '\\' in decoded or any(ord(c)<32 or ord(c)==127 for c in decoded)
            or any(part in ('.','..') for part in decoded.split('/'))
            or (rel and not route.path.startswith('api/'))):
        raise ValueError('Invalid node API path.')
    return f"{base}/{rel}"


def _check_response(response, *, mutation=False):
    if 300 <= response.status_code < 400:
        raise requests.HTTPError('Node redirects are not permitted. Configure its final URL.',response=response)
    response.raise_for_status()
    result = decode_response(response)
    if mutation and (not isinstance(result, dict) or result.get('ok') is False or result.get('error')):
        raise requests.HTTPError('Node did not confirm the requested mutation. Check its current state before retrying.', response=response)
    return result


def decode_response(response):
    ctype = (response.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if ctype == "application/json" or ctype.endswith("+json"):
        try:
            return response.json()
        except ValueError:
            return response.text
    text = response.text
    stripped = (text or "").lstrip()
    if stripped[:1] in "{[":
        try:
            return json.loads(text)
        except ValueError:
            pass
    return text


def _headers(api_key: str, *, json_body: bool = False) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {str(api_key or '').strip()}"}
    if json_body:
        headers["Content-Type"] = "application/json"
    return headers


@contextmanager
def request_response(method, base_url, path, api_key, *, timeout=30, payload=None, stream=False):
    """Shared transport for JSON operations and bounded streaming backups."""
    url = _url(base_url, path, check_dns=False)
    kwargs = {"headers": _headers(api_key, json_body=method == 'POST' or payload is not None),
              "timeout": timeout, "allow_redirects": False, "stream": True}
    if method == 'POST' or payload is not None:
        kwargs['json'] = payload if payload is not None else {}
    with _sender() as sender:
        with sender.request(method, url, **kwargs) as response:
            if 300 <= response.status_code < 400:
                raise requests.HTTPError('Node redirects are not permitted. Configure its final URL.', response=response)
            if not stream:
                _bound_body(response)
            yield response


def _bound_body(response, limit=32*1024*1024):
    
    raw = bytearray()
    for chunk in response.iter_content(chunk_size=65536):
        if len(raw) + len(chunk) > limit:
            raise requests.RequestException('Node response exceeds the configured limit.')
        raw.extend(chunk)
    response._content = bytes(raw)
    response._content_consumed = True


def _request(method, base_url, path, api_key, *, timeout, payload=None):
    
    
    with request_response(method, base_url, path, api_key, timeout=timeout, payload=payload) as response:
        return _check_response(response, mutation=method != 'GET')


def get(base_url: str, path: str, api_key: str, *, timeout: float = 6):
    return _request('GET', base_url, path, api_key, timeout=timeout)


def post(base_url: str, path: str, api_key: str, payload=None, *, timeout: float = 30):
    return _request('POST', base_url, path, api_key, timeout=timeout, payload=payload)


def delete(base_url: str, path: str, api_key: str, payload=None, *, timeout: float = 30):
    return _request('DELETE', base_url, path, api_key, timeout=timeout, payload=payload)

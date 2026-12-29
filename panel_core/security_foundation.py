"""Shared, side-effect-free security policy for the panel."""
import ipaddress
import re
import unicodedata
from panel_core.auth_security import match_secret
from panel_core.endpoint_values import parse_endpoint_string


def strong_secret(value):
    return (isinstance(value, str) and len(value) >= 32 and len(set(value)) >= 12
            and all(33 <= ord(c) <= 126 for c in value)
            and value.casefold() not in {'change-me', 'changeme', 'azumiisinyourarea'})


def setup_authorized(expected, supplied):
    return strong_secret(expected) and match_secret(supplied, expected)


def clean_line(value, field):
    if not isinstance(value, str) or len(value) > 8192 or any(unicodedata.category(c) in ('Cc','Cf','Cs','Zl','Zp') for c in value):
        raise ValueError(f'Invalid {field}: expected a single line of text.')
    return value.strip()


def _dns(value):
    for item in value.split(','):
        item = item.strip()
        try:
            if '%' in item: raise ValueError()
            ipaddress.ip_address(item)
            continue
        except ValueError:
            pass
        try:
            host = item.rstrip('.').encode('idna').decode('ascii')
        except UnicodeError:
            raise ValueError('Invalid DNS server or search domain.') from None
        if len(host)>253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in host.split('.')):
            raise ValueError('Invalid DNS server or search domain.')


def _number(value, field, lo, hi):
    if isinstance(value, bool) or not re.fullmatch(r'[0-9]{1,6}', str(value)) or not lo <= int(value) <= hi:
        raise ValueError(f'Invalid {field}: expected an integer from {lo} to {hi}.')


def validate_network(data):
    if not isinstance(data, dict): raise ValueError('Expected a JSON object.')
    for field in ('dns','allowed_ips','endpoint','peer_endpoint','address'):
        value = data.get(field)
        if value is None or value == '': continue
        value = clean_line(value, field)
        if not value: continue
        if field == 'dns': _dns(value)
        elif field in ('allowed_ips','address'):
            try:
                for item in value.split(','):
                    if '%' in item: raise ValueError()
                    if field == 'address': ipaddress.ip_interface(item.strip())
                    else: ipaddress.ip_network(item.strip(), strict=False)
            except ValueError:
                raise ValueError(f'Invalid {field}: use IP addresses or CIDR networks.') from None
        elif field in ('endpoint','peer_endpoint'):
            try: parse_endpoint_string(value)
            except ValueError: raise ValueError(f'Invalid {field}: use host:port.') from None
    for field, lo, hi in (('mtu', 576, 65535), ('persistent_keepalive',0,65535)):
        v = data.get(field)
        if v is not None and v != '':
            
            if field == 'mtu' and str(v) == '0': continue
            _number(v, field, lo, hi)


def local_api_transport(remote_addr, original_addr, host, has_bearer, has_session):
    """Narrow exception for same-host bots; never trust a public Host header."""
    try:
        return (ipaddress.ip_address(remote_addr).is_loopback and
                ipaddress.ip_address(original_addr).is_loopback and
                (host or '').lower() in ('localhost','127.0.0.1','::1') and
                bool(has_bearer) and not has_session)
    except (ValueError,TypeError):
        return False


def https_mode(variable, environ=None):
    """Unconfigured legacy deployments retain compatibility; invalid values fail closed."""
    import os
    source = os.environ if environ is None else environ
    value = str(source.get(variable, 'auto')).strip().lower()
    return 'auto' if value in ('', 'auto') else 'compatibility' if value == '0' else 'strict'


def https_required(variable, environ=None):
    return https_mode(variable, environ) == 'strict'

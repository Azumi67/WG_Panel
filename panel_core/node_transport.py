"""Direct node connections: validate the exact socket destination, without a second DNS lookup.

Keep the original urllib3 connection hostname for HTTP Host, TLS SNI and normal
certificate verification. Never install a process-wide DNS/socket monkeypatch.
"""
import ipaddress
import socket
import time

from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError, ConnectTimeoutError
from requests.adapters import HTTPAdapter


def public_address(raw):
    if '%' in raw:
        return False
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local:
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local)


def resolve_public(host, port):
    """Reject the entire answer if any returned destination is unsafe."""
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not answers or len(answers) > 64:
        raise ValueError('Node destination unavailable.')
    result = []
    for family, kind, proto, _, addr in answers:
        if (family not in (socket.AF_INET, socket.AF_INET6) or
                kind != socket.SOCK_STREAM or proto not in (0, socket.IPPROTO_TCP) or
                not public_address(addr[0]) or addr[1] != port or
                (family == socket.AF_INET6 and (len(addr) != 4 or addr[3] != 0))):
            raise ValueError('Node destination must resolve to public unicast addresses.')
        entry = (family, kind, proto, addr)
        if entry not in result:
            result.append(entry)
    return result


def connect_public(host, port, timeout, *, source_address=None, socket_options=None):
    
    
    addresses = resolve_public(host, port)
    if timeout is not None and not isinstance(timeout, (int, float)):
        timeout = socket.getdefaulttimeout()
    deadline = None if timeout is None else time.monotonic() + timeout
    last = None
    for family, kind, proto, addr in addresses:
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout('Node connection timed out.')
                sock.settimeout(remaining)
            else:
                sock.settimeout(None)
            for option in socket_options or ():
                sock.setsockopt(*option)
            if source_address:
                sock.bind(source_address)
            sock.connect(addr)
            return sock
        except OSError as exc:
            last = exc
            if sock is not None:
                sock.close()
    raise last or OSError('Node connection unavailable.')


class _DirectConnection:
    def _new_conn(self):
        try:
            return connect_public(self._dns_host, self.port, self.timeout,
                                  source_address=self.source_address, socket_options=self.socket_options)
        except socket.timeout:
            raise ConnectTimeoutError(self, 'Node connection timed out.') from None
        except (OSError, ValueError):
            raise NewConnectionError(self, 'Node destination unavailable or prohibited.') from None


class DirectHTTPConnection(_DirectConnection, HTTPConnection):
    pass


class DirectHTTPSConnection(_DirectConnection, HTTPSConnection):
    pass


class DirectHTTPPool(HTTPConnectionPool):
    ConnectionCls = DirectHTTPConnection


class DirectHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = DirectHTTPSConnection


class DirectNodeAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        
        self.poolmanager.pool_classes_by_scheme = {'http': DirectHTTPPool, 'https': DirectHTTPSPool}

    def proxy_manager_for(self, *args, **kwargs):
        raise ValueError('Proxy routing is not supported for authenticated node requests.')

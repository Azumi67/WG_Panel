"""Privileged network configuration IO shared by controller and standalone node.

Never follow links or mutate an untrusted file. Legacy readable, root-owned
configs can be read; new writes are always 0600. This is not content provenance.
"""
import errno
import ipaddress
import os
import re
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

MAX_CONFIG = 16 * 1024 * 1024
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def interface_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value) or value.startswith('-') or value in ('.', '..'):
        raise ValueError('Invalid Linux interface name (1–15 ASCII characters).')
    return value


def check_fd(fd, directory=False):
    st = os.fstat(fd)
    if (st.st_uid != 0 or st.st_gid != 0 or st.st_mode & 0o7022 or
            not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)):
        raise ValueError('Unsafe network file ownership, mode, link or type.')
    for attr in ('system.posix_acl_access', 'system.posix_acl_default'):
        try:
            os.getxattr(fd, attr)
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
        else:
            raise ValueError('Network storage ACL requires administrator review.')
    return st


@contextmanager
def directory_fd(path, create=False):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path == Path('/'):
        raise ValueError('Network storage must be an absolute non-root path.')
    fd = os.open('/', _DIR)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            check_fd(fd, True)
        yield fd
    finally:
        os.close(fd)


def _existing(parent, name):
    fd = os.open(name, _READ, dir_fd=parent)
    try:
        check_fd(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_file(path, *, missing=False):
    path = Path(path)
    with directory_fd(path.parent) as parent:
        try:
            fd = _existing(parent, path.name)
        except FileNotFoundError:
            if missing:
                return False
            raise
        os.close(fd)
        return True


def read_private(path, limit=MAX_CONFIG):
    path = Path(path)
    with directory_fd(path.parent) as parent:
        fd = _existing(parent, path.name)
        with os.fdopen(fd, 'rb') as stream:
            if os.fstat(stream.fileno()).st_size > limit:
                raise ValueError('Network file exceeds size limit.')
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError('Network file exceeds size limit.')
            return data


def atomic_private(path, content, *, create=False, exclusive=False, mode=0o600):
    path = Path(path)
    if mode not in (0o600, 0o644):
        raise ValueError('Invalid network file mode.')
    raw = content.encode('utf-8') if isinstance(content, str) else content
    if not isinstance(raw, bytes) or len(raw) > MAX_CONFIG:
        raise ValueError('Invalid or oversized network file.')
    with directory_fd(path.parent, create=create) as parent:
        try:
            old = _existing(parent, path.name)
        except FileNotFoundError:
            old = None
        if old is not None:
            os.close(old)
            if exclusive:
                raise FileExistsError('Network configuration already exists.')
        temp = '.wgpanel-' + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), mode)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if exclusive:
                os.link(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(temp, dir_fd=parent)
            else:
                os.replace(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass


def lock_fd(path):
    path = Path(path)
    with directory_fd(path.parent, create=True) as parent:
        fd = os.open(path.name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            check_fd(fd)
            os.fchmod(fd, 0o600)
            return fd
        except BaseException:
            os.close(fd)
            raise


_HOOKS = {'preup', 'postup', 'predown', 'postdown'}
_WG_INTERFACE = {'privatekey', 'listenport', 'fwmark', 'address', 'dns', 'mtu', 'table', 'saveconfig'} | _HOOKS
_WG_PEER = {'publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive'}


def _configuration(text):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_CONFIG or any((ord(c) < 32 and c not in '\r\n\t') or 127 <= ord(c) <= 159 or c in '\u2028\u2029' for c in text):
        raise ValueError('Invalid network configuration text.')
    sections = []
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.lower() in ('[interface]', '[peer]'):
            sections.append((line.lower(), []))
            continue
        key, sep, value = line.partition('=')
        key, value = key.strip().lower(), value.strip()
        if not sections or not sep or not value or key not in (_WG_INTERFACE if sections[-1][0] == '[interface]' else _WG_PEER):
            raise ValueError('Unsupported network configuration field.')
        sections[-1][1].append((key, value))
    if not sections or sections[0][0] != '[interface]' or any(s != '[peer]' for s, _ in sections[1:]):
        raise ValueError('Invalid network configuration sections.')
    for index, (_, fields) in enumerate(sections):
        keys = [k for k, _ in fields]
        required = 'privatekey' if not index else 'publickey'
        if keys.count(required) != 1:
            raise ValueError('Missing or duplicate network key.')
        for k, v in fields:
            if k in ('privatekey', 'publickey', 'presharedkey') and not re.fullmatch(r'[A-Za-z0-9+/]{43}=', v):
                raise ValueError('Invalid network key.')
    return sections[0][1]


def _generated_hook(key, value, addresses):
    if key == 'postup' and value == 'sysctl -w net.ipv4.ip_forward=1':
        return True
    action = '-A' if key == 'postup' else '-D' if key == 'postdown' else None
    if not action:
        return False
    if value in (f'iptables {action} FORWARD -i %i -j ACCEPT', f'iptables {action} FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'):
        return True
    match = re.fullmatch(r'iptables -t nat ' + action + r' POSTROUTING -s ([0-9./]+) -o ([A-Za-z0-9_.:-]{1,15}) -j MASQUERADE', value)
    if not match or match[2].startswith('-'):
        return False
    try:
        net = ipaddress.IPv4Network(match[1])
        return net in addresses
    except ValueError:
        return False


def validate_restore(text, current=None):
    """Permit panel-generated hooks or unchanged existing hooks; never add arbitrary shell."""
    fields = _configuration(text)
    hooks = [(k,v) for k,v in fields if k in _HOOKS]
    if current is not None:
        
        
        try:
            previous = [(k,v) for k,v in _configuration(current) if k in _HOOKS]
        except ValueError:
            previous = []
        if hooks == previous:
            return
    addresses = set()
    for key, value in fields:
        if key == 'address':
            for item in value.split(','):
                addresses.add(ipaddress.ip_interface(item.strip()).network)
    if not all(_generated_hook(k,v,addresses) for k,v in hooks):
        raise ValueError('New or changed executable hooks require local administrator review.')


def config_path(configured, name, actual=None):
    name = interface_name(name)
    base = Path(configured)
    expected = (base if base.suffix == '.conf' else base / (name + '.conf'))
    if expected.name != name + '.conf' or not expected.is_absolute() or (actual is not None and Path(actual) != expected):
        raise ValueError('Interface configuration does not match the configured network directory.')
    check_file(expected)
    return str(expected)

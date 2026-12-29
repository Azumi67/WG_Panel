from contextlib import nullcontext
from functools import wraps
import re
import json
import subprocess


def managed_path(name):
    from agent import protocols
    if not isinstance(name, str) or not re.fullmatch(r'awg[a-z0-9_-]{1,11}', name):
        return None
    return protocols.ROOT / 'interfaces' / name / 'panel.conf'


def is_awg(name):
    path = managed_path(name)
    return bool(path and (path.is_file() or (path.parent/'runtime.conf').is_file()))


def is_awg_iface(iface):
    path = managed_path(getattr(iface, 'name', None))
    return bool(path and str(path) == str(getattr(iface, 'path', '')) and getattr(iface, 'node_id', None) is None)


def tool(name):
    from agent.network_security import interface_name
    interface_name(name)
    if not is_awg(name):
        return 'wg'
    from agent.awg_interfaces import read_record
    from agent import protocols
    record = read_record(name)
    if protocols.selection() != record['generation']:
        raise RuntimeError('The installed AWG generation does not match the interface.')
    return str(protocols.ROOT / record['generation'] / 'bin' / 'awg')


def runtime_lock(name):
    if not is_awg(name):
        return nullcontext()
    from panel_core.interface_lock import interface_lock
    return interface_lock(str(lock_directory()), name+'-runtime', timeout=15)


def locked_peer(fn):
    @wraps(fn)
    def run(peer):
        name = (getattr(peer.iface, 'name', '') or '').split(':')[-1]
        with runtime_lock(name):
            return fn(peer)
    return run


def service_action(name, action):
    from agent.awg_interfaces import read_record, service_owned, unit, command
    if action not in ('start','stop','restart'):
        raise ValueError('Invalid AWG service action.')
    with runtime_lock(name):
        record = read_record(name)
        if not record.get('managed'):
            raise RuntimeError('Not a panel-managed AWG interface.')
        service_owned(record)
        from agent import protocols
        if action in ('start', 'restart') and (protocols.job_active() or protocols.selection() != record['generation']):
            raise RuntimeError('AWG runtime maintenance is active or the original generation must be installed.')
        command('systemctl', action, unit(name), timeout=50)


def persist_peer(name, key, block=None):
    if not is_awg(name):
        return
    from services.wireguard_service import _write_conf_atomic
    path = managed_path(name).parent/'runtime.conf'
    from agent.network_security import read_private
    text = read_private(path).decode('utf-8')
    sections = re.split(r'(?m)(?=^[ \t]*\[Peer\][ \t]*$)', text)
    if not sections[0].lstrip().startswith('[Interface]'):
        raise RuntimeError('Invalid AWG runtime configuration.')
    kept = [sections[0].strip()]
    for section in sections[1:]:
        match = re.search(r'(?m)^\s*PublicKey\s*=\s*([^\s]+)', section)
        if not match:
            raise RuntimeError('Invalid AWG peer configuration.')
        if match.group(1) != key:
            kept.append(section.strip())
    if block:
        kept.append('\n'.join(block))
    _write_conf_atomic(str(path), '\n\n'.join(kept)+'\n')


CLIENT_KEYS = ('Jc', 'Jmin', 'Jmax')


def is_customer_awg(iface):
    from panel_core.remote_awg import is_remote
    return is_awg_iface(iface) or is_remote(iface)


def interface_parameters(iface):
    from panel_core.remote_awg import is_remote, mirror_metadata
    if is_remote(iface):
        return dict(mirror_metadata(iface)['awg_parameters'])
    if not is_awg_iface(iface):
        return {}
    from agent.awg_interfaces import read_record, parameters
    return parameters(read_record(iface.name))


def catalog_parameters(iface):
    try:
        return interface_parameters(iface)
    except (OSError, ValueError, RuntimeError):
        return {}


def validate_client_options(values, defaults):
    if not isinstance(values, dict) or set(values) != set(CLIENT_KEYS):
        raise ValueError('Provide Jc, Jmin and Jmax together.')
    if not defaults:
        raise ValueError('Client AWG options require a managed AWG interface.')
    result = {}
    for key in CLIENT_KEYS:
        raw = values[key]
        if isinstance(raw, bool) or not re.fullmatch(r'[0-9]{1,4}', str(raw)):
            raise ValueError(f'{key} must be an integer.')
        result[key] = int(raw)
    if not 1 <= result['Jc'] <= 128 or not 1 <= result['Jmin'] < result['Jmax'] <= 1280:
        raise ValueError('Require 1–128 for Jc and 1 ≤ Jmin < Jmax ≤ 1280.')
    return result


def encode_client_options(iface, values):
    if values is None or values == {} or values == '':
        return None
    if isinstance(values, str):
        try:
            values = json.loads(values)
        except ValueError:
            raise ValueError('Invalid AWG client options.') from None
    return json.dumps(validate_client_options(values, interface_parameters(iface)), sort_keys=True)


def reseller_peer_options(account, iface, values):
    if 'network_options' not in account.spec.get('permissions', ()):
        raise ValueError('Custom AWG settings are not permitted.')
    if getattr(iface, 'id', None) not in account.spec.get('interfaces', ()):
        raise ValueError('The selected interface is not assigned to this account.')
    if not is_customer_awg(iface):
        raise ValueError('AWG overrides require a managed AWG interface.')
    return encode_client_options(iface, values)


def client_option_values(peer):
    raw = getattr(peer, 'awg_client_options', None)
    if not raw:
        return {}
    try:
        values = json.loads(raw)
        return validate_client_options(values, {'Jc': 1})
    except (ValueError, TypeError):
        return {}


def client_parameters(iface, peer=None):
    params = interface_parameters(iface)
    if params and peer is not None:
        params.update(client_option_values(peer))
    return [f'{key} = {value}' for key, value in params.items()]


def lock_directory():
    from agent import protocols
    protocols.init_root()
    root = protocols.ROOT/'locks'
    root.mkdir(mode=0o700, exist_ok=True)
    if not protocols.safe_directory(root) or root.stat().st_mode & 0o077:
        raise RuntimeError('Unsafe AWG lock directory.')
    return root


def catalog_lock():
    from panel_core.interface_lock import interface_lock
    return interface_lock(str(lock_directory()), 'catalog', timeout=15)


def register_local():
    from agent.awg_interfaces import records, directory
    from agent import protocols
    if not (protocols.ROOT / 'interfaces').exists():
        return
    with catalog_lock():
        _register_records(records(), directory())


def _register_records(rows, root):
    from models import InterfaceConfig, db
    changed = False
    for record in rows:
        if not record.get('managed'):
            continue
        name = record['name']
        path = str(root/name/'panel.conf')
        existing = InterfaceConfig.query.filter_by(name=name).first()
        if existing:
            if not is_awg_iface(existing):
                raise RuntimeError('An existing database interface uses the AWG name.')
            continue
        key = (root/name/'private.key').read_text().strip()
        public = subprocess.check_output([tool(name), 'pubkey'], input=(key+'\n').encode(), timeout=5, stderr=subprocess.DEVNULL).decode().strip()
        if not re.fullmatch(r'[A-Za-z0-9+/]{43}=',public):
            raise RuntimeError('Invalid AWG public key.')
        db.session.add(InterfaceConfig(name=name,path=path,address=record['address'],listen_port=record['port'],private_key=key,public_key=public,mtu=1280))
        changed = True
    if changed:
        db.session.commit()

import re

MAX_BYTES = 2**63 - 1


def validate_epoch(value):
    if value is not None and (not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{32}', value) or value == '0'*32):
        raise ValueError('Invalid remote AWG runtime generation.')
    return value


def accumulate(peer, total, epoch, legacy):
    epoch = validate_epoch(epoch)
    old = validate_epoch(getattr(peer, 'remote_counter_epoch', None))
    if epoch is None:
        if old is not None:
            raise ValueError('Remote AWG generation unavailable; usage preserved.')
        return legacy(peer, total)
    if type(total) is not int or not 0 <= total <= MAX_BYTES:
        raise ValueError('Invalid remote AWG counter.')
    offset = int(peer.bytes_offset or 0)
    used = int(peer.used_bytes_total or 0)
    if not 0 <= offset <= MAX_BYTES or not 0 <= used <= MAX_BYTES:
        raise ValueError('Invalid stored AWG accounting baseline.')
    if old == epoch and total < offset:
        raise ValueError('Remote AWG counter decreased within one invocation; review required.')
    baseline = 0 if old is not None and old != epoch else min(offset, total)
    delta = total - baseline
    if used + delta > MAX_BYTES:
        raise ValueError('Remote AWG accumulated counter exceeds storage range.')
    changed = old != epoch or offset != total or delta != 0
    peer.bytes_offset = total
    peer.used_bytes_total = used + delta
    peer.remote_counter_epoch = epoch
    return used + delta, delta, changed


def reset_epoch(peer, row):
    from panel_core.remote_awg import is_remote
    if is_remote(getattr(peer,'iface',None)):
        value = validate_epoch(row.get('runtime_epoch'))
        if getattr(peer,'remote_counter_epoch',None) and value is None:
            raise ValueError('Remote AWG generation unavailable; reset refused.')
        peer.remote_counter_epoch = value


def reconcile_checkpoint(peer, checkpoint, legacy):
    from panel_core.remote_awg import mirror_metadata
    identity = mirror_metadata(peer.iface)
    if (not identity or checkpoint.get('iface') != identity['name']
            or checkpoint.get('public_key') != identity['public_key']):
        raise ValueError('AWG checkpoint interface identity mismatch.')
    epoch = validate_epoch(checkpoint.get('epoch'))
    if not epoch or epoch != peer.remote_counter_epoch:
        return False
    evidence = checkpoint.get('peers', {}).get(peer.public_key)
    if evidence is None:
        return False
    raw = evidence.get('raw_total')
    if type(raw) is not int or not 0 <= raw <= MAX_BYTES or type(evidence.get('suspended')) is not bool:
        raise ValueError('Invalid AWG checkpoint.')
    if raw < int(peer.bytes_offset or 0):
        return False
    _, _, changed = accumulate(peer, raw, epoch, legacy)
    if evidence['suspended'] and peer.status != 'blocked':
        peer.status = 'blocked'
        changed = True
    return changed

"""Prefer exact node counters; retain compatibility with older node agents."""
from decimal import Decimal, InvalidOperation


def transfer_bytes(row):
    if not isinstance(row, dict):
        raise ValueError('Invalid node transfer sample.')
    if 'rx_bytes' in row or 'tx_bytes' in row:
        values = [row.get(k) for k in ('rx_bytes', 'tx_bytes')]
        if any(type(v) is not int or not 0 <= v <= 2**63-1 for v in values):
            raise ValueError('Invalid exact node transfer sample.')
        if sum(values) > 2**63-1:
            raise ValueError('Invalid exact node transfer total.')
        return tuple(values)
    try:
        values = [Decimal(str(row[k])) for k in ('rx_mib', 'tx_mib')]
        if any(not v.is_finite() or not 0 <= v <= Decimal(2**63-1)/1048576 for v in values):
            raise ValueError('Invalid legacy node transfer sample.')
        result = tuple(int(v*1048576) for v in values)
        if sum(result) > 2**63-1:
            raise ValueError('Invalid legacy node transfer total.')
        return result
    except (KeyError, TypeError, InvalidOperation, OverflowError):
        raise ValueError('Invalid legacy node transfer sample.') from None


def normalize_node_sample(live, offset):
    # Older node agents rounded each direction to 0.01 MiB. A new exact sample
    # may therefore be slightly lower without a genuine interface restart.
    if 0 < live < offset and offset-live <= 10488:
        return offset
    return live


def validated_peer_rows(rows, iface):
    """Reject ambiguous or malformed snapshots rather than treating them as zero usage."""
    if not isinstance(rows, list):
        raise ValueError('Invalid remote peer inventory.')
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Invalid remote peer row.')
        key = row.get('public_key')
        if not isinstance(key, str) or not key or key in result:
            raise ValueError('Missing or duplicate remote peer identity.')
        if row.get('iface') not in (None, iface):
            raise ValueError('Remote peer belongs to another interface.')
        transfer_bytes(row)
        result[key] = row
    return result


def scoped_peer_rows(rows, requested_iface=''):
    """Reject ambiguous identities instead of mixing counters between interfaces."""
    if not isinstance(rows,list):
        raise ValueError('Invalid node peer inventory.')
    result={}
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError('Invalid node peer row.')
        iface=row.get('iface') or requested_iface
        key=row.get('public_key')
        if (not isinstance(iface,str) or not iface or not isinstance(key,str) or not key
                or (requested_iface and iface!=requested_iface) or (iface,key) in result):
            raise ValueError('Invalid or duplicate scoped node peer identity.')
        transfer_bytes(row)
        result[iface,key]=row
    return result

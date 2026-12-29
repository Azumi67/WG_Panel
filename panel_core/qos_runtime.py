"""Helpers for observing the owned nftables table, without including live counters."""
import hashlib
import json


def runtime_digest(raw):
    """Fingerprint configuration, not counters or kernel object handles.

    Preserve expression/rule order. Unexpected output fails closed rather than
    accepting an unverifiable ruleset as applied.
    """
    data = json.loads(raw)
    entries = data.get('nftables') if isinstance(data, dict) else None
    if not isinstance(entries, list) or not any(isinstance(x, dict) and 'table' in x for x in entries):
        raise ValueError('Cannot verify the QoS nftables table.')

    def stable(value, counter=False):
        if isinstance(value, list):
            return [stable(x, counter) for x in value]
        if isinstance(value, dict):
            return {k: stable(v, k == 'counter') for k, v in value.items()
                    if k not in ('handle', 'index', 'position')
                    and not (counter and k in ('packets', 'bytes'))}
        return value

    normalized = [stable(x) for x in entries if not (isinstance(x, dict) and 'metainfo' in x)]
    return hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def effective_ceiling(*pairs):
    """Smallest configured positive cap in each direction; 0 adds no cap."""
    return tuple(min((p[i] for p in pairs if p[i] > 0), default=0) for i in range(2))

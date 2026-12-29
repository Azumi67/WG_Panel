def read_awg_counters(subprocess, binary, device):
    def read(field, width):
        output = subprocess.check_output([binary, 'show', device, field],
                                         stderr=subprocess.DEVNULL, timeout=2.0).decode()
        rows = {}
        for line in output.splitlines():
            fields = line.split()
            if len(fields) != width + 1 or fields[0] in rows:
                raise ValueError('Invalid runtime counter row')
            values = tuple(int(value) for value in fields[1:])
            if any(value < 0 or value >= 2**64 for value in values):
                raise ValueError('Invalid runtime counter value')
            rows[fields[0]] = values
        return rows
    transfers = read('transfer', 2)
    handshakes = {key: value[0] for key, value in read('latest-handshakes', 1).items()}
    if transfers.keys() != handshakes.keys():
        raise ValueError('Runtime peer inventory changed during sampling')
    if any(sum(pair) > 2**63 - 1 for pair in transfers.values()):
        raise ValueError('Runtime transfer total exceeds database counter range')
    return transfers, handshakes


def handshake_window(value=None):
    import os
    try:
        return max(5, int(os.environ.get('WG_ONLINE_HANDSHAKE_WINDOW', '180') if value is None else value))
    except (ValueError, TypeError):
        return 180


def reset_baseline(transfers, unavailable, iface, key, status):
    if iface in unavailable:
        raise ValueError('Runtime counters unavailable. Start the interface and retry.')
    pair = transfers.get((iface, key))
    if pair is None:
        if status == 'blocked':
            return 0
        raise ValueError('Peer counters unavailable. Check the peer and retry.')
    return sum(pair)


def parse_wg_dump(output):
    """Publish an entire validated interface snapshot, or none of it.

    The interface header contains private key material: never include raw rows
    in exceptions or logs. All persisted counters fit signed BIGINT.
    """
    rows = output.splitlines()
    if not rows or len(rows[0].split()) != 4:
        raise ValueError('Invalid WireGuard runtime header')
    transfers, handshakes = {}, {}
    for row in rows[1:]:
        fields = row.split()
        if len(fields) != 8 or not fields[0] or fields[0] in transfers:
            raise ValueError('Invalid or duplicate WireGuard runtime row')
        try:
            hs, rx, tx = map(int, fields[4:7])
        except ValueError:
            raise ValueError('Invalid WireGuard runtime counter') from None
        if not (0 <= hs < 2**64 and rx >= 0 and tx >= 0 and rx + tx <= 2**63 - 1):
            raise ValueError('WireGuard runtime counter out of range')
        transfers[fields[0]] = (rx, tx)
        handshakes[fields[0]] = hs
    return transfers, handshakes


def inventory_connection(row, enabled=True, now=None, window=None):
    """Return an inventory connection state from fresh handshake evidence only."""
    import time
    if not enabled:
        return 'offline', 'disabled'
    row = row or {}
    try:
        stamp = int(row.get('latest_handshake') or 0)
        age = row.get('latest_handshake_age')
        if stamp > 0:
            
            age = int(age) if age is not None else int(time.time() if now is None else now) - stamp
        elif age is not None and 'latest_handshake' not in row:
            age = int(age)
        else:
            return 'offline', 'no_handshake'
        if 0 <= age <= handshake_window(window):
            return 'online', 'handshake'
        return 'offline', 'stale_handshake'
    except (TypeError, ValueError, OverflowError):
        return 'offline', 'runtime_unavailable'

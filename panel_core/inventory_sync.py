"""Opt-in, lossless inventory deltas for authenticated browser refreshes.

Only the final, already authorized/redacted response is examined. The cache
contains bounded digests, never customer configurations or response bodies.
Cache misses (including another Gunicorn worker) return the normal full list.
"""
from collections import OrderedDict
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import secrets
from threading import Lock
from time import monotonic

OPT_IN = 'X-WG-Inventory-Sync'
BASELINE = 'X-WG-Inventory-Baseline'
SNAPSHOT = 'X-WG-Inventory-Snapshot'
TOKEN = re.compile(r'[0-9a-f]{32}\Z')
LIST_PATH = re.compile(r'/(?:r/shared/)?api/(?:nodes/\d+/)?(peers|subscriptions)\Z')
# Exact values are copied, never inferred or rounded. All other changes cause
# a complete row replacement, including permissions, quotas and configuration.
RUNTIME_FIELDS = frozenset({
    'rx', 'tx', 'rx_bytes', 'tx_bytes', 'used_bytes', 'used_bytes_db',
    'latest_handshake', 'latest_handshake_age', 'ttl_seconds',
    'runtime_sample_available', 'conn_status', 'connection_status', 'conn_reason',
    'conn_probe', 'status', 'status_reason', 'status_reason_label',
    'subscription_access', 'access', 'locations', 'remaining_bytes',
    'remaining_seconds', 'connection', 'connected', 'online',
})
FIELDS = tuple(sorted(RUNTIME_FIELDS))


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def row_id(row):
    if not isinstance(row, dict):
        raise ValueError('Invalid inventory row')
    value = row.get('id')
    if value is None or value == '':
        value = row.get('public_key')
    if type(value) not in (str, int) or not str(value) or len(str(value)) > 256:
        raise ValueError('Invalid inventory identity')
    return str(value)


@dataclass(frozen=True)
class Snapshot:
    scope: bytes
    expires: float
    rows: dict


class InventorySync:
    def __init__(self, *, ttl=60, max_rows=10000, max_total_rows=40000,
                 max_snapshots=24, clock=monotonic):
        self.ttl = ttl
        self.max_rows = max_rows
        self.max_total_rows = max_total_rows
        self.max_snapshots = max_snapshots
        self.clock = clock
        self.entries = OrderedDict()
        self.total_rows = 0
        self.lock = Lock()

    def _remove(self, key):
        self.total_rows -= len(self.entries.pop(key).rows)

    def _prune(self, now):
        for key, entry in list(self.entries.items()):
            if entry.expires <= now:
                self._remove(key)

    def build(self, payload, family, scope, baseline=''):
        """Return (snapshot token, optional delta). Never reuse data from a baseline.

        Each response is derived only from its current authorized payload.
        The caller must preserve the original full response if delta is None.
        """
        if not isinstance(payload, dict) or 'error' in payload or 'pagination' in payload:
            return None, None
        rows = payload.get(family)
        if not isinstance(rows, list) or len(rows) > min(self.max_rows, self.max_total_rows):
            return None, None
        try:
            hashes = {}
            ordered = []
            for row in rows:
                key = row_id(row)
                if key in hashes:
                    return None, None  # never collapse duplicate identities
                static = {k: v for k, v in row.items() if k not in RUNTIME_FIELDS}
                live = {k: v for k, v in row.items() if k in RUNTIME_FIELDS}
                hashes[key] = (sha256(encoded(static)).digest(), sha256(encoded(live)).digest())
                ordered.append((key, row, live))
        except (TypeError, ValueError, OverflowError):
            return None, None
        now = self.clock()
        with self.lock:
            self._prune(now)
            previous = self.entries.get(baseline) if isinstance(baseline, str) and TOKEN.fullmatch(baseline) else None
            if previous is not None and previous.scope != scope:
                previous = None
            token = secrets.token_hex(16)
            self.entries[token] = Snapshot(scope, now + self.ttl, hashes)
            self.total_rows += len(hashes)
            while len(self.entries) > self.max_snapshots or self.total_rows > self.max_total_rows:
                self._remove(next(iter(self.entries)))
        if previous is None:
            return token, None
        replacements, patches = [], []
        for key, row, live in ordered:
            old = previous.rows.get(key)
            current = hashes[key]
            if old is None or old[0] != current[0]:
                replacements.append(row)
            elif old[1] != current[1]:
                patches.append({'id': key, 'values': live})
        # Exact current row order doubles as the removal list. Metadata always
        # comes from the current response, never from another user or request.
        delta = {k: v for k, v in payload.items() if k != family}
        delta['inventory_delta'] = {'version': 1, 'family': family, 'base': baseline,
                                    'order': [key for key, _, _ in ordered],
                                    'replace': replacements, 'runtime': patches,
                                    'runtime_fields': FIELDS}
        return token, delta


def install_inventory_sync(app):
    """Run last, AFTER team redaction and reseller ownership annotation."""
    from flask import g, request, session
    from flask_login import current_user
    cache = InventorySync()

    def finalize(response):
        if (request.method != 'GET' or response.status_code != 200 or not response.is_json
                or request.headers.get(OPT_IN) != '1'):
            return response
        match = LIST_PATH.fullmatch(request.path)
        if not match:
            return response
        # Browser sessions only. API bearer/key clients keep their normal contract.
        tenant = session.get('rp_id')
        team = getattr(g, 'team_account', None)
        if request.path.startswith('/r/shared/'):
            if not tenant:
                return response
            subject = ('reseller', str(tenant))
        elif tenant:
            return response
        elif team is not None:
            subject = ('team', str(team.id))
        elif current_user.is_authenticated and (getattr(current_user, 'is_admin', False)
                                                  or getattr(current_user, 'is_superuser', False)):
            subject = ('admin', str(current_user.get_id()))
        else:
            return response
        try:
            scope = sha256(encoded([subject, request.path, request.query_string.hex()])).digest()
            token, delta = cache.build(response.get_json(), match.group(1), scope,
                                       request.headers.get(BASELINE, ''))
            if token is None:
                return response
            if delta is not None:
                candidate = app.json.dumps(delta).encode('utf-8')
                if len(candidate) < len(response.get_data()):
                    response.set_data(candidate)
                    response.headers.pop('ETag', None)
            response.headers[SNAPSHOT] = token
            response.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate, max-age=0'
            response.vary.add(OPT_IN)
            response.vary.add(BASELINE)
        except Exception:
            # The normal response is always safe if optimization cannot run.
            app.logger.debug('Inventory delta optimization unavailable', exc_info=True)
        return response

    # Flask runs application after-request callbacks in reverse registration order.
    # Insert at index 0 so this observes the final authorized representation.
    app.after_request_funcs.setdefault(None, []).insert(0, finalize)

"""Bounded, read-only operational observations. No request or customer identifiers."""
from collections import deque
from math import ceil, isfinite
from pathlib import Path
from threading import Lock
import json
import time


class ApiTiming:
    """Recent completed API requests in this process, not a cluster-wide SLO."""
    def __init__(self, capacity=1024, window=300, clock=time.monotonic):
        self.capacity = capacity
        self.window = window
        self.clock = clock
        self.rows = deque(maxlen=capacity)
        self.lock = Lock()

    def record(self, start, status):
        with self.lock:
            now = self.clock()
            duration = (now-start)*1000
            if isfinite(duration) and duration >= 0:
                self.rows.append((now, duration, 500 <= status < 600))

    def snapshot(self):
        with self.lock:
            now = self.clock()
            while self.rows and self.rows[0][0] < now-self.window:
                self.rows.popleft()
            rows = list(self.rows)
        values = sorted(row[1] for row in rows)
        return dict(scope='current_web_worker', window_seconds=self.window,
                    capacity=self.capacity, samples=len(rows),
                    p95_ms=round(values[ceil(.95*len(values))-1], 1) if values else None,
                    server_errors=sum(row[2] for row in rows))


def _read_record(path):
    try:
        with Path(path).open('rb') as stream:
            data = json.loads(stream.read(65537))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _age(value, now):
    try:
        if isinstance(value, bool):
            return None
        stamp = float(value)
        if not isfinite(stamp) or not 0 < stamp <= now+10:
            return None
        return max(0, int(now-stamp))
    except (ValueError, TypeError, OverflowError):
        return None


def heartbeat(path, now, *, field='at', threshold=120, state_required=True):
    row = _read_record(path)
    if row is None:
        return dict(state='unknown', age_seconds=None)
    age = _age(row.get(field), now)
    if age is None:
        return dict(state='unknown', age_seconds=None)
    if state_required and row.get('state') != 'running':
        return dict(state='not_ready', age_seconds=age)
    return dict(state='fresh' if age <= threshold else 'stale', age_seconds=age)


def qos_observation(instance, now):
    path = Path(instance)
    row = _read_record(path/'qos-state.json')
    age = _age(row.get('checked'), now) if row else None
    # Do not expose raw error text, interface names or rule signatures.
    try:
        has_error = (path/'qos-error.txt').stat().st_size > 0
    except FileNotFoundError:
        has_error = False
    except OSError:
        has_error = None
    if age is None:
        state = 'unknown'
    elif has_error is True or row.get('applied') is not True or row.get('skipped') != 0 or row.get('problems') != 0:
        state = 'needs_attention'
    elif age > 60:
        state = 'stale'
    elif has_error is None:
        state = 'unknown'
    else:
        state = 'last_reconciliation_ok'
    return dict(state=state, age_seconds=age, live_enforcement_verified=False)


# Static queries only; no identifiers or caller-supplied SQL. PostgreSQL reports
# visible waits; nonprivileged roles may not see waits from other sessions.
CONNECTIONS_SQL = """SELECT count(*) AS cluster_connections,
 count(*) FILTER (WHERE datname=current_database()) AS database_connections,
 count(*) FILTER (WHERE datname=current_database() AND wait_event_type='Lock') AS visible_lock_waits,
 current_setting('max_connections')::integer AS max_connections
 FROM pg_stat_activity WHERE backend_type='client backend'"""
QUEUE_SQL = """SELECT count(*) FILTER (WHERE state='queued') AS queued,
 count(*) FILTER (WHERE state='running') AS running,
 count(*) FILTER (WHERE state='review') AS review,
 count(*) FILTER (WHERE state='queued' AND available_at <= timezone('UTC', CURRENT_TIMESTAMP)) AS due,
 EXTRACT(EPOCH FROM (timezone('UTC', CURRENT_TIMESTAMP)-min(created_at) FILTER (WHERE state='queued'))) AS oldest_queued_seconds
 FROM rp_provision_job WHERE state IN ('queued','running','review')"""
INVENTORY_SQL = """SELECT (SELECT count(*) FROM interface_config WHERE node_id IS NULL) AS local_interfaces,
 count(*) FILTER (WHERE enabled IS TRUE) AS enabled_nodes,
 count(*) FILTER (WHERE enabled IS TRUE AND (last_seen IS NULL OR last_seen < timezone('UTC',CURRENT_TIMESTAMP)-interval '180 seconds' OR last_seen > timezone('UTC',CURRENT_TIMESTAMP)+interval '10 seconds')) AS stale_nodes
 FROM node"""


def _numbers(row, fields):
    result = {}
    for key in fields:
        value = row[key]
        result[key] = max(0, int(value)) if value is not None else None
    return result


def database_observations(engine):
    from sqlalchemy import text
    result = {key: {'state': 'unknown'} for key in ('database', 'queue', 'inventory')}
    try:
        if engine.dialect.name != 'postgresql':
            return result
        # Use a separate, explicitly read-only transaction. Never roll back the
        # authenticated request's ORM session or change its timeout settings.
        with engine.connect() as conn:
            with conn.begin():
                conn.exec_driver_sql('SET TRANSACTION READ ONLY')
                conn.exec_driver_sql("SET LOCAL statement_timeout = '1500ms'")
                conn.exec_driver_sql("SET LOCAL lock_timeout = '500ms'")
                for name, sql, fields in (
                    ('database', CONNECTIONS_SQL, ('cluster_connections','database_connections','visible_lock_waits','max_connections')),
                    ('queue', QUEUE_SQL, ('queued','running','review','due','oldest_queued_seconds')),
                    ('inventory', INVENTORY_SQL, ('local_interfaces','enabled_nodes','stale_nodes')),
                ):
                    try:
                        with conn.begin_nested():
                            row = conn.execute(text(sql)).mappings().one()
                            result[name] = dict(state='observed', **_numbers(row, fields))
                    except Exception:
                        # One absent table/timeout must not poison other probes.
                        result[name] = {'state': 'unknown'}
    except Exception:
        # Never serialize database exception text, connection URLs or queries.
        pass
    return result


def build_report(context, instance, config, timing, *, now=None):
    now = time.time() if now is None else now
    path = Path(instance)
    result = dict(ok=True, observed_at=int(now), api=timing.snapshot())
    try:
        result.update(database_observations(context['db'].engine))
    except Exception:
        result.update({key: {'state':'unknown'} for key in ('database','queue','inventory')})
    try:
        from reseller_portal.worker_compat import status
        worker = status(path, now=now)
        code = worker.get('code')
        if code not in ('ready','stale','starting','version_mismatch','unavailable','mixed_workers'):
            code = 'unavailable'
    except Exception:
        code = 'unavailable'
    result['provision_worker'] = {'state': code}
    try:
        threshold = max(120, int(config.get('TG_HEARTBEAT_SEC',60) or 60)*2)
    except (TypeError, ValueError, OverflowError):
        threshold = 120
    result['bots'] = {
        'admin': heartbeat(path/'telegram_heartbeat.json',now,field='ts',threshold=threshold,state_required=False),
        'reseller': heartbeat(path/'worker-health'/'workspace-bots.json',now),
        'shop': heartbeat(path/'worker-health'/'plan-shop.json',now),
    }
    result['qos'] = qos_observation(path, now)
    try:
        policy = context['_load_http_security_settings']()
        result['http_protection'] = dict(state=('block' if policy['response_mode']=='block' else 'monitor') if policy['enabled'] else 'disabled',
                                         host_escalation_configured=bool(policy['firewall_enabled']), live_enforcement_verified=False)
    except Exception:
        result['http_protection'] = dict(state='unknown',host_escalation_configured=None,live_enforcement_verified=False)
    return result

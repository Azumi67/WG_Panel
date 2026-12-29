#!/usr/bin/env python3
"""Read-only PostgreSQL inventory index audit. Never creates or drops indexes."""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from panel_core.postgres_security import normalize_database_url, connection_options, enforce_connection
from sqlalchemy import create_engine, text

# Candidate shapes, not mandatory migrations. Existing equivalent indexes
# should be preferred; assess write overhead and EXPLAIN before adding one.
CANDIDATES = {
    'peer': ['(iface_id, id)', '(iface_id, public_key)'],
    'subscription': ['(created_at DESC, id DESC)'],
    'rp_ownership': ['(account_id, subscription_id) WHERE deleted IS FALSE',
                     '(subscription_id, account_id, peer_id) WHERE deleted IS FALSE'],
}


# These are representative key-selection/count shapes, not exact ORM plans or
# performance measurements. EXPLAIN without ANALYZE does not execute the SELECT.
PLAN_QUERIES = {
    'peer_page': ('SELECT id FROM peer WHERE iface_id=:interface_id ORDER BY id LIMIT 25', 'interface_id'),
    'peer_count': ('SELECT count(*) FROM peer WHERE iface_id=:interface_id', 'interface_id'),
    'subscription_page': ('SELECT id FROM subscription ORDER BY created_at DESC, id DESC LIMIT 25', None),
    'reseller_peer_page': ("""SELECT p.id FROM peer p WHERE EXISTS
        (SELECT 1 FROM rp_ownership o WHERE o.peer_id=p.id AND o.account_id=:account_id
        AND o.deleted IS FALSE) ORDER BY p.id LIMIT 25""", 'account_id'),
    'reseller_subscription_page': ("""SELECT s.id FROM subscription s WHERE EXISTS
        (SELECT 1 FROM rp_ownership o WHERE o.subscription_id=s.id AND o.account_id=:account_id AND o.deleted IS FALSE)
        AND NOT EXISTS (SELECT 1 FROM rp_ownership o WHERE o.subscription_id=s.id AND o.account_id<>:account_id AND o.deleted IS FALSE)
        AND NOT EXISTS (SELECT 1 FROM subscription_peer l WHERE l.subscription_id=s.id AND NOT EXISTS
        (SELECT 1 FROM rp_ownership o WHERE o.subscription_id=s.id AND o.peer_id=l.peer_id AND o.account_id=:account_id AND o.deleted IS FALSE))
        ORDER BY s.created_at DESC, s.id DESC LIMIT 25""", 'account_id'),
}


def positive_id(value):
    n = int(value)
    if not 1 <= n <= 2147483647:
        raise argparse.ArgumentTypeError('ID must be a positive 32-bit integer')
    return n


def summarize_plan(plan):
    # Do not emit filter predicates, row contents or connection identifiers.
    allowed = ('Node Type', 'Relation Name', 'Index Name', 'Startup Cost', 'Total Cost', 'Plan Rows', 'Plan Width')
    result = {key: plan[key] for key in allowed if key in plan}
    if plan.get('Plans'):
        result['Plans'] = [summarize_plan(child) for child in plan['Plans']]
    return result


def query_plans(conn, args):
    results = {}
    for name, (sql, param) in PLAN_QUERIES.items():
        value = getattr(args, param) if param else None
        if param and value is None:
            results[name] = {'status': 'skipped: supply --' + param.replace('_', '-')}
            continue
        try:
            # A failed individual plan (e.g. legacy schema) must not abort the audit.
            with conn.begin_nested():
                raw = conn.execute(text('EXPLAIN (FORMAT JSON) ' + sql), {param: value} if param else {}).scalar_one()
                if isinstance(raw, str):
                    raw = json.loads(raw)
                results[name] = summarize_plan(raw[0]['Plan'])
        except Exception as exc:
            results[name] = {'status': 'unavailable', 'error_type': type(exc).__name__}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plans', action='store_true', help='Include estimated representative query plans (never ANALYZE)')
    parser.add_argument('--interface-id', type=positive_id)
    parser.add_argument('--account-id', type=positive_id)
    args = parser.parse_args()
    from dotenv import load_dotenv
    load_dotenv(ROOT / '.env', override=False)
    engine = None
    try:
        url, _ = normalize_database_url(os.environ.get('DATABASE_URL', ''))
        engine = create_engine(url, hide_parameters=True, pool_pre_ping=True,
                               connect_args=connection_options(url, 'maintenance'))
        with engine.connect() as conn:
            conn.execute(text('SET TRANSACTION READ ONLY'))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            enforce_connection(conn, url)
            rows = conn.execute(text('''
                SELECT c.relname AS table_name, i.relname AS index_name,
                       pg_get_indexdef(ix.indexrelid) AS definition,
                       ix.indisvalid AS valid, ix.indisready AS ready,
                       COALESCE(stats.idx_scan, 0) AS scans
                FROM pg_index ix
                JOIN pg_class c ON c.oid = ix.indrelid
                JOIN pg_class i ON i.oid = ix.indexrelid
                LEFT JOIN pg_stat_user_indexes stats ON stats.indexrelid = ix.indexrelid
                WHERE c.oid IN (to_regclass('peer'), to_regclass('subscription'),
                                to_regclass('rp_ownership'))
                ORDER BY c.relname, i.relname
            ''')).mappings().all()
            # Capacity is global to the cluster. Visibility depends on role grants.
            capacity = conn.execute(text('''SELECT
                current_setting('max_connections')::integer AS max_connections,
                current_setting('superuser_reserved_connections')::integer AS reserved,
                (SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend') AS client_sessions,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                 AND backend_type='client backend') AS current_database_sessions
            ''')).mappings().one()
            result = {'indexes': [dict(row) for row in rows], 'candidate_shapes': CANDIDATES,
                      'connection_capacity': dict(capacity), 'mode': 'read-only review; no DDL applied'}
            if args.plans:
                result['estimated_representative_plans'] = query_plans(conn, args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print('Inventory index audit failed: ' + type(exc).__name__, file=sys.stderr)
        return 2
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == '__main__':
    raise SystemExit(main())

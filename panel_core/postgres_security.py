"""PostgreSQL-only connection policy and non-secret deployment diagnostics."""
import ipaddress
import os
from sqlalchemy.engine import make_url
from sqlalchemy import text


class PostgresPolicyError(ValueError):
    pass


def mode(name, environ=None):
    env = os.environ if environ is None else environ
    value = env.get(name, 'auto').strip().lower()
    if value not in ('auto', '0', '1'):
        raise PostgresPolicyError(f'{name} must be auto, 0 or 1.')
    return value


def local_host(host):
    if not host:
        
        
        return False
    if host.startswith('/') or host.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_database_url(raw, environ=None):
    env = os.environ if environ is None else environ
    if not isinstance(raw, str) or not raw.strip():
        raise PostgresPolicyError('DATABASE_URL is required and must identify PostgreSQL.')
    raw = raw.strip()
    if raw.startswith('postgres://'):
        raw = 'postgresql+psycopg://' + raw[len('postgres://'):]
    elif raw.startswith('postgresql://'):
        raw = 'postgresql+psycopg://' + raw[len('postgresql://'):]
    if not raw.startswith('postgresql+psycopg://'):
        raise PostgresPolicyError('PostgreSQL is the only supported runtime database.')
    try:
        url = make_url(raw)
        query = url.query
        host = url.host
    except Exception:
        raise PostgresPolicyError('Invalid PostgreSQL connection configuration.') from None
    if 'password' in query:
        raise PostgresPolicyError('Put the PostgreSQL password in the URL authority or private password configuration, not in query parameters.')
    strict = mode('WG_DB_REQUIRE_VERIFIED_TLS', env) == '1'
    if strict and any(env.get(name) for name in ('PGHOSTADDR', 'PGSERVICE', 'PGSERVICEFILE', 'PGHOST', 'PGPORT')):
        raise PostgresPolicyError('Strict PostgreSQL policy refuses ambient connection routing overrides.')
    
    
    if query.get('host') and isinstance(query['host'], str) and query['host'].startswith('/') and not host:
        host = query['host']
        overrides = {'hostaddr', 'service', 'servicefile', 'port'} & set(query)
    else:
        overrides = {'host', 'hostaddr', 'service', 'servicefile'} & set(query)
    local = local_host(host) and not overrides
    if strict and (overrides or not host or not url.database or not url.username):
        raise PostgresPolicyError('Strict PostgreSQL policy requires an explicit unambiguous host, database and role.')
    if strict and not local and query.get('sslmode') != 'verify-full':
        raise PostgresPolicyError('Remote PostgreSQL requires sslmode=verify-full in strict mode.')
    if strict and not local and query.get('gssencmode') not in (None, 'disable'):
        raise PostgresPolicyError('Strict remote PostgreSQL requires TLS rather than GSS transport.')
    return raw, local


def connection_options(raw, role, environ=None):
    env = os.environ if environ is None else environ
    _, local = normalize_database_url(raw, env)
    args = {'application_name': 'wgpanel-' + role,
            'options': '-c statement_timeout=30000 -c idle_in_transaction_session_timeout=60000',
            'connect_timeout': 5}
    if mode('WG_DB_REQUIRE_VERIFIED_TLS', env) == '1' and not local:
        
        args.update(sslmode='verify-full', gssencmode='disable')
    return args


def inspect_connection(connection):
    """Report effective role privileges (including inherited/settable roles) and TLS.

    No username, connection URL, secret or SQL parameter is returned.
    """
    row = connection.execute(text("""
        SELECT
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolsuper AND pg_has_role(current_user,r.oid,'MEMBER')) AS superuser,
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolcreaterole AND pg_has_role(current_user,r.oid,'MEMBER')) AS create_role,
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolcreatedb AND pg_has_role(current_user,r.oid,'MEMBER')) AS create_database,
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolreplication AND pg_has_role(current_user,r.oid,'MEMBER')) AS replication,
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolbypassrls AND pg_has_role(current_user,r.oid,'MEMBER')) AS bypass_rls,
            EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN
                ('pg_read_server_files','pg_write_server_files','pg_execute_server_program','pg_read_all_data','pg_write_all_data')
                AND pg_has_role(current_user,r.oid,'MEMBER')) AS broad_predefined_role,
            COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false) AS tls,
            inet_server_addr() IS NULL AS unix_socket,
            COALESCE(inet_server_addr() <<= inet '127.0.0.0/8' OR inet_server_addr() = inet '::1',false) AS loopback,
            (SELECT pg_has_role(current_user,datdba,'MEMBER') FROM pg_database WHERE datname=current_database()) AS database_owner
    """)).mappings().one()
    return {key: bool(value) for key, value in row.items()}


RISK_FLAGS = ('superuser', 'create_role', 'create_database', 'replication', 'bypass_rls', 'broad_predefined_role')


def enforce_connection(connection, raw, environ=None):
    env = os.environ if environ is None else environ
    _, local = normalize_database_url(raw, env)
    report = inspect_connection(connection)
    if mode('WG_DB_REQUIRE_VERIFIED_TLS', env) == '1':
        if local and not (report['unix_socket'] or report['loopback']):
            raise PostgresPolicyError('Expected a local PostgreSQL connection; observed a non-local server address.')
        if not local and not report['tls']:
            raise PostgresPolicyError('Remote PostgreSQL connection is not using TLS.')
    if mode('WG_DB_REQUIRE_RESTRICTED_ROLE', env) == '1' and any(report[k] for k in RISK_FLAGS):
        raise PostgresPolicyError('PostgreSQL role has excessive privileges; review database security before startup.')
    return report

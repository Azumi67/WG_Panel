"""Offline PostgreSQL credential migration, shared by native and container maintenance.

No live service is stopped or started here. The caller must quiesce all DB users
and confirm recovery material first. No key or record value is printed.
"""
from sqlalchemy import text, inspect
from panel_core.field_encryption import FIELDS, ensure_schema, verify_database, FieldEncryptionError

REVISION = 7
TABLES = tuple(dict.fromkeys(spec[0] for spec in FIELDS.values()))


def require_no_sessions(connection):
    if connection.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'")).scalar():
        raise FieldEncryptionError('Additional PostgreSQL sessions remain. Stop all panel processes and external clients first.')


def migrate(connection, key):
    if connection.dialect.name != 'postgresql' or key is None:
        raise FieldEncryptionError('An independent field key and PostgreSQL are required.')
    require_no_sessions(connection)
    connection.execute(text("SET LOCAL lock_timeout='5s'"))
    connection.execute(text("SET LOCAL statement_timeout='0'"))
    
    
    inspector = inspect(connection)
    if any(not inspector.has_table(table) for table in TABLES):
        raise FieldEncryptionError('Initialize the supported database schema before encryption migration.')
    connection.execute(text('LOCK TABLE ' + ', '.join(TABLES) + ' IN ACCESS EXCLUSIVE MODE'))
    ensure_schema(connection)
    before = verify_database(connection, key, apply=True)
    verified = verify_database(connection, key)
    if set(verified) != set(FIELDS) or any(v['total'] != v['encrypted'] or ('indexed' in v and v['total'] != v['indexed']) for v in verified.values()):
        raise FieldEncryptionError('Migration verification failed; transaction must be rolled back.')
    return {'revision': REVISION, 'conversion': before, 'verified': verified}

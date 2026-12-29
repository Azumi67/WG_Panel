"""Versioned, optional authenticated encryption of recoverable database credentials.

The v1 WG key envelopes and their associated data are unchanged. The independent
field key is never derived from, substituted for, or automatically rotated with
other application secrets. Legacy plaintext remains readable during migration.
"""
import base64
import binascii
import hashlib
import hmac
import os
import re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from sqlalchemy.types import TypeDecorator, String, Text

PREFIX = 'wgp:v1:'
VARIABLE = 'WG_FIELD_ENCRYPTION_KEY'


FIELDS = {
    'peer': ('peer', 'private_key', 128, None),
    'interface_config': ('interface_config', 'private_key', 256, None),
    'node.api_key': ('node', 'api_key', 8192, None),
    'admin_account.totp_secret': ('admin_account', 'totp_secret', 8192, None),
    'subscription.token': ('subscription', 'token', 8192, 'token_digest'),
    'short_link.token': ('short_link', 'token', 8192, 'token_digest'),
}
PORTAL_FIELDS = {'subscription', 'short_link'}


class FieldEncryptionError(ValueError):
    pass


def configured_key(environ=None):
    source = os.environ if environ is None else environ
    value = source.get(VARIABLE, '')
    if not value:
        return None
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}=', value):
        raise FieldEncryptionError('Invalid database field encryption key format.')
    try:
        key = base64.b64decode(value.encode('ascii'), altchars=b'-_', validate=True)
    except (ValueError, binascii.Error):
        raise FieldEncryptionError('Invalid database field encryption key format.') from None
    if len(key) != 32 or base64.urlsafe_b64encode(key).decode() != value:
        raise FieldEncryptionError('Invalid database field encryption key format.')
    return key


def generate_key():
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode('ascii')


def _aad(field):
    if field not in FIELDS:
        raise FieldEncryptionError('Unsupported encrypted database field.')
    table, column, _, _ = FIELDS[field]
    return ('WGPanel:database-field:v1:' + table + '.' + column).encode('ascii')


def encrypted(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def unseal(value, field, key):
    aad = _aad(field)
    if value is None or not encrypted(value):
        return value
    if key is None:
        raise FieldEncryptionError('The original database field encryption key is required.')
    try:
        if len(value) > FIELDS[field][2]:
            raise ValueError()
        encoded = value[len(PREFIX):]
        payload = base64.b64decode(encoded.encode('ascii'), altchars=b'-_', validate=True)
        if len(payload) < 28 or base64.urlsafe_b64encode(payload).decode('ascii') != encoded:
            raise ValueError()
        return AESGCM(key).decrypt(payload[:12], payload[12:], aad).decode('utf-8')
    except (InvalidTag, ValueError, UnicodeError, binascii.Error):
        raise FieldEncryptionError('Database field authentication failed. Verify the original key and database integrity.') from None


def seal(value, field, key):
    aad = _aad(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise FieldEncryptionError('Invalid database credential value.')
    if encrypted(value):
        unseal(value, field, key)
        return value
    if key is None:
        return value
    nonce = os.urandom(12)
    payload = nonce + AESGCM(key).encrypt(nonce, value.encode('utf-8'), aad)
    result = PREFIX + base64.urlsafe_b64encode(payload).decode('ascii')
    if len(result) > FIELDS[field][2]:
        raise FieldEncryptionError('Legacy database credential is too large for safe encryption. No value was truncated.')
    return result


class EncryptedWireGuardKey(TypeDecorator):
    impl = String
    cache_ok = True

    def __init__(self, field):
        self.field = field
        super().__init__(length=FIELDS[field][2])

    def process_bind_param(self, value, dialect):
        return seal(value, self.field, configured_key())

    def process_result_value(self, value, dialect):
        return unseal(value, self.field, configured_key())


class EncryptedCredential(TypeDecorator):
    impl = Text
    cache_ok = True

    def __init__(self, field):
        self.field = field
        if field not in FIELDS or field in ('peer', 'interface_config'):
            raise FieldEncryptionError('Unsupported encrypted credential column.')
        super().__init__()

    def process_bind_param(self, value, dialect):
        return seal(value, self.field, configured_key())

    def process_result_value(self, value, dialect):
        return unseal(value, self.field, configured_key())


def token_digest(table, token):
    if table not in PORTAL_FIELDS or not isinstance(token, str) or not token or len(token) > 1024 or encrypted(token):
        raise FieldEncryptionError('Invalid customer link token.')
    return hashlib.sha256(('WGPanel:portal:v1:' + table + '\0').encode() + token.encode('utf-8')).hexdigest()


def token_query(model, token):
    """Indexed digest lookup; old rows without a digest remain accessible.

    Use a raw Text coercion for the legacy plaintext comparison; otherwise the
    encrypted type would randomize the bound token, making equality impossible.
    """
    from sqlalchemy import and_, or_, false, type_coerce
    if not isinstance(token, str) or not token or len(token) > 1024 or encrypted(token):
        return model.query.filter(false())
    digest = token_digest(model.__tablename__, token)
    return model.query.filter(or_(model.token_digest == digest,
        and_(model.token_digest.is_(None), type_coerce(model.token, Text()) == token)))


def find_token(model, token):
    
    
    matches = token_query(model, token).limit(2).all()
    if len(matches) != 1:
        return None
    actual = matches[0].token
    if not isinstance(actual, str) or not hmac.compare_digest(actual.encode('utf-8'), token.encode('utf-8')):
        return None
    return matches[0]


def set_token_digest(target, value, oldvalue, initiator):
    target.token_digest = token_digest(target.__tablename__, value)
    return value


def ensure_schema(connection):
    """Additive PostgreSQL schema migration under the existing startup schema lock.

    Widen only the new recoverable credential columns. No secret conversion here.
    """
    from sqlalchemy import inspect, text
    if connection.dialect.name != 'postgresql':
        raise FieldEncryptionError('PostgreSQL is required for credential schema migration.')
    inspector = inspect(connection)
    connection.execute(text("SET LOCAL lock_timeout='5s'"))
    for field, (table, column, _, digest) in FIELDS.items():
        if field in ('peer', 'interface_config') or not inspector.has_table(table):
            continue
        columns = {c['name']: c['type'] for c in inspector.get_columns(table)}
        if column not in columns:
            raise FieldEncryptionError('Required credential column missing; review the legacy schema.')
        if not isinstance(columns[column], Text):
            connection.execute(text(f'ALTER TABLE {table} ALTER COLUMN {column} TYPE TEXT'))
        if digest:
            if digest not in columns:
                connection.execute(text(f'ALTER TABLE {table} ADD COLUMN {digest} VARCHAR(64)'))
            
            name = f'uq_{table}_token_digest'
            indexes = {index['name']: index for index in inspector.get_indexes(table)}
            if name in indexes:
                index = indexes[name]
                if not index.get('unique') or index.get('column_names') != [digest] or index.get('dialect_options', {}).get('postgresql_where') is not None:
                    raise FieldEncryptionError('Existing customer token digest index has an incompatible definition.')
            else:
                connection.execute(text(f'CREATE UNIQUE INDEX {name} ON {table} ({digest})'))


def _available(connection):
    from sqlalchemy import inspect
    inspector = inspect(connection)
    for field, (table, column, limit, digest) in FIELDS.items():
        if not inspector.has_table(table):
            continue
        names = {c['name'] for c in inspector.get_columns(table)}
        if column in names:
            yield field, table, column, digest if digest in names else None


def database_counts(connection):
    """Count non-null credential rows, without exposing any secret contents."""
    from sqlalchemy import text
    result = {}
    for field, table, column, digest in _available(connection):
        total, marked = connection.execute(text(
            f'SELECT count({column}), count(*) FILTER (WHERE {column} LIKE :prefix) FROM {table}'
        ), {'prefix': PREFIX + '%'}).one()
        result[field] = {'total': int(total), 'encrypted': int(marked)}
    return result


def verify_database(connection, key, *, apply=False):
    """Authenticate all existing envelopes; convert legacy rows in one caller transaction.

    Apply requires exclusive table locks and widened schema. The caller verifies
    recovery backups, coordinates worker shutdown and owns commit/rollback.
    """
    from sqlalchemy import text
    if apply and key is None:
        raise FieldEncryptionError('Configure the independent field key before migration.')
    counts = {}
    for field, table, column, digest in _available(connection):
        if apply and table in PORTAL_FIELDS and not digest:
            raise FieldEncryptionError('Credential schema migration must run first.')
        last_id = None
        count = marked = converted = indexed = 0
        while True:
            select = f'SELECT id, {column}' + (f', {digest}' if digest else '') + f' FROM {table} WHERE {column} IS NOT NULL'
            params = {}
            if last_id is not None:
                select += ' AND id > :last_id'
                params['last_id'] = last_id
            rows = connection.execute(text(select + ' ORDER BY id LIMIT 250'), params).all()
            if not rows:
                break
            for row in rows:
                row_id, value = row[:2]
                count += 1
                plain = unseal(value, field, key)
                if encrypted(value):
                    marked += 1
                expected = token_digest(table, plain) if digest else None
                current = row[2] if digest else None
                if digest and current is not None:
                    if not isinstance(current, str) or not hmac.compare_digest(current, expected):
                        raise FieldEncryptionError('Customer link digest verification failed.')
                    indexed += 1
                if digest and encrypted(value) and current is None:
                    raise FieldEncryptionError('Encrypted customer link has no lookup digest.')
                if apply and (not encrypted(value) or digest and current is None):
                    new = seal(value, field, key)
                    if not encrypted(new) or unseal(new, field, key) != plain:
                        raise FieldEncryptionError('Database field round-trip verification failed.')
                    assignments = f'{column}=:new' + (f', {digest}=:digest' if digest else '')
                    bindings = {'new': new, 'id': row_id, 'old': value}
                    if digest:
                        bindings['digest'] = expected
                    updated = connection.execute(text(f'UPDATE {table} SET {assignments} WHERE id=:id AND {column}=:old'), bindings)
                    if updated.rowcount != 1:
                        raise FieldEncryptionError('Database row changed during migration. No migration was committed.')
                    converted += 1
            last_id = rows[-1][0]
        counts[field] = {'total': count, 'encrypted': marked, 'converted': converted}
        if digest:
            counts[field]['indexed'] = indexed
    return counts


def probe_database_key(connection, key):
    """Authenticate one encrypted row per present column at startup, if any."""
    from sqlalchemy import text
    for field, table, column, _ in _available(connection):
        value = connection.execute(text(f'SELECT {column} FROM {table} WHERE {column} LIKE :prefix LIMIT 1'),
                                   {'prefix': PREFIX + '%'}).scalar()
        if value is not None:
            unseal(value, field, key)

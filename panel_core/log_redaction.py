"""Defense in depth for application logs, including formatted exceptions.

Known secret formats only. Do not log request/response bodies or raw keys at all.
Existing logs and external proxy/journal handlers require separate review.
"""
import logging
import re

_TELEGRAM_URL = re.compile(r'(?i)(https?://api\.telegram\.org/(?:file/)?bot)[^/\s"\'<>]+')
_TELEGRAM_TOKEN = re.compile(r'\b[0-9]{5,20}:[A-Za-z0-9_-]{20,}\b')
_PORTAL = re.compile(r'(?i)((?:/api)?/(?:u|s|r)/)[^\s"\'<>]+')
_BEARER = re.compile(r'(?i)(\bBearer\s+)[A-Za-z0-9._~+\-/=]+')
_SECRET_VALUE = re.compile(r'''(?ix)
    (\b(?:(?:panel[ _-]?)?api[ _-]?key|access[ _-]?token|setup[ _-]?token|bot[ _-]?token|secret[ _-]?key|private[ _-]?key|preshared[ _-]?key|password|FLASK_SECRET_KEY|WG_FIELD_ENCRYPTION_KEY|DATABASE_URL|FERNET_KEY|WG_RESELLER_ENCRYPTION_KEY|WG_BACKUP_ENCRYPTION_KEY|X-API-KEY|csrf_token|session|totp_secret|recovery_code)\b["']?\s*[:=]\s*)
    (?:\[REDACTED\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;&}\]"'<>]+)
''')
_CONTROLLER_KEY = re.compile(r'wgctl\.[a-f0-9]{16}\.[A-Za-z0-9_-]{43}')
_APP_KEY = re.compile(r'wgapp\.(?:admin|shop|workspace)\.\d{1,18}\.(?:[a-f0-9]{10}\.)?[A-Za-z0-9_-]{43}')
_FIELD_ENVELOPE = re.compile(r'\bwgp:(?:tg:)?v1:[A-Za-z0-9_=-]+')
_DB_URL = re.compile(r'(?i)(\b(?:postgres(?:ql)?(?:\+[a-z0-9_]+)?|mysql(?:\+[a-z0-9_]+)?)://)[^\s"\'<>]+')


def redact(value):
    value = str(value)
    for pattern in (_TELEGRAM_URL, _PORTAL, _BEARER, _SECRET_VALUE, _DB_URL):
        value = pattern.sub(r'\1[REDACTED]', value)
    return _FIELD_ENVELOPE.sub('[REDACTED]', _APP_KEY.sub('[REDACTED]', _CONTROLLER_KEY.sub('[REDACTED]', _TELEGRAM_TOKEN.sub('[REDACTED]', value))))


class RedactingFormatter(logging.Formatter):
    def __init__(self, delegate):
        super().__init__()
        self.delegate = delegate

    def format(self, record):
        return redact(self.delegate.format(record))


def protect_handler(handler):
    if not isinstance(handler.formatter, RedactingFormatter):
        handler.setFormatter(RedactingFormatter(handler.formatter or logging.Formatter()))

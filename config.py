import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)

from panel_core.postgres_security import normalize_database_url, connection_options


def _database_uri():
    return normalize_database_url(os.environ.get('DATABASE_URL', ''))[0]


def _pg_role():
    role = os.environ.get('WG_DB_POOL_ROLE', 'web').strip().lower()
    return role if role in ('web','workspace','shop','combined','maintenance','provision','monitor') else 'web'


def _pg_pool_value(key, default):
    return int(os.environ.get(key+'_'+_pg_role().upper(), os.environ.get(key, str(default))))


class Config:
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "")
    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "hide_parameters": True,
        "pool_pre_ping": True,
        "pool_size": _pg_pool_value("PG_POOL_SIZE", 5),
        "max_overflow": _pg_pool_value("PG_MAX_OVERFLOW", 5),
        "pool_timeout": _pg_pool_value("PG_POOL_TIMEOUT", 10),
        "pool_recycle": 1800,
        "connect_args": connection_options(SQLALCHEMY_DATABASE_URI, _pg_role()),
    }

    WG_CONF_PATH = os.environ.get("WIREGUARD_CONF_PATH", "/etc/wireguard/")
    API_KEY = os.environ.get("API_KEY", "")
    WG_CONTROLLER_API_CREDENTIALS = os.environ.get("WG_CONTROLLER_API_CREDENTIALS", "{}")
    WG_LEGACY_API_EXTRA_SCOPES = os.environ.get("WG_LEGACY_API_EXTRA_SCOPES", "")
    WG_LEGACY_API_ENABLED = os.environ.get("WG_LEGACY_API_ENABLED", "1")
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
    SECURE_COOKIES = bool(int(os.environ.get("SECURE_COOKIES", "0")))
    SETUP_TOKEN = os.environ.get("SETUP_TOKEN", "")
    TG_HEARTBEAT_SEC = int(os.environ.get("TG_HEARTBEAT_SEC", "60"))

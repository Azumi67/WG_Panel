"""Protect the administrator Telegram token in private settings using existing Fernet key.

The shop and reseller tokens already use their separate reseller keyring. This
module does not rotate either key or change environment-provided Telegram tokens.
"""
import json
import os
import stat
from pathlib import Path

PREFIX = 'wgp:tg:v1:'
FLAG = 'WG_ENCRYPT_ADMIN_TELEGRAM_TOKEN'
MAX_FILE = 1024 * 1024
PURPOSE = b'WGPanel:admin-telegram-token:v1\0'


class TelegramStorageError(ValueError):
    pass


def is_encrypted(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def _cipher(env):
    from cryptography.fernet import Fernet
    key = env.get('FERNET_KEY') or ''
    try:
        return Fernet(key.encode('ascii'))
    except (ValueError, TypeError, UnicodeError, AttributeError):
        raise TelegramStorageError('The original valid FERNET_KEY is required for Telegram settings.') from None


def decode_token(value, env=None):
    env = os.environ if env is None else env
    if not isinstance(value, str):
        raise TelegramStorageError('Invalid Telegram token storage value.')
    if not is_encrypted(value):
        return value
    from cryptography.fernet import InvalidToken
    try:
        payload = _cipher(env).decrypt(value[len(PREFIX):].encode('ascii'))
        if not payload.startswith(PURPOSE):
            raise TelegramStorageError('Telegram credential has the wrong encryption purpose.')
        return payload[len(PURPOSE):].decode('utf-8')
    except (InvalidToken, UnicodeError):
        raise TelegramStorageError('Telegram token authentication failed; verify the original encryption key.') from None


def encode_settings(settings, env=None, *, force=False):
    env = os.environ if env is None else env
    if not isinstance(settings, dict):
        raise TelegramStorageError('Invalid Telegram settings object.')
    result = dict(settings)
    value = result.get('bot_token') or ''
    if not isinstance(value, str):
        raise TelegramStorageError('Invalid Telegram token storage value.')
    if is_encrypted(value):
        decode_token(value, env)  
    elif value and (force or env.get(FLAG) == '1'):
        result['bot_token'] = PREFIX + _cipher(env).encrypt(PURPOSE + value.encode()).decode('ascii')
    return result


def decode_settings(settings, env=None):
    if not isinstance(settings, dict):
        raise TelegramStorageError('Invalid Telegram settings object.')
    result = dict(settings)
    result['bot_token'] = decode_token(result.get('bot_token') or '', env)
    return result


def read_raw(path):
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return {}
    except OSError:
        raise TelegramStorageError('Telegram settings cannot be opened safely.') from None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_nlink != 1 or info.st_mode & 0o7022 or info.st_size > MAX_FILE:
            raise TelegramStorageError('Unsafe Telegram settings file; review ownership and permissions.')
        raw = stream.read(MAX_FILE + 1)
    try:
        if len(raw) > MAX_FILE:
            raise ValueError()
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (ValueError, UnicodeError):
        raise TelegramStorageError('Telegram settings are malformed; no secret was replaced.') from None


def load_settings(path, env=None):
    return decode_settings(read_raw(path), env)


def save_settings(path, settings, env=None, *, force=False):
    from panel_core.private_json import save_private_json
    original = read_raw(path)
    if is_encrypted(original.get('bot_token')):
        
        
        decode_token(original['bot_token'], env)
        force = True
    encoded = encode_settings(settings, env, force=force)
    save_private_json(path, encoded)


def update_settings(path, mutate):
    """Serialize panel lifecycle and notification writes without losing fields."""
    import fcntl
    path = Path(path)
    lock = path.with_name(path.name + '.lock')
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'r+b') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise TelegramStorageError('Unsafe Telegram settings lock.')
        fcntl.flock(stream, fcntl.LOCK_EX)
        result = mutate(load_settings(path))
        save_settings(path, result)
        return result


def runtime_config(path, env=None):
    """Desired polling state. Explicit panel token choices override legacy env."""
    env = os.environ if env is None else env
    data = load_settings(path, env)
    token = data.get('bot_token') or ''
    if not data.get('token_override'):
        token = env.get('TG_BOT_TOKEN') or env.get('TELEGRAM_BOT_TOKEN') or token
    return bool(data.get('bot_running', True)), str(data.get('bot_revision') or ''), token.strip()


def cli():
    """Internal native installer helper: secret settings in stdin, no argv secrets.

    Invoked only using the verified application venv from the installation root.
    Writes nothing except the requested encoded settings on stdout.
    """
    import sys
    from dotenv import dotenv_values
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in ('encode',):
            raise TelegramStorageError('Invalid settings maintenance request.')
        root = Path(__file__).resolve().parents[1]
        path = root / '.env'
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o077:
            raise TelegramStorageError('Private root-owned environment required.')
        env = dotenv_values(path, interpolate=False)
        original = read_raw(root / 'instance' / 'telegram_settings.json')
        force = is_encrypted(original.get('bot_token'))
        if force:
            decode_token(original['bot_token'], env)
        data = json.load(sys.stdin)
        print(json.dumps(encode_settings(data, env, force=force)))
    except Exception:
        print('Telegram settings could not be encrypted. No data was changed.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(cli())

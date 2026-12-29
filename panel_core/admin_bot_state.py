"""Backup state for the recognized restricted root administrator bot.

The bot may read legacy state but writes only its pre-existing private sandbox.
No database, credentials, or old backup files are moved.
"""
import io
import json
from pathlib import Path

from panel_core.backup_storage import atomic_write, directory, open_file

LIMIT = 1024 * 1024


def state_directory(instance):
    path = Path(instance) / 'admin-bot-state'
    with directory(path, create=True, private=True):
        pass
    return path


def read_state(instance):
    path = state_directory(instance) / 'tg_backup_state.json'
    try:
        with open_file(path, private=True, limit=LIMIT) as stream:
            data = json.load(stream)
    except FileNotFoundError:
        try:
            with open_file(Path(instance) / 'tg_backup_state.json', limit=LIMIT) as stream:
                data = json.load(stream)
        except FileNotFoundError:
            return {}
    if not isinstance(data, dict):
        raise ValueError('Invalid bot backup state.')
    return data


def write_state(instance, data):
    if not isinstance(data, dict):
        raise ValueError('Invalid bot backup state.')
    raw = json.dumps(data, indent=2, sort_keys=True).encode()
    atomic_write(state_directory(instance) / 'tg_backup_state.json', io.BytesIO(raw), limit=LIMIT)

"""Restore only portable application settings; never restore server/security state.
The caller authenticates the administrator and serializes maintenance. A settings
restore is rollback-capable for detected errors, not a crash-atomic transaction.
"""
from io import BytesIO
from pathlib import Path
import secrets

from panel_core.backup_integrity import strict_json, destination
from panel_core.backup_storage import atomic_write, open_file, directory, check_destination, MAX_SMALL

SETTINGS = frozenset({'peer_profiles.json', 'subscription_profiles.json', 'template_settings.json',
                      'subscription_settings.json', 'subscription_portal_overrides.json', 'endpoint_presets.json'})


def selected_settings(archive):
    available = set(archive.namelist())
    result = []
    for name in sorted(SETTINGS):
        member = 'instance/' + name
        if member not in available:
            continue
        with archive.open(member) as stream:
            value = strict_json(stream)
        
        
        expected = list if name == 'endpoint_presets.json' else dict
        if not isinstance(value, expected):
            raise ValueError('Unsupported portable settings document.')
        if name == 'endpoint_presets.json' and any(not isinstance(row, dict) for row in value):
            raise ValueError('Invalid endpoint presets document.')
        if name in ('peer_profiles.json','subscription_profiles.json') and 'profiles' in value and not isinstance(value['profiles'],dict):
            raise ValueError('Invalid profiles document.')
        result.append((member, name))
    return result


def snapshot_settings(job, archive, root):
    root, job = Path(root), Path(job)
    selected = []
    for member, name in selected_settings(archive):
        dest = destination(root, name)
        if check_destination(dest):
            with open_file(dest, limit=MAX_SMALL) as source:
                atomic_write(job / ('previous-' + name), source, limit=MAX_SMALL)
        selected.append((member, dest))
    return selected


def apply_settings(archive, selected):
    for member, dest in selected:
        with archive.open(member) as source:
            atomic_write(dest, source, limit=MAX_SMALL)


def rollback_settings(job, selected):
    """Restore prior files or delete newly introduced files under checked parent."""
    import os
    failures = []
    for _, dest in reversed(selected):
        prior = Path(job) / ('previous-' + dest.name)
        try:
            if prior.exists() or prior.is_symlink():
                with open_file(prior, private=True, limit=MAX_SMALL) as source:
                    atomic_write(dest, source, limit=MAX_SMALL)
            elif check_destination(dest):
                with directory(dest.parent) as fd:
                    os.unlink(dest.name, dir_fd=fd)
                    os.fsync(fd)
        except (OSError, ValueError):
            failures.append(dest.name)
    if failures:
        raise RuntimeError('Settings recovery incomplete. Review the private recovery snapshot.')


def restore_settings(archive, root):
    """Snapshot every destination before the first write. Return skipped names."""
    root = Path(root)
    job = root / 'restore_snapshots' / ('settings-' + secrets.token_hex(16))
    with directory(job, create=True, private=True):
        pass
    selected = snapshot_settings(job, archive, root)
    if not selected:
        raise ValueError('No supported portable settings were found in this backup.')
    import json
    journal = job / 'manifest.json'
    def record(state):
        atomic_write(journal, BytesIO(json.dumps({'state': state, 'files': [dest.name for _, dest in selected]}).encode()))
    record('prepared')
    attempted = []
    try:
        for entry in selected:
            attempted.append(entry)
            apply_settings(archive, [entry])
        record('completed')
    except BaseException:
        try:
            rollback_settings(job, attempted)
            record('rolled_back')
        except Exception as exc:
            raise RuntimeError('Settings recovery requires review. Keep the private restore snapshot.') from exc
        raise
    skipped = sorted(n.split('/', 1)[1] for n in archive.namelist()
                     if n.startswith('instance/') and not n.endswith('/') and n.split('/', 1)[1] not in SETTINGS)
    return [dest.name for _, dest in selected], skipped

"""Node WG file-set restore with preflight and private recovery snapshots.
No live interfaces are restarted here. Callers own sorted interface locks.
Recovery is for detected file-write failures; power-loss review uses the journal.
"""
from pathlib import Path
import json
import os
import secrets

from agent import network_security as fs


def prepare(root, files):
    root = Path(root)
    if not isinstance(files, dict) or len(files) > 256:
        raise ValueError('Invalid node restore file set.')
    plan = []
    for filename, content in sorted(files.items()):
        if not isinstance(filename, str) or not filename.endswith('.conf'):
            raise ValueError('Invalid node restore file name.')
        name = fs.interface_name(filename[:-5])
        if not isinstance(content, str):
            raise ValueError('Invalid node restore file content.')
        path = root / (name + '.conf')
        before = fs.read_private(path) if fs.check_file(path, missing=True) else None
        fs.validate_restore(content, before.decode('utf-8') if before is not None else None)
        plan.append((name, path, before, (content.strip()+'\n').encode('utf-8')))
    return plan


def apply(plan, recovery_root):
    if not plan:
        return [], None
    token = 'restore-' + secrets.token_hex(16)
    recovery = Path(recovery_root) / token
    with fs.directory_fd(recovery, create=True) as fd:
        os.fchmod(fd, 0o700)
    journal = recovery / 'manifest.json'
    def record(state):
        payload = {'state': state, 'files': [{'interface': name, 'existed': before is not None}
                                            for name, _, before, _ in plan]}
        fs.atomic_private(journal, json.dumps(payload, separators=(',', ':')))
    for name, _, before, _ in plan:
        if before is not None:
            fs.atomic_private(recovery / (name + '.previous.conf'), before, exclusive=True)
    record('prepared')
    attempted = []
    try:
        for name, path, before, after in plan:
            
            attempted.append((name, path, before, after))
            fs.atomic_private(path, after, exclusive=before is None)
        record('completed')
    except BaseException:
        try:
            for _, path, before, after in reversed(attempted):
                if before is not None:
                    fs.atomic_private(path, before)
                elif fs.check_file(path, missing=True):
                    if fs.read_private(path) != after:
                        raise RuntimeError('New file changed during recovery.')
                    with fs.directory_fd(path.parent) as fd:
                        os.unlink(path.name, dir_fd=fd)
                        os.fsync(fd)
            record('rolled_back')
        except Exception as exc:
            try:
                record('review')
            except Exception:
                pass
            raise RuntimeError('Node restore recovery requires local review: ' + token) from exc
        raise
    return [name + '.conf' for name, _, _, _ in plan], token

"""Native security migration journal; no secret values are stored."""
import json
import os
import stat
import tempfile
import time
from pathlib import Path
try:
    from scripts.permission_policy import repair_private, trusted_root, _child, mount_id, PRIVATE_FILE_MODE
except ModuleNotFoundError:
    from permission_policy import repair_private, trusted_root, _child, mount_id, PRIVATE_FILE_MODE

REVISION = 1
STATE_NAME = 'security-migration.json'


def record(root, counts):
    root = Path(root)
    with trusted_root(root) as fd:
        instance, _, directory = _child(fd, 'instance', 'instance', mount_id(fd))
        try:
            if not directory or stat.S_IMODE(os.fstat(instance).st_mode) != 0o700:
                raise RuntimeError('Private instance directory required.')
            try:
                old, _, is_dir = _child(instance, STATE_NAME, STATE_NAME, mount_id(instance))
            except FileNotFoundError:
                old = None
            if old is not None:
                os.close(old)
                if is_dir:
                    raise RuntimeError('Migration state is not a regular file.')
            
            tmp_fd, tmp_path = tempfile.mkstemp(prefix='.security-state-', dir=root/'instance')
            try:
                with os.fdopen(tmp_fd, 'w') as stream:
                    os.fchmod(stream.fileno(), PRIVATE_FILE_MODE)
                    json.dump({'revision': REVISION, 'phase': 'private-permissions-verified',
                               'at': int(time.time()), 'counts': counts}, stream)
                    stream.flush(); os.fsync(stream.fileno())
                os.replace(Path(tmp_path).name, STATE_NAME, src_dir_fd=instance, dst_dir_fd=instance)
                os.fsync(instance)
            finally:
                Path(tmp_path).unlink(missing_ok=True)
        finally:
            os.close(instance)


def apply(root, *, deep=True):
    counts = repair_private(root, deep=deep)
    if deep and (Path(root)/'instance').is_dir():
        record(root, counts)
    return counts



RETIRED_PATHS = frozenset(('UPGRADE-BRIDGE.json','apply_patch.py', 'panel_core/security_center.py', 'templates/nova-security-center.html', 'templates/security-dialog-137.html', 'static/css/security-center.css', 'static/js/security-center.js', 'static/css/security-host-136.css', 'static/js/security-host-136.js', 'static/js/security-dialog-137.js', 'static/css/security-dialog-137.css', 'static/js/security-dialog-138.js', 'static/css/security-dialog-138.css', 'static/js/security-dialog-139.js', 'static/css/security-dialog-139.css', 'static/js/security-dialog-184.js', 'static/css/security-dialog-184.css', 'nova_preflight_13_6.py', 'nova_preflight_13_7.py', 'nova_preflight_13_8.py', 'nova_preflight_13_8_1.py', 'nova_preflight_13_8_2.py', 'nova_preflight_13_8_3.py', 'nova_preflight_13_8_4.py'))

"""Restrict the explicit legacy signing/build exception to the reviewed bridge patch."""
import hashlib
from pathlib import Path

BRIDGE_FILES = {'VERSION': 'cd6321af37482f49efc326524a9fcd7fc86902a48da8d4bbd3dc718d290c3fea', 'app.py': 'e3e8042aa1e474fbdc2ae8c37c3bc64cd4f71af4e86aec7736796e33fb798a69', 'scripts/panel_update.py': 'e11e98f73a2ba65885c765d7239e6ed4b2497e48d9246ca238ef3435f906bd8f', 'scripts/signed_release.py': '41d7647e1433c0091e2e14a545eecdab1b0fbb0623551af057d1ebd741210b74', 'scripts/bridge_autoupgrade.py': '780dd3d05bf3cc9d997261da30662f63cd01a424ae0243dea7676e75f206bd3d', 'static/js/panel-update.js': 'b9267fb07d69cc9a6e9ba5c0c960349ea5bae1af9ce84718eddb1e1474bb5af6', 'UPGRADE-BRIDGE.json': '7a4a5eeef19250f8d5f2de0488f119d6d35c97ef97ce4b877e6e12c74ce33843'}


def validate_bridge_source(root):
    root=Path(root)
    if (root/"scripts/upgrade-compatibility.json").exists():
        raise RuntimeError("Legacy bridge must not contain the new migration contract.")
    for name,digest in BRIDGE_FILES.items():
        path=root/name
        if not path.is_file() or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise RuntimeError("Legacy bridge does not match the reviewed patch: "+name)

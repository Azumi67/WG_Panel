"""Fixed-scope native provisioning restart. Never accepts a command or unit from HTTP."""
import os
from pathlib import Path
import time

UNIT = 'wg-provision.service'


def restart(root, instance, *, deploy, recovery_scope, pending_count, compat_status):
    root = Path(root).resolve()
    if os.geteuid() != 0 or os.environ.get('WG_CONTAINER_ROLE') or Path('/.dockerenv').exists():
        raise RuntimeError('Panel restart is available only on native root-managed installations. Use the container deployment tools otherwise.')
    if Path(instance).resolve() != (root / 'instance').resolve():
        raise RuntimeError('Nonstandard instance directory. Use manual worker maintenance.')
    with deploy.deployment_lock(root):
        if compat_status(instance).get('ready'):
            return {'restarted': False, 'message': 'Provisioning worker is already compatible.'}
        info = deploy.unit_info(UNIT)
        expected = f'argv[]={root}/venv/bin/python -m reseller_portal.worker --role provision ;'
        if (info.get('LoadState') != 'loaded' or info.get('ActiveState') != 'active'
                or info.get('WorkingDirectory', '').rstrip('/') != str(root)
                or expected not in info.get('ExecStart', '')):
            raise RuntimeError('Dedicated provisioning service is not active or belongs to a different installation. Review systemd configuration.')
        
        
        with recovery_scope(shared=False, wait_seconds=0):
            if pending_count():
                raise RuntimeError('Provisioning operations are queued or running. Wait for them to finish, then retry.')
            started = time.time()
            deploy.systemctl('restart', UNIT, timeout=85)
        return {'restarted': True, 'started_at': started,
                'message': 'Worker restart requested. Waiting for fresh compatible heartbeats.'}

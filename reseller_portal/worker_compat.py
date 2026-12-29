"""Runtime compatibility for the existing shared instance health directory.

A worker advertises the revision captured at import, never a freshly read
version string from disk. This is a readiness gate, not a distributed lease.
The existing single-provision-role lock is still required.
"""
import hashlib
import json
import time
from pathlib import Path

RELEASE = '13.3'
LANES = ('provision-lane-0', 'provision-lane-1')
MAX_AGE = 180


def fingerprint(root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for name in ('worker_compat.py', 'worker.py', '../panel_core/adguard_operations.py', '../routes/adguard_policy_definitions.py', '../panel_core/peer_links.py', 'provision_queue.py', 'queue_scheduler.py', 'operation_recovery.py',
                 'service.py', 'renewal_lifecycle.py', 'network_locks.py', 'database.py', 'delegated_adguard.py', 'worker_supervision.py',
                 '../panel_core/node_client.py', '../panel_core/node_transport.py', '../backend/node_runtime.py', '../services/backup_service.py', '../panel_core/field_encryption.py', '../models.py', '../panel_core/authorization_checks.py', '../panel_core/telegram_reliability.py', '../panel_core/security_foundation.py', '../panel_core/application_limits.py', 'management.py', 'bot_apps.py', 'management_bot.py',
                 'application_credentials.py', 'telegram_policy.py', 'finance_reports.py', 'staff_accounts.py', 'team_access.py', 'team_policy.py'):
        digest.update(name.encode()+b'\0'+(root/name).read_bytes()+b'\0')
    return digest.hexdigest()




LOADED_FINGERPRINT = fingerprint()


def status(instance, *, now=None, not_before=None):
    now = time.time() if now is None else now
    records = []
    for lane in LANES:
        try:
            row = json.loads((Path(instance)/'worker-health'/(lane+'.json')).read_text())
            if not isinstance(row, dict): raise ValueError('Invalid record')
            at = float(row['at'])
            if not (0 < at <= now+10 and now-at <= MAX_AGE) or (not_before is not None and at < not_before):
                return {'ready': False, 'code': 'stale', 'reason': 'Provisioning worker heartbeat is stale. Ask your administrator to check the service.'}
            if row.get('state') != 'running':
                return {'ready': False, 'code': 'starting', 'reason': 'Provisioning worker is not ready. Check again shortly.'}
            if row.get('release') != RELEASE or row.get('fingerprint') != LOADED_FINGERPRINT:
                return {'ready': False, 'code': 'version_mismatch', 'reason': 'Provisioning worker update or restart required. Ask your administrator to synchronize the panel services.'}
            if type(row.get('pid')) is not int or row['pid'] <= 0: raise ValueError('Invalid process')
            records.append(row)
        except (OSError, ValueError, KeyError, TypeError, OverflowError):
            return {'ready': False, 'code': 'unavailable', 'reason': 'Provisioning worker version is not verified. Ask your administrator to check the service.'}
    if len({r['pid'] for r in records}) != 1:
        return {'ready': False, 'code': 'mixed_workers', 'reason': 'Provisioning worker processes are inconsistent. Ask your administrator to check the services.'}
    return {'ready': True, 'code': 'ready', 'reason': '', 'release': RELEASE}

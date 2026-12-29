"""Read-only host checks. No shell, file contents, chmod, or service restarts."""
from pathlib import Path
import os
import stat


def _private_file(path, allowed_uids):
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unknown'
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in allowed_uids or
            info.st_nlink != 1 or info.st_mode & 0o7077):
        return 'unsafe'
    
    try:
        parent = Path(path).parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid not in allowed_uids or parent.st_mode & 0o022:
            return 'unsafe'
    except OSError:
        return 'unknown'
    return 'private'


def inspect_host(root, instance, *, euid=None, proc_status='/proc/self/status'):
    """Only inspect known files, without recursive scans on large installations."""
    euid = os.geteuid() if euid is None and hasattr(os, 'geteuid') else euid
    allowed = {0} if euid is None else {0, euid}
    files = {
        'Environment file': _private_file(Path(root)/'.env', allowed),
        'Telegram settings': _private_file(Path(instance)/'telegram_settings.json', allowed),
        'Backup password file': _private_file('/etc/wgpanel/backup-password', allowed),
    }
    no_new_privs = None
    try:
        with open(proc_status, 'r', encoding='ascii', errors='replace') as source:
            for line in source:
                if line.startswith('NoNewPrivs:'):
                    value = line.split(':', 1)[1].strip()
                    if value in ('0', '1'):
                        no_new_privs = value == '1'
                    break
    except OSError:
        pass
    from panel_core.privilege_audit import code_metadata, process_metadata
    return {'files': files, 'no_new_privs': no_new_privs,
            'code_metadata': code_metadata(root), 'process': process_metadata()}

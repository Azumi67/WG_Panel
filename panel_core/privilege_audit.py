"""Read-only privilege diagnostics; never read credentials or change services."""
import os
import stat
from pathlib import Path

CODE_PATHS = ('app.py','wg.py','telegram_bot.py','panel_core','backend','routes','services',
              'reseller_portal','scripts','venv','venv/bin','venv/lib')


def code_metadata(root):
    """Shallow checks for root-owned executable paths. Not a complete tree audit."""
    root = Path(os.path.abspath(root))
    result = {}
    for name in ('.', *CODE_PATHS):
        path = root / name
        try:
            entries = [path, *path.parents]
            unsafe = any((info := p.lstat()).st_uid != 0 or info.st_mode & 0o022 or
                         not (stat.S_ISDIR(info.st_mode) if p != path or name in ('.','panel_core','backend','routes','services','reseller_portal','scripts','venv','venv/bin','venv/lib') else stat.S_ISREG(info.st_mode))
                         for p in entries)
            result[name] = 'unsafe' if unsafe else 'protected'
        except OSError:
            result[name] = 'unknown'
    return result


def process_metadata(pid='self', *, proc_root='/proc'):
    if pid != 'self' and (not isinstance(pid,int) or pid <= 0):
        return None
    try:
        lines = (Path(proc_root)/str(pid)/'status').read_text(encoding='ascii',errors='replace').splitlines()
        values = {k:v.strip() for line in lines if ':' in line for k,v in [line.split(':',1)] if k in ('Uid','CapEff','CapBnd','NoNewPrivs')}
        effective = int(values['Uid'].split()[1])
        caps = int(values['CapEff'],16)
        bounding = int(values['CapBnd'],16)
        nnp = values['NoNewPrivs']
        if nnp not in ('0','1') or min(effective,caps,bounding)<0:
            return None
        return {'effective_uid':effective,'effective_capabilities':caps.bit_count(),
                'bounding_capabilities':bounding.bit_count(),'no_new_privs':nnp=='1'}
    except (OSError,ValueError,KeyError,IndexError):
        return None

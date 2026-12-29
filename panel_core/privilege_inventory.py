"""Native read-only service and source inventory for planning privilege separation."""
import ast
import os
from pathlib import Path
import subprocess
from collections import Counter
from panel_core.privilege_audit import code_metadata, process_metadata

UNITS=('wg-panel.service','WG_Panel.service','wg_panel.service','wgpanel.service',
       'wg-panel-bot.service','wg-monitor.service','wg-provision.service',
       'wg-reseller-worker.service','wg-plan-shop.service','wg-reseller-watchdog.service',
       'wg-node-agent.service')
FIELDS=('LoadState','ActiveState','MainPID','User','NoNewPrivileges','ProtectSystem','PrivateDevices')


def service_inventory(*, runner=subprocess.run, proc_reader=process_metadata):
    result=[]
    for unit in UNITS:
        try:
            p=runner(['/usr/bin/systemctl','show',unit,'--property='+','.join(FIELDS)],capture_output=True,text=True,timeout=3,check=False)
            values=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
            if p.returncode or values.get('LoadState')!='loaded':
                continue
            pid=int(values.get('MainPID','0'))
            result.append({'unit':unit,'active':values.get('ActiveState')=='active',
                           'configured_user':values.get('User') or 'root (default)',
                           'no_new_privileges':values.get('NoNewPrivileges','unknown'),
                           'protect_system':values.get('ProtectSystem','unknown'),
                           'private_devices':values.get('PrivateDevices','unknown'),
                           'process':proc_reader(pid) if pid>0 else None})
        except (OSError,ValueError,subprocess.TimeoutExpired):
            continue
    return result


def source_inventory(root):
    """Candidates for manual review; AST counts are not security verdicts."""
    root=Path(root); groups={}; errors=0
    roots=('backend','routes','services','panel_core','panel_operations','reseller_portal','agent','scripts')
    files=[root/n for n in ('app.py','telegram_bot.py','wg.py')]
    for name in roots:
        if (root/name).is_symlink(): continue
        for folder,dirs,names in os.walk(root/name,followlinks=False):
            dirs[:]=[d for d in dirs if d not in ('__pycache__','static','templates','instance','venv') and not (Path(folder)/d).is_symlink()]
            files.extend(Path(folder)/n for n in names if n.endswith('.py'))
    for path in files:
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size>8*1024*1024:continue
            tree=ast.parse(path.read_text(encoding='utf-8')); key=path.relative_to(root).parts[0]; counts=groups.setdefault(key,Counter());counts['files']+=1
            for call in (n for n in ast.walk(tree) if isinstance(n,ast.Call)):
                fn=call.func; name=fn.attr if isinstance(fn,ast.Attribute) else fn.id if isinstance(fn,ast.Name) else ''
                if name in ('run','Popen','call','check_call','check_output','system','popen','execv','execve','execvp','execvpe','run_command','systemctl'):counts['process_call_candidates']+=1
                if any(k.arg=='shell' and isinstance(k.value,ast.Constant) and k.value.value is True for k in call.keywords):counts['shell_true_candidates']+=1
                if name in ('chmod','chown','lchown','fchmod','fchown','setuid','setgid','setgroups'):counts['permission_change_candidates']+=1
                if name in ('write_text','write_bytes','unlink','remove','rmtree','rename','replace','mkdir','makedirs','copyfile','copytree','move','extract','extractall'):counts['filesystem_mutation_candidates']+=1
        except (OSError,UnicodeError,SyntaxError):errors+=1
    return {'groups':{k:dict(v) for k,v in sorted(groups.items())},'unparsed':errors,
            'note':'Name-based candidates include false positives and miss wrappers/dynamic dispatch. Manual review required.'}


def audit(root):
    return {'services':service_inventory(),'source_paths':code_metadata(root),'source_inventory':source_inventory(root),
            'note':'Read-only inventory. Empty service list means unavailable or no recognized loaded units, not a pass. No secrets or command arguments are emitted.'}

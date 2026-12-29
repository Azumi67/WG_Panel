"""Narrow native metadata repair. No arbitrary paths, ownership, commands or service changes.
The web process is still root in compatibility mode; this is not privilege separation.
"""
import hashlib
import hmac
import json
import os
import stat
from contextlib import contextmanager, ExitStack
from pathlib import Path

NATIVE_ROOT = Path('/usr/local/bin/WGPanel')
DIRECTORIES = ('panel_core', 'backend', 'routes', 'services', 'reseller_portal')

OPTIONAL_DIRECTORIES = ('static', 'templates', 'agent', 'panel_operations', 'docker', 'scripts', 'docs', 'tests', 'installer', 'systemd', 'examples')
MAX_ENTRIES = 4096
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def native_available(root, instance):
    return (os.geteuid() == 0 and Path(root) == NATIVE_ROOT
            and Path(instance) == NATIVE_ROOT/'instance'
            and not os.getenv('WG_CONTAINER_ROLE') and not Path('/.dockerenv').exists())


def _trusted(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


@contextmanager
def _root_fd(root):
    root = Path(os.path.abspath(root))
    with ExitStack() as stack:
        fd = os.open('/', FLAGS); stack.callback(os.close, fd)
        if not _trusted(os.fstat(fd)):
            raise RuntimeError('Untrusted installation ancestor.')
        for part in root.parts[1:]:
            fd = os.open(part, FLAGS, dir_fd=fd); stack.callback(os.close, fd)
            if not _trusted(os.fstat(fd)):
                raise RuntimeError('Installation root or ancestor is not protected.')
        yield fd


def _snapshot(st):
    return [st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, st.st_ctime_ns]


def _entries(fd, stack):
    from panel_core.source_mode_repair import mount_id
    rows=[]; opened=[]; parent=os.fstat(fd); mount=mount_id(fd)
    for name in DIRECTORIES + OPTIONAL_DIRECTORIES:
        if name in OPTIONAL_DIRECTORIES:
            try: candidate=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError: continue
            
            if not stat.S_ISDIR(candidate.st_mode) or candidate.st_uid!=0 or candidate.st_gid!=0 or candidate.st_dev!=parent.st_dev or candidate.st_mode&0o7000: continue
        item=os.open(name, FLAGS, dir_fd=fd); stack.callback(os.close,item)
        st=os.fstat(item); mode=stat.S_IMODE(st.st_mode)
        
        if st.st_uid != 0 or st.st_gid != 0 or st.st_dev != parent.st_dev or mode & 0o7000 or mount_id(item)!=mount:
            raise RuntimeError('Ownership, mount or special permission requires offline review.')
        rows.append({'name':name,'before':format(mode,'04o'),'after':format(mode & ~0o022,'04o'), 'change':bool(mode & 0o022)})
        opened.append((name,item,_snapshot(st)))
    token=hashlib.sha256(json.dumps([_snapshot(parent),[(name,s) for name,_,s in opened]],separators=(',',':')).encode()).hexdigest()
    return rows,opened,token


def _private_entries(fd, stack):
    """Fixed root-owned private files only. Never read contents or follow links."""
    from panel_core.source_mode_repair import mount_id
    rows=[]; opened=[]
    parents=[('',fd)]
    try:
        runtime=os.open('instance', FLAGS, dir_fd=fd);stack.callback(os.close,runtime)
        if _trusted(os.fstat(runtime)) and os.fstat(runtime).st_gid==0 and mount_id(runtime)==mount_id(fd):
            parents.append(('instance/',runtime))
    except OSError:
        pass
    for prefix,parent in parents:
        name='telegram_settings.json' if prefix else '.env'
        label=prefix+name
        try:
            before=os.stat(name,dir_fd=parent,follow_symlinks=False)
            mode=stat.S_IMODE(before.st_mode)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_gid!=0
                    or before.st_nlink!=1 or before.st_dev!=os.fstat(parent).st_dev or mode&0o7000):
                rows.append({'name':label,'change':False,'blocked':True});continue
            item=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            stack.callback(os.close,item)
            st=os.fstat(item)
            if _snapshot(st)!=_snapshot(before) or st.st_nlink!=1 or mount_id(item)!=mount_id(parent):
                raise RuntimeError('Private file changed during inspection.')
            rows.append({'name':label,'before':format(mode,'04o'),'after':format(mode&~0o077,'04o'),'change':bool(mode&0o077)})
            opened.append((label,parent,name,item,_snapshot(st)))
        except FileNotFoundError:
            continue
        except OSError:
            rows.append({'name':label,'change':False,'blocked':True})
    return rows,opened


def _combined_entries(fd, stack):
    rows,opened,token=_entries(fd,stack)
    private,files=_private_entries(fd,stack)
    token=hashlib.sha256(json.dumps([token,private,[(label,s) for label,_,_,_,s in files]],separators=(',',':')).encode()).hexdigest()
    return rows,opened,private,files,token


def _descendants(fd, device, budget, depth=0):
    result={'checked':0,'unsafe':0,'unverified':0}
    if depth>20:
        result['unverified']=1;return result
    try:
        with os.scandir(fd) as listing:
            for item in listing:
                if budget[0]<=0:
                    result['unverified']+=1;break
                budget[0]-=1;result['checked']+=1
                try:
                    st=item.stat(follow_symlinks=False)
                    directory=stat.S_ISDIR(st.st_mode)
                    regular=stat.S_ISREG(st.st_mode)
                    if not (directory or regular) or st.st_dev!=device or (regular and st.st_nlink!=1):
                        result['unsafe']+=1;continue
                    if st.st_uid!=0 or st.st_gid!=0 or st.st_mode&0o7022:
                        result['unsafe']+=1
                    if directory:
                        child=os.open(item.name,FLAGS,dir_fd=fd)
                        try:
                            current=os.fstat(child)
                            if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):
                                result['unverified']+=1;continue
                            sub=_descendants(child,device,budget,depth+1)
                            for key in result:result[key]+=sub[key]
                        finally:os.close(child)
                except OSError:result['unverified']+=1
    except OSError:result['unverified']+=1
    return result


def review(root, *, descendants=True, expanded=False):
    with _root_fd(root) as fd, ExitStack() as stack:
        rows,opened,private,files,token=_combined_entries(fd,stack)
        if descendants:
            budget=[MAX_ENTRIES]
            for row,(_,item,s) in zip(rows,opened):
                row['descendants']=_descendants(item,s[0],budget)
        tree,blocked,token=_expanded(fd,rows,token,expanded)
        from panel_core.source_mode_repair import public_rows
        extra=public_rows(tree)
        return {'directories':rows,'private_files':private,'tree_files':extra,'tree_blocked':blocked,'plan':token,'changes':sum(r['change'] for r in rows+private)+len(extra),
                'scope':'Shipped source paths and fixed private files only. Mode repair does not verify source contents.' if expanded else 'Fixed directory modes and root-owned private files.'}


def _expanded(fd, rows, token, enabled):
    if not enabled:return [],0,token
    from panel_core.source_mode_repair import scan
    tree,blocked=scan(fd,{r['name'] for r in rows})
    token=hashlib.sha256(json.dumps([token,tree],separators=(',',':')).encode()).hexdigest()
    return tree,blocked,token


def repair(root, plan, *, expanded=False):
    """Remove group/other write bits on directories and group/other access on private files. Never broaden permissions or change owners.
    Review token binds exact directory metadata. FD-based operations never follow a symlink.
    A partial failure is reported; never restore insecure write bits automatically.
    Caller must serialize with deployment and authenticate the operator.
    """
    if os.geteuid()!=0:raise PermissionError('Root maintenance required.')
    with _root_fd(root) as fd, ExitStack() as stack:
        rows,opened,private,files,expected=_combined_entries(fd,stack)
        tree,_,expected=_expanded(fd,rows,expected,expanded)
        if not isinstance(plan,str) or not plan.isascii() or not hmac.compare_digest(plan,expected):
            raise ValueError('Directory state changed. Review again.')
        changed=[]
        for row,(name,item,s) in zip(rows,opened):
            if _snapshot(os.fstat(item))!=s or _snapshot(os.stat(name,dir_fd=fd,follow_symlinks=False))!=s:
                raise RuntimeError('Directory changed during repair. Inspect the current state again.')
            if row['change']:
                os.fchmod(item,int(row['after'],8));changed.append(name)
            actual=os.fstat(item)
            if stat.S_IMODE(actual.st_mode)!=int(row['after'],8) or actual.st_uid!=0 or actual.st_gid!=0:
                raise RuntimeError('Permission change could not be verified. Inspect again.')
            linked=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if (linked.st_dev,linked.st_ino)!=(actual.st_dev,actual.st_ino):
                raise RuntimeError('Directory changed during verification. Inspect again.')
        for label,parent,name,item,s in files:
            row=next(r for r in private if r['name']==label)
            
            if parent!=fd:
                linked_parent=os.stat('instance',dir_fd=fd,follow_symlinks=False)
                current_parent=os.fstat(parent)
                if not _trusted(linked_parent) or (linked_parent.st_dev,linked_parent.st_ino)!=(current_parent.st_dev,current_parent.st_ino):
                    raise RuntimeError('Runtime directory changed during repair.')
            current=os.fstat(item);linked=os.stat(name,dir_fd=parent,follow_symlinks=False)
            if _snapshot(current)!=s or _snapshot(linked)!=s or current.st_nlink!=1 or linked.st_nlink!=1:
                raise RuntimeError('Private file changed during repair.')
            if row['change']:
                os.fchmod(item,int(row['after'],8));changed.append(label)
            actual=os.fstat(item);linked=os.stat(name,dir_fd=parent,follow_symlinks=False)
            if (stat.S_IMODE(actual.st_mode)!=int(row['after'],8) or actual.st_uid!=0 or actual.st_gid!=0 or actual.st_nlink!=1
                    or _snapshot(actual)!=_snapshot(linked)):
                raise RuntimeError('Private file repair could not be verified.')
        if expanded:
            from panel_core.source_mode_repair import apply
            changed.extend(apply(fd,tree))
        return {'changed':changed,'verified':True,'restart_required':False}


def native_review(root,instance):
    if not native_available(root,instance):raise RuntimeError('Repair is limited to the standard native root installation.')
    
    with _root_fd(instance):pass
    return review(root,expanded=True)


def native_repair(root,instance,plan):
    if not native_available(root,instance):raise RuntimeError('Repair is limited to the standard native root installation.')
    with _root_fd(instance):pass
    from scripts.deployment import deployment_lock
    with deployment_lock(root):
        return repair(root,plan,expanded=True)

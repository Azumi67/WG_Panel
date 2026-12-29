"""Bounded, descriptor-based mode repair for shipped application paths only."""
import os
import stat
from contextlib import ExitStack
from panel_core.source_repair_inventory import SHIPPED_PATHS

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


from scripts.permission_policy import mount_id


def identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, stat.S_IFMT(st.st_mode), st.st_nlink)


def snapshot(st):
    return (*identity(st), st.st_mode, st.st_ctime_ns)


def eligible(st, device):
    return (st.st_dev == device and st.st_uid == st.st_gid == 0
            and not st.st_mode & 0o7000 and
            (stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1)))


def scan(rootfd, top_dirs):
    """Plan mode-only repairs. Do not read file contents; use metadata-only descriptors for mounts."""
    tree={}
    for path in sorted(SHIPPED_PATHS):
        branch=tree
        for part in path.split('/'):
            branch=branch.setdefault(part,{})
    rows=[];blocked=0
    root=os.fstat(rootfd);mount=mount_id(rootfd)
    def visit(fd, branch, prefix, ancestors):
        nonlocal blocked
        for name, children in branch.items():
            path=prefix+name
            try: st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError: continue
            except OSError: blocked+=1;continue
            if not eligible(st,root.st_dev):
                blocked+=1;continue
            directory=stat.S_ISDIR(st.st_mode)
            if bool(children)!=directory:
                
                blocked+=1;continue
            if directory:
                try: child=os.open(name,DIR_FLAGS,dir_fd=fd)
                except OSError:blocked+=1;continue
                try:
                    if snapshot(os.fstat(child))!=snapshot(st) or mount_id(child)!=mount:
                        blocked+=1;continue
                    if path not in top_dirs and st.st_mode&0o022:
                        rows.append((path,snapshot(st),ancestors))
                    visit(child,children,path+'/',ancestors+(identity(st),))
                finally:os.close(child)
            elif st.st_mode&0o022:
                try: item=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                except OSError:blocked+=1;continue
                try:
                    if snapshot(os.fstat(item))!=snapshot(st) or mount_id(item)!=mount:
                        blocked+=1;continue
                    rows.append((path,snapshot(st),ancestors))
                finally:os.close(item)
    visit(rootfd,tree,'',())
    return rows,blocked


def public_rows(rows):
    return [{'name':path,'before':format(stat.S_IMODE(s[-2]),'04o'),
             'after':format(stat.S_IMODE(s[-2])&~0o022,'04o'),'change':True}
            for path,s,_ in rows]


def apply(rootfd, rows):
    """Apply reviewed entries top-down; every parent must now be protected."""
    root=os.fstat(rootfd);mount=mount_id(rootfd);changed=[]
    for path, expected, parents in rows:
        if path not in SHIPPED_PATHS:raise RuntimeError('Unexpected repair path.')
        parts=path.split('/')
        with ExitStack() as stack:
            fd=rootfd
            for name, original in zip(parts[:-1],parents):
                fd=os.open(name,DIR_FLAGS,dir_fd=fd);stack.callback(os.close,fd)
                st=os.fstat(fd)
                if identity(st)!=original or not eligible(st,root.st_dev) or st.st_mode&0o022 or mount_id(fd)!=mount:
                    raise RuntimeError('Source parent changed or remains unprotected. Scan again.')
            name=parts[-1]
            before=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if snapshot(before)!=expected or not eligible(before,root.st_dev):
                raise RuntimeError('Source entry changed. Scan again.')
            item=os.open(name,DIR_FLAGS if stat.S_ISDIR(before.st_mode) else FILE_FLAGS,dir_fd=fd);stack.callback(os.close,item)
            if snapshot(os.fstat(item))!=expected or mount_id(item)!=mount:
                raise RuntimeError('Source entry changed or is a mount. Scan again.')
            mode=stat.S_IMODE(before.st_mode)&~0o022
            os.fchmod(item,mode)
            after=os.fstat(item);linked=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if not eligible(after,root.st_dev) or stat.S_IMODE(after.st_mode)!=mode or snapshot(after)!=snapshot(linked):
                raise RuntimeError('Source repair could not be verified. Scan again.')
            changed.append(path)
    return changed

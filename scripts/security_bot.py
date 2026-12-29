#!/usr/bin/env python3
"""Preview the root administrator bot policy. Retain the legacy profile for rollback only."""
import argparse
import os
from pathlib import Path
import stat

ROOT=Path(__file__).resolve().parents[1]

def profile(root):
    
    root=Path(root).absolute()
    if root != Path('/usr/local/bin/WGPanel'):
        raise ValueError('Only the standard native installation is supported by this pilot.')
    return f'''# Experimental full replacement unit (NOT a drop-in). Review and test on a clone.
# Remove existing service overrides before using; do not run two bots with the same token.
[Unit]
Description=WG Panel isolated administrator Telegram bot
After=network-online.target wg-panel.service
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
User=wgpanel-admin-bot
Group=wgpanel-admin-bot
StateDirectory=wgpanel-admin-bot
StateDirectoryMode=0700
WorkingDirectory={root}
EnvironmentFile=/etc/wgpanel/admin-bot.env
Environment=WG_ADMIN_BOT_ISOLATED=1 PANEL_INSTANCE_PATH=/var/lib/wgpanel-admin-bot USE_PANEL_SESSION=0 TG_BACKUP_SCHEDULER_ENABLED=0 PYTHONDONTWRITEBYTECODE=1
ExecStart={root}/venv/bin/python {root}/telegram_bot.py
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
InaccessiblePaths=-{root}/.env -{root}/instance -/etc/wireguard -/etc/amnezia -/run/systemd/private -/run/dbus/system_bus_socket -/run/docker.sock -/run/podman/podman.sock
[Install]
WantedBy=multi-user.target
'''

def check(root, envfile=Path('/etc/wgpanel/admin-bot.env')):
    root=Path(root).absolute(); issues=[]
    paths=[root, *root.parents, root/'telegram_bot.py',root/'telegram_admin.py',root/'venv',root/'panel_core']
    for p in paths:
        try:
            st=p.lstat()
            if st.st_uid!=0 or st.st_mode&0o022 or p.is_symlink():issues.append(f'Unsafe sampled path: {p}')
            if p.is_dir() and not st.st_mode&0o001:issues.append(f'Service traversal needs review: {p}')
        except OSError:issues.append(f'Missing sampled path: {p}')
    for p in (root/'telegram_bot.py',root/'telegram_admin.py'):
        if p.is_file() and not p.stat().st_mode&0o004:issues.append(f'Service read permission needs review: {p}')
    try:
        st=envfile.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_nlink!=1:issues.append('Bot environment file must be root-owned, regular, private and not hard-linked.')
    except OSError:issues.append('Dedicated bot environment file missing.')
    return issues

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['preview','check']);args=parser.parse_args()
    if args.action=='preview':
        try:
            from root_service_policy import directives
            print('[Service]\n'+directives('bot',ROOT))
        except ValueError as e:parser.error(str(e))
    else:
        issues=check(ROOT)
        print('\n'.join(issues) if issues else 'Sampled paths passed. Full service/credential/feature integration still required.')
        print('Read-only; no service has been installed or restarted.')
        raise SystemExit(bool(issues))

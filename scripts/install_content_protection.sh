#!/bin/sh
# Optional host-only component. A verified upstream archive is supplied explicitly.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run as root on the Linux host'; exit 1; }
ARCHIVE=${1:-}
CHECKSUM=${2:-}
[ "$#" -eq 0 ] || [ "$#" -eq 2 ] || { echo 'Usage: install_content_protection.sh [official-AdGuardHome-linux.tar.gz sha256]'; exit 1; }
if [ -n "$ARCHIVE" ]; then ARCHIVE=$(realpath "$ARCHIVE"); fi
cd "$(dirname "$0")/.."
for cmd in nft ip ss systemctl python3 flock htpasswd realpath useradd; do command -v "$cmd" >/dev/null || { echo "Missing $cmd; install host prerequisites first"; exit 1; }; done
[ -d /run/systemd/system ] || { echo 'Host systemd required; container deployment is not supported'; exit 1; }
STATE=/var/lib/wgpanel-content-protection
LIB=/usr/local/lib/wgpanel-content-protection
for p in "$STATE" "$LIB"; do
  [ ! -L "$p" ] || { echo "Unsafe symbolic link: $p"; exit 1; }
  if [ -e "$p" ]; then
    [ -d "$p" ] && [ "$(stat -c %u "$p")" = 0 ] || { echo "Unsafe directory: $p"; exit 1; }
    /usr/bin/python3 -c 'import os,sys; sys.exit(bool(os.stat(sys.argv[1]).st_mode & 0o022))' "$p" || { echo "Unsafe directory permissions: $p"; exit 1; }
  fi
done
install -d -m 0700 "$STATE"
install -d -m 0755 "$LIB"
[ ! -L "$STATE/lock" ] || { echo 'Unsafe lock path'; exit 1; }
exec 9>"$STATE/lock"
flock -w 10 9 || { echo 'A protection operation is in progress; retry after it finishes'; exit 1; }
/usr/bin/python3 - "$STATE/state.json" <<'PY'
import json,sys,stat
from pathlib import Path
p=Path(sys.argv[1])
if p.is_symlink(): raise SystemExit('Unsafe state file')
if p.exists():
    m=p.stat()
    if m.st_uid!=0 or not stat.S_ISREG(m.st_mode) or m.st_mode&0o022:
        raise SystemExit('Unsafe state file')
    s=json.loads(p.read_text())
    if s.get('active') or s.get('pending'):
        raise SystemExit('Disable protection and resolve pending stages BEFORE upgrading')
PY
nft -j list tables | /usr/bin/python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(1 if any(x.get("table",{}).get("family")=="inet" and x["table"].get("name")=="wgpanel_dns_protection" for x in d["nftables"]) else 0)' || { echo 'Unexpected protection table or nftables unavailable; review before upgrading'; exit 1; }
for service in wgpanel-content-resolver.service wgpanel-content-resolver@1053.service wgpanel-content-resolver@1054.service wgpanel-content-resolver@1055.service wgpanel-content-resolver@1056.service; do
  if systemctl is-active --quiet "$service"; then echo "Stop active resolver through its installed engine first: $service"; exit 1; fi
done
# Extract only the single regular executable from a checksum-verified release archive.
# No tar path traversal, no curl|sh, no system-wide AdGuard service registration.
if [ -n "$ARCHIVE" ]; then
  TMP=$(mktemp -d "$LIB/.install-XXXXXX")
  trap 'rm -rf "$TMP"' EXIT HUP INT TERM
  /usr/bin/python3 - "$ARCHIVE" "$CHECKSUM" "$TMP/AdGuardHome" <<'PY'
import hashlib,os,re,sys,tarfile
source,expected,dest=sys.argv[1:]
if not re.fullmatch(r'[0-9a-fA-F]{64}',expected): raise SystemExit('Supply the SHA-256 published for this official release asset')
# Read one bounded snapshot so a mutable source file cannot change between verification and extraction.
with open(source,'rb') as f: raw=f.read(128*1024*1024+1)
if len(raw)>128*1024*1024 or hashlib.sha256(raw).hexdigest()!=expected.lower(): raise SystemExit('Release archive checksum mismatch or too large')
import io
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as t:
    matches=[m for m in t if m.name in ('AdGuardHome/AdGuardHome','./AdGuardHome/AdGuardHome')]
    if len(matches)!=1 or not matches[0].isreg() or not 1<=matches[0].size<=128*1024*1024: raise SystemExit('Invalid AdGuard Home archive member')
    data=t.extractfile(matches[0]).read()
    if len(data)!=matches[0].size: raise SystemExit('Truncated executable')
    with open(dest,'xb') as f: f.write(data)
os.chmod(dest,0o755)
PY
  BIN="$TMP/AdGuardHome"
else
  BIN="$LIB/AdGuardHome"
fi
[ -f "$BIN" ] && [ ! -L "$BIN" ] && [ "$(stat -c %u "$BIN")" = 0 ] && [ -x "$BIN" ] || { echo 'Download the supported official AdGuard Home v1.0.1 archive and supply its SHA-256. Run sudo sh scripts/setup_adguard.sh for a verified fresh installation.'; exit 1; }
/usr/bin/python3 -c 'import os,sys; sys.exit(bool(os.stat(sys.argv[1]).st_mode & 0o022))' "$BIN" || { echo 'Unsafe executable permissions'; exit 1; }
"$BIN" --version 2>&1 | grep -Eq '(^|[^[:alnum:].-])v1\.0\.1([^[:alnum:].-]|$)' || { echo 'Only AdGuard Home v1.0.1 is supported by this release candidate'; exit 1; }
/usr/bin/python3 scripts/content_protection_adguard.py prepare-accounts
if systemctl is-active --quiet wgpanel-content-watchdog.timer; then systemctl stop wgpanel-content-watchdog.timer; fi
if systemctl is-active --quiet wgpanel-content-sources.timer; then systemctl stop wgpanel-content-sources.timer; fi
if systemctl is-active --quiet wgpanel-doh-library.timer; then systemctl stop wgpanel-doh-library.timer; fi
if [ -n "$ARCHIVE" ]; then install -m 0755 "$BIN" "$LIB/AdGuardHome.new"; mv -f "$LIB/AdGuardHome.new" "$LIB/AdGuardHome"; fi
install -m 0644 scripts/content_protection.py "$LIB/engine_base.py"
install -m 0644 scripts/content_protection_peers.py "$LIB/content_protection_peers.py"
install -m 0644 scripts/content_protection_categories.py "$LIB/content_protection_categories.py"
install -m 0644 scripts/content_protection_adguard.py "$LIB/content_protection_adguard.py"
install -m 0644 scripts/content_protection_sources.py "$LIB/content_protection_sources.py"
install -m 0644 scripts/content_protection_doh.py "$LIB/content_protection_doh.py"
install -m 0644 scripts/adguard_host_preflight.py "$LIB/adguard_host_preflight.py"
install -m 0644 scripts/fetch_adguard_release.py "$LIB/fetch_adguard_release.py"
install -m 0755 scripts/content_protection_engine.py "$LIB/engine.py"
/usr/bin/python3 - "$LIB" <<'PYVERIFY'
from pathlib import Path
import sys
lib=Path(sys.argv[1])
for source,dest in (('content_protection_engine.py','engine.py'),('content_protection_categories.py','content_protection_categories.py'),('content_protection_adguard.py','content_protection_adguard.py'),('content_protection_sources.py','content_protection_sources.py'),('content_protection_peers.py','content_protection_peers.py'),('content_protection_doh.py','content_protection_doh.py')):
    if (Path('scripts')/source).read_bytes() != (lib/dest).read_bytes():
        raise SystemExit('Controller installation mismatch: '+dest)
PYVERIFY
# Obsolete development unit only, never uninstall a system dnsmasq/AdGuard service.
systemctl disable wgpanel-content-resolver.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/wgpanel-content-resolver.service
for f in wgpanel-content-resolver@.service wgpanel-content-watchdog.service wgpanel-content-watchdog.timer wgpanel-content-sources.service wgpanel-content-sources.timer wgpanel-doh-library.service wgpanel-doh-library.timer; do install -m 0644 "systemd/$f" "/etc/systemd/system/$f"; done
systemctl daemon-reload
flock -u 9
systemctl enable --now wgpanel-content-watchdog.timer wgpanel-doh-library.timer
echo 'AdGuard Home protection controller installed. No resolver or firewall policy has been activated.'

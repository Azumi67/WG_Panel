#!/bin/sh
# Optional host engine: fresh verified installation or inactive-engine update.
# No network or firewall policy is enabled by this script.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run with sudo on the selected Linux host.' >&2; exit 1; }
[ "$#" -eq 0 ] || { echo 'Usage: sudo sh scripts/setup_adguard.sh' >&2; exit 1; }
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] || { echo 'A Linux host running systemd is required.' >&2; exit 1; }
# Only supported apt-based hosts are automatically modified. Do not source os-release.
if ! grep -Eq '^ID=(debian|ubuntu|"debian"|"ubuntu")$' /etc/os-release; then
  echo 'Automatic setup supports Debian and Ubuntu hosts only.' >&2; exit 1
fi
if command -v systemd-detect-virt >/dev/null && systemd-detect-virt --container --quiet; then
  echo 'Container deployment is not supported.' >&2; exit 1
fi
# Reject unsupported architecture before installing anything.
case "$(uname -m)" in x86_64|aarch64|armv7l|i686|i386) ;; *) echo 'Unsupported CPU architecture.' >&2; exit 1;; esac
if [ ! -x /usr/bin/python3 ]; then
  apt-get update
  apt-get install -y --no-install-recommends python3
fi
echo "[1/4] Validating host platform and prerequisites"
/usr/bin/python3 scripts/adguard_host_preflight.py platform
# Supported host baseline.
SD=$(systemctl --version | awk 'NR==1 {print $2}')
case "$SD" in ''|*[!0-9]*) echo 'Cannot determine systemd version.' >&2; exit 1;; esac
[ "$SD" -ge 247 ] || { echo 'systemd 247 or newer required.' >&2; exit 1; }
echo "[2/4] Checking host dependencies"
MISSING=$(/usr/bin/python3 scripts/adguard_host_preflight.py missing-packages)
if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then MISSING="$MISSING ca-certificates"; fi
if [ -n "$MISSING" ]; then
  echo "Installing missing host prerequisites: $MISSING"
  apt-get update
  # Word splitting is intentional; Python emits only fixed package names.
  apt-get install -y --no-install-recommends $MISSING
fi
for cmd in nft ip ss systemctl flock htpasswd realpath useradd; do command -v "$cmd" >/dev/null || { echo "Missing $cmd after dependency installation" >&2; exit 1; }; done
echo "[3/4] Verifying and installing panel-managed engine"
BIN=/usr/local/lib/wgpanel-content-protection/AdGuardHome
if [ -e "$BIN" ] || [ -L "$BIN" ]; then
  echo 'Panel-managed AdGuard Home already present; verifying and updating controller only.'
  /bin/sh scripts/install_content_protection.sh
else
  echo 'Installing the verified official AdGuard Home release for this architecture.'
  umask 077
  TMP=$(mktemp -d)
  trap 'rm -rf -- "$TMP"' EXIT HUP INT TERM
  /usr/bin/python3 scripts/fetch_adguard_release.py "$TMP"
  set -- "$TMP"/AdGuardHome_linux_*.tar.gz
  [ "$#" -eq 1 ] && [ -f "$1" ] && [ -f "$1.sha256" ] || { echo 'Verified release archive unavailable.' >&2; exit 1; }
  /bin/sh scripts/install_content_protection.sh "$1" "$(cat "$1.sha256")"
fi
echo '[4/4] Checking host readiness (no filtering activated)...'
/usr/bin/python3 /usr/local/lib/wgpanel-content-protection/engine.py preflight --network --runtime

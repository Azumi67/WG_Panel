#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import base64
import os
import re
import textwrap
import sys
import json
import time
import sqlite3
import getpass
import base64
import secrets
import shutil
import shlex
import signal
import subprocess
import socket
import ipaddress
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional
import tempfile
import urllib.request
import zipfile

from scripts.root_service_policy import directives as root_service_directives, verify_venv, safe_path, write_unit, verify_effective


def _exit(code: int = 130):
    print()
    print(left_margin() + c("[INFO] ", BR_CYN) + c("Interrupted (Ctrl+C). Exiting.", BR_YEL))
    raise SystemExit(code)

def _sigint(signum, frame):
    _exit(130)

signal.signal(signal.SIGINT, _sigint)


def _isatty() -> bool:
    try:
        return sys.stdout.isatty()
    except Exception:
        return False

NO_COLOR = (os.environ.get("NO_COLOR") is not None) or (not _isatty())
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

def ansi(code: str) -> str:
    return "" if NO_COLOR else f"\033[{code}m"

def _ansi(s: str) -> str:
    return ANSI_RE.sub("", s)

def _tone(rgb: str, indexed: int, basic: str = "37", background: bool = False) -> str:
    if NO_COLOR:
        return ""
    channel = "48" if background else "38"
    if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return ansi(f"{channel};2;{rgb}")
    if any(value in os.environ.get("TERM", "").lower() for value in ("256", "xterm", "screen", "tmux")):
        return ansi(f"{channel};5;{indexed}")
    return ansi("40" if background else basic)

RESET = ansi("0")
BOLD = ansi("1")
DIM = _tone("139;151;172", 246)
BR_RED = _tone("239;146;154", 210, "31")
BR_GRN = _tone("126;199;173", 115, "32")
BR_YEL = _tone("223;190;132", 180, "33")
BR_BLU = _tone("151;182;224", 110, "34")
BR_CYN = _tone("183;168;239", 147)
BR_WHT = _tone("226;231;240", 255)
UI_LINE = _tone("57;67;86", 238)
UI_SURFACE = _tone("24;29;40", 235, background=True)
UI_KEY = _tone("53;45;77", 237, background=True)

def c(text: str, color: str) -> str:
    if NO_COLOR:
        return text
    return f"{color}{text}{RESET}"

TAG_INFO = "•"
TAG_OK   = "✓"
TAG_WARN = "!"
TAG_ERR  = "×"
TAG_RUN  = "[RUN]"


REPO_URL = "https://github.com/Azumi67/WG_Panel"
REPO_DIRNAME_DEFAULT = "WG_Panel"


UI_MAX_WIDTH = 78

def term(default: int = 96) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except Exception:
        return default

def ui() -> int:
    return max(12, min(UI_MAX_WIDTH, term() - 1))

def left_margin() -> str:
    return ""  

def hr(char: str = "─", color: str = DIM) -> str:
    return left_margin() + c(char * ui(), color)

def clear():
    if _isatty() and os.environ.get("TERM", "") != "dumb":
        print("\033[2J\033[H", end="", flush=True)
    else:
        print()

def _paths(s: str) -> str:
    return s

def _wrap(s: str, width: int) -> List[str]:
    width = max(1, width)
    raw = _ansi(str(s)).expandtabs(4)
    if len(raw) <= width:
        return [str(s).expandtabs(4)]
    return textwrap.wrap(raw, width=width, break_long_words=True,
                         break_on_hyphens=False, replace_whitespace=True) or [""]

def box(title: str, lines: List[str], border_color: str = BR_CYN) -> str:
    width = ui()
    inner = width - 6
    out = []
    def row(value: str = ""):
        pad = " " * max(0, inner - len(_ansi(value)))
        styled = value.replace(RESET, RESET + UI_SURFACE) if RESET else value
        out.append(c("│", UI_LINE) + UI_SURFACE + "  " + styled + pad + "  " + RESET + c("│", UI_LINE))
    out.append(c("╭" + "─" * (width - 2) + "╮", UI_LINE))
    for part in _wrap(_ansi(title), inner):
        row(c(part, BOLD + BR_WHT))
    row()
    for line in lines:
        for part in str(line).splitlines() or [""]:
            plain = _ansi(part)
            match = re.match(r"^\s*(\d+)\)\s*(.*)", plain)
            if match:
                key = match.group(1)
                wrapped = _wrap(match.group(2), max(1, inner - 6))
                row(c(f" {key:>2} ", UI_KEY + BR_CYN + BOLD) + "  " + c(wrapped[0], BR_WHT))
                for continuation in wrapped[1:]:
                    row("      " + c(continuation, DIM))
            else:
                for wrapped in _wrap(part, inner):
                    row(wrapped)
    row()
    out.append(c("╰" + "─" * (width - 2) + "╯", UI_LINE))
    return "\n".join(out)

def box_text(title: str, text: str, border_color: str = BR_CYN) -> str:
    return box(title, (text.rstrip("\n").splitlines() or [""]), border_color)

def header(title_left: str, title_right: str = ""):
    print()
    for line in _wrap(title_left, ui() - 4):
        print("  " + c("▍ ", BR_CYN) + c(line, BOLD + BR_WHT))
    if title_right:
        for line in _wrap(title_right, ui() - 4):
            print("    " + c(line, DIM))
    print()


def info(msg: str):
    print(left_margin() + c(f"{TAG_INFO} ", BR_CYN) + c(msg, BR_WHT))

def ok(msg: str):
    print(left_margin() + c(f"{TAG_OK} ", BR_GRN) + c(msg, BR_WHT))

def warn(msg: str):
    print(left_margin() + c(f"{TAG_WARN} ", BR_YEL) + c(msg, BR_WHT))

def err(msg: str):
    print(left_margin() + c(f"{TAG_ERR} ", BR_RED) + c(msg, BR_WHT))

def pause(msg: str = "Press Enter to continue..."):
    try:
        input(left_margin() + c(msg, DIM))
    except (KeyboardInterrupt, EOFError):
        _exit()


def _prompt(prefix: str, default: Optional[str] = None, show_default: bool = True) -> str:
    label = _ansi(prefix)
    lines = _wrap(label, ui() - 4)
    for line in lines[:-1]:
        print("  " + c(line, BR_WHT))
    suffix = f" [{default}]" if show_default and default not in (None, "") else ""
    return "  " + c(lines[-1], BR_WHT) + c(suffix, DIM) + c("  › ", BR_CYN)


def ask(label: str, default: Optional[str] = None, show_default: bool = True) -> str:
    try:
        v = input(_prompt(label, default if default is not None else "", show_default)).strip()
        if v == "" and default is not None:
            return default
        return v
    except (KeyboardInterrupt, EOFError):
        _exit()

def ask_int(label: str, default: Optional[int] = None, allow_blank: bool = False, show_default: bool = True) -> Optional[int]:
    d = "" if default is None else str(default)
    while True:
        s = ask(label, default=d if show_default else None, show_default=show_default).strip()
        if s == "" and allow_blank:
            return None
        if s == "" and default is not None:
            return default
        if s.isdigit():
            return int(s)
        warn("Please enter a number.")

def confirm(label: str, default_yes: bool = True) -> bool:
    default = "y" if default_yes else "n"
    while True:
        s = ask(f"{label} ({c('Y', BR_GRN)}/{c('n', BR_RED)})", default=default, show_default=True).lower().strip()
        if s in ("y", "yes"):
            return True
        if s in ("n", "no"):
            return False
        warn("Please answer y or n.")


def _cmd(cmd: str) -> bool:
    return shutil.which(cmd) is not None

def isitroot() -> bool:
    try:
        return os.geteuid() == 0
    except Exception:
        return False

def _live(cmd: List[str], title: str, timeout: Optional[int] = None, env: Optional[Dict[str, str]] = None) -> int:
    if title:
        info(title)
    child_env = env
    stdin = None
    process = None
    try:
        process = subprocess.Popen(cmd, stderr=subprocess.STDOUT, env=child_env,
                                   stdin=stdin, start_new_session=True)
        rc = process.wait(timeout=timeout)
        if rc:
            err(f"Command failed (exit {rc}).")
        else:
            ok("Done.")
        return rc
    except subprocess.TimeoutExpired:
        err("Command timed out; stopped its process group.")
        return 124
    except FileNotFoundError:
        err(f"Command not found: {cmd[0]}")
        return 127
    except KeyboardInterrupt:
        _exit()
    finally:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

def _quick_bar(cmd: List[str], title: str, width: int = 18, timeout: float = 90) -> Tuple[int, str]:
    info(title)
    process = None
    try:
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, start_new_session=True)
        output, _ = process.communicate(timeout=timeout)
        return process.returncode, output.strip()
    except FileNotFoundError:
        err(f"{title}: command not found: {cmd[0]}")
        return 127, ""
    except subprocess.TimeoutExpired:
        err(f"{title}: command timed out.")
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        return 124, ""
    except KeyboardInterrupt:
        _exit()
    finally:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()


ROOT_MARKER = Path.home() / ".wg_panel_root.json"

def set_project(p: Path):
    p = p.expanduser().resolve()
    ROOT_MARKER.write_text(json.dumps({"root": str(p)}, indent=2), encoding="utf-8")

def get_project() -> Path:
    cwd = Path.cwd()
    if (cwd / "app.py").exists() and (cwd / "requirements.txt").exists():
        return cwd
    script_root = Path(__file__).resolve().parent
    if (script_root / "app.py").is_file() and (script_root / "requirements.txt").is_file() and not ROOT_MARKER.exists():
        return script_root
    if ROOT_MARKER.exists():
        try:
            d = json.loads(ROOT_MARKER.read_text(encoding="utf-8"))
            p = Path(d.get("root") or "").expanduser()
            if p.exists():
                return p
        except Exception:
            pass
    return Path(f"/usr/local/bin/{REPO_DIRNAME_DEFAULT}")


def readtext(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except Exception:
        return ""

def load_json(path: Path, default):
    try:
        if not path.exists():
            return default
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, type(default)) else default
    except Exception:
        return default

def _write(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)

def _write_env_private(path: Path, content: str):

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError('Refusing to replace a symlinked .env; edit its target securely.')
    old = path.stat() if path.exists() else None
    fd, name = tempfile.mkstemp(prefix='.env-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        if old is not None and os.geteuid() == 0:
            os.fchown(fd, old.st_uid, old.st_gid)
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            fd = -1
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(name):
            os.unlink(name)


def _env_preview(content: str) -> str:
    visible = {'LOG_LEVEL', 'SECURE_COOKIES', 'WIREGUARD_CONF_PATH',
               'WG_ONLINE_PROBE_FIRST', 'WG_ONLINE_HANDSHAKE_FALLBACK',
               'WG_ONLINE_HANDSHAKE_WINDOW', 'TG_HEARTBEAT_SEC',
               'PG_POOL_SIZE', 'PG_MAX_OVERFLOW', 'PG_POOL_TIMEOUT',
               'WG_TRUSTED_PROXY_NETWORKS', 'WG_TRUSTED_HOSTS',
               'WG_REQUIRE_HTTPS', 'WG_REQUIRE_NODE_HTTPS', 'WG_BACKUP_ENCRYPTION_REQUIRED'}
    output = []
    for line in content.splitlines():
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            if key not in visible:
                line = key + ('=[hidden]' if value else '=(not set)')
        output.append(line)
    return '\n'.join(output)


def _ask_secret(label, default):

    return getpass.getpass(label + ' (Enter to keep current value): ') or default


def _writejson(path: Path, obj):
    from panel_core.private_json import save_private_json
    if path.name == 'telegram_settings.json':
        root = path.parent.parent
        settings = parse_env(readtext(root / '.env'))
        from panel_core.telegram_token_storage import read_raw
        prior = read_raw(path)
        if (str(settings.get('WG_ENCRYPT_ADMIN_TELEGRAM_TOKEN', '')).strip("\"'") == '1' or
                str(prior.get('bot_token') or '').startswith('wgp:tg:v1:') or
                str(obj.get('bot_token') or '').startswith('wgp:tg:v1:')):
            verify_venv(root / 'venv')
            result = subprocess.run([str(root / 'venv/bin/python'), '-I',
                str(root / 'panel_core/telegram_token_storage.py'), 'encode'],
                input=json.dumps(obj), text=True, capture_output=True, timeout=20)
            if result.returncode:
                raise RuntimeError('Could not protect Telegram settings; existing file was not changed.')
            obj = json.loads(result.stdout)
    save_private_json(path, obj)


PANEL_SETTINGS_DEFAULT = {
    "tls_enabled": False,
    "domain": "",
    "force_https_redirect": True,
    "hsts": False,
    "http_port": None,
    "https_port": 443,
    "tls_cert_path": "",
    "tls_key_path": "",
}

RUNTIME_DEFAULT = {
    "bind": "",
    "port": 0,
    "workers": 0,
    "threads": 4,
    "timeout": 60,
    "graceful_timeout": 30,
    "loglevel": "info",
}

ONLINE_DETECT_DEFAULTS = {
    "WG_ONLINE_PROBE_FIRST": "1",
    "WG_ONLINE_HANDSHAKE_FALLBACK": "0",
    "WG_ONLINE_HANDSHAKE_WINDOW": "45",
}

TELEGRAM_SETTINGS_DEFAULT = {
    "bot_token": "",
    "enabled": False,
    "notify": {
        "app_down": True,
        "iface_down": True,
        "login_fail": True,
        "suspicious_4xx": True
    }
}

def python_version() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

def git_status(root: Path) -> str:
    if not _cmd("git"):
        return c("git missing", BR_YEL)
    if not root.exists() or not (root / ".git").exists():
        return c("not a git repo", DIM)
    try:
        r1 = subprocess.run(["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        r2 = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r1.returncode == 0 and r2.returncode == 0:
            b = (r1.stdout or "").strip().splitlines()[-1]
            s = (r2.stdout or "").strip().splitlines()[-1]
            if b and s:
                return c(b, BR_WHT) + " " + c(s, DIM)
        return c("git status unavailable", BR_YEL)
    except Exception:
        return c("git status unavailable", BR_YEL)

def _svc_active(name: str) -> str:
    if not _cmd("systemctl"):
        return "unavailable"
    try:
        result = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", name],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
        properties = dict(line.split("=", 1) for line in (result.stdout or "").splitlines() if "=" in line)
        load = properties.get("LoadState")
        if load == "not-found":
            return "not installed"
        if load in ("masked", "error", "bad-setting"):
            return load
        state = properties.get("ActiveState", "unknown")
        return state if state in {"active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown"} else "unknown"
    except subprocess.TimeoutExpired:
        return "unreachable"
    except OSError:
        return "unavailable"

def service_state(name: str) -> str:
    st = _svc_active(name)
    if st == "active":
        return c("active", BR_GRN)
    if st in ("inactive", "not installed", "masked"):
        return c(st, BR_YEL)
    if st == "failed":
        return c("failed", BR_RED)
    if st:
        return c(st, BR_BLU)
    return c("unknown", DIM)

def panel_mode(root: Path) -> str:
    ps = load_json(root / "instance" / "panel_settings.json", {})
    tls_toggle = bool(ps.get("tls_enabled"))
    cert = (ps.get("tls_cert_path") or "").strip()
    key = (ps.get("tls_key_path") or "").strip()
    tls_files = bool(cert and key and Path(cert).is_file() and Path(key).is_file())
    tls_eff = bool(tls_toggle and tls_files)
    if tls_toggle and not tls_files:
        return c("TLS configured but missing cert/key", BR_YEL)
    return c("TLS ON", BR_GRN) if tls_eff else c("TLS OFF (HTTP)", BR_YEL)

def telegram_mode(root: Path) -> str:
    tg = load_json(root / "instance" / "telegram_settings.json", {})
    enabled = bool(tg.get("enabled"))
    token = (tg.get("bot_token") or "").strip()
    if enabled and token:
        return c("Telegram enabled", BR_GRN)
    if enabled and not token:
        return c("Telegram enabled but token empty", BR_YEL)
    return c("Telegram disabled", BR_RED)

def render_status(root: Path) -> str:
    ready = (root / "app.py").is_file()
    runtime = (root / "venv/bin/python").is_file()
    rows = [
        f"Directory  {root}",
        "Install    " + ("Present" if ready else "Not installed")
        + "  /  Python environment " + ("ready" if runtime else "missing"),
        f"{'Panel':<19}{service_state('wg-panel.service')}",
        f"{'Admin bot':<19}{service_state('wg-panel-bot.service')}",
        f"{'Workspace bots':<19}{service_state('wg-reseller-worker.service')}",
        f"{'Plan shop':<19}{service_state('wg-plan-shop.service')}",
        f"{'Provisioning':<19}{service_state('wg-provision.service')}",
        f"{'Usage monitor':<19}{service_state('wg-monitor.service')}",
    ]
    return box("Services", rows)


APT_PACKAGES = [
    "ca-certificates",
    "curl",
    "git",
    "jq",

    "python3",
    "python3-venv",
    "python3-pip",
    "python3-dev",

    "build-essential",
    "libffi-dev",
    "libssl-dev",

    "wireguard",
    "wireguard-tools",
    "iptables",
    "nftables",
    "postgresql-client",
]

def _debian() -> bool:
    if not _cmd("apt-get"):
        print(box("Unsupported OS", [
            c(f"{TAG_ERR} apt-get not found.", BR_RED),
            "This installer targets Debian/Ubuntu.",
        ], border_color=BR_RED))
        return False
    return True

def install_requirements(*, automatic=False):
    if not isitroot():
        err("Run with sudo for apt install.")
        pause()
        return False
    if not _debian():
        pause()
        return False

    clear()
    header("System Requirements", "apt")
    print(box("Tips", [
        c("This installs system packages required by WG_Panel.", BR_WHT),
    ], border_color=BR_YEL))

    if not automatic and not confirm("Install system requirements now?", default_yes=True):
        warn("Canceled.")
        pause()
        return False

    apt_env = os.environ.copy()
    apt_env["DEBIAN_FRONTEND"] = "noninteractive"
    apt_env["TERM"] = "dumb"

    if _live(
        ["apt-get", "update",
         "-o", "Dpkg::Use-Pty=0",
         "-o", "Acquire::Retries=3"],
        "apt-get update",
        env=apt_env
    ) != 0:
        pause()
        return False

    rc = _live(
        ["apt-get", "install", "-y",
         "-o", "Dpkg::Use-Pty=0",
         "--no-install-recommends"] + APT_PACKAGES,
        "apt-get install requirements",
        env=apt_env
    )

    if rc == 0:
        ok("System requirements finished.")
    else:
        err("System requirements failed.")
    pause()
    return rc == 0


def _cache_only_instance(path: Path) -> bool:
    if path.name != "instance" or path.is_symlink() or not path.is_dir():
        return False
    try:
        return all(item.name == "last_public_ipv4.txt" and item.is_file()
                   and not item.is_symlink() for item in path.iterdir())
    except OSError:
        return False


def _bootstrap_only_directory(target: Path) -> bool:
    if not target.is_dir() or target.is_symlink():
        return False
    try:
        children = list(target.iterdir())
        return bool(children) and all(
            (entry.name in ("venv", ".cache") and entry.is_dir() and not entry.is_symlink())
            or _cache_only_instance(entry)
            for entry in children
        )
    except OSError:
        return False


def _only_empty_instance(target: Path) -> bool:
    if not target.is_dir() or target.is_symlink():
        return False
    try:
        entries = list(target.iterdir())
        if len(entries) != 1:
            return False
        instance = entries[0]
        return (
            instance.name == "instance"
            and instance.is_dir()
            and not instance.is_symlink()
            and not any(instance.iterdir())
        )
    except OSError:
        return False


def repair_reviewed_source(root: Path) -> bool:
    try:
        from scripts.deployment import repair_source_permissions
        files, directories = repair_source_permissions(root)
        ok(f"Source permissions verified ({files} files, {directories} directories). Runtime data unchanged.")
        return True
    except (OSError, ValueError, RuntimeError) as exc:
        err(f"Source permission check failed: {exc}")
        return False


def clone_repo() -> bool:
    default = get_project()
    target = Path(os.path.abspath(os.path.expanduser(ask("Installation directory", str(default), True).strip())))
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_dir() or not all((target / f).is_file() for f in ('app.py','wg.py','requirements.txt')):
            err("Existing directory is incomplete or unsafe; preserve it and choose a new directory.")
            pause()
            return False
        if not confirm("Use this independently reviewed existing installation?", False):
            return False
        if not repair_reviewed_source(target):
            return False
        set_project(target)
        _wgpanel_command(target)
        return True
    bootstrap = Path(__file__).resolve().parent
    if not (bootstrap/'scripts/install_node_source.py').is_file():
        err("Use the authenticated shell installer first.")
        pause()
        return False
    local = ask("Signed release ZIP (blank for latest signed release)", "", True).strip()
    command = [sys.executable, '-m', 'scripts.install_node_source', str(target), '--scope', 'panel']
    if local:
        command.extend(['--archive', str(Path(local).expanduser().absolute())])
    if subprocess.run(command, cwd=bootstrap).returncode:
        err("Verified source installation failed. Existing data was not overwritten.")
        pause()
        return False
    set_project(target)
    _wgpanel_command(target)
    ok("Verified controller source installed.")
    pause()
    return True


def _venv_requirements(root: Path, *, automatic=False):
    req = root / "requirements.txt"
    if not req.exists():
        err("requirements.txt not found. Install verified source first.")
        pause()
        return False

    venv_dir = root / "venv"

    clear()
    header("Python Dependencies", "venv + pip")
    print(box("Tips", [
        c("This creates venv and installs requirements.txt.", BR_WHT),
    ], border_color=BR_YEL))

    if not automatic and not confirm("Create venv + install requirements?", default_yes=True):
        warn("Canceled.")
        pause()
        return False

    try:
        safe_path(root)
        from scripts.permission_policy import trusted_root
        with trusted_root(root): pass
        if venv_dir.exists() or venv_dir.is_symlink(): verify_venv(venv_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        err(f"Unsafe runtime: {exc}. Rebuild the venv from reviewed dependencies offline.")
        return False

    if not venv_dir.exists():
        if _live(["/usr/bin/python3", "-I", "-m", "venv", str(venv_dir)], "Create virtual environment") != 0:
            pause()
            return False
    else:
        info("venv already exists (skipping create).")

    vpy = venv_dir / "bin" / "python"
    if not vpy.exists():
        err("venv is broken (python missing). Remove venv and re-run.")
        pause()
        return False

    try:
        verify_venv(venv_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); return False
    primary_ok = _live([str(vpy), "-I", "-m", "pip", "install", "--require-hashes", "-r", str(req)], "pip install -r requirements.txt") == 0
    postgres_req = root / 'requirements-postgres.txt'
    driver_ok = (not postgres_req.exists() or _live([str(vpy), '-I', '-m', 'pip', 'install', '-r', str(postgres_req)],
              'Install PostgreSQL driver') == 0)
    try:
        verify_venv(venv_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); return False
    verified = primary_ok and driver_ok and _live([str(vpy), "-I", "-m", "pip", "check"], "Verify dependencies") == 0
    if verified:
        ok("Python dependencies finished.")
    else:
        err("Dependency installation incomplete: correct the error before starting services.")
    pause()
    return verified


def _read_env(path: Path) -> Dict[str, str]:
    try:
        if not path.exists():
            return {}
        return parse_env(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}

def wg_dir(root: Optional[Path] = None) -> Path:

    if root is not None:
        env = _read_env(root / ".env")
        raw = (env.get("WIREGUARD_CONF_PATH") or "").strip()
        if raw:
            raw = raw.split("#", 1)[0].strip()


    return Path("/etc/wireguard")

def _list_confs(conf_dir: Path) -> List[Path]:
    try:
        if conf_dir.exists():
            return sorted(conf_dir.glob("*.conf"))
    except Exception:
        pass
    return []

def _default_iface() -> str:
    try:
        p = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True)
        if p.returncode == 0:
            m = re.search(r"\bdev\s+(\S+)", p.stdout)
            if m:
                return m.group(1)
    except Exception:
        pass
    return "eth0"

def _wg_path() -> str:

    if Path("/usr/bin/wg").exists():
        return "/usr/bin/wg"

    p = shutil.which("wg") or ""
    if p.strip() == "/usr/local/bin/wg" and Path("/usr/bin/wg").exists():
        return "/usr/bin/wg"
    return p or ""


def _wg_keypair() -> Tuple[str, str]:

    wg_bin = _wg_path()
    if not wg_bin:
        raise RuntimeError("wg not found (install wireguard-tools)")

    def pub_from_priv(priv: str) -> str:
        p2 = subprocess.run(
            [wg_bin, "pubkey"],
            input=priv + "\n",
            capture_output=True,
            text=True,
            timeout=8,
        )
        if p2.returncode != 0:
            raise RuntimeError((p2.stderr or p2.stdout or "wg pubkey failed").strip())
        pub = (p2.stdout or "").strip()
        if not pub:
            raise RuntimeError("wg pubkey returned empty output")
        return pub

    try:
        p1 = subprocess.run([wg_bin, "genkey"], capture_output=True, text=True, timeout=3)
        if p1.returncode == 0:
            priv = (p1.stdout or "").strip()
            if priv:
                return priv, pub_from_priv(priv)
    except subprocess.TimeoutExpired:
        pass

    warn("Low entropy or wg genkey stalled. Using /dev/urandom fallback.")
    key_bytes = Path("/dev/urandom").read_bytes()[:32]
    priv = base64.b64encode(key_bytes).decode("ascii")
    return priv, pub_from_priv(priv)
    
def _wireguard_ipv4_network(address: str) -> str:
    for raw in re.split(r"[\s,]+", str(address or "").strip()):
        if not raw or "/" not in raw:
            continue
        try:
            iface = ipaddress.ip_interface(raw)
        except ValueError:
            continue
        if iface.version == 4 and iface.ip.is_private:
            return str(iface.network)
    return ""


def __wg_serverconf(
    iface: str,
    address: str,
    listen_port: int,
    privkey: str,
    wan_iface: Optional[str],
    enable_nat: bool,
    enable_ipv6_fwd: bool,
) -> str:

    lines: List[str] = [
        "[Interface]",
        f"Address = {address}",
        f"ListenPort = {listen_port}",
        f"PrivateKey = {privkey}",
    ]

    if (
        enable_nat
        and wan_iface
    ):
        network = (
            _wireguard_ipv4_network(
                address
            )
        )

        if not network:
            raise ValueError(
                "NAT requires at least one "
                "private IPv4 WireGuard address."
            )

        if not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,32}",
            wan_iface,
        ):
            raise ValueError(
                "Invalid outbound interface name."
            )

        lines.extend([
            "",
            "# NAT + forwarding (auto-generated)",

            (
                "PostUp = "
                "sysctl -w "
                "net.ipv4.ip_forward=1"
            ),

            (
                "PostUp = "
                "iptables -A FORWARD "
                "-i %i -j ACCEPT"
            ),

            (
                "PostUp = "
                "iptables -A FORWARD "
                "-o %i "
                "-m conntrack "
                "--ctstate RELATED,ESTABLISHED "
                "-j ACCEPT"
            ),

            (
                "PostUp = "
                "iptables -t nat "
                "-A POSTROUTING "
                f"-s {network} "
                f"-o {wan_iface} "
                "-j MASQUERADE"
            ),

            (
                "PostDown = "
                "iptables -D FORWARD "
                "-i %i -j ACCEPT"
            ),

            (
                "PostDown = "
                "iptables -D FORWARD "
                "-o %i "
                "-m conntrack "
                "--ctstate RELATED,ESTABLISHED "
                "-j ACCEPT"
            ),

            (
                "PostDown = "
                "iptables -t nat "
                "-D POSTROUTING "
                f"-s {network} "
                f"-o {wan_iface} "
                "-j MASQUERADE"
            ),
        ])

        if (
            enable_ipv6_fwd
            and _cmd(
                "ip6tables"
            )
        ):
            lines.extend([
                (
                    "PostUp = "
                    "sysctl -w "
                    "net.ipv6.conf.all.forwarding=1"
                ),

                (
                    "PostUp = "
                    "ip6tables -A FORWARD "
                    "-i %i -j ACCEPT"
                ),

                (
                    "PostUp = "
                    "ip6tables -A FORWARD "
                    "-o %i "
                    "-m conntrack "
                    "--ctstate RELATED,ESTABLISHED "
                    "-j ACCEPT"
                ),

                (
                    "PostDown = "
                    "ip6tables -D FORWARD "
                    "-i %i -j ACCEPT"
                ),

                (
                    "PostDown = "
                    "ip6tables -D FORWARD "
                    "-o %i "
                    "-m conntrack "
                    "--ctstate RELATED,ESTABLISHED "
                    "-j ACCEPT"
                ),
            ])

    lines.append("")

    return (
        "\n".join(
            lines
        )
        + "\n"
    )

def _sysctl_forwarding(enable_ipv6: bool = False) -> bool:
    if not isitroot():
        return False

    sysctl_path = Path("/etc/sysctl.d/99-wg-panel.conf")
    lines = ["net.ipv4.ip_forward=1\n"]
    if enable_ipv6:
        lines.append("net.ipv6.conf.all.forwarding=1\n")

    try:
        sysctl_path.write_text("".join(lines), encoding="utf-8")
    except Exception:
        return False

    if not _cmd("sysctl"):
        return False

    try:
        p = subprocess.run(["sysctl", "-p", str(sysctl_path)], capture_output=True, text=True)
        return p.returncode == 0
    except Exception:
        return False

def wireguard_setup(root: Optional[Path] = None):
    if not isitroot():
        err("Run with sudo to create WireGuard configs and start wg-quick.")
        pause()
        return
    if not _debian():
        pause()
        return

    clear()
    header("WireGuard Setup", "create / edit interface config")
    conf_dir = wg_dir(root)
    print(box("Location", [
    f"{c('Config directory:', BR_WHT)} {c(_paths(str(conf_dir)), BR_CYN)}",
    ], border_color=BR_YEL))


    if not conf_dir.exists():
        try:
            conf_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            err("Cannot create WireGuard directory.")
            pause()
            return

    confs = _list_confs(conf_dir)
    existing = [p.stem for p in confs]  

    lines: List[str] = []
    if existing:
        lines.append(c("Existing configs:", BR_WHT))
        for i, name in enumerate(existing[:12], start=1):
            lines.append(f"  {c(str(i)+')', BR_CYN)} {c(name + '.conf', BR_WHT)}")
        if len(existing) > 12:
            lines.append(c(f"  ... (+{len(existing) - 12} more)", DIM))
        lines.append("")
        lines.append(f"  {c('N)', BR_GRN)} Create a new config")
    else:
        lines.append(c("No configs found in this directory.", DIM))
        lines.append("")
        lines.append(f"  {c('N)', BR_GRN)} Create a new config")

    print(box("WireGuard Interfaces", lines, border_color=BR_GRN))

    sel = ask("Select (number or N)", default="N", show_default=True).strip().lower()

    iface = ""
    if sel in ("n", "new"):
        iface = ask("New interface name", default="wg0", show_default=True).strip() or "wg0"
    elif sel.isdigit() and existing:
        idx = int(sel)
        if 1 <= idx <= len(existing):
            iface = existing[idx - 1]
        else:
            warn("Invalid selection. Using new config.")
            iface = ask("New interface name", default="wg0", show_default=True).strip() or "wg0"
    else:
        if sel and sel not in ("n", "new"):
            iface = sel
        else:
            iface = "wg0"

    conf_path = conf_dir / f"{iface}.conf"


    address = ask("Server Address (CIDR)", default="10.66.66.1/24").strip() or "10.66.66.1/24"
    listen_port = ask_int("ListenPort", default=51820) or 51820

    enable_nat = confirm("Add iptables NAT (MASQUERADE) + FORWARD rules?", default_yes=True)
    wan_iface = None
    if enable_nat:
        wan_iface = ask("Outbound interface for NAT", default=_default_iface()).strip() or _default_iface()

    enable_ipv6_fwd = confirm("Enable IPv6 forwarding rules too (if you use IPv6)?", default_yes=False)
    print()
    info("Generating WireGuard keys...")
    sys.stdout.flush()

    try:
        priv, pub = _wg_keypair()
    except Exception as e:
        err(f"Key generation failed: {e}")
        pause()
        return

    conf_text = __wg_serverconf(
        iface=iface,
        address=address,
        listen_port=int(listen_port),
        privkey=priv,
        wan_iface=wan_iface,
        enable_nat=enable_nat,
        enable_ipv6_fwd=enable_ipv6_fwd,
    )

    print()
    print(box("Ready", [
        c("Server PublicKey (share with clients):", BR_WHT) + " " + c(pub, BR_GRN),
        c("Config path:", BR_WHT) + " " + c(_paths(str(conf_path)), BR_CYN),
        c("Action:", BR_WHT) + " " + c("Create/Update WireGuard config", BR_YEL),
    ], border_color=BR_CYN))

    if conf_path.exists() and not confirm("File exists. Overwrite?", default_yes=False):
        warn("Canceled.")
        pause()
        return

    if not confirm("Save this config now?", default_yes=True):
        warn("Canceled.")
        pause()
        return

    try:
        conf_path.write_text(conf_text, encoding="utf-8")
        os.chmod(conf_path, 0o600)
    except Exception:
        err("Failed to write config file.")
        pause()
        return

    ok(f"Saved: {_paths(str(conf_path))}")

    if enable_nat:
        if _sysctl_forwarding(enable_ipv6=enable_ipv6_fwd):
            ok("Kernel forwarding enabled (sysctl).")
        else:
            warn("Could not apply sysctl forwarding automatically.")

    if confirm("Enable + start this interface now (wg-quick@...)?", default_yes=True):
        if _cmd("systemctl"):
            _live(["systemctl", "daemon-reload"], "systemd daemon-reload")
            _live(["systemctl", "enable", "--now", f"wg-quick@{iface}"], f"systemctl enable --now wg-quick@{iface}")
            _live(["systemctl", "status", "--no-pager", "-l", f"wg-quick@{iface}"], f"Status wg-quick@{iface}")
        else:
            _live(["wg-quick", "up", iface], f"wg-quick up {iface}")

    pause()

def _editor(path: Path):
    editor = (os.environ.get("EDITOR") or "").strip()
    candidates = [editor] if editor else []
    candidates += ["nano", "vim", "vi"]
    ed = None
    for cand in candidates:
        if cand and _cmd(cand):
            ed = cand
            break
    if ed is None:
        err("No editor found (set $EDITOR or install nano/vim).")
        return

    try:
        subprocess.call([ed, str(path)])
        ok("Editor closed.")
    except Exception:
        err("Failed to open editor.")

def wireguard_edit(root: Optional[Path] = None):
    while True:
        conf_dir = wg_dir(root)
        clear()
        header("WireGuard Config", str(conf_dir))

        confs = []
        try:
            if conf_dir.exists():
                confs = sorted(conf_dir.glob("*.conf"))
        except Exception:
            confs = []

        lines: List[str] = []
        lines.append(c("1) Create new config (guided)", BR_GRN))
        lines.append(c("2) Edit existing config", BR_CYN))
        lines.append(c("3) Add/import config file (copy)", BR_CYN))
        lines.append("")
        if confs:
            lines.append(c("Detected:", BR_YEL))
            for p in confs[:12]:
                lines.append("  - " + c(p.name, BR_WHT))
            if len(confs) > 12:
                lines.append(c(f"  ... (+{len(confs) - 12} more)", DIM))
        else:
            lines.append(c("No .conf files found.", DIM))
        lines.append("")
        lines.append(c("0) Back", DIM))
        print(box("WireGuard", lines, border_color=BR_YEL))

        ch = _menu_input()
        if ch == "1":
            wireguard_setup(root)
        elif ch == "2":
            if not confs:
                warn("No configs to edit.")
                time.sleep(0.35)
                continue
            name = ask("Config filename to edit (e.g. wg0.conf)", default=confs[0].name).strip()
            if not name:
                continue
            p = conf_dir / name
            if not p.exists():
                warn("File not found.")
                time.sleep(0.35)
                continue
            _editor(p)
            pause()
        elif ch == "3":
            src = ask("Full path of existing .conf to import", default="").strip()
            if not src:
                continue
            sp = Path(src).expanduser()
            if not sp.exists() or not sp.is_file():
                warn("Source file not found.")
                time.sleep(0.35)
                continue
            dst_name = ask("Destination filename", default=sp.name).strip() or sp.name
            dp = conf_dir / dst_name
            if dp.exists() and not confirm("Destination exists. Overwrite?", default_yes=False):
                continue
            try:
                conf_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(sp), str(dp))
                os.chmod(dp, 0o600)
                ok(f"Imported: {_paths(str(dp))}")
            except Exception:
                err("Import failed.")
            pause()
        elif ch == "0":
            return
        else:
            warn("Invalid option.")
            time.sleep(0.25)


def _gen_flask_secret() -> str:
    return secrets.token_urlsafe(48)

def _gen_api_key() -> str:
    return secrets.token_urlsafe(32)

def _gen_fernet_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")

def parse_env(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        out[k.strip()] = v.strip()
    return out

def _env_text(values: Dict[str, str]) -> str:

    def g(k: str, default: str = "") -> str:
        v = values.get(k)
        return default if v is None else str(v)

    lines: List[str] = []

    lines.append(f"FLASK_SECRET_KEY={g('FLASK_SECRET_KEY','')}")
    lines.append(f"FERNET_KEY={g('FERNET_KEY','')}")
    lines.append(f"API_KEY={g('API_KEY','')}")
    lines.append(f"DATABASE_URL={g('DATABASE_URL','postgresql+psycopg://wgpanel:CHANGE_ME@127.0.0.1:5432/wgpanel')}")
    lines.append("")

    lines.append(f"LOG_LEVEL={g('LOG_LEVEL','INFO')}")
    lines.append(f"SECURE_COOKIES={g('SECURE_COOKIES','1')}")
    lines.append(f"WIREGUARD_CONF_PATH={g('WIREGUARD_CONF_PATH','/etc/wireguard')}")
    lines.append("")

    lines.append(f"WG_ONLINE_PROBE_FIRST={g('WG_ONLINE_PROBE_FIRST','1')}")
    lines.append(f"WG_ONLINE_HANDSHAKE_FALLBACK={g('WG_ONLINE_HANDSHAKE_FALLBACK','0')}")
    lines.append(f"WG_ONLINE_HANDSHAKE_WINDOW={g('WG_ONLINE_HANDSHAKE_WINDOW','45')}")
    lines.append("")

    lines.append(f"SETUP_TOKEN={g('SETUP_TOKEN','')}")
    lines.append(f"TG_HEARTBEAT_SEC={g('TG_HEARTBEAT_SEC','60')}")


    written = {line.split('=', 1)[0] for line in lines if '=' in line and not line.startswith('#')}
    lines.extend(f'{key}={value}' for key, value in values.items()
                 if key not in written and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key)
                 and '\n' not in str(value) and '\r' not in str(value))
    return "\n".join(lines) + "\n"

def _transport_choice(label, value):
    default = str(value or 'auto').strip().lower()
    if default not in ('1', '0', 'auto'):
        default = '1'
    while True:
        choice = ask(label + " (1=strict HTTPS, 0=HTTP compatibility, auto=legacy)", default=default, show_default=True).strip().lower()
        if choice == '1':
            info("Strict HTTPS: verify certificates and reverse proxy access before restarting services.")
            return choice
        if choice in ('0', 'auto'):
            warn("HTTP may expose passwords, API keys and customer configurations. Use a trusted private network or SSH tunnel only.")
            if confirm("Keep HTTP compatibility?", default_yes=False):
                return choice
        else:
            warn("Choose 1, 0 or auto.")


def env_setup(root: Path):
    env_path = root / ".env"
    existing = parse_env(readtext(env_path))

    vals: Dict[str, str] = dict(existing)
    new_local = False
    if not existing.get('DATABASE_URL') and not env_path.exists():
        if confirm('Create a fresh local PostgreSQL database and restricted application account automatically?', True):
            try:
                from scripts.install_native import fresh_database,backup_password,fresh_flags
                vals['DATABASE_URL'] = fresh_database(root)
                backup_password()
                fresh_flags(vals)
                new_local = True
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                err('Fresh PostgreSQL initialization stopped safely: '+str(exc));return False
    vals["FLASK_SECRET_KEY"] = existing.get("FLASK_SECRET_KEY") or _gen_flask_secret()
    vals["FERNET_KEY"] = existing.get("FERNET_KEY") or _gen_fernet_key()
    vals["API_KEY"] = existing.get("API_KEY") or _gen_api_key()
    vals["DATABASE_URL"] = vals.get("DATABASE_URL") or "postgresql+psycopg://wgpanel:CHANGE_ME@127.0.0.1:5432/wgpanel"
    vals["LOG_LEVEL"] = (existing.get("LOG_LEVEL") or "INFO").upper()
    vals["SECURE_COOKIES"] = existing.get("SECURE_COOKIES") or "1"
    vals["WIREGUARD_CONF_PATH"] = existing.get("WIREGUARD_CONF_PATH") or "/etc/wireguard"

    vals["WG_ONLINE_PROBE_FIRST"] = existing.get("WG_ONLINE_PROBE_FIRST") or "1"
    vals["WG_ONLINE_HANDSHAKE_FALLBACK"] = existing.get("WG_ONLINE_HANDSHAKE_FALLBACK") or "0"
    vals["WG_ONLINE_HANDSHAKE_WINDOW"] = existing.get("WG_ONLINE_HANDSHAKE_WINDOW") or "45"

    vals["WG_REQUIRE_HTTPS"] = existing.get("WG_REQUIRE_HTTPS") or ("auto" if existing else "1")
    vals["WG_REQUIRE_NODE_HTTPS"] = existing.get("WG_REQUIRE_NODE_HTTPS") or ("auto" if existing else "1")
    vals["SETUP_TOKEN"] = existing.get("SETUP_TOKEN") or secrets.token_urlsafe(32)
    vals["TG_HEARTBEAT_SEC"] = existing.get("TG_HEARTBEAT_SEC") or "60"

    clear()
    header("Create/Update .env", _paths(str(env_path)))

    print(box("Tips", [
        c("Press Enter to accept defaults.", BR_WHT),
        c("Keys are generated if missing.", BR_WHT),
        c("Input typing is white.", BR_GRN),
    ], border_color=BR_YEL))

    print(box("Variable hints", [
        c("LOG_LEVEL", BR_CYN) + c(" → ", DIM) + c("DEBUG | INFO | WARNING | ERROR", BR_WHT),
        c("SECURE_COOKIES", BR_CYN) + c(" → ", DIM) + c("1=HTTPS/prod, 0=dev", BR_WHT),
        c("WIREGUARD_CONF_PATH", BR_CYN) + c(" → ", DIM) + c("folder or single .conf path", BR_WHT),
        c("SETUP_TOKEN", BR_CYN) + c(" → ", DIM) + c("required private token for initial registration", BR_WHT),
        c("TG_HEARTBEAT_SEC", BR_CYN) + c(" → ", DIM) + c("bot heartbeat window seconds", BR_WHT),
    ], border_color=BR_CYN))

    vals["FLASK_SECRET_KEY"] = _ask_secret("FLASK_SECRET_KEY", vals["FLASK_SECRET_KEY"])
    vals["FERNET_KEY"] = _ask_secret("FERNET_KEY", vals["FERNET_KEY"])
    vals["API_KEY"] = _ask_secret("API_KEY", vals["API_KEY"])
    if not new_local:
        vals["DATABASE_URL"] = _ask_secret("DATABASE_URL", vals["DATABASE_URL"])
    if not vals["DATABASE_URL"].startswith(("postgresql:","postgresql+psycopg:","postgres:")) or "CHANGE_ME" in vals["DATABASE_URL"]:
        err("A configured PostgreSQL database is required.");return False
    vals["LOG_LEVEL"] = ask("LOG_LEVEL", default=vals["LOG_LEVEL"], show_default=True).upper()
    vals["WG_REQUIRE_HTTPS"] = _transport_choice("Panel transport", vals["WG_REQUIRE_HTTPS"])
    vals["WG_REQUIRE_NODE_HTTPS"] = _transport_choice("Remote node transport", vals["WG_REQUIRE_NODE_HTTPS"])
    cookie_default = "1" if vals["WG_REQUIRE_HTTPS"] == "1" else existing.get("SECURE_COOKIES") or "0"
    info("HTTPS requests always use secure session cookies. For direct HTTP access choose 0; a global 1 can prevent login over HTTP.")
    vals["SECURE_COOKIES"] = ask("SECURE_COOKIES (1=force secure, 0=allow HTTP cookies)", default=cookie_default, show_default=True)
    vals["WIREGUARD_CONF_PATH"] = ask("WIREGUARD_CONF_PATH", default=vals["WIREGUARD_CONF_PATH"], show_default=True)

    vals["WG_ONLINE_PROBE_FIRST"] = ask("WG_ONLINE_PROBE_FIRST", default=vals["WG_ONLINE_PROBE_FIRST"], show_default=True)
    vals["WG_ONLINE_HANDSHAKE_FALLBACK"] = ask("WG_ONLINE_HANDSHAKE_FALLBACK", default=vals["WG_ONLINE_HANDSHAKE_FALLBACK"], show_default=True)
    vals["WG_ONLINE_HANDSHAKE_WINDOW"] = ask("WG_ONLINE_HANDSHAKE_WINDOW", default=vals["WG_ONLINE_HANDSHAKE_WINDOW"], show_default=True)

    vals["SETUP_TOKEN"] = _ask_secret("SETUP_TOKEN", vals["SETUP_TOKEN"])
    vals["TG_HEARTBEAT_SEC"] = ask("TG_HEARTBEAT_SEC", default=vals["TG_HEARTBEAT_SEC"], show_default=True)

    if not env_path.exists():
        try:
            from scripts.install_native import backup_password
            backup_password()
        except (OSError,ValueError,RuntimeError) as exc:
            err('Backup password initialization stopped safely: '+str(exc));return False
    env_text = _env_text(vals)

    clear()
    header("Preview .env", "Review before saving")
    print(box_text(".env Preview", c(_env_preview(env_text), BR_WHT), border_color=BR_CYN))

    if confirm("Save .env now?", default_yes=True):
        _write_env_private(env_path, env_text)
        ok(f"Saved: {_paths(str(env_path))}")
        if new_local:
            (root/"instance/fresh-postgres-url").unlink(missing_ok=True)
            info("Backup encryption password is stored privately at /etc/wgpanel/backup-password. Retain an offline copy.")
    else:
        warn("Skipped saving .env.")
        pause();return False
    pause();return True

def _apt_install(pkgs: List[str], title: str = "apt-get install"):
    apt_env = os.environ.copy()
    apt_env["DEBIAN_FRONTEND"] = "noninteractive"
    apt_env["TERM"] = "dumb"

    _live(["apt-get", "update",
           "-o", "Dpkg::Use-Pty=0",
           "-o", "Acquire::Retries=3"],
          "apt-get update", env=apt_env)

    return _live(["apt-get", "install", "-y",
                  "-o", "Dpkg::Use-Pty=0",
                  "--no-install-recommends"] + pkgs,
                 title, env=apt_env)

def _certbot() -> bool:
    if _cmd("certbot"):
        return True
    if not isitroot():
        err("certbot install requires sudo.")
        return False
    if not _debian():
        return False
    info("certbot not found. Installing certbot...")
    rc = _apt_install(["certbot"], "Install certbot")
    return rc == 0 and _cmd("certbot")

def _le_paths(domain: str) -> Tuple[str, str]:
    d = domain.strip().lower().rstrip(".")
    live = Path("/etc/letsencrypt/live") / d
    return str(live / "fullchain.pem"), str(live / "privkey.pem")

def _le_cert_exists(domain: str) -> bool:
    cert, key = _le_paths(domain)
    return Path(cert).is_file() and Path(key).is_file()

def _obtain_cert(domain: str, email: str, staging: bool = False) -> bool:

    if not _certbot():
        return False

    d = domain.strip()
    e = (email or "").strip()
    if not d:
        return False
    if not e:
        e = f"admin@{d}"

    args = [
        "certbot", "certonly",
        "--standalone",
        "-d", d,
        "--agree-tos",
        "--non-interactive",
        "--keep-until-expiring",
        "--email", e,
    ]
    if staging:
        args.append("--staging")

    info("Requesting/renewing certificate with certbot (standalone, port 80)...")
    rc = _live(args, "certbot certonly --standalone", timeout=900)
    if rc != 0:
        err("certbot failed. Make sure port 80 is open and not used by another service.")
        return False
    return _le_cert_exists(d)


def panel_settings(root: Path):
    instance_dir = root / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = instance_dir / "panel_settings.json"

    ps = dict(PANEL_SETTINGS_DEFAULT)
    cur = load_json(path, {})
    if isinstance(cur, dict):
        ps.update(cur)

    clear()
    header("Panel Settings", _paths("instance/panel_settings.json"))
    print(box("Tips", [
        c("TLS ON will automatically obtain/renew a Let’s Encrypt certificate using certbot.", BR_WHT),
        c("Requires: domain DNS → this server, inbound port 80 open (HTTP-01 challenge).", BR_YEL),
        c("Native TLS or a trusted HTTPS reverse proxy is recommended. Edit .env to choose strict HTTPS or explicit HTTP compatibility.", BR_YEL),
    ], border_color=BR_YEL))

    tls_enabled = confirm("Enable TLS (HTTPS)?", default_yes=bool(ps.get("tls_enabled", False)))
    ps["tls_enabled"] = tls_enabled

    if tls_enabled:
        domain = ask("Domain (panel.example.com)", default=str(ps.get("domain") or ""), show_default=True).strip()
        if not domain:
            err("Domain is required for TLS.")
            pause()
            return

        ps["domain"] = domain
        ps["https_port"] = ask_int("HTTPS port", default=int(ps.get("https_port") or 443), allow_blank=False, show_default=True) or 443
        ps["http_port"] = 80
        ps["force_https_redirect"] = True
        ps["hsts"] = bool(ps.get("hsts", False))  

        cert_path, key_path = _le_paths(domain)
        ps["tls_cert_path"] = cert_path
        ps["tls_key_path"] = key_path

        if not _le_cert_exists(domain):
            email_default = f"admin@{domain}"
            email = ask("Certbot email (for renewal notices)", default=email_default, show_default=True).strip() or email_default
            if not isitroot():
                err("TLS certificate obtain requires sudo.")
                pause()
                return
            if not _debian():
                pause()
                return

            if not _obtain_cert(domain, email=email, staging=False):
                warn("TLS enabled but certificate was not obtained.")
                warn("You can retry later after fixing DNS/port 80, or place certs manually in /etc/letsencrypt.")
        else:
            ok("Existing Let’s Encrypt certificate detected (reusing).")

    else:
        ps["domain"] = ""
        ps["https_port"] = int(ps.get("https_port") or 443)
        ps["force_https_redirect"] = False
        ps["hsts"] = False
        ps["tls_cert_path"] = ""
        ps["tls_key_path"] = ""
        ps["http_port"] = ask_int("HTTP port (blank=null)", default=ps.get("http_port"), allow_blank=True, show_default=True)

    clear()
    header("Preview panel_settings.json", "Review before saving")
    print(box("panel_settings.json Preview", [c(json.dumps(ps, indent=2, ensure_ascii=False), BR_WHT)], border_color=BR_CYN))

    if confirm("Save panel_settings.json now?", default_yes=True):
        _writejson(path, ps)
        ok(f"Saved: {_paths(str(path))}")
    else:
        warn("Skipped saving panel_settings.json.")
    pause()

def _split_host_port_input(raw: str, default_host: str = "0.0.0.0") -> tuple[str, int | None]:
    s = (raw or "").strip()

    if not s:
        return default_host, None

    if s.startswith("[") and "]:" in s:
        host_part, port_part = s.rsplit("]:", 1)
        host = host_part + "]"
        try:
            port = int(port_part)
            return host, port if 1 <= port <= 65535 else None
        except Exception:
            return host, None

    if ":" in s:
        host_part, port_part = s.rsplit(":", 1)
        host = (host_part or default_host).strip()
        try:
            port = int(port_part)
            return host, port if 1 <= port <= 65535 else None
        except Exception:
            return host, None

    return s, None

def _panel_tls(root: Path) -> Tuple[bool, int, int]:
    ps = load_json(root / "instance" / "panel_settings.json", {})
    tls_toggle = bool(ps.get("tls_enabled"))
    cert = (ps.get("tls_cert_path") or "").strip()
    key = (ps.get("tls_key_path") or "").strip()
    tls_files = bool(cert and key and Path(cert).is_file() and Path(key).is_file())
    tls_eff = bool(tls_toggle and tls_files)

    def _valid_port(x, dflt):
        try:
            i = int(x)
            return i if 1 <= i <= 65535 else dflt
        except Exception:
            return dflt

    http_port = _valid_port(ps.get("http_port") or 8000, 8000)
    https_port = _valid_port(ps.get("https_port") or 443, 443)
    return tls_eff, http_port, https_port

def runtime(root: Path):
    instance_dir = root / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = instance_dir / "runtime.json"

    rt = dict(RUNTIME_DEFAULT)
    cur = load_json(path, {})
    if isinstance(cur, dict):
        rt.update({k: cur.get(k, rt.get(k)) for k in RUNTIME_DEFAULT.keys()})

    clear()
    header("Runtime Settings", _paths("instance/runtime.json"))
    print(box("Tips", [
        c("This controls the internal gunicorn/app.py bind.", BR_WHT),
        c("No port is auto-added while editing.", BR_GRN),
        c("You can enter Bind as host:port, for example 0.0.0.0:9000.", BR_WHT),
    ], border_color=BR_YEL))

    existing_bind = str(rt.get("bind") or "").strip()
    existing_port = rt.get("port")

    if not existing_bind and existing_port:
        existing_bind = f"0.0.0.0:{existing_port}"

    auto = confirm("Auto-configure bind from panel settings?", default_yes=False)

    if auto:
        tls_eff, http_port, https_port = _panel_tls(root)
        host = "0.0.0.0"
        port = https_port if tls_eff else http_port
        bind_out = f"{host}:{port}"
        ok(f"Auto bind set to {bind_out}")
    else:
        while True:
            raw_bind = ask(
                "Bind address",
                default=existing_bind,
                show_default=bool(existing_bind)
            ).strip()

            if not raw_bind:
                err("Bind address is required. Example: 0.0.0.0:9000")
                continue

            host, port_from_bind = _split_host_port_input(raw_bind, default_host="0.0.0.0")

            if port_from_bind is None:
                port_value = ask_int(
                    "Bind port",
                    default=int(existing_port) if existing_port else None,
                    allow_blank=False,
                    show_default=bool(existing_port)
                )
                if not port_value:
                    err("Port is required.")
                    continue
                port = int(port_value)
            else:
                port = int(port_from_bind)

            if not (1 <= int(port) <= 65535):
                err("Port must be between 1 and 65535.")
                continue

            bind_out = f"{host}:{port}"
            break

    workers = ask_int("Workers (0 = app default)", default=int(rt.get("workers") or 0), allow_blank=False, show_default=True) or 0
    threads = ask_int("Threads", default=int(rt.get("threads") or 4), allow_blank=False, show_default=True) or 4
    timeout = ask_int("Timeout (sec)", default=int(rt.get("timeout") or 60), allow_blank=False, show_default=True) or 60
    gtimeout = ask_int("Graceful timeout (sec)", default=int(rt.get("graceful_timeout") or 30), allow_blank=False, show_default=True) or 30
    loglevel = ask("Loglevel (debug/info/warning/error)", default=str(rt.get("loglevel") or "info"), show_default=True).strip().lower() or "info"

    rt_out = {
        "bind": bind_out,
        "port": int(port),
        "workers": int(max(0, min(workers, 64))),
        "threads": int(max(1, min(threads, 8))),
        "timeout": int(max(10, min(timeout, 600))),
        "graceful_timeout": int(max(5, min(gtimeout, 600))),
        "loglevel": loglevel,
    }

    clear()
    header("Preview runtime.json", "Review before saving")
    print(box("runtime.json Preview", [c(json.dumps(rt_out, indent=2, ensure_ascii=False), BR_WHT)], border_color=BR_CYN))

    if confirm("Save runtime.json now?", default_yes=True):
        _writejson(path, rt_out)
        ok(f"Saved: {_paths(str(path))}")
    else:
        warn("Skipped saving runtime.json.")
    pause()

TELEGRAM_ADMINS_DEFAULT = []

def telegram_settings(root: Path):
    instance_dir = root / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    settings_path = instance_dir / "telegram_settings.json"
    admins_path   = instance_dir / "telegram_admins.json"

    tg = json.loads(json.dumps(TELEGRAM_SETTINGS_DEFAULT))
    cur = load_json(settings_path, {})
    if isinstance(cur, dict):
        tg["enabled"] = bool(cur.get("enabled", tg["enabled"]))
        tg["bot_token"] = str(cur.get("bot_token", tg["bot_token"]) or "")
        if isinstance(cur.get("notify"), dict):
            tg["notify"].update(cur["notify"])

    admins = load_json(admins_path, TELEGRAM_ADMINS_DEFAULT)
    if not isinstance(admins, list):
        admins = []

    def _norm_admin(x: dict) -> dict:
        return {
            "id": str((x or {}).get("id") or (x or {}).get("tg_id") or "").strip(),
            "username": str((x or {}).get("username") or "").lstrip("@").strip(),
            "note": str((x or {}).get("note") or "").strip(),
            "muted": bool((x or {}).get("muted", False)),
        }

    admins = [_norm_admin(a) for a in admins if isinstance(a, dict)]
    admins = [a for a in admins if a.get("id", "").isdigit()]

    def _admins_box(adm_list: list) -> None:
        if not adm_list:
            print(box("Current admins", [c("None set yet.", BR_RED)], border_color=BR_CYN))
            return
        lines = []
        for i, a in enumerate(adm_list, 1):
            u = f"@{a['username']}" if a.get("username") else "(no username)"
            m = c("muted", BR_RED) if a.get("muted") else c("active", BR_GRN)
            n = f" — {a['note']}" if a.get("note") else ""
            lines.append(f"{c(str(i)+')', DIM)} {c(a['id'], BR_WHT)}  {c(u, DIM)}  {m}{n}")
        print(box("Current admins", lines, border_color=BR_CYN))

    def _find_admin_index(adm_list: list, tg_id: str) -> int:
        tg_id = (tg_id or "").strip()
        for i, a in enumerate(adm_list):
            if str(a.get("id", "")).strip() == tg_id:
                return i
        return -1

    clear()
    header("Telegram Settings", _paths("instance/telegram_settings.json"))
    print(box("Important", [
        c("Bot token = connect to Telegram.", BR_WHT),
        c("Admins list = who can use the bot.", BR_GRN),
        c("Without admins, everyone will be 'not authorized'.", BR_RED),
        "",
        c("Tip: Use @userinfobot to get your numeric Telegram ID.", DIM),
    ], border_color=BR_YEL))
    print()

    tg["enabled"] = confirm("Enable Telegram integration?", default_yes=bool(tg.get("enabled", False)))
    if not tg["enabled"]:
        info("Telegram disabled.")
        if confirm("Save telegram_settings.json now?", default_yes=True):
            _writejson(settings_path, tg)
            ok(f"Saved: {_paths(str(settings_path))}")
        pause()
        return

    tg["bot_token"] = _ask_secret("Bot token", tg.get("bot_token") or "").strip()

    tg["notify"]["app_down"] = confirm("Notify: app_down?", default_yes=bool(tg["notify"].get("app_down", True)))
    tg["notify"]["iface_down"] = confirm("Notify: iface_down?", default_yes=bool(tg["notify"].get("iface_down", True)))
    tg["notify"]["login_fail"] = confirm("Notify: login_fail?", default_yes=bool(tg["notify"].get("login_fail", True)))
    tg["notify"]["suspicious_4xx"] = confirm("Notify: suspicious_4xx?", default_yes=bool(tg["notify"].get("suspicious_4xx", True)))

    print()
    header("Telegram Admins", _paths("instance/telegram_admins.json"))
    _admins_box(admins)

    if confirm("Edit admins now?", default_yes=True):
        while True:
            print()
            print(box("Admins Menu", [
                c("1) Add admin", BR_GRN),
                c("2) Remove admin", BR_RED),
                c("3) Toggle mute", BR_YEL),
                c("4) List admins", BR_CYN),
                "",
                c("0) Done / continue", DIM),
            ], border_color=BR_CYN))

            ch = ask("Select", default="0", show_default=True).strip() or "0"

            if ch == "0":
                break

            if ch == "4":
                print()
                _admins_box(admins)
                continue

            if ch == "1":
                print()
                tg_id = ask("Admin Telegram numeric ID", default="", show_default=False).strip()
                if not tg_id.isdigit():
                    warn("ID must be numeric.")
                    continue

                idx = _find_admin_index(admins, tg_id)
                if idx != -1:
                    warn("This admin ID already exists (updating fields).")
                    existing = admins[idx]
                else:
                    existing = {"id": tg_id, "username": "", "note": "", "muted": False}

                username = ask(
                    "Admin username (optional, without @)",
                    default=existing.get("username") or "",
                    show_default=True
                ).strip().lstrip("@")

                note = ask(
                    "Note (optional)",
                    default=existing.get("note") or "",
                    show_default=True
                ).strip()

                muted = confirm("Muted?", default_yes=bool(existing.get("muted", False)))

                new_obj = {"id": tg_id, "username": username, "note": note, "muted": muted}

                if idx == -1:
                    admins.append(new_obj)
                    ok("Admin added.")
                else:
                    admins[idx] = new_obj
                    ok("Admin updated.")
                continue

            if ch == "2":
                if not admins:
                    warn("No admins to remove.")
                    continue

                print()
                _admins_box(admins)
                sel = ask("Remove which admin? (number or tg_id)", default="", show_default=False).strip()
                if not sel:
                    warn("Nothing selected.")
                    continue

                removed = False

                if sel.isdigit():
                    n = int(sel)
                    if 1 <= n <= len(admins):
                        admins.pop(n - 1)
                        ok("Admin removed.")
                        removed = True
                    else:
                        idx = _find_admin_index(admins, sel)
                        if idx != -1:
                            admins.pop(idx)
                            ok("Admin removed.")
                            removed = True

                if not removed:
                    warn("Invalid selection.")
                continue

            if ch == "3":
                if not admins:
                    warn("No admins to toggle.")
                    continue

                print()
                _admins_box(admins)
                sel = ask("Toggle mute for which admin? (number or tg_id)", default="", show_default=False).strip()
                if not sel:
                    warn("Nothing selected.")
                    continue

                idx = -1
                if sel.isdigit():
                    n = int(sel)
                    if 1 <= n <= len(admins):
                        idx = n - 1
                    else:
                        idx = _find_admin_index(admins, sel)

                if idx == -1:
                    warn("Invalid selection.")
                    continue

                admins[idx]["muted"] = not bool(admins[idx].get("muted", False))
                ok(f"Muted = {admins[idx]['muted']}")
                continue

            warn("Invalid option.")

    if confirm("Save Telegram settings now?", default_yes=True):
        _writejson(settings_path, tg)
        _writejson(admins_path, admins)
        ok(f"Saved: {_paths(str(settings_path))}")
        ok(f"Saved: {_paths(str(admins_path))}")
    else:
        warn("Skipped saving.")

    pause()


def _project_ready(root: Path) -> bool:
    if not root.exists():
        err("Project root not found. Clone first.")
        return False
    if not (root / "app.py").exists():
        err("app.py missing in project root.")
        return False
    if not (root / "venv" / "bin" / "python").exists():
        err("venv missing. Create venv first.")
        return False
    if not (root / ".env").exists():
        err(".env missing. Create .env first.")
        return False
    return True

def _panel_service(root: Path) -> bool:
    if not repair_reviewed_source(root):
        return False
    try:
        from scripts.security_state import apply as apply_security_permissions
        
        apply_security_permissions(root, deep=_svc_active("wg-panel.service") != "active")
    except (OSError, ValueError, RuntimeError) as exc:
        err(f"Private storage permission check failed: {exc}")
        return False
    database_url = _pg_panel_url(root)
    if not database_url:
        err("PostgreSQL is required. Existing SQLite installations: run sudo bash migrate.sh before starting the panel.")
        return False
    if "CHANGE_ME" in database_url:
        err("Set a valid PostgreSQL DATABASE_URL before starting the panel.")
        return False
    panel_settings_path = root / "instance" / "panel_settings.json"
    runtime_path = root / "instance" / "runtime.json"
    if not panel_settings_path.exists():
        err("panel_settings.json missing. Create it first.")
        return False
    if not runtime_path.exists():
        err("runtime.json missing. Create it first.")
        return False

    vpy = root / "venv" / "bin" / "python"
    try:
        verify_venv(root / "venv")
        service_policy = root_service_directives("panel", root)
    except (OSError, ValueError, RuntimeError) as exc:
        err(f"Root runtime verification failed: {exc}")
        return False

    unit = f"""[Unit]
Description=WG Panel (app.py launcher)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={root}
EnvironmentFile={root}/.env
ExecStart={vpy} {root}/app.py
Restart=always
RestartSec=5
TimeoutStopSec=60
LimitNOFILE=1048576
{service_policy}

[Install]
WantedBy=multi-user.target
"""
    path = Path("/etc/systemd/system/wg-panel.service")
    try:
        write_unit(path, unit)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); return False
    ok(f"Wrote: {_paths(str(path))}")
    return True

def _ensure_local_panel_hostname(host: str) -> bool:
    host = str(host or "").strip().rstrip(".")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass

    hosts_path = Path("/etc/hosts")
    try:
        text = hosts_path.read_text(encoding="utf-8")
    except Exception as exc:
        warn(f"Could not read /etc/hosts: {exc}")
        return False

    marker = "# WG_PANEL_LOCAL"
    kept = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if marker in line and host in parts[1:]:
            continue
        kept.append(line)
    kept.append(f"127.0.0.1\t{host}\t{marker}")
    new_text = "\n".join(kept).rstrip() + "\n"

    try:
        hosts_path.write_text(new_text, encoding="utf-8")
        ok(f"Local bot route: {host} -> 127.0.0.1 (TLS hostname preserved)")
        return True
    except Exception as exc:
        warn(f"Could not add the local panel hostname to /etc/hosts: {exc}")
        return False


def _bot_service(root: Path) -> bool:
    tg_path = root / "instance" / "telegram_settings.json"
    if not tg_path.exists():
        err("telegram_settings.json not found. Run Telegram settings first.")
        return False

    vpy = root / "venv" / "bin" / "python"
    try:
        from scripts.permission_policy import repair_private
        repair_private(root,deep=False)
        verify_venv(root / "venv")
        service_policy = root_service_directives("bot", root)
    except (OSError, ValueError, RuntimeError) as exc:
        err(f"Root runtime verification failed: {exc}")
        return False

    unit = f"""[Unit]
Description=WG Panel Telegram Bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={root}
EnvironmentFile={root}/.env
ExecStart={vpy} {root}/telegram_bot.py
Restart=always
RestartSec=5
TimeoutStopSec=60
LimitNOFILE=1048576
{service_policy}

[Install]
WantedBy=multi-user.target
"""
    svc_path = Path("/etc/systemd/system/wg-panel-bot.service")
    ps = load_json(root / "instance" / "panel_settings.json", {})
    tls_enabled = bool(ps.get("tls_enabled", False))
    https_port = int(ps.get("https_port") or 443)
    http_port  = int(ps.get("http_port") or 8000)

    host = str(ps.get("domain") or "").strip()
    if not host:
        ipf = root / "instance" / "last_public_ipv4.txt"
        cached_ip = ipf.read_text(encoding="utf-8").strip() if ipf.exists() else ""
        host = cached_ip or _public_ipv4() or "127.0.0.1"

    scheme = "https" if tls_enabled else "http"
    port = https_port if tls_enabled else http_port
    default_url = f"{scheme}://{host}"
    if not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        default_url += f":{port}"

    panel_base_url = ask("Panel base URL (bot -> panel)", default=default_url, show_default=True).strip() or default_url

    if tls_enabled and host and host not in {"127.0.0.1", "localhost", "::1"}:
        try:
            from urllib.parse import urlsplit
            selected_host = (urlsplit(panel_base_url).hostname or "").rstrip(".")
        except Exception:
            selected_host = ""
        if selected_host == host.rstrip("."):
            _ensure_local_panel_hostname(host)

    env = parse_env((root / ".env").read_text(encoding="utf-8") if (root / ".env").exists() else "")
    default_api_key = (env.get("API_KEY") or "").strip()
    panel_api_key = _ask_secret("Panel API key (bot heartbeat)", default_api_key).strip() or default_api_key

    override_dir = Path("/etc/systemd/system/wg-panel-bot.service.d")
    override_path = override_dir / "override.conf"
    no_proxy_hosts = ["127.0.0.1", "localhost", "::1"]
    try:
        from urllib.parse import urlsplit
        selected_host = (urlsplit(panel_base_url).hostname or "").strip()
        if selected_host and selected_host not in no_proxy_hosts:
            no_proxy_hosts.append(selected_host)
    except Exception:
        pass
    no_proxy = ",".join(no_proxy_hosts)

    if any(not re.fullmatch(r'[A-Za-z0-9_:.@/+=,\[\]~?&-]{1,2048}', value) for value in (panel_base_url, panel_api_key, no_proxy)):
        err("Unsupported service environment value; review the bot URL and API key.")
        return False
    override = (
        "[Service]\n"
        f'Environment="PANEL_BASE_URL={panel_base_url}"\n'
        f'Environment="PANEL_API_KEY={panel_api_key}"\n'
        f'Environment="NO_PROXY={no_proxy}"\n'
        f'Environment="no_proxy={no_proxy}"\n'
    )
    try:
        override_dir.mkdir(mode=0o700, exist_ok=True)
        write_unit(override_path, override, mode=0o600)
        write_unit(svc_path, unit)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); return False
    ok(f"Wrote: {_paths(str(svc_path))}")
    ok(f"Wrote: {_paths(str(override_path))}")

    hb_path = root / "instance" / "telegram_heartbeat.json"
    if not hb_path.exists():
        _writejson(hb_path, {"ts": 0})
        ok(f"Created: {_paths(str(hb_path))}")

    return True


def _service_option(root: Path):
    if not isitroot():
        err("Service setup requires sudo.")
        pause()
        return
    if not _project_ready(root):
        pause()
        return

    clear()
    header("PANEL Service", "create/restart + verify")
    print(box("Plan", [
        c("Creates/updates: ", BR_WHT) + c("/etc/systemd/system/wg-panel.service", BR_CYN),
        c("Uses: ", BR_WHT) + c("instance/panel_settings.json", BR_CYN) + " + " + c("instance/runtime.json", BR_CYN),
    ], border_color=BR_YEL))

    if not confirm("Continue?", default_yes=True):
        warn("Canceled.")
        pause()
        return

    transport = parse_env(readtext(root / '.env'))
    for key in ('WG_REQUIRE_HTTPS', 'WG_REQUIRE_NODE_HTTPS'):
        mode = (transport.get(key) or 'auto').strip().lower()
        if mode in ('0', 'auto'):
            warn(key + ': HTTP compatibility enabled. Protect the management network and migrate to HTTPS.')
        else:
            info(key + ': strict HTTPS. Verify the TLS endpoint before restarting.')
    if (transport.get('WG_REQUIRE_HTTPS') or 'auto').strip() in ('0','auto') and transport.get('SECURE_COOKIES') == '1' and not _panel_tls(root)[0]:
        warn('Forced secure cookies prevent direct HTTP login. Use HTTPS or review SECURE_COOKIES in Edit .env.')
    if (transport.get('WG_REQUIRE_HTTPS') or 'auto').strip() == '1' and not _panel_tls(root)[0]:
        warn('Native TLS is not available. Strict mode requires a correctly configured HTTPS reverse proxy.')
        if not confirm('Verified HTTPS reverse proxy is ready?', default_yes=False):
            pause()
            return
    if not _panel_service(root):
        pause()
        return

    reload_rc, _ = _quick_bar(["systemctl", "daemon-reload"], "systemctl daemon-reload")
    if reload_rc:
        err("systemd reload failed; service was not restarted."); pause(); return
    try: verify_effective("wg-panel.service", "panel", root)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); pause(); return
    _quick_bar(["systemctl", "enable", "wg-panel.service"], "Enable wg-panel.service")
    _quick_bar(["systemctl", "restart", "wg-panel.service"], "Restart wg-panel.service")
    rc, out = _quick_bar(["systemctl", "is-active", "wg-panel.service"], "Check wg-panel.service")
    st = (out.strip().splitlines()[-1] if out else _svc_active("wg-panel.service"))

    if st == "active":
        ok("wg-panel.service is active.")
    else:
        warn(f"wg-panel.service is {st}.")
        info("Logs: journalctl -u wg-panel --no-pager -n 160")
    pause()

def setup_background_services(root: Path) -> bool:
    if not isitroot():
        err("Background service setup requires sudo.")
        return False
    installer = root / "reseller_portal" / "install_worker.py"
    python = root / "venv" / "bin" / "python"
    if not _project_ready(root) or not installer.is_file() or not python.is_file():
        err("Install the panel and complete its environment first.")
        return False
    if _svc_active("wg-panel.service") != "active":
        err("Start and verify the web panel before installing its background services.")
        return False
    info("Provisioning and usage monitoring are required for reseller operations; bot tokens are optional.")
    if not confirm("Install/update and enable all four background services?", default_yes=True):
        return False
    try: verify_venv(root / "venv")
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); return False
    rc = _live([str(python), str(installer), "--install", "--python", str(python)],
               "Install background services", timeout=600)
    if rc:
        err("Setup did not finish. Check the service journals.")
        return False
    units = ("wg-reseller-worker.service", "wg-plan-shop.service", "wg-provision.service", "wg-monitor.service")
    inactive = [unit for unit in units if _svc_active(unit) != "active"]
    if inactive:
        warn("Not active: " + ", ".join(inactive))
        return False
    ok("All four services are active. Check worker progress in Resellers or use the service logs.")
    return True


def restart_all_panel_services():
    if not isitroot():
        err("Service restart requires sudo.")
        return False
    if not _cmd("systemctl"):
        err("systemctl not available.")
        return False
    units=("wg-panel.service", "wg-panel-bot.service", "wg-reseller-worker.service",
           "wg-plan-shop.service", "wg-provision.service", "wg-monitor.service")
    states={unit:_svc_active(unit) for unit in units}
    eligible=[unit for unit,state in states.items() if state in ("active","inactive","failed","activating","deactivating","reloading")]
    skipped=[unit+" ("+state+")" for unit,state in states.items() if unit not in eligible]
    if skipped:warn("Skipped: "+", ".join(skipped))
    if not eligible:
        err("No installed, available panel services to restart.")
        return False
    if not confirm("Restart all installed WG Panel services (including stopped services)?",default_yes=False):
        return False
    rc,out=_quick_bar(["systemctl","restart",*eligible],"Restart all panel services",timeout=240)
    if rc and out:warn(out)
    failed=[]
    for unit in eligible:
        state=_svc_active(unit)
        print(unit+": "+state)
        if state!="active":failed.append(unit)
    if rc or failed:
        err("Restart incomplete. Check service status and recent logs.")
        return False
    ok("All selected panel services restarted.")
    return True


def reseller_bot_option(root: Path):
    if not isitroot():
        err("Reseller service management requires sudo."); pause(); return
    services = {"1":("Panel admin", "wg-panel-bot.service"), "2":("Plan shop", "wg-plan-shop.service"),
                "3":("Reseller workspace", "wg-reseller-worker.service"),
                "4":("Provisioning", "wg-provision.service"), "5":("Usage monitor", "wg-monitor.service")}
    while True:
        clear()
        header("Background services", "Provisioning, usage monitoring and Telegram")
        print(box("Services", [label.ljust(20) + service_state(unit) for label,unit in services.values()]))
        print(box("Setup and maintenance", [
            "1  Install or update all four background services",
            "2  Configure Panel admin bot",
            "3  Configure Plan shop bot",
            "4  Configure Reseller workspace bots",
            "5  Service status",
            "6  Recent logs",
            "7  Restart a service",
            "8  Restart all panel services",
            "0  Back",
        ]))
        choice = _menu_input()
        if choice == "0":return
        required = ("wg-provision.service", "wg-monitor.service")
        install_needed = choice == "1" or (choice in ("3", "4") and any(
            _svc_active(unit) != "active" for unit in (*required, services["2" if choice == "3" else "3"][1])))
        if install_needed and not setup_background_services(root):
            pause(); continue
        if choice == "1":
            pause();continue
        if choice == "2":
            telegram_option(root)
            continue
        elif choice == "3":
            print(box("Plan shop", ["Connect a dedicated BotFather token in Resellers > Plan shop bot.",
                "Set the public panel URL, enable the shop and publish a plan.",
                "Buyers can now send /start. Review receipts in Resellers > Purchases."]))
        elif choice == "4":
            print(box("Reseller workspace", ["One service runs all reseller workspace bots.",
                "Allow Telegram in Resellers > Manage account > Telegram features.",
                "Each reseller connects their own bot under Workspace > Telegram.",
                "Send /start from the linked Telegram account."]))
        elif choice == "8":
            restart_all_panel_services()
        elif choice in ("5","6","7"):
            print(box("Choose a service", [key+"  "+label for key,(label,_) in services.items()]+["0  Back"]))
            selected=services.get(_menu_input())
            if not selected:continue
            label,unit=selected
            if choice == "7":
                if confirm("Restart "+label+"?", default_yes=False):
                    rc,out=_quick_bar(["systemctl","restart",unit],"Restart "+label)
                    if rc:err("Restart failed. Open Recent logs for "+label+".")
                    else:ok(label+" restarted.")
            else:
                cmd=(["systemctl","status",unit,"--no-pager","--full"] if choice=="5"
                     else ["journalctl","-u",unit,"-n","80","--no-pager","--output=short-iso"])
                rc,out=_quick_bar(cmd,label+(" status" if choice=="5" else " logs"))
                clean=re.sub(r'(?i)(?:bot)?[0-9]{5,20}:[A-Za-z0-9_-]{20,}', '[bot credential]', out)
                clean=re.sub(r'(/r/(?:setup/)?)[A-Za-z0-9_-]{32,}', r'\1[private link]',clean)
                print(clean or "No entries available for "+unit+".")
        else:warn("Choose a listed option.")
        pause()


def telegram_option(root: Path):
    if not isitroot():
        err("Telegram service setup requires sudo.")
        pause()
        return
    if not _project_ready(root):
        pause()
        return

    clear()
    header("TELEGRAM Service", "create/restart + verify")
    print(box("Plan", [
        c("Creates/updates: ", BR_WHT) + c("/etc/systemd/system/wg-panel-bot.service", BR_CYN),
        c("Requires: ", BR_WHT) + c("instance/telegram_settings.json (enabled+token)", BR_CYN),
    ], border_color=BR_YEL))

    if not confirm("Continue?", default_yes=True):
        warn("Canceled.")
        pause()
        return

    if not _bot_service(root):
        pause()
        return

    reload_rc, _ = _quick_bar(["systemctl", "daemon-reload"], "systemctl daemon-reload")
    if reload_rc:
        err("systemd reload failed; service was not restarted."); pause(); return
    try: verify_effective("wg-panel-bot.service", "bot", root)
    except (OSError, ValueError, RuntimeError) as exc:
        err(str(exc)); pause(); return
    _quick_bar(["systemctl", "enable", "wg-panel-bot.service"], "Enable wg-panel-bot.service")
    _quick_bar(["systemctl", "restart", "wg-panel-bot.service"], "Restart wg-panel-bot.service")
    rc, out = _quick_bar(["systemctl", "is-active", "wg-panel-bot.service"], "Check wg-panel-bot.service")
    st = (out.strip().splitlines()[-1] if out else _svc_active("wg-panel-bot.service"))

    if st == "active":
        ok("wg-panel-bot.service is active.")
    else:
        warn(f"wg-panel-bot.service is {st}.")
        info("Logs: journalctl -u wg-panel-bot --no-pager -n 160")
    pause()


def _quick_setup():
    root = get_project()

    if not _cmd("nft"):
        warn("nftables is not installed.")
        if confirm("Install nftables now?", True):
            if not isitroot():
                err("Installing nftables requires sudo/root.")
                pause()
                return

            if not _debian():
                pause()
                return

            rc = _apt_install(
                ["nftables"],
                "Install nftables",
            )

            if rc != 0 or not _cmd("nft"):
                err("nftables installation failed.")
                pause()
                return

            ok("nftables installed.")

    clear()
    header("Panel Quick Setup", "recommended")
    print(box("What this will do", [
        c("1) Create venv + pip install (if missing)", BR_WHT),
        c("2) .env wizard", BR_WHT),
        c("3) panel_settings wizard", BR_WHT),
        c("4) runtime wizard", BR_WHT),
        c("5) Create/restart PANEL service + verify", BR_GRN),
        c("6) Offer background worker installation", BR_GRN),
    ], border_color=BR_YEL))

    if not confirm("Continue?", True):
        warn("Canceled.")
        pause()
        return

    if not (root / "requirements.txt").exists():
        warn("requirements.txt not found. Install verified source first.")
        pause()
        return

    if not (root / "venv" / "bin" / "python").exists():
        if not _venv_requirements(root):
            return
        root = get_project()

    env_setup(root)
    panel_settings(root)
    runtime(root)
    _service_option(root)
    if _svc_active("wg-panel.service") == "active":
        setup_background_services(root)
        pause()

def telegram_setup():
    root = get_project()
    clear()
    header("Telegram Quick Setup", "optional")
    print(box("What this will do", [
        c("1) telegram_settings wizard", BR_WHT),
        c("2) Create/restart TELEGRAM service + verify", BR_GRN),
    ], border_color=BR_YEL))

    if not confirm("Continue?", True):
        warn("Canceled.")
        pause()
        return

    telegram_settings(root)
    telegram_option(root)

def install_everything():
    clear()
    header("Full installation", "guided setup")
    print(box("Tips", [
        c("This runs a complete setup in the correct order.", BR_WHT),
        c("The chosen directory becomes your active project root.", BR_GRN),
        c("WireGuard interfaces and AmneziaWG runtime are optional.", BR_WHT),
        c("Optional configuration steps can be skipped; required dependencies cannot.", BR_YEL),
    ], border_color=BR_CYN))

    if not confirm("Continue?", True):
        warn("Canceled.")
        pause()
        return

    if not install_requirements(automatic=True):
        return

    if confirm("Select verified project directory?", True):
        if not clone_repo():
            warn("Project selection did not finish. Guided installation stopped safely.")
            pause()
            return

    root = get_project()  

    if not _venv_requirements(root, automatic=True):
        return
    root = get_project()

    if not (root / ".env").is_file() or confirm("Step 4: Create/Update .env?", True):
        if not env_setup(root): return

    if confirm("Step 4b: Setup WireGuard interface now (create .conf + NAT)?", False):
        wireguard_setup(get_project())

    if confirm("Step 5: Create/Update panel_settings.json?", True):
        panel_settings(root)

    if confirm("Step 6: Create/Update runtime.json?", True):
        runtime(root)

    if confirm("Step 7: Create/Restart PANEL service + verify?", True):
        _service_option(root)

    if confirm("Optional: Configure Telegram now?", False):
        telegram_settings(root)
        if confirm("Optional: Create/Restart TELEGRAM service + verify?", True):
            telegram_option(root)

    if _svc_active("wg-panel.service") == "active":
        if setup_background_services(root):
            ok("Panel and background service setup completed; verify service health before use.")
        else:
            warn("Background workers not confirmed active. Use Install & setup → Background workers (option 15) to finish setup.")
        if confirm("Optional: Install and verify AmneziaWG runtime now?", False):
            protocol_preparation_menu(root)
    else:
        warn("Web panel is not active. Finish service setup before using the panel.")
        info("AmneziaWG can be installed later from Install & setup → AmneziaWG runtime (option 8).")
    pause()


def _menu_input(prompt: str = "Select option") -> str:
    return ask(prompt, default=None, show_default=False).strip()

def _edit_actions() -> List[str]:
    return [
        c("Actions:", BR_WHT),
        f"  {c('S', BR_GRN)} = Save & Exit",
        f"  {c('W', BR_CYN)} = Save (keep editing)",
        f"  {c('Q', BR_RED)} = Quit without saving",
    ]

def edit_env(root: Path):
    env_path = root / ".env"
    values = parse_env(readtext(env_path))
    values.setdefault("FLASK_SECRET_KEY", _gen_flask_secret())
    values.setdefault("FERNET_KEY", _gen_fernet_key())
    values.setdefault("API_KEY", _gen_api_key())
    values.setdefault("DATABASE_URL", "postgresql+psycopg://wgpanel:CHANGE_ME@127.0.0.1:5432/wgpanel")
    values.setdefault("LOG_LEVEL", "INFO")
    values.setdefault("SECURE_COOKIES", "1")
    values.setdefault("WIREGUARD_CONF_PATH", "/etc/wireguard")
    values["SETUP_TOKEN"] = values.get("SETUP_TOKEN") or secrets.token_urlsafe(32)
    values.setdefault("TG_HEARTBEAT_SEC", "60")
    values.setdefault("WG_REQUIRE_HTTPS", "auto")
    values.setdefault("WG_REQUIRE_NODE_HTTPS", "auto")

    def preview() -> str:
        return _env_text(values)

    while True:
        clear()
        header("Edit .env", _paths(str(env_path)))
        print(box_text("Live Preview", c(_env_preview(preview()), BR_WHT), border_color=BR_CYN))

        items = [
            c("Choose a field:", BR_WHT),
            f"{c('1)', BR_CYN)} FLASK_SECRET_KEY   {c('(regen)', BR_GRN)}",
            f"{c('2)', BR_CYN)} FERNET_KEY         {c('(regen)', BR_GRN)}",
            f"{c('3)', BR_CYN)} API_KEY            {c('(regen)', BR_GRN)}",
            f"{c('4)', BR_CYN)} DATABASE_URL",
            f"{c('5)', BR_CYN)} LOG_LEVEL",
            f"{c('6)', BR_CYN)} SECURE_COOKIES",
            f"{c('7)', BR_CYN)} WIREGUARD_CONF_PATH",
            f"{c('8)', BR_CYN)} SETUP_TOKEN",
            f"{c('9)', BR_CYN)} TG_HEARTBEAT_SEC",
            f"{c('10)', BR_CYN)} Panel transport (HTTPS / HTTP)",
            f"{c('11)', BR_CYN)} Remote node transport (HTTPS / HTTP)",
            "",
            c("Extra:", BR_WHT),
            f"{c('R', BR_GRN)} Regenerate a key (1/2/3)",
            "",
        ] + _edit_actions()

        print(box("Edit .env", items, border_color=BR_YEL))
        ch = _menu_input().lower()

        if ch == "q":
            warn("Exited without saving.")
            pause()
            return

        if ch in ("s", "w"):
            _write_env_private(env_path, preview())
            ok(f"Saved: {_paths(str(env_path))}")
            if ch == "s":
                pause()
                return
            time.sleep(0.15)
            continue

        if ch == "r":
            which = _menu_input("Regenerate which key (1/2/3)")
            if which == "1":
                values["FLASK_SECRET_KEY"] = _gen_flask_secret()
                ok("Regenerated FLASK_SECRET_KEY.")
            elif which == "2":
                warn("Changing FERNET_KEY can make saved credentials and reseller recovery archives unreadable.")
                if confirm("Generate a new key ONLY for a fresh installation with no encrypted data?", default_yes=False):
                    values["FERNET_KEY"] = _gen_fernet_key()
                    ok("Regenerated FERNET_KEY.")
            elif which == "3":
                values["API_KEY"] = _gen_api_key()
                ok("Regenerated API_KEY.")
            else:
                warn("Invalid selection.")
            time.sleep(0.25)
            continue

        mapping = {
            "1": "FLASK_SECRET_KEY",
            "2": "FERNET_KEY",
            "3": "API_KEY",
            "4": "DATABASE_URL",
            "5": "LOG_LEVEL",
            "6": "SECURE_COOKIES",
            "7": "WIREGUARD_CONF_PATH",
            "8": "SETUP_TOKEN",
            "9": "TG_HEARTBEAT_SEC",
            "10": "WG_REQUIRE_HTTPS",
            "11": "WG_REQUIRE_NODE_HTTPS",
        }
        if ch in mapping:
            k = mapping[ch]
            if k in {"WG_REQUIRE_HTTPS", "WG_REQUIRE_NODE_HTTPS"}:
                values[k] = _transport_choice(k, values.get(k, "auto"))
                if k == "WG_REQUIRE_HTTPS" and values[k] != "1" and values.get("SECURE_COOKIES") == "1":
                    warn("Forced secure cookies prevent ordinary HTTP login. Change option 6 only if you intend direct HTTP access.")
                continue
            if k in {"FLASK_SECRET_KEY", "FERNET_KEY", "API_KEY", "DATABASE_URL", "SETUP_TOKEN"}:
                if k == "FERNET_KEY" and not confirm("Replace encryption key only on a fresh installation?", default_yes=False):
                    continue
                values[k] = _ask_secret(f"Set {k}", values.get(k, ""))
            else:
                values[k] = ask(f"Set {k}", default=values.get(k, ""), show_default=True)
        else:
            warn("Invalid option.")
            time.sleep(0.25)

def _edit_json(title: str, path: Path, obj: dict, schema_fields: List[Tuple[str, str]]):
    def getp(d: dict, key_path: str):
        cur = d
        parts = key_path.split(".")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        return cur, parts[-1]

    def render_preview() -> str:
        preview = dict(obj)
        if 'bot_token' in preview:
            preview['bot_token'] = '[configured]' if preview['bot_token'] else ''
        return json.dumps(preview, indent=2, ensure_ascii=False)

    while True:
        clear()
        header(title, _paths(str(path)))
        print(box("Live Preview", [c(render_preview(), BR_WHT)], border_color=BR_CYN))

        lines: List[str] = [c("Choose a field (number):", BR_WHT)]
        for idx, (kp, th) in enumerate(schema_fields, start=1):
            parent, k = getp(obj, kp)
            v = parent.get(k)
            if th == "bool":
                v_txt = c("true", BR_GRN) if bool(v) else c("false", BR_RED)
            else:
                v_txt = c('[configured]' if v else '(not set)', BR_WHT) if kp == 'bot_token' else c(str(v), BR_WHT)
            lines.append(f"{c(str(idx)+')', BR_CYN)} {kp} = {v_txt}")

        lines.append("")
        lines += _edit_actions()
        print(box("Edit", lines, border_color=BR_YEL))

        ch = _menu_input().lower()

        if ch == "q":
            warn("Exited without saving.")
            pause()
            return

        if ch in ("s", "w"):
            _writejson(path, obj)
            ok(f"Saved: {_paths(str(path))}")
            if ch == "s":
                pause()
                return
            time.sleep(0.15)
            continue

        if ch.isdigit():
            n = int(ch)
            if 1 <= n <= len(schema_fields):
                kp, th = schema_fields[n - 1]
                parent, k = getp(obj, kp)
                cur = parent.get(k)

                if th == "bool":
                    parent[k] = not bool(cur)
                    ok(f"Toggled {kp}.")
                    time.sleep(0.15)
                    continue
                if th == "int":
                    parent[k] = ask_int(f"Set {kp}", default=int(cur or 0), allow_blank=False, show_default=True) or 0
                    continue
                if th == "nullable_int":
                    v = ask_int(f"Set {kp} (blank=null)", default=None if cur is None else int(cur),
                                allow_blank=True, show_default=True)
                    parent[k] = v
                    continue
                parent[k] = (_ask_secret(f"Set {kp}", str(cur or "")) if kp == 'bot_token' else
                             ask(f"Set {kp}", default=str(cur or ""), show_default=True))
                continue

        warn("Invalid option.")
        time.sleep(0.25)

def edit_panelsettings(root: Path):
    path = root / "instance" / "panel_settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    obj = dict(PANEL_SETTINGS_DEFAULT)
    cur = load_json(path, {})
    if isinstance(cur, dict):
        obj.update(cur)

    schema = [
        ("tls_enabled", "bool"),
        ("domain", "str"),
        ("force_https_redirect", "bool"),
        ("hsts", "bool"),
        ("http_port", "nullable_int"),
        ("https_port", "int"),
        ("tls_cert_path", "str"),
        ("tls_key_path", "str"),
    ]
    _edit_json("Edit panel_settings.json", path, obj, schema)

def edit_runtime(root: Path):
    path = root / "instance" / "runtime.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    obj = dict(RUNTIME_DEFAULT)
    cur = load_json(path, {})
    if isinstance(cur, dict):
        obj.update(cur)

    schema = [
        ("bind", "str"),
        ("port", "int"),
        ("workers", "int"),
        ("threads", "int"),
        ("timeout", "int"),
        ("graceful_timeout", "int"),
        ("loglevel", "str"),
    ]
    _edit_json("Edit runtime.json", path, obj, schema)

def edit_telegramsettings(root: Path):
    path = root / "instance" / "telegram_settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    obj = json.loads(json.dumps(TELEGRAM_SETTINGS_DEFAULT))
    cur = load_json(path, {})
    if isinstance(cur, dict):
        obj["enabled"] = bool(cur.get("enabled", obj["enabled"]))
        obj["bot_token"] = str(cur.get("bot_token", obj["bot_token"]) or "")
        if isinstance(cur.get("notify"), dict):
            obj["notify"].update(cur["notify"])

    schema = [
        ("enabled", "bool"),
        ("bot_token", "str"),
        ("notify.app_down", "bool"),
        ("notify.iface_down", "bool"),
        ("notify.login_fail", "bool"),
        ("notify.suspicious_4xx", "bool"),
    ]
    _edit_json("Edit telegram_settings.json", path, obj, schema)


def preclone():
    notes = []
    if not isitroot():
        notes.append(c(f"{TAG_WARN} Not running as root. apt/services require sudo.", BR_YEL))
    if not _cmd("systemctl"):
        notes.append(c(f"{TAG_WARN} systemctl missing. Services menu won’t work.", BR_YEL))

    if notes:
        clear()
        header("Preflight", "Quick checks")
        print(box("Notes", notes, border_color=BR_YEL))
        pause()

def install_menu():
    while True:
        root = get_project()  
        clear()
        header("Install / Setup", "guided + advanced")
        print(render_status(root))
        print()

        items = [
            c("QUICK SETUP", BR_GRN),
            c("  1) Full installation", BR_GRN),
            c("  2) Set up panel", BR_GRN),
            c("  3) Set up Panel admin bot", BR_GRN),
            "",
            c("COMPONENTS", BR_CYN),
            c("  4) Repository & install directory", BR_CYN),
            c("  5) System dependencies", BR_CYN),
            c("  6) Python environment & pinned dependencies", BR_CYN),
            c("  7) WireGuard interfaces", BR_CYN),
            c("  8) AmneziaWG runtime (install & verify)", BR_CYN),
            "",
            c("CONFIGURATION", BR_BLU),
            c("  9) Environment settings", BR_BLU),
            c(" 10) Panel settings", BR_BLU),
            c(" 11) Runtime & workers", BR_BLU),
            c(" 12) Telegram settings", BR_BLU),
            "",
            c("SERVICES", BR_YEL),
            c(" 13) Install / restart panel service", BR_YEL),
            c(" 14) Install / restart Panel admin bot", BR_YEL),
            c(" 15) Background workers (provisioning, monitor & bots)", BR_YEL),
            "",
            c("  0) Back", DIM),
        ]
        print(box("Install Menu", items, border_color=BR_YEL))

        ch = _menu_input()
        if ch == "1":
            install_everything()
        elif ch == "2":
            _quick_setup()
        elif ch == "3":
            telegram_setup()
        elif ch == "4":
            clone_repo()
        elif ch == "5":
            install_requirements()
        elif ch == "6":
            _venv_requirements(root)
        elif ch == "7":
            wireguard_setup(root)
        elif ch == "8":
            protocol_preparation_menu(root)
        elif ch == "9":
            env_setup(root)
        elif ch == "10":
            panel_settings(root)
        elif ch == "11":
            runtime(root)
        elif ch == "12":
            telegram_settings(root)
        elif ch == "13":
            _service_option(root)
        elif ch == "14":
            telegram_option(root)
        elif ch == "15":
            reseller_bot_option(root)
        elif ch == "0":
            return
        else:
            warn("Invalid option.")
            time.sleep(0.25)

def edit_menu():
    while True:
        root = get_project()
        clear()
        header("Edit", "live preview editors")
        print(render_status(root))
        print()

        items = [
            c("1) Edit .env (regenerate keys, live preview)", BR_CYN),
            c("2) Edit panel_settings.json", BR_CYN),
            c("3) Edit runtime.json", BR_CYN),
            c("4) Edit telegram_settings.json", BR_CYN),
            c("5) WireGuard configs (edit existing / add new)", BR_CYN),
            "",
            c("0) Back", DIM),
        ]
        print(box("Edit Menu", items, border_color=BR_YEL))

        ch = _menu_input()
        if ch == "1":
            edit_env(root)
        elif ch == "2":
            edit_panelsettings(root)
        elif ch == "3":
            edit_runtime(root)
        elif ch == "4":
            edit_telegramsettings(root)
        elif ch == "5":
            wireguard_edit(root)
        elif ch == "0":
            return
        else:
            warn("Invalid option.")
            time.sleep(0.25)

def _detect_svcuser() -> str:
    unit = Path("/etc/systemd/system/wg-panel.service")
    if unit.exists():
        try:
            for ln in unit.read_text(encoding="utf-8").splitlines():
                if ln.strip().startswith("User="):
                    return ln.split("=", 1)[1].strip() or "root"
        except Exception:
            pass
    return "root"

def _runtime_bind(root: Path) -> str:
    rt = load_json(root / "instance" / "runtime.json", {})
    bind = (rt.get("bind") or "").strip()
    if bind:
        return bind
    return "0.0.0.0:8000"

def _tls(root: Path) -> bool:
    ps = load_json(root / "instance" / "panel_settings.json", {})
    tls_enabled = bool(ps.get("tls_enabled"))
    cert = str(ps.get("tls_cert_path") or "").strip()
    key  = str(ps.get("tls_key_path") or "").strip()
    if not tls_enabled:
        return False
    if not cert or not key:
        return False
    return Path(cert).is_file() and Path(key).is_file()

def _public_ipv4(root: Optional[Path] = None) -> str:
    def valid_ipv4(x: str) -> str:
        x = (x or "").strip()
        if not x:
            return ""
        try:
            import ipaddress
            ip = ipaddress.ip_address(x)
            if ip.version != 4:
                return ""
            if ip.is_loopback or ip.is_unspecified:
                return ""
            return str(ip)
        except Exception:
            return ""

    try:
        if root is not None:
            env = parse_env(readtext(root / ".env"))
            manual = (
                env.get("PANEL_PUBLIC_HOST")
                or env.get("PUBLIC_IPV4")
                or env.get("PUBLIC_IP")
                or ""
            ).strip()
            if manual:
                if re.fullmatch(r"[A-Za-z0-9.-]+", manual):
                    return manual
    except Exception:
        pass

    try:
        if root is not None:
            ipf = root / "instance" / "last_public_ipv4.txt"
            cached = valid_ipv4(ipf.read_text(encoding="utf-8").strip()) if ipf.exists() else ""
            if cached:
                return cached
    except Exception:
        pass

    for cmd in (
        ["curl", "-4fsSL", "--max-time", "4", "https://api.ipify.org"],
        ["curl", "-4fsSL", "--max-time", "4", "https://ipv4.icanhazip.com"],
        ["curl", "-4fsSL", "--max-time", "4", "https://ifconfig.me/ip"],
    ):
        try:
            if not _cmd(cmd[0]):
                continue
            out = subprocess.check_output(
                cmd,
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=6
            ).strip()
            ip = valid_ipv4(out.splitlines()[0] if out else "")
            if ip:
                try:
                    if (root is not None
                            and (root / "app.py").is_file()
                            and (root / "requirements.txt").is_file()):
                        p = root / "instance" / "last_public_ipv4.txt"
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_text(ip + "\n", encoding="utf-8")
                except Exception:
                    pass
                return ip
        except Exception:
            pass

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = valid_ipv4(s.getsockname()[0])
        s.close()
        if ip:
            return ip
    except Exception:
        pass

    try:
        out = subprocess.check_output(
            ["bash", "-lc", "hostname -I 2>/dev/null | awk '{print $1}'"],
            text=True
        ).strip()
        ip = valid_ipv4(out.split()[0] if out else "")
        if ip:
            return ip
    except Exception:
        pass

    return ""

def _panel_urls(root: Path) -> dict:
    rt = load_json(root / "instance" / "runtime.json", {})
    bind = (rt.get("bind") or "").strip()

    if not bind:
        port_value = rt.get("port")
        if port_value:
            bind = f"0.0.0.0:{port_value}"
        else:
            bind = "0.0.0.0"

    if bind.startswith("[") and "]:" in bind:
        host = bind.split("]", 1)[0].lstrip("[")
        port = bind.rsplit(":", 1)[1]
    elif ":" in bind:
        host, port = bind.rsplit(":", 1)
    else:
        host = bind
        port = str(rt.get("port") or "").strip()

    host = host.strip() or "0.0.0.0"
    port = port.strip()

    ps = load_json(root / "instance" / "panel_settings.json", {})
    domain = (ps.get("domain") or "").strip()
    tls_eff = _tls(root)
    scheme = "https" if tls_eff else "http"

    if tls_eff and domain:
        browse_host = domain
    elif domain:
        browse_host = domain
    else:
        if host in ("0.0.0.0", "*", "::", "[::]", "127.0.0.1", "localhost"):
            browse_host = _public_ipv4(root) or "SERVER_PUBLIC_IP"
        else:
            browse_host = host

    show_port = bool(port)
    try:
        p = int(port) if port else 0
        if (scheme == "https" and p == 443) or (scheme == "http" and p == 80):
            show_port = False
    except Exception:
        show_port = bool(port)

    base = f"{scheme}://{browse_host}" + (f":{port}" if show_port else "")
    return {
        "scheme": scheme,
        "bind": bind,
        "base": base,
        "login": f"{base}/login",
        "settings": f"{base}/settings",
    }

def _pg_panel_url(root: Path):
    values = parse_env(readtext(root / '.env'))
    raw = (values.get('DATABASE_URL') or values.get('export DATABASE_URL') or '').strip().strip('\"\'')
    if raw.startswith('postgres://'):
        return 'postgresql+psycopg://' + raw[len('postgres://'):]
    if raw.startswith('postgresql://'):
        return 'postgresql+psycopg://' + raw[len('postgresql://'):]
    return raw if raw.startswith('postgresql+psycopg://') else None


def _pg_query(root: Path, sql: str, params: dict | None = None):
    from sqlalchemy import create_engine, text
    engine = create_engine(_pg_panel_url(root), pool_pre_ping=True,
                           connect_args={'connect_timeout':3}, hide_parameters=True)
    try:
        with engine.connect() as connection:
            return connection.execute(text(sql), params or {}).fetchall()
    finally:
        engine.dispose()


def _admin_usernames(root: Path) -> list[str]:
    if _pg_panel_url(root):
        try:
            return [str(row[0]) for row in _pg_query(root, 'SELECT username FROM admin_account ORDER BY id')]
        except Exception:
            return []

    db = root / "instance" / "wg_panel.db"
    if not db.exists():
        return []
    try:
        import sqlite3
        con = sqlite3.connect(str(db))
        cur = con.cursor()

        for q in (
            "SELECT username FROM user WHERE is_admin=1 OR is_superuser=1",
            "SELECT username FROM users WHERE is_admin=1 OR is_superuser=1",
            "SELECT username FROM user",
            "SELECT username FROM users",
        ):
            try:
                cur.execute(q)
                rows = [r[0] for r in cur.fetchall() if r and r[0]]
                if rows:
                    con.close()
                    out = []
                    for x in rows:
                        if x not in out:
                            out.append(x)
                    return out
            except Exception:
                continue
        con.close()
        return []
    except Exception:
        return []


def _svc_action(name: str, action: str):
    if not _cmd("systemctl"):
        err("systemctl not available.")
        return
    _quick_bar(["systemctl", action, name], f"{action} {name}")

def _svc_logs(name: str, lines: int = 160):
    if not _cmd("journalctl"):
        err("journalctl not available.")
        return
    clear()
    header("Service Logs", name)
    _live(["journalctl", "-u", name, "--no-pager", "-n", str(lines)], f"journalctl -u {name} -n {lines}")
    pause()

def _sys_status(name: str) -> str:
    if not _cmd("systemctl"):
        return "systemctl not available"
    return _svc_active(name)


def _svc_detail(svc: str):
    while True:
        clear()
        header("Service", svc)

        state = _sys_status(svc)
        st_color = BR_GRN if state == "active" else (BR_YEL if state in ("activating", "reloading") else BR_RED)

        lines = [
            f"{TAG_INFO} Status: {c(state, st_color)}",
            "",
            c("Actions", BR_YEL),
            c("  1) Start / restart", BR_YEL),
            c("  2) Stop", BR_YEL),
            "",
            c("Logs", BR_CYN),
            c("  3) Show last 160 lines", BR_CYN),
            c("  4) Follow (live) logs", BR_CYN),
            "",
            c("  0) Back", DIM),
        ]
        print(box("Service Control", lines, border_color=BR_YEL))

        ch = _menu_input()
        if ch == "1":
            _svc_action(svc, "restart")
            time.sleep(0.2)
        elif ch == "2":
            _svc_action(svc, "stop")
            time.sleep(0.2)
        elif ch == "3":
            _svc_logs(svc, lines=160)
        elif ch == "4":
            clear()
            header("Service Logs (follow)", svc)
            try:
                subprocess.run(["journalctl", "-u", svc, "-f", "--no-pager"])
            except KeyboardInterrupt:
                pass
            pause()
        elif ch == "0":
            return
        else:
            warn("Invalid option.")
            time.sleep(0.25)


def services_status(root: Path):
    services = {
        "1": ("Panel web service", "wg-panel.service"),
        "2": ("Panel admin bot", "wg-panel-bot.service"),
        "3": ("Plan shop bot", "wg-plan-shop.service"),
        "4": ("Reseller workspace bots", "wg-reseller-worker.service"),
        "5": ("Provisioning", "wg-provision.service"),
        "6": ("Usage monitor", "wg-monitor.service"),
    }
    while True:
        clear()
        header("Service status", "Choose a service to view details or logs")
        items = [key + "  " + label.ljust(23) + service_state(unit)
                 for key, (label, unit) in services.items()]
        print(box("Services", items + ["7  Restart all panel services", c("0  Back", DIM)]))
        choice = _menu_input()
        if choice == "0":
            return
        if choice == "7":
            restart_all_panel_services()
            pause()
        elif choice in services:
            _svc_detail(services[choice][1])
        else:
            warn("Choose a listed service.")


def _admin_table(cur) -> str | None:

    try:
        rows = cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        names = [r[0] for r in rows if r and r[0]]
    except Exception:
        return None

    for cand in ("admin_account", "AdminAccount", "admin_accounts", "admins", "admin"):
        if cand in names:
            return cand

    for n in names:
        ln = n.lower()
        if "admin" in ln and "account" in ln:
            return n

    return None


def _list_usernames(root: Path) -> list[str]:
    if _pg_panel_url(root):
        return _admin_usernames(root)
    db = root / "instance" / "wg_panel.db"
    if not db.exists():
        return []
    try:
        con = sqlite3.connect(str(db))
        cur = con.cursor()
        tbl = _admin_table(cur)
        if not tbl:
            con.close()
            return []
        rows = cur.execute(f"SELECT username FROM {tbl}").fetchall()
        con.close()
        out = []
        for r in rows:
            if r and r[0] and r[0] not in out:
                out.append(str(r[0]))
        return out
    except Exception:
        return []


def reset_password(root: Path):

    postgres = bool(_pg_panel_url(root))
    db = root / "instance" / "wg_panel.db"
    if not postgres and not db.exists():
        err(f"Database not found: {_paths(str(db))}")
        warn("Start the panel once to initialize the DB, or verify DATABASE_URL points to this file.")
        pause()
        return

    clear()
    header("Reset Admin Password", "PostgreSQL" if postgres else _paths(str(db)))

    admins = _list_usernames(root)

    if admins:
        print(box("Detected admin usernames", [f" - {c(u, BR_WHT)}" for u in admins], border_color=BR_CYN))
    else:
        print(box("Detected admin usernames", [
            c("None detected (table name may differ, or DB not initialized).", BR_YEL),
            c("You can still type the username manually.", BR_WHT),
        ], border_color=BR_YEL))

    default_user = admins[0] if admins else ""
    username = ask("Admin username", default=default_user, show_default=bool(default_user)).strip()
    if not username:
        warn("Canceled (no username).")
        pause()
        return

    print()
    info("Enter a NEW password (input hidden).")
    p1 = getpass.getpass(f"{BR_YEL}New password:{BR_WHT} ")
    p2 = getpass.getpass(f"{BR_YEL}Confirm password:{BR_WHT} ")

    if not p1 or p1 != p2:
        err("Password empty or mismatch.")
        pause()
        return

    try:
        from passlib.context import CryptContext
        pwd_ctx = CryptContext(
            schemes=["pbkdf2_sha256", "bcrypt_sha256", "bcrypt"],
            deprecated="auto"
        )
        new_hash = pwd_ctx.hash(p1.strip())
    except Exception as e:
        err(f"Hashing failed: {e}")
        pause()
        return

    if postgres:
        try:
            from sqlalchemy import create_engine, text
            engine = create_engine(_pg_panel_url(root),pool_pre_ping=True,
                hide_parameters=True,connect_args={'connect_timeout':3})
            try:
                with engine.begin() as connection:
                    result = connection.execute(text(
                        'UPDATE admin_account SET password_hash=:hash WHERE username=:username RETURNING id'),
                        {'hash':new_hash,'username':username}).first()
                    if result is None:
                        raise ValueError('Admin username not found')
            finally:
                engine.dispose()
            ok(f"Password reset for: {c(username, BR_WHT)}")
            if confirm("Restart panel services now?", default_yes=True):
                if _cmd('systemctl'):
                    _quick_bar(['systemctl','restart','wg-panel.service'],'Restart wg-panel.service')
                    _quick_bar(['systemctl','restart','wg-panel-bot.service'],'Restart wg-panel-bot.service')
            pause()
        except Exception as e:
            err('PostgreSQL admin password update failed: ' + type(e).__name__)
            pause()
        return

    try:
        con = sqlite3.connect(str(db))
        cur = con.cursor()
        tbl = _admin_table(cur)
        if not tbl:
            con.close()
            err("Could not find admin accounts table in DB.")
            warn("Your schema may differ. Paste sqlite schema and I’ll adapt it.")
            pause()
            return

        row = cur.execute(f"SELECT id FROM {tbl} WHERE username = ?", (username,)).fetchone()

        if not row:
            con.close()
            err(f"Admin username not found: {username}")
            pause()
            return

        cur.execute(f"UPDATE {tbl} SET password_hash = ? WHERE username = ?", (new_hash, username))
        con.commit()
        con.close()

        ok(f"Password reset for: {c(username, BR_WHT)}")
        print()
        if confirm("Restart panel services now?", default_yes=True):
            if _cmd("systemctl"):
                _quick_bar(["systemctl", "restart", "wg-panel.service"], "Restart wg-panel.service")
                _quick_bar(["systemctl", "restart", "wg-panel-bot.service"], "Restart wg-panel-bot.service")
            else:
                warn("systemctl not available. Restart services manually.")
        pause()
    except Exception as e:
        err(f"DB update failed: {e}")
        pause()

def info_menu():
    while True:
        root = get_project()
        clear()
        header("Status & Information", "overview + controls")
        print(render_status(root))
        print()

        items = [
            c("1) Information (URLs, scheme, admin users)", BR_BLU),
            c("2) Status (pick service → actions + logs)", BR_GRN),
            c("3) Reset admin password", BR_RED),
            "",
            c("0) Back", DIM),
        ]
        print(box("Status & Information", items, border_color=BR_CYN))

        ch = _menu_input()
        if ch == "1":
            information_page(root)
        elif ch == "2":
            services_status(root)
        elif ch == "3":
            reset_password(root)
        elif ch == "0":
            return
        else:
            warn("Invalid option.")
            time.sleep(0.25)


def information_page(root: Path):
    clear()
    header("Information", "panel + access") 

    urls = _panel_urls(root)
    admins = _admin_usernames(root)

    svc_user = _detect_svcuser()
    bind = str(urls.get("bind") or "")
    try:
        if bind.startswith("[") and "]:" in bind:
            port = bind.rsplit(":", 1)[1].strip()
        elif ":" in bind:
            port = bind.rsplit(":", 1)[1].strip()
        else:
            port = ""
    except Exception:
        port = ""
    tunnel = (
        f"ssh -L {port}:127.0.0.1:{port} root@YOUR_SERVER_IP"
        if port else
        "ssh -L LOCAL_PORT:127.0.0.1:PANEL_PORT root@YOUR_SERVER_IP"
        )


    scheme = str(urls.get("scheme") or "http").lower()
    scheme_badge = c("HTTPS", BR_GRN) if scheme == "https" else c("HTTP", BR_YEL)

    lines: list[str] = []
    lines.append(f"{TAG_INFO} Project root: {c(_paths(str(root)), BR_CYN)}")
    lines.append(f"{TAG_INFO} Service user: {c(svc_user, BR_WHT)}")
    lines.append("")

    lines.append(f"{TAG_INFO} Bind:   {c(str(urls.get('bind') or 'unknown'), BR_WHT)}")
    lines.append(f"{TAG_INFO} URL:    {scheme_badge}  " + c(str(urls.get("base") or ""), BR_WHT))
    lines.append("")

    lines.append(c("Panel URLs (local):", BR_GRN))
    base = str(urls.get("base") or "")
    if base:
        lines.append("  - " + c(base + "/", BR_WHT))
    login = str(urls.get("login") or "")
    if login:
        lines.append("  - " + c(login, BR_WHT))
    settings = str(urls.get("settings") or "")
    if settings:
        lines.append("  - " + c(settings, BR_WHT))
    lines.append("")

    lines.append(c("Admin accounts:", BR_CYN))
    if admins:
        for u in admins:
            lines.append("  - " + c(u, BR_WHT))
    else:
        lines.append("  - " + c("Not detected (DB schema may differ).", DIM))

    lines.append("  - " + c("Password cannot be displayed (stored hashed).", DIM))
    lines.append("  - " + c("Use: Status & Information → Reset admin password", BR_YEL))
    lines.append("")

    lines.append(c("Recommended access from your PC (SSH tunnel):", BR_YEL))
    lines.append("  " + c(tunnel, BR_WHT))

    print(box("Information", lines, border_color=BR_CYN))

    print()
    if confirm("Reset admin password now?", default_yes=False):
        reset_password(root)
    else:
        pause()

def _service_exists(name: str) -> bool:
    if not _cmd("systemctl"):
        return False

    try:
        result = subprocess.run(
            ["systemctl", "cat", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return result.returncode == 0
    except Exception:
        return False


def _related_panel_services() -> List[str]:
    return [
        name
        for name in (
            "wg-panel.service",
            "wg-panel-bot.service",
            "wg-reseller-worker.service",
            "wg-plan-shop.service",
            "wg-provision.service",
            "wg-monitor.service",
        )
        if _service_exists(name)
    ]




def _github_json(url: str, timeout: int = 20):
    request_obj = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "WG-Panel-Installer",
        },
    )

    with urllib.request.urlopen(
        request_obj,
        timeout=timeout,
    ) as response:
        return json.loads(
            response.read().decode("utf-8", "replace")
        )


def _github_panel_releases() -> List[dict]:
    data = _github_json(
        "https://api.github.com/repos/"
        "Azumi67/WG_Panel/releases?per_page=40"
    )

    if not isinstance(data, list):
        return []

    releases: List[dict] = []

    for item in data:
        if not isinstance(item, dict):
            continue

        if bool(item.get("draft")):
            continue

        tag = str(item.get("tag_name") or "").strip()

        if not tag:
            continue

        zip_url = (
            "https://github.com/Azumi67/WG_Panel/"
            f"archive/refs/tags/{tag}.zip"
        )

        releases.append(
            {
                "tag": tag,
                "name": str(
                    item.get("name") or tag
                ).strip(),
                "published_at": str(
                    item.get("published_at") or ""
                ).strip(),
                "prerelease": bool(
                    item.get("prerelease")
                ),
                "zipball_url": zip_url,
            }
        )

    return releases


def _select_downgrade_release() -> Optional[dict]:
    try:
        releases = _github_panel_releases()
    except Exception as exc:
        err(f"Could not read GitHub releases: {exc}")
        pause()
        return None

    if not releases:
        err("No published releases were returned by GitHub.")
        pause()
        return None

    while True:
        clear()
        header("Downgrade", "choose a published release")

        lines: List[str] = []

        for index, release in enumerate(releases, start=1):
            published = release.get("published_at") or "unknown date"
            prerelease = (
                " — pre-release"
                if release.get("prerelease")
                else ""
            )

            lines.append(
                f"{index}) {release['tag']} — "
                f"{release.get('name') or release['tag']} — "
                f"{published}{prerelease}"
            )

        lines += ["", "0) Back"]

        print(
            box(
                "Available Releases",
                lines,
                border_color=BR_YEL,
            )
        )

        selected = _menu_input("Select release")

        if selected == "0":
            return None

        if selected.isdigit():
            index = int(selected)

            if 1 <= index <= len(releases):
                return releases[index - 1]

        warn("Enter a valid release number or 0.")
        time.sleep(0.35)


def _download_file(url: str, target: Path) -> None:
    target.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    request_obj = urllib.request.Request(
        url,
        headers={
            "Accept": "application/zip",
            "User-Agent": "WG-Panel-Installer",
        },
    )

    try:
        with urllib.request.urlopen(
            request_obj,
            timeout=180,
        ) as response:
            status = getattr(response, "status", 200)

            if status != 200:
                raise RuntimeError(
                    f"GitHub archive download returned HTTP {status}."
                )

            with target.open("wb") as output:
                total=0; deadline=time.monotonic()+180
                while True:
                    chunk=response.read(1024*1024)
                    if not chunk:break
                    total+=len(chunk)
                    if total>500*1024*1024 or time.monotonic()>deadline:raise RuntimeError('Release archive download exceeded limit.')
                    output.write(chunk)

    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            "GitHub archive download failed: "
            f"HTTP {exc.code} {exc.reason}"
        ) from exc

    except urllib.error.URLError as exc:
        raise RuntimeError(
            "Could not connect to GitHub: "
            f"{exc.reason}"
        ) from exc

    if not target.is_file():
        raise RuntimeError(
            "GitHub archive was not saved."
        )

    if target.stat().st_size == 0:
        target.unlink(missing_ok=True)

        raise RuntimeError(
            "GitHub returned an empty release archive."
        )

    if not zipfile.is_zipfile(target):
        target.unlink(missing_ok=True)
        raise RuntimeError("GitHub response is not a valid ZIP archive.")


def _extract_release_zip(
    zip_path: Path,
    destination: Path,
) -> Path:
    destination.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path, "r") as archive:
        members = archive.infolist()

        if not members:
            raise RuntimeError("The downloaded release ZIP is empty.")

        destination_resolved = destination.resolve()

        for member in members:
            output_path = (
                destination / member.filename
            ).resolve()

            if (
                output_path != destination_resolved
                and destination_resolved not in output_path.parents
            ):
                raise RuntimeError(
                    "Unsafe path found in release ZIP: "
                    f"{member.filename}"
                )

        archive.extractall(destination)

    direct_app = destination / "app.py"

    if direct_app.is_file():
        return destination

    top_dirs = [
        path
        for path in destination.iterdir()
        if path.is_dir()
    ]

    if (
        len(top_dirs) == 1
        and (top_dirs[0] / "app.py").is_file()
    ):
        return top_dirs[0]

    for app_file in destination.rglob("app.py"):
        project_root = app_file.parent

        if (project_root / "requirements.txt").is_file():
            return project_root

    raise RuntimeError(
        "Could not locate the panel project inside the release ZIP."
    )


def _run_coordinated_update(root, archive=None, tag='latest'):
    root=Path(root).resolve()
    helper=root/'scripts'/'panel_update.py'
    try:
        version=(root/'VERSION').read_text().strip().lstrip('vV')
        if not re.fullmatch(r'(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}',version):
            raise ValueError('Invalid installed version.')
    except (OSError,ValueError):
        err('Cannot verify the installed version. Use the reviewed release upgrade script with the exact installed path.')
        return False
    if not (root/'scripts'/'upgrade-compatibility.json').is_file():
        current_source=Path(__file__).resolve().parent
        bootstrap=current_source/'upgrade.sh'
        if not bootstrap.is_file() or current_source==root:
            err('This older installation requires the new independently reviewed upgrade.sh from the signed v5 release; do not overlay files.')
            return False
        cmd=['/bin/bash',str(bootstrap),'--destination',str(root),'--target',tag]
        if archive:cmd.extend(['--archive',str(archive)])
        rc=_live(cmd,'Direct authenticated major upgrade')
        if rc:err('Upgrade refused or failed. Check instance/update_status.json and preserve recovery material.')
        else:ok('Coordinated upgrade completed; verify live functionality.')
        return rc==0
    if not helper.is_file():
        err('Coordinated update helper is missing. Use the independently reviewed upgrade.sh from the current signed release.')
        return False
    python=root/'venv'/'bin'/'python'
    cmd=[str(python if python.is_file() else Path(sys.executable)),str(helper),'--root',str(root),
         '--repo','Azumi67/WG_Panel','--scope','panel','--status',str(root/'instance'/'update_status.json'),'--target',tag]
    if archive:cmd.extend(['--archive',str(archive)])
    rc=_live(cmd,'Coordinated authenticated upgrade')
    if rc:err('Deployment failed or requires manual migration. Check instance/update_status.json and service journals.')
    else:ok('Code deployment and service startup checks completed.')
    return rc==0


def update_project(root: Path):
    if not isitroot():err('Update requires sudo/root.');pause();return
    if confirm('Install the latest authenticated release and restart previously active services?',default_yes=False):
        _run_coordinated_update(root)
    pause()


def downgrade_project(root: Path):
    if not isitroot():
        err("Downgrade requires sudo/root.")
        pause()
        return

    if not _cmd("rsync"):
        err("rsync is not installed. Run: apt-get install -y rsync")
        pause()
        return

    root = root.resolve()

    if not root.is_dir() or not (root / "app.py").is_file():
        err("The active WG Panel project root is invalid.")
        pause()
        return

    release = _select_downgrade_release()

    if not release:
        return

    clear()
    header("Downgrade", release["tag"])

    print(
        box(
            "Selected Release",
            [
                f"Tag: {release['tag']}",
                f"Name: {release.get('name') or release['tag']}",
                (
                    "Published: "
                    f"{release.get('published_at') or 'unknown'}"
                ),
                "",
                "Your current .env, instance, database, backups and venv",
                "will be preserved.",
                "",
                "Database schemas are not automatically downgraded.",
                "Create a full panel backup before crossing major versions.",
            ],
            border_color=BR_YEL,
        )
    )

    if not confirm(
        f"Install authenticated release {release['tag']} now?",
        default_yes=False,
    ):
        warn("Canceled.")
        pause()
        return

    try:
        _run_coordinated_update(root,tag=release['tag'])
    except Exception as exc:
        err(f'Release deployment failed: {exc}')

    pause()


def update_menu():
    while True:
        root = get_project()

        clear()
        header(
            "Updates & releases",
            "latest update or selected release",
        )
        print(render_status(root))
        print()

        items = [
            c("1) Update from GitHub", BR_GRN),
            c(
                "2) Switch to a published release",
                BR_YEL,
            ),
            c("3) Show git status", BR_CYN),
            "",
            c("0) Back", DIM),
        ]

        print(
            box(
                "Update Menu",
                items,
                border_color=BR_YEL,
            )
        )

        ch = _menu_input()

        if ch == "1":
            update_project(root)

        elif ch == "2":
            downgrade_project(root)

        elif ch == "3":
            if (
                not _cmd("git")
                or not (root / ".git").exists()
            ):
                warn("The active project is not a git repository.")
                pause()
                continue

            _live(
                [
                    "git",
                    "-C",
                    str(root),
                    "status",
                ],
                "git status",
                timeout=120,
            )
            pause()

        elif ch == "0":
            return

        else:
            warn("Invalid option.")
            time.sleep(0.25)


def _disable_remove_service(name: str):
    if not _cmd("systemctl"):
        warn("systemctl not available.")
        return
    _quick_bar(["systemctl", "stop", name], f"Stop {name}")
    _quick_bar(["systemctl", "disable", name], f"Disable {name}")
    unit = Path("/etc/systemd/system") / name
    if unit.exists():
        try:
            unit.unlink()
            ok(f"Removed unit: {_paths(str(unit))}")
        except Exception:
            warn(f"Could not remove unit: {_paths(str(unit))}")
    _quick_bar(["systemctl", "daemon-reload"], "systemctl daemon-reload")

def wg_cleanup_confs(root: Path, delete_confs: bool = False) -> int:

    conf_dir = Path("/etc/wireguard")
    confs = []
    try:
        if conf_dir.exists():
            confs = sorted(conf_dir.glob("*.conf"))
    except Exception:
        confs = []

    if not confs:
        warn(f"No WireGuard configs found in {_paths(str(conf_dir))}.")
        return 0

    for conf in confs:
        iface = conf.stem

        if _cmd("wg-quick"):
            _quick_bar(["wg-quick", "down", iface], f"wg-quick down {iface}")

        if _cmd("systemctl"):
            _quick_bar(["systemctl", "disable", "--now", f"wg-quick@{iface}.service"], f"Disable wg-quick@{iface}")

        if delete_confs:
            try:
                conf.unlink()
            except Exception:
                pass

    return len(confs)

def uninstall_menu():
    while True:
        root = get_project()
        clear()
        header("Uninstall", "remove parts or everything")
        print(render_status(root))
        print()

        items = [
            c("DANGEROUS", BR_RED),
            c("  1) Uninstall EVERYTHING (services + project folder + root marker)", BR_RED),
            "",
            c("PARTIAL", BR_YEL),
            c("  2) Remove services only", BR_YEL),
            c("  3) Remove project folder only", BR_YEL),
            c("  4) Remove venv only", BR_YEL),
            c("  5) Remove instance configs only (instance/*.json)", BR_YEL),
            c("  6) Clear saved root marker (~/.wg_panel_root.json)", BR_YEL),
            c("  7) WireGuard cleanup (bring down + disable; optional delete confs)", BR_YEL),
            "",
            c("  0) Back", DIM),
        ]
        print(box("Uninstall Menu", items, border_color=BR_RED))

        ch = _menu_input().strip()

        if ch == "0":
            return

        if ch == "7":
            if not isitroot():
                err("WireGuard cleanup requires sudo.")
                pause()
                continue

            if confirm("Bring down all wg-quick interfaces and disable wg-quick@ units?", True):
                delete_confs = confirm("Also delete /etc/wireguard/*.conf files?", False)
                wg_cleanup_confs(root, delete_confs=delete_confs)
                if delete_confs:
                    ok("WireGuard interfaces + configs removed.")
                else:
                    ok("WireGuard interfaces stopped/disabled (configs kept).")
            pause()
            continue

        if ch == "5":
            inst = root / "instance"
            if inst.exists() and confirm(f"Delete instance configs in {_paths(str(inst))} ?", False):
                for p in [
                    "panel_settings.json",
                    "runtime.json",
                    "telegram_settings.json",
                    "backup_schedule.json",
                    "tg_backup_state.json",
                ]:
                    try:
                        fp = inst / p
                        if fp.exists():
                            fp.unlink()
                    except Exception:
                        pass
                ok("Instance config files removed (where present).")
            pause()
            continue

        if ch == "6":
            if ROOT_MARKER.exists() and confirm(f"Delete {_paths(str(ROOT_MARKER))} ?", True):
                try:
                    ROOT_MARKER.unlink()
                    ok("Root marker removed.")
                except Exception:
                    err("Could not remove root marker.")
            pause()
            continue

        if ch == "4":
            venv_dir = root / "venv"
            if venv_dir.exists() and confirm(f"Delete {_paths(str(venv_dir))} ?", True):
                shutil.rmtree(venv_dir, ignore_errors=True)
                ok("venv removed.")
            pause()
            continue

        if ch == "2":
            if not isitroot():
                err("Service removal requires sudo.")
                pause()
                continue
            if confirm("Remove panel, Telegram and background worker services?", default_yes=True):
                for name in ("wg-reseller-watchdog.timer", "wg-reseller-watchdog.service", *reversed(_related_panel_services())):
                    if _service_exists(name):_disable_remove_service(name)
                ok("Services removed.")
            pause()
            continue

        if ch == "3":
            if root.exists():
                if confirm(f"Delete project folder {_paths(str(root))} ?", default_yes=False):
                    shutil.rmtree(root, ignore_errors=True)
                    ok("Project folder removed.")
                else:
                    warn("Canceled.")
            else:
                warn("Project folder not found.")
            pause()
            continue

        if ch == "1":
            if not isitroot():
                err("Uninstall EVERYTHING requires sudo.")
                pause()
                continue

            if confirm("Remove panel, Telegram and background worker services?", default_yes=True):
                for name in ("wg-reseller-watchdog.timer", "wg-reseller-watchdog.service", *reversed(_related_panel_services())):
                    if _service_exists(name):_disable_remove_service(name)

            if confirm("Also clean WireGuard (bring down interfaces + disable units)?", False):
                delete_confs = confirm("Also delete /etc/wireguard/*.conf files?", False)
                wg_cleanup_confs(root, delete_confs=delete_confs)

            if root.exists():
                if confirm(f"Delete project folder {_paths(str(root))} ?", default_yes=False):
                    shutil.rmtree(root, ignore_errors=True)
                else:
                    warn("Project folder kept.")
            else:
                warn("Project folder not found.")

            try:
                if ROOT_MARKER.exists():
                    ROOT_MARKER.unlink()
            except Exception:
                pass

            ok("Uninstall EVERYTHING completed.")
            pause()
            continue

        warn("Invalid option.")
        time.sleep(0.25)


def _already_installed(target: Path, script_path: Path) -> bool:
    if not target.exists():
        return False
    try:
        txt = target.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return True  
    return str(script_path) in txt


def _wg_binary():

    try:
        p = Path("/usr/local/bin/wg")
        if not p.exists():
            return
        txt = ""
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return

        script_path = str(Path(__file__).resolve())
        if script_path in txt:
            bak = Path("/usr/local/bin/wgpanel-legacy-wg-wrapper")
            try:
                if bak.exists():
                    bak.unlink()
                p.rename(bak)
                warn("Detected poisoned /usr/local/bin/wg (wrapper). Moved to wgpanel-legacy-wg-wrapper.")
                warn("WireGuard `wg` will now use the real binary (usually /usr/bin/wg).")
            except Exception:
                pass
    except Exception:
        pass


def _wgpanel_command(root: Path):
    target = Path("/usr/local/bin/wgpanel")
    script_path = (root / "wg.py").resolve() if (root / "wg.py").is_file() else Path(__file__).resolve()

    if target.is_symlink():
        warn("wgpanel launcher is a symlink; not replacing it."); return
    if target.exists() and not _already_installed(target, script_path):
        warn("wgpanel launcher belongs to another installation; not replacing it."); return
    if not isitroot():
        return

    vpy = root / "venv" / "bin" / "python"

    wrapper = f"""#!/usr/bin/env bash
set -euo pipefail

umask 077
VENV_PY={shlex.quote(str(vpy))}
SCRIPT={shlex.quote(str(script_path))}
GUARD={shlex.quote(str(root / "scripts/root_service_policy.py"))}
VENV={shlex.quote(str(root / "venv"))}

if [ -x "$VENV_PY" ] && /usr/bin/python3 -I -S "$GUARD" check-venv "$VENV"; then
  exec "$VENV_PY" -E -s "$SCRIPT" "$@"
fi

if command -v python3 >/dev/null 2>&1; then
  exec /usr/bin/python3 -E -s "$SCRIPT" "$@"
fi

echo "ERROR: python3 not found."
echo "Install it (Debian/Ubuntu): sudo apt-get update && sudo apt-get install -y python3"
exit 127
"""

    try:
        write_unit(target, wrapper, mode=0o755)
    except Exception:
        return


def action_menu(items: List[Tuple[str, str, str]]) -> str:
    width = ui()
    columns = 2 if width >= 70 else 1
    gap = 2
    cell = (width - gap) // 2 if columns == 2 else width
    def tile(item):
        key, title, description = item
        inner = cell - 4
        rows = [c("╭" + "─" * (cell - 2) + "╮", UI_LINE)]
        def row(value):
            pad = " " * max(0, inner - len(_ansi(value)))
            value = value.replace(RESET, RESET + UI_SURFACE) if RESET else value
            return c("│", UI_LINE) + UI_SURFACE + " " + value + pad + " " + RESET + c("│", UI_LINE)
        titles = _wrap(title, inner - 5)
        rows.append(row(c(f" {key} ", UI_KEY + BR_CYN + BOLD) + "  " + c(titles[0], BR_WHT + BOLD)))
        for continuation in titles[1:]:
            rows.append(row("     " + c(continuation, BR_WHT)))
        for line in _wrap(description, inner):
            rows.append(row(c(line, DIM)))
        rows.append(c("╰" + "─" * (cell - 2) + "╯", UI_LINE))
        return rows
    out = []
    for start in range(0, len(items), columns):
        cells = [tile(item) for item in items[start:start + columns]]
        height = max(map(len, cells))
        for index in range(height):
            out.append((" " * gap).join(rows[index] if index < len(rows) else " " * cell for rows in cells))
    out.append("  " + c(" 0 ", UI_KEY + BR_CYN) + c("  Exit", DIM))
    return "\n".join(out)


def postgres_manager_menu():
    manager = get_project() / 'wg-postgres.py'
    if not manager.is_file():
        err('PostgreSQL Manager script is missing. Update your WG Panel files first.')
        pause()
        return
    try:
        subprocess.run([sys.executable, str(manager)], cwd=str(manager.parent), check=False)
    except OSError as exc:
        err(f'Could not launch PostgreSQL Manager: {type(exc).__name__}')
        pause()


def protocol_preparation_menu(root):
    script = root / 'agent' / 'protocols.py'
    if not isitroot():
        err('Run sudo wgpanel to install AmneziaWG.')
        pause()
        return
    if not script.is_file():
        err('Update the panel before using AmneziaWG runtime setup.')
        pause()
        return
    clear()
    header("AmneziaWG runtime", "Panel / Install & setup")
    try:
        status = subprocess.run([sys.executable, str(script), 'status', '--summary'], check=False, timeout=30, capture_output=True, text=True)
        lines = []
        if status.returncode == 0:
            for line in (getattr(status, 'stdout', '') or '').splitlines():
                line = line.strip()
                if line == 'WireGuard: Tools detected':
                    lines.append(c(line, BR_GRN))
                elif line.startswith('AmneziaWG: AWG ') and line.endswith(' prepared'):
                    lines.append(c(line, BR_CYN))
                elif line in ('WireGuard: Tools not detected', 'AmneziaWG: Not prepared', 'AmneziaWG: External runtime detected'):
                    lines.append(c(line, BR_YEL))
                elif line:
                    lines.append(c(line, BR_WHT))
        if not lines:
            lines.append(c('Runtime status unavailable.', BR_YEL))
            if status.returncode:
                lines.append(c(f'Status check exited with code {status.returncode}.', DIM))
        lines.extend(['', c('Prepared does not mean verified.', DIM),
                      c('No customer interface is created or started here.', DIM)])
        print(box('Runtime status', lines, border_color=BR_CYN))
        print()
        print(box('Runtime actions', [
            c('INSTALL & VERIFY', BR_GRN),
            '1) Install & verify AWG 2.0',
            '2) Install & verify AWG 3.1',
            '',
            c('ADVANCED / MANUAL BUILD', BR_CYN),
            '3) Prepare AWG 2.0 (manual build)',
            '4) Prepare AWG 3.1 (manual build)',
            '',
            '0) Back',
        ], border_color=BR_CYN))
        print()
        choice = _menu_input()
        if choice not in ('1', '2', '3', '4'):
            return
        managed = choice in ('1', '2')
        python = root / 'venv' / 'bin' / 'python'
        if managed and not python.is_file():
            warn('Complete Python dependency setup before managed AWG installation.')
            pause()
            return
        print(box('Before installing', [
            c('A dedicated locked build account is created automatically.', BR_WHT),
            c('Missing build dependencies may be installed.', BR_YEL),
        ], border_color=BR_YEL))
        if not confirm('Continue?', False):
            return
        result = subprocess.run([str(python) if managed else sys.executable, '-m', 'agent.protocols', 'prepare', '--generation', '2.0' if choice in ('1','3') else '3.1', '--managed-local' if managed else '--panel-lock'], cwd=str(root), check=False)
        if result.returncode:
            warn('AmneziaWG preparation could not finish. Review the error and retry from Install & setup.')
        elif managed:
            info('Runtime job submitted. Check AmneziaWG → Runtime / Diagnostics in the panel for the installation and verification result.')
        else:
            info('Manual preparation finished. Use Install & verify to verify the runtime before creating an interface.')
    except (OSError, subprocess.SubprocessError) as exc:
        err(f'AmneziaWG setup could not run: {type(exc).__name__}')
    pause()


def main_menu():
    while True:
        root = get_project()
        clear()
        header("WG Panel", "Server management")
        print(render_status(root))
        print()

        print(action_menu([
            ("1", "Status & diagnostics", "Services, network and logs"),
            ("2", "Install & setup", "Guided server installation"),
            ("3", "Configuration", "Panel, runtime and Telegram"),
            ("4", "Updates & releases", "GitHub updates and recovery"),
            ("5", "Uninstall", "Remove panel components"),
            ("6", "PostgreSQL Manager", "Install, migrate, status and logs"),
        ]))
        print()

        ch = _menu_input()
        if ch == "1":
           info_menu()
        elif ch == "2":
           install_menu()
        elif ch == "3":
            edit_menu()
        elif ch == "4":
            update_menu()
        elif ch == "5":
            uninstall_menu()
        elif ch == "6":
            postgres_manager_menu()
        elif ch == "0":
            clear()
            info("Exiting..")
            return
        else:
            warn("Wrong option")
            time.sleep(0.25)


if __name__ == "__main__":
    os.umask(0o077)
    root = get_project()

    _wg_binary()
    _wgpanel_command(root)
    preclone()
    main_menu()


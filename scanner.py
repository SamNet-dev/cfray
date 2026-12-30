#!/usr/bin/env python3
#
# ┌─────────────────────────────────────────────────────────────────┐
# │                                                                 │
# │   ⚡  CF CONFIG SCANNER v1.3                                   │
# │                                                                 │
# │   Test VLESS/VMess proxy configs for latency + download speed   │
# │                                                                 │
# │   • Latency test (TCP + TLS) all IPs in seconds                 │
# │   • Download speed test via progressive funnel                  │
# │   • Live TUI dashboard with real-time results                   │
# │   • Smart rate limiting with CDN fallback                       │
# │   • Clean IP Finder — scan all Cloudflare ranges (up to 3M)     │
# │   • Multi-port scanning (443, 8443) for maximum coverage        │
# │   • Zero dependencies — Python 3.8+ stdlib only                 │
# │   • Xray Pipeline Test — smart probe → expand → speed test      │
# │   • Deploy Xray Server — full VPS setup with systemd + certs    │
# │   • Worker Proxy — fresh workers.dev SNI for any VLESS config   │
# │                                                                 │
# │   GitHub: https://github.com/SamNet-dev/cfray                   │
# │                                                                 │
# └─────────────────────────────────────────────────────────────────┘
#
# Usage:
#   python3 scanner.py                              Interactive TUI
#   python3 scanner.py -i configs.txt               Normal mode
#   python3 scanner.py --sub https://example.com/sub Fetch from subscription
#   python3 scanner.py --template "vless://..." -i addrs.json  Generate + test
#   python3 scanner.py --find-clean --no-tui --clean-mode mega  Clean IP scan
#

import asyncio
import argparse
import atexit
import base64
import codecs
import contextlib
import copy
import csv
import glob as globmod
import http.client
import http.server
import io
import ipaddress
import json
import os
import platform as _platform
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import textwrap
import time
import traceback
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid as uuid_mod
import warnings
import zipfile
import zlib
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


VERSION = "1.3"
SPEED_HOST = "speed.cloudflare.com"
SPEED_PATH = "/__down"
RESULTS_DIR = "results"
DEBUG_LOG = os.path.join(RESULTS_DIR, "debug.log")
LOG_MAX_BYTES = 5 * 1024 * 1024

LATENCY_WORKERS = 50
SPEED_WORKERS = 10
LATENCY_TIMEOUT = 5.0
SPEED_TIMEOUT = 30.0

CDN_FALLBACK = ("cloudflaremirrors.com", "/archlinux/iso/latest/archlinux-x86_64.iso")

# Cloudflare published IPv4 ranges (https://www.cloudflare.com/ips-v4/)
CF_SUBNETS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
# Cloudflare published IPv6 ranges (https://www.cloudflare.com/ips-v6/).
# Used to recognise Cloudflare addresses; far too large to scan.
CF_SUBNETS_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]

CF_HTTPS_PORTS = [443, 8443, 2053, 2083, 2087, 2096]
CF_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095]

CLEAN_MODES = {
    "quick":  {"label": "Quick",  "sample": 1, "workers": 500,  "validate": False,
               "ports": [443], "desc": "1 random IP per /24 (~6K IPs, ~30s)"},
    "normal": {"label": "Normal", "sample": 3, "workers": 500,  "validate": True,
               "ports": [443], "desc": "3 IPs per /24 + CF verify (~18K IPs, ~2 min)"},
    "full":   {"label": "Full",   "sample": 0, "workers": 1000, "validate": True,
               "ports": [443], "desc": "All IPs + CF verify (~1.5M IPs, 20+ min)"},
    "mega":   {"label": "Mega",   "sample": 0, "workers": 1500, "validate": True,
               "ports": [443, 8443], "desc": "All IPs × 2 ports (~3M probes, 30-60 min)"},
}

# ─── Xray Proxy Testing Constants ────────────────────────────────────────────

XRAY_HOME = os.path.join(os.path.expanduser("~"), ".cfray")
XRAY_BIN_DIR = os.path.join(XRAY_HOME, "bin")
XRAY_TMP_DIR = os.path.join(XRAY_HOME, "tmp")
XRAY_BASE_PORT = 10900
XRAY_CONNECT_TIMEOUT = 8.0
XRAY_QUICK_TIMEOUT = 10.0
XRAY_QUICK_SIZE = 100_000

_CF_PREFLIGHT_IPS = ["104.16.128.1", "198.41.192.1", "172.67.128.1"]


def _generate_random_cf_ips(count: int = 100) -> List[str]:
    """Pick up to *count* random IPs, one per /24, spread across all CF ranges."""
    blocks = []
    for sub in CF_SUBNETS:
        net = ipaddress.IPv4Network(sub)
        first = int(net.network_address)
        blocks.extend(range(first, first + net.num_addresses, 256))
    random.shuffle(blocks)
    return [str(ipaddress.IPv4Address(b + random.randint(1, 254)))
            for b in blocks[:count]]


CF_TEST_IPS = _generate_random_cf_ips(6666)
_CF_NETS = [ipaddress.ip_network(s) for s in CF_SUBNETS + CF_SUBNETS_V6]


def _is_cf_address(addr: str) -> bool:
    """Check if an address falls within known Cloudflare IP ranges."""
    try:
        ip = ipaddress.ip_address(addr)
        return any(ip in net for net in _CF_NETS)
    except (ValueError, TypeError):
        return False


def _resolve_is_cf(addr: str) -> bool:
    """Check if an address is behind Cloudflare."""
    if _is_cf_address(addr):
        return True
    try:
        infos = socket.getaddrinfo(addr, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return any(_is_cf_address(info[4][0]) for info in infos)
    except (OSError, ValueError):  # ValueError covers names IDNA cannot encode
        return False


XRAY_FRAG_PRESETS = {
    "none": [None],
    "light": [
        {"packets": "tlshello", "length": "100-200", "interval": "10-20"},
    ],
    "medium": [
        {"packets": "tlshello", "length": "50-100", "interval": "10-20"},
        {"packets": "tlshello", "length": "100-200", "interval": "20-40"},
    ],
    "heavy": [
        {"packets": "tlshello", "length": "10-50", "interval": "5-10"},
        {"packets": "tlshello", "length": "50-100", "interval": "10-30"},
        {"packets": "tlshello", "length": "100-300", "interval": "20-50"},
    ],
    "all": [
        None,
        {"packets": "tlshello", "length": "100-200", "interval": "10-20"},
        {"packets": "tlshello", "length": "50-100", "interval": "10-30"},
        {"packets": "tlshello", "length": "10-50", "interval": "5-10"},
    ],
}

XRAY_CONFIG_TEMPLATE = {
    "log": {"loglevel": "warning"},
    "inbounds": [{
        "tag": "socks", "port": XRAY_BASE_PORT, "listen": "127.0.0.1",
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
    }],
    "outbounds": [{
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{"address": "", "port": 443, "users": []}]},
        "streamSettings": {},
    }],
}

# ─── Deploy Constants ────────────────────────────────────────────────────────

DEPLOY_XRAY_BIN = "/usr/local/bin/xray"
DEPLOY_XRAY_CONFIG = "/usr/local/etc/xray/config.json"
DEPLOY_XRAY_CONFIG_DIR = "/usr/local/etc/xray"
DEPLOY_XRAY_SHARE = "/usr/local/share/xray"
DEPLOY_XRAY_SERVICE = "/etc/systemd/system/xray.service"
DEPLOY_XRAY_BACKUP_DIR = "/usr/local/etc/xray/backups"
DEPLOY_MARKER = "/usr/local/etc/xray/.cfray"
DEPLOY_REALITY_DEST = "www.google.com"
# Clients must not reach these through the server. Written out, so that no geoip.dat is needed.
DEPLOY_PRIVATE_NETS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
    "::/127", "fc00::/7", "fe80::/10", "ff00::/8",
]

DEPLOY_SYSTEMD_UNIT = """\
# Managed by cfray
[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
"""

PRESETS = {
    "quick": {
        "label": "Quick",
        "desc": "Latency sort -> 1MB top 100 -> 5MB top 20",
        "latency_cut": 50,
        "round_sizes": [1_000_000, 5_000_000],
        "round_pcts": [100, 20],
        "round_min": [50, 10],
        "round_max": [100, 20],
        "data": "~200 MB",
        "time": "~2-3 min",
    },
    "normal": {
        "label": "Normal",
        "desc": "Latency sort -> 1MB top 200 -> 5MB top 50 -> 20MB top 20",
        "latency_cut": 40,
        "round_sizes": [1_000_000, 5_000_000, 20_000_000],
        "round_pcts": [100, 25, 10],
        "round_min": [50, 20, 10],
        "round_max": [200, 50, 20],
        "data": "~850 MB",
        "time": "~5-10 min",
    },
    "thorough": {
        "label": "Thorough",
        "desc": "Deep funnel: 5MB / 25MB / 50MB",
        "latency_cut": 15,
        "round_sizes": [5_000_000, 25_000_000, 50_000_000],
        "round_pcts": [100, 25, 10],
        "round_min": [0, 30, 15],
        "round_max": [0, 150, 50],
        "data": "~5-10 GB",
        "time": "~20-45 min",
    },
}


class A:
    RST = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    ITAL = "\033[3m"
    ULINE = "\033[4m"
    RED = "\033[31m"
    GRN = "\033[32m"
    YEL = "\033[33m"
    BLU = "\033[34m"
    MAG = "\033[35m"
    CYN = "\033[36m"
    WHT = "\033[97m"
    BGBL = "\033[44m"
    BGDG = "\033[100m"
    HOME = "\033[H"
    CLR = "\033[H\033[J"
    EL = "\033[2K"
    HIDE = "\033[?25l"
    SHOW = "\033[?25h"


_ansi_re = re.compile(r"\033\[[0-9;?]*[ -/]*[@-~]")
_ctrl_re = re.compile(
    r"\033\][^\007\033]*(?:\007|\033\\)?|\033\[[0-9;?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]")


def _clean(s: str) -> str:
    """Strip escape sequences and control characters from untrusted text.

    Config names, domains and file names come from other people; printed raw
    they could move the cursor, clear the screen or change the window title."""
    return _ctrl_re.sub("", s)


def _dbg(msg: str):
    """Append a debug line to results/debug.log with rotation."""
    try:
        os.makedirs(RESULTS_DIR, exist_ok=True)
        if os.path.exists(DEBUG_LOG) and os.path.getsize(DEBUG_LOG) > LOG_MAX_BYTES:
            os.replace(DEBUG_LOG, DEBUG_LOG + ".1")
        with open(DEBUG_LOG, "a", encoding="utf-8", errors="replace") as f:
            f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
    except Exception:
        pass


def _char_width(c: str) -> int:
    """Return terminal column width of a single character (0, 1 or 2)."""
    if ord(c) < 0x300:
        return 1
    if unicodedata.category(c) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(c) in ("W", "F") else 1


def _vl(s: str) -> int:
    """Visible length of a string, accounting for ANSI codes and wide chars."""
    n = prev = 0
    for c in _ansi_re.sub("", s):
        if c == "\ufe0f" and prev == 1:  # emoji presentation: 1 -> 2 cells
            n += 1
            prev = 2
            continue
        w = _char_width(c)
        n += w
        if w:
            prev = w
    return n


def _clip(s: str, width: int) -> str:
    """Cut a string with ANSI colours to *width* cells, keeping colour codes."""
    if width <= 0:
        return ""
    if _vl(s) <= width:
        return s
    out: List[str] = []
    used = i = 0
    while i < len(s):
        m = _ansi_re.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        unit = s[i:i + 2] if s[i + 1:i + 2] == "\ufe0f" else s[i]  # emoji and its style mark
        w = _vl(unit)
        if used + w > width - 1:
            break
        out.append(unit)
        used += w
        i += len(unit)
    return "".join(out) + A.RST + "…"


def _fit(s: str, width: int) -> str:
    """Clip or pad a string to exactly *width* cells."""
    s = _clip(s, width)
    return s + " " * max(0, width - _vl(s))


def _w(text: str):
    sys.stdout.write(text)


def _fl():
    sys.stdout.flush()


def _draw_frame(lines: List[str], clear: bool = False):
    """Draw a full screen without scrolling it and without leaving old rows."""
    _, rows = term_size()
    lines = lines[:rows]
    _w((A.CLR if clear else "") + A.HIDE + A.HOME + "\n".join(lines))
    if len(lines) < rows:
        _w("\n\033[J")
    _fl()


def enable_ansi():
    if sys.platform == "win32":
        os.system("")
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            m = ctypes.c_ulong()
            k.GetConsoleMode(h, ctypes.byref(m))
            k.SetConsoleMode(h, m.value | 0x0004)
        except Exception:
            pass


_ssl_contexts: Dict[tuple, ssl.SSLContext] = {}


def _ssl_context(verify: bool, alpn: Tuple[str, ...] = ()) -> ssl.SSLContext:
    """Shared TLS client context.

    Building one loads the whole CA bundle (about 10 ms). Doing that per probe
    blocked the event loop and made good IPs time out."""
    key = (verify, alpn)
    ctx = _ssl_contexts.get(key)
    if ctx is None:
        if verify:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if alpn:
            ctx.set_alpn_protocols(list(alpn))
        _ssl_contexts[key] = ctx
    return ctx


def _read_text(path: str) -> str:
    """Read a user-supplied text file in any common encoding (UTF-8, BOM, UTF-16)."""
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def term_size() -> Tuple[int, int]:
    try:
        c, r = os.get_terminal_size()
        return max(c, 40), max(r, 12)
    except (OSError, ValueError):
        return 80, 24


_key_buf = ""
_key_dec = codecs.getincrementaldecoder("utf-8")("replace")
# "ESC [ [ A" is F1 on the Linux console
_CSI_RE = re.compile(r"\x1b(?:\[\[.|\[[0-?]*[ -/]*[@-Z\\-~]|O.)")
_CSI_KEYS = {
    "A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end",
    "1~": "home", "7~": "home", "4~": "end", "8~": "end",
    "5~": "pageup", "6~": "pagedown",
}


@contextlib.contextmanager
def _key_mode(fd: int, keep_isig: bool = False):
    """No echo, no line buffering. Ctrl+C arrives as a byte unless keep_isig.

    TCSADRAIN keeps type-ahead (the tty module's default would discard it)."""
    import termios
    old = termios.tcgetattr(fd)
    new = termios.tcgetattr(fd)
    new[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN)
    if not keep_isig:
        new[3] &= ~termios.ISIG
    new[6][termios.VMIN] = 1
    new[6][termios.VTIME] = 0
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
        yield
    finally:
        with contextlib.suppress(termios.error):  # the terminal may be closed
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


@contextlib.contextmanager
def _quiet_input():
    """While a scan draws the screen: don't echo typed keys, keep Ctrl+C."""
    if sys.platform == "win32" or not _is_tty():
        yield
        return
    with _key_mode(sys.stdin.fileno(), keep_isig=True):
        yield


def _is_tty() -> bool:
    """True when both stdin and stdout are a terminal."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, ValueError):  # closed or missing stream
        return False


def _key_fill(fd: int, timeout: Optional[float]) -> bool:
    """Read one byte into the key buffer. False on timeout.

    One byte at a time, so text typed after the key stays in the terminal's
    own queue for a following input()."""
    import select
    global _key_buf
    if not select.select([fd], [], [], timeout)[0]:
        return False
    data = os.read(fd, 1)
    if not data:
        raise EOFError("stdin closed")
    _key_buf += _key_dec.decode(data)
    return True


def _read_key_posix(timeout: Optional[float] = None) -> Optional[str]:
    """One key name, or None on timeout. Unknown sequences return ''."""
    global _key_buf
    fd = sys.stdin.fileno()
    with _key_mode(fd):
        end = None if timeout is None else time.monotonic() + timeout
        while not _key_buf:
            left = None if end is None else max(0.0, end - time.monotonic())
            if not _key_fill(fd, left):
                return None
        if _key_buf[0] == "\x1b":
            while True:
                m = _CSI_RE.match(_key_buf)
                if m:
                    _key_buf = _key_buf[m.end():]
                    return _CSI_KEYS.get(m.group()[2:], "")
                if _key_buf[1:] == "\x1b":  # Esc twice, or Alt+arrow
                    _key_buf = "\x1b"
                if len(_key_buf) > 1 and _key_buf[1] not in "[O":
                    _key_buf = _key_buf[2:]  # Alt+key: ignore
                    return ""
                # A lone ESC may be the Esc key; after "ESC [" the rest will come
                if len(_key_buf) > 32 or not _key_fill(fd, 0.2 if len(_key_buf) == 1 else 1.0):
                    bare = len(_key_buf) == 1
                    _key_buf = ""
                    return "esc" if bare else ""
        ch, _key_buf = _key_buf[0], _key_buf[1:]
    return {"\r": "enter", "\n": "enter", "\x03": "ctrl-c"}.get(ch, ch.lower())


def _read_key_windows() -> str:
    import msvcrt
    try:
        k = msvcrt.getch()
        if k in (b"\x00", b"\xe0"):
            return {b"H": "up", b"P": "down", b"K": "left", b"M": "right",
                    b"I": "pageup", b"Q": "pagedown", b"G": "home", b"O": "end",
                    }.get(msvcrt.getch(), "")
    except OSError:
        return "esc"
    if k == b"\r":
        return "enter"
    if k == b"\x03":
        return "ctrl-c"
    if k == b"\x1b":
        return "esc"
    return k.decode("latin-1", errors="replace").lower()


def _read_key_blocking() -> str:
    """Read a single key press (blocking). Returns key name (letters lowercase)."""
    if sys.platform == "win32":
        return _read_key_windows()
    return _read_key_posix(None) or ""


def _read_key_nb(timeout: float = 0.05) -> Optional[str]:
    """Non-blocking key read. Returns None if no key."""
    if sys.platform != "win32":
        return _read_key_posix(timeout)
    import msvcrt
    try:
        if msvcrt.kbhit():
            return _read_key_windows()
    except OSError:
        pass
    time.sleep(timeout)
    return None


def _wait_any_key():
    """Simple blocking wait for any keypress."""
    _read_key_blocking()


def _pause(msg: str = "Press any key to continue..."):
    """Show a hint and wait for a key."""
    _w(f"\n {A.DIM}{msg}{A.RST}\n")
    _fl()
    _wait_any_key()


# A terminal in line mode silently cuts a pasted line at this many bytes.
_TTY_LINE_MAX = 4095


def _ask() -> str:
    """input() for the wizards. Raises EOFError/KeyboardInterrupt/OSError on cancel."""
    text = input()
    if (sys.platform != "win32" and _is_tty()
            and len(text.encode("utf-8", "replace")) >= _TTY_LINE_MAX):
        _w(f" {A.RED}Too long to paste here ({_TTY_LINE_MAX} characters max). "
           f"Save it to a file and load the file instead.{A.RST}\n")
        _pause()
        return ""
    return text.strip()


def _prompt_number(prompt: str, max_val: int) -> Optional[int]:
    """Show prompt, read a number from user. Returns None if cancelled."""
    _w(f"{A.SHOW}\n {prompt}")
    _fl()
    buf = ""
    try:
        while True:
            key = _read_key_blocking()
            if key == "enter":
                break
            if key in ("esc", "ctrl-c"):
                return None
            if key in ("\x7f", "\x08"):
                if buf:
                    buf = buf[:-1]
                    _w("\b \b")
            elif len(key) == 1 and key in "0123456789" and len(buf) < 9:
                buf += key
                _w(key)
            _fl()
    finally:
        _w(A.HIDE)
    n = int(buf) if buf else 0
    return n if 1 <= n <= max_val else None


def _fmt_elapsed(secs: float) -> str:
    m, s = divmod(int(secs), 60)
    if m > 0:
        return f"{m}m {s:02d}s"
    return f"{s}s"


@dataclass
class ConfigEntry:
    address: str
    name: str = ""
    original_uri: str = ""
    ip: str = ""
    port: int = 443  # port to test on (see _probe_port)


@dataclass
class RoundCfg:
    size: int
    keep: int

    @property
    def label(self) -> str:
        for unit, name in ((1_000_000, "MB"), (1000, "KB")):
            if self.size >= unit:
                return f"{round(self.size / unit, 1):g}{name}"
        return f"{self.size}B"


@dataclass
class Result:
    ip: str  # endpoint label: "ip", or "ip:port" when the port is not 443
    domains: List[str] = field(default_factory=list)
    uris: List[str] = field(default_factory=list)
    tcp_ms: float = -1
    tls_ms: float = -1
    ttfb_ms: float = -1
    speeds: List[float] = field(default_factory=list)
    best_mbps: float = -1
    colo: str = ""
    score: float = 0
    error: str = ""
    alive: bool = False
    country: str = ""
    censorship_ok: bool = False
    udp_ok: bool = False
    jitter: float = 0.0
    loss: float = 0.0
    h2: bool = False
    addr: str = ""  # bare IP address; "ip" itself when empty
    port: int = 443


class State:
    def __init__(self):
        self.input_file = ""
        self.configs: List[ConfigEntry] = []
        self.ip_map: Dict[str, List[ConfigEntry]] = defaultdict(list)
        self.ips: List[str] = []
        self.res: Dict[str, Result] = {}
        self.rounds: List[RoundCfg] = []
        self.mode = "normal"

        self.phase = "init"
        self.phase_label = ""
        self.cur_round = 0
        self.total = 0
        self.done_count = 0
        self.alive_n = 0
        self.dead_n = 0
        self.best_speed = 0.0
        self.start_time = 0.0
        self.notify = ""  # notification message shown in footer
        self.notify_until = 0.0

        self.top = 50  # export top N (0 = all)
        self.finished = False
        self.interrupted = False
        self.saved = False
        self.latency_cut_n = 0
        self.unresolved: List[ConfigEntry] = []  # configs whose name has no IP
        self.skip_download = False
        self.use_doh = False
        self.export_client = ""  # "" = both client profiles
        self.export_tg = False
        self.notify_url = ""
        self.geo_tag = False
        self.measure_jitter = False
        self.probe_h2 = False
        self.export_files: List[str] = []  # written by the last do_export
        self.export_errors: List[str] = []
        self.notify_error = ""  # why the webhook alert was not sent


@dataclass
class XrayVariation:
    """One test: an endpoint with one SNI, transport mode and fragment setting."""
    tag: str
    sni: str
    fragment: Optional[dict]
    config_json: dict
    source_uri: str
    alive: bool = False
    connect_ms: float = -1
    ttfb_ms: float = -1
    speed_mbps: float = -1  # stays -1 when only the tunnel was tested
    error: str = ""
    score: float = 0
    result_uri: str = ""
    native_tested: bool = False
    censorship_ok: Optional[bool] = None  # None = not checked
    udp_ok: Optional[bool] = None
    address: str = ""
    port: int = 443
    net: str = ""
    mode: str = ""

    @property
    def key(self) -> tuple:
        """What makes a test different from another one."""
        return (self.address, self.port, self.sni, self.net, self.mode,
                json.dumps(self.fragment, sort_keys=True))


class XrayTestState:
    """State for xray proxy testing progress."""
    def __init__(self):
        self.variations: List[XrayVariation] = []
        self.phase_label = ""
        self.message = ""  # result of the last export or webhook
        self.total = 0
        self.done_count = 0
        self.best_speed = 0.0
        self.start_time = 0.0
        self.end_time = 0.0
        self.check_censorship = False
        self.check_udp = False
        self.keep = 10  # rows for the extra checks (0 = all)
        self.finished = False
        self.interrupted = False
        self.saved = False
        self.exit_code = 0  # 130 or 143 after a signal
        self.source_uri = ""
        self.xray_bin = ""
        # In the result file names. The process ID keeps cfrays apart that start together
        self.stamp = f"{time.strftime('%Y%m%d_%H%M%S')}_{os.getpid()}"
        # status: pending, active, done, failed, skipped, interrupted
        self.pipeline_stages = [
            {"name": "ip_scan",   "label": "IP Scan",           "status": "pending"},
            {"name": "base_test", "label": "Base Connectivity", "status": "pending"},
            {"name": "expansion", "label": "Expansion",         "status": "pending"},
        ]
        self.live_ips: List[Tuple[str, float]] = []
        self.live_ip_ports: Dict[str, List[int]] = {}
        self.working_ips: List[str] = []
        self.preflight_warning = ""

    @property
    def alive_count(self) -> int:
        return sum(1 for v in self.variations if v.alive)


@dataclass
class PipelineConfig:
    """Configuration for the progressive xray pipeline."""
    uri: str
    parsed: dict
    frag_preset: str = "all"
    max_stage2_ips: int = 120
    max_expansion: int = 1000
    custom_ips: List[str] = field(default_factory=list)
    probe_ports: List[int] = field(default_factory=list)  # empty = the config's port


class DeployState:
    """State for Xray server deployment (Linux only)."""
    def __init__(self):
        self.parsed_configs: List[dict] = []  # from _deploy_prepare
        self.server_ip = ""                   # IP or domain in the client links
        self.own_ports: set = set()           # ports of the running server that gets replaced
        self.certs: Dict[str, Tuple[str, str]] = {}  # TLS domain -> (cert, key)
        self.reality_private_key = ""
        self.reality_public_key = ""
        self.reality_short_id = ""

        self.server_config: dict = {}
        self.client_uris: List[str] = []
        self.backup = ""
        self.error = ""


class CFRateLimiter:
    """Respects Cloudflare's per-IP rate limit window.

    CF allows ~600 requests per 10-minute window to speed.cloudflare.com.
    When 429 is received, retry-after header tells us exactly when the
    window resets.  We track request count and pause when budget runs out
    or when CF explicitly tells us to wait.
    """
    BUDGET = 550          # conservative limit (CF allows ~600)
    WINDOW = 600          # 10-minute window in seconds

    def __init__(self):
        self.count = 0
        self.window_start = 0.0
        self.blocked_until = 0.0
        self.label = ""  # State.phase_label while nobody waits

    async def acquire(self, st: State):
        """Count a request; wait first while the limit is reached."""
        while self.would_block() and not st.interrupted:
            if not st.phase_label.startswith("Rate limit"):
                self.label = st.phase_label
            until = max(self.blocked_until, self.window_start + self.WINDOW
                        if self.count >= self.BUDGET else 0.0)
            st.phase_label = f"Rate limit reached, next request in {until - time.monotonic():.0f}s"
            await asyncio.sleep(1)
            st.phase_label = self.label
        now = time.monotonic()
        if not self.window_start or self.blocked_until or now - self.window_start >= self.WINDOW:
            self.count = 0  # new window
            self.window_start = now
            self.blocked_until = 0.0
        self.count += 1

    def would_block(self) -> bool:
        """Check if speed.cloudflare.com is currently rate-limited."""
        now = time.monotonic()
        if self.blocked_until > 0 and now < self.blocked_until:
            return True
        if self.window_start > 0 and now - self.window_start < self.WINDOW:
            if self.count >= self.BUDGET:
                return True
        return False

    def report_429(self, retry_after: int):
        """CF told us to wait.  Set blocked_until so all workers pause.
        Cap at 600s (10 min) — CF's actual window is 10 min but it sends
        punitive retry-after (3600+) after repeated violations."""
        capped = min(max(retry_after, 30), 600)
        until = time.monotonic() + capped
        if until > self.blocked_until:
            self.blocked_until = until
            _dbg(f"RATE: 429 received (retry-after={retry_after}s, capped={capped}s)")


def build_dynamic_rounds(mode: str, alive_count: int) -> List[RoundCfg]:
    """Build round configs dynamically based on mode and alive IP count."""
    preset = PRESETS[mode]
    # Small sets (<=50 IPs): no funnel by percentage, only the maximum applies
    small_set = alive_count <= 50

    rounds = []
    for size, pct, mn, mx in zip(preset["round_sizes"], preset["round_pcts"],
                                 preset["round_min"], preset["round_max"]):
        keep = alive_count if small_set else max(mn, alive_count * pct // 100)
        keep = min(keep, alive_count, mx or alive_count)
        if keep > 0:
            rounds.append(RoundCfg(size, keep))
    return rounds


_NET_ALIASES = {"raw": "tcp", "websocket": "ws", "splithttp": "xhttp",
                "http-upgrade": "httpupgrade"}
_VLESS_PARAMS = {"type", "security", "sni", "host", "path", "fp", "flow", "alpn",
                 "encryption", "serviceName", "headerType", "pbk", "sid", "spx", "mode"}


def _split_hostport(addr: str) -> Tuple[str, int]:
    """'a.com:8443/' -> ('a.com', 8443). ValueError says what is wrong."""
    addr = addr.split("/", 1)[0].strip()
    if addr.startswith("["):
        host, bracket, rest = addr[1:].partition("]")
        if not bracket or (rest and not rest.startswith(":")):
            raise ValueError(f"malformed IPv6 address '{addr}'")
        host = str(ipaddress.IPv6Address(host))
        port_s = rest[1:]
    elif addr.count(":") > 1:
        host, port_s = str(ipaddress.IPv6Address(addr)), ""
    else:
        host, _, port_s = addr.partition(":")
    if not host or re.search(r"[\s\x00-\x1f\x7f]", host):
        raise ValueError("missing or malformed server address")
    if not port_s:
        return host, 443
    if not (port_s.isascii() and port_s.isdigit() and 1 <= int(port_s[:9]) <= 65535):
        raise ValueError(f"invalid port '{port_s}' (must be 1-65535)")
    return host, int(port_s)


def _b64_decode(text: str) -> bytes:
    """Decode standard or URL-safe base64, padded or not. ValueError if invalid."""
    text = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def _parse_uri(uri: str) -> dict:
    """Parse a VLESS or VMess URI. ValueError explains why it is unusable."""
    uri = uri.strip()
    scheme = uri[:8].lower()
    try:
        if scheme == "vless://":
            return _parse_vless_uri(uri)
        if scheme == "vmess://":
            return _parse_vmess_uri(uri)
    except RecursionError:
        raise ValueError("malformed VMess JSON") from None
    raise ValueError("not a vless:// or vmess:// link")


def _probe_port(parsed: dict) -> int:
    """Port the scanner should test. Plain-HTTP ports cannot do a TLS test, so
    those configs are judged by the same edge IP on 443."""
    return parsed["port"] if parsed["security"] in ("tls", "reality") else 443


def parse_config(uri: str) -> Optional[ConfigEntry]:
    """Parse a VLESS or VMess URI into a scan entry."""
    try:
        parsed = _parse_uri(uri)
    except ValueError:
        return None
    return ConfigEntry(address=parsed["address"], name=parsed["name"],
                       original_uri=uri.strip(), port=_probe_port(parsed))


def _infer_orig_sni(parsed: dict) -> str:
    """Infer the original TLS SNI from a parsed config.

    Priority: explicit sni > address domain > host > address.
    When no explicit sni is set, xray-core uses the vnext address as
    serverName.  If the address is a domain (not an IP), that domain IS the
    TLS SNI.  This matters for CDN domain-fronting configs where the address
    domain (front) differs from the host domain (real origin).
    When the address is an IP, fall back to host (most clients infer SNI
    from the host field in that case).
    """
    if parsed.get("sni"):
        return parsed["sni"]
    addr = parsed.get("address", "")
    # If address is a domain (not an IP), it's the actual TLS SNI
    try:
        ipaddress.ip_address(addr)
    except (ValueError, TypeError):
        if addr:
            return addr
    # Address is an IP — fall back to host
    return parsed.get("host") or addr


def _parse_vless_uri(uri: str) -> dict:
    rest, _, name = uri[8:].partition("#")
    rest, _, params_str = rest.partition("?")
    uuid_part, at, addr_part = rest.partition("@")
    if not at or not uuid_part:
        raise ValueError("missing user ID or server address")
    address, port = _split_hostport(addr_part)
    params = dict(urllib.parse.parse_qsl(params_str, keep_blank_values=True))
    net = (params.get("type") or "tcp").lower()
    return {
        "protocol": "vless",
        "uuid": urllib.parse.unquote(uuid_part),
        "address": address,
        "port": port,
        "name": urllib.parse.unquote(name),
        "type": _NET_ALIASES.get(net, net),
        "security": (params.get("security") or "none").lower(),
        "sni": params.get("sni") or "",
        "host": params.get("host") or "",
        "path": params.get("path") or "/",
        "fp": params.get("fp") or "",
        "flow": params.get("flow") or "",
        "alpn": params.get("alpn") or "",
        "encryption": params.get("encryption") or "none",
        "serviceName": params.get("serviceName", ""),
        "headerType": params.get("headerType", ""),
        "pbk": params.get("pbk", ""),
        "sid": params.get("sid", ""),
        "spx": params.get("spx", ""),
        "mode": params.get("mode") or "auto",
        # Anything else (extra, authority, ech, pcs, ...) is kept and written back
        "extra_params": {k: params[k] for k in sorted(params) if k not in _VLESS_PARAMS},
    }


def _parse_vmess_uri(uri: str) -> dict:
    try:
        obj = json.loads(_b64_decode(uri[8:].split("#", 1)[0]).decode("utf-8", errors="replace"))
    except ValueError:
        raise ValueError("VMess payload is not base64-encoded JSON") from None
    if not isinstance(obj, dict):
        raise ValueError("VMess payload is not a JSON object")

    def text(key: str, default: str = "") -> str:
        val = obj.get(key)
        return default if val is None or val == "" else str(val).strip()

    address = text("add")
    if ":" in address and not address.startswith("["):
        address = f"[{address}]"
    address, port = _split_hostport(f"{address}:{text('port', '443')}")
    uuid_val = text("id")
    if not uuid_val:
        raise ValueError("missing user ID")
    try:
        aid = int(text("aid", "0"))
    except ValueError:
        aid = 0
    net = text("net", "tcp").lower()
    return {
        "protocol": "vmess",
        "uuid": uuid_val,
        "address": address,
        "port": port,
        "name": text("ps"),
        "type": _NET_ALIASES.get(net, net),
        "security": "tls" if text("tls").lower() == "tls" else "none",
        "sni": text("sni"),
        "host": text("host"),
        "path": text("path", "/"),
        "fp": text("fp"),
        "aid": aid,
        "scy": text("scy", "auto"),
        "alpn": text("alpn"),
        "headerType": text("type"),
        "mode": text("mode", "auto"),
    }


def parse_full(uri: str) -> Optional[dict]:
    """Parse a VLESS or VMess URI into all component fields."""
    try:
        return _parse_uri(uri)
    except ValueError:
        return None


def _vless_id_bytes(user_id: str) -> bytes:
    """User ID on the wire. Xray maps IDs that are no UUID with UUIDv5."""
    try:
        return uuid_mod.UUID(user_id).bytes
    except ValueError:
        if not 1 <= len(user_id.encode("utf-8")) <= 30:
            raise ValueError("invalid user ID") from None
        return uuid_mod.uuid5(uuid_mod.UUID(int=0), user_id).bytes


def build_xray_config(parsed: dict, sni: str, fragment: Optional[dict], port: int,
                      address_override: str = "") -> dict:
    """Build a complete Xray JSON config from parsed URI fields."""
    cfg = copy.deepcopy(XRAY_CONFIG_TEMPLATE)
    cfg["inbounds"][0]["port"] = port

    is_vmess = parsed.get("protocol") == "vmess"
    protocol = "vmess" if is_vmess else "vless"
    _addr = address_override or parsed["address"]

    outbound = cfg["outbounds"][0]
    outbound["protocol"] = protocol

    if is_vmess:
        outbound["settings"] = {"vnext": [{
            "address": _addr,
            "port": parsed["port"],
            "users": [{
                "id": parsed["uuid"],
                "alterId": parsed.get("aid", 0),
                "security": parsed.get("scy", "auto"),
            }],
        }]}
    else:
        user = {
            "id": parsed["uuid"],
            "encryption": parsed.get("encryption", "none"),
        }
        flow = parsed.get("flow", "")
        if flow:
            user["flow"] = flow
        outbound["settings"] = {"vnext": [{
            "address": _addr,
            "port": parsed["port"],
            "users": [user],
        }]}

    net = parsed.get("type", "tcp")
    sec = parsed.get("security", "tls")
    host = parsed.get("host") or sni
    extra_params = parsed.get("extra_params") or {}

    stream: dict = {"network": net, "security": sec}

    if sec == "tls":
        tls_cfg: dict = {
            "serverName": sni,
            "allowInsecure": False,
        }
        _fp = parsed.get("fp", "")
        if _fp:
            tls_cfg["fingerprint"] = _fp
        if net in ("ws", "httpupgrade"):
            # The upgrade needs HTTP/1.1; if h2 is offered the server may pick it
            tls_cfg["alpn"] = ["http/1.1"]
        elif parsed.get("alpn"):
            tls_cfg["alpn"] = parsed["alpn"].split(",")
        stream["tlsSettings"] = tls_cfg
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": sni,
            "fingerprint": parsed.get("fp") or "chrome",
            "publicKey": parsed.get("pbk", ""),
            "shortId": parsed.get("sid", ""),
            "spiderX": parsed.get("spx", ""),
        }

    if net == "ws":
        stream["wsSettings"] = {
            "path": parsed.get("path", "/"),
            "host": host,
            "headers": {"Host": host},
        }
    elif net == "grpc":
        grpc_cfg: dict = {
            "serviceName": parsed.get("serviceName") or (parsed.get("path", "") if parsed.get("path", "") != "/" else ""),
        }
        authority = extra_params.get("authority") or host
        if authority:
            grpc_cfg["authority"] = authority
        if parsed.get("mode") == "multi" or parsed.get("headerType") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": parsed.get("path", "/"), "host": host}
    elif net in ("h2", "http"):
        stream["httpSettings"] = {
            "host": [host],
            "path": parsed.get("path", "/"),
        }
    elif net == "tcp":
        htype = parsed.get("headerType", "")
        if htype == "http":
            stream["tcpSettings"] = {"header": {
                "type": "http",
                "request": {
                    "path": [parsed.get("path", "/")],
                    "headers": {"Host": [host]},
                },
            }}
    elif net in ("xhttp", "splithttp"):
        xhttp_cfg = {"path": parsed.get("path", "/xhttp")}
        if host:
            xhttp_cfg["host"] = host
        mode = parsed.get("mode", "auto")
        if mode and mode != "auto":
            xhttp_cfg["mode"] = mode
        try:
            extra = json.loads(extra_params.get("extra") or "null")
        except ValueError:
            extra = None
        if isinstance(extra, dict):
            xhttp_cfg["extra"] = extra
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = xhttp_cfg

    if fragment:
        sockopt: dict = {
            "dialerProxy": "fragment",
            "tcpKeepAliveIdle": 300,
        }
        if sys.platform == "linux":
            sockopt["mark"] = 255
        stream["sockopt"] = sockopt
        cfg["outbounds"].append({
            "tag": "fragment",
            "protocol": "freedom",
            "settings": {"fragment": fragment},
        })

    outbound["streamSettings"] = stream
    return cfg


def build_vless_uri(parsed: dict, sni: str, tag: str) -> str:
    """Reconstruct a VLESS URI with a specific SNI domain."""
    security = parsed.get("security", "tls")
    params = {
        "type": parsed.get("type", "tcp"),
        "security": security,
    }
    if sni:
        params["sni"] = sni
    _fp = parsed.get("fp", "")
    if _fp:
        params["fp"] = _fp
    if (parsed.get("type") in ("ws", "httpupgrade", "h2", "http", "xhttp", "splithttp", "grpc")
            or (parsed.get("type") == "tcp" and parsed.get("headerType") == "http")
            or parsed.get("host")):
        params["host"] = parsed.get("host") or sni
    if parsed.get("path") and parsed["path"] != "/":
        params["path"] = parsed["path"]
    if parsed.get("flow"):
        params["flow"] = parsed["flow"]
    if parsed.get("alpn"):
        params["alpn"] = parsed["alpn"]
    if parsed.get("encryption") and parsed["encryption"] != "none":
        params["encryption"] = parsed["encryption"]
    if parsed.get("pbk"):
        params["pbk"] = parsed["pbk"]
    if parsed.get("sid"):
        params["sid"] = parsed["sid"]
    if parsed.get("spx"):
        params["spx"] = parsed["spx"]
    sn = parsed.get("serviceName") or ""
    if not sn and parsed.get("type") == "grpc":
        sn = parsed.get("path", "")
        if sn == "/":
            sn = ""
    if sn:
        params["serviceName"] = sn
    if parsed.get("headerType") and parsed["headerType"] != "none":
        params["headerType"] = parsed["headerType"]
    if parsed.get("mode") and parsed["mode"] != "auto":
        params["mode"] = parsed["mode"]
    for k, v in (parsed.get("extra_params") or {}).items():
        params.setdefault(k, v)
    qs = urllib.parse.urlencode({k: v for k, v in params.items() if v != ""},
                                quote_via=urllib.parse.quote)
    name = urllib.parse.quote(tag)
    user_id = urllib.parse.quote(parsed["uuid"], safe="")
    addr = parsed["address"]
    if ":" in addr:
        addr = f"[{addr}]"
    return f"vless://{user_id}@{addr}:{parsed['port']}?{qs}#{name}"


def build_vmess_uri(parsed: dict, sni: str, tag: str) -> str:
    """Reconstruct a VMess base64 URI with a specific SNI domain."""
    obj = {
        "v": "2",
        "ps": tag,
        "add": parsed["address"],
        "port": str(parsed["port"]),
        "id": parsed["uuid"],
        "aid": str(parsed.get("aid", 0)),
        "scy": parsed.get("scy", "auto"),
        "net": parsed.get("type", "tcp"),
        "type": parsed.get("headerType") or "none",
        "host": parsed.get("host") or sni,
        "path": parsed.get("path", "/"),
        "tls": "tls" if parsed.get("security", "") == "tls" else "",
        "sni": sni,
        "alpn": parsed.get("alpn", ""),
        "fp": parsed.get("fp", ""),
    }
    if parsed.get("type") in ("xhttp", "splithttp"):
        obj["mode"] = parsed.get("mode", "auto")
    if parsed.get("type") == "grpc":
        obj["path"] = parsed.get("serviceName") or parsed.get("path", "grpc")
    raw = json.dumps(obj, separators=(",", ":"))
    b64 = base64.b64encode(raw.encode()).decode()
    return f"vmess://{b64}"


def _build_uri(parsed: dict, sni: str, tag: str) -> str:
    """Build VLESS or VMess URI based on the protocol field in parsed dict."""
    if parsed.get("protocol") == "vmess":
        return build_vmess_uri(parsed, sni, tag)
    return build_vless_uri(parsed, sni, tag)


# ─── Advanced Proxy & VPN Features (Zero Dependencies) ─────────────────────


def resolve_doh(domain: str, timeout: float = 3.0) -> List[str]:
    """Resolve a domain name over HTTPS using Cloudflare DoH (1.1.1.1)."""
    try:
        return [str(ipaddress.ip_address(domain))]
    except ValueError:
        pass
    try:
        name = domain.encode("idna").decode("ascii")
        url = f"https://1.1.1.1/dns-query?name={urllib.parse.quote(name)}&type=A"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": f"cfray/{VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(65536).decode())
        if data.get("Status") == 0:
            return [str(ipaddress.IPv4Address(a["data"]))
                    for a in data.get("Answer", []) if a.get("type") == 1]
    except Exception as e:
        _dbg(f"DoH failed for {domain}: {e}")
    return []


# Cloudflare data centre code -> country (from www.cloudflarestatus.com)
_COLO_COUNTRY = {
    colo: item[:2]
    for item in (
        "AE:DXB AL:TIA AM:EVN AO:LAD AR:COR,EZE,NQN AT:VIE AU:ADL,BNE,CBR,HBA,MEL,PER,SYD "
        "AZ:GYD,LLK BB:BGI BD:CGP,DAC BE:BRU BF:OUA BG:SOF BH:BAH BN:BWN BO:LPB "
        "BR:ARU,BEL,BSB,CAW,CFC,CGB,CNF,CWB,FLN,FOR,GIG,GRU,GYN,JDO,JOI,MAO,NVT,PMW "
        "BR:POA,QWJ,RAO,REC,SJK,SJP,SOD,SSA,UDI,VCP,VIX,XAP BT:PBH BW:GBE BY:MSQ "
        "CA:YHZ,YUL,YVR,YWG,YXE,YYC,YYZ CD:FIH CH:GVA,ZRH CI:ABJ,ASK CL:ARI,SCL CM:DLA "
        "CN:ACX,AVA,CAN,CGD,CGO,CKG,CSX,CTU,CZX,DLC,FOC,FUO,HAK,HGH,HYN,JXG,KHN,KMG "
        "CN:KWE,LHW,LYA,PKX,SHA,SJW,SZX,TAO,TEN,TNA,TYN,WUH,XFN,XIY CO:BAQ,BOG,CLO,MDE CR:SJO "
        "CY:LCA CZ:PRG DE:DUS,FRA,HAM,MUC,STR,TXL DJ:JIB DK:CPH DO:SDQ,STI DZ:AAE,ALG,CZL,ORN "
        "EC:GYE,UIO EE:TLL EG:CAI ES:BCN,MAD ET:ADD FI:HEL FJ:SUV FR:BOD,CDG,LYS,MRS "
        "GB:LHR,MAN GD:GND GE:TBS GH:ACC GR:ATH,SKG GT:GUA GU:GUM GY:GEO HK:HKG HN:SAP,TGU "
        "HR:ZAG HU:BUD ID:CGK,DPS,JOG,MLG IE:DUB IL:HFA,TLV "
        "IN:AGR,AIP,AMD,BBI,BDQ,BLR,BOM,CCU,CJB,CNN,COK,DED,DEL,HYD,IXC,JAI,JRG,KNU "
        "IN:LUH,MAA,NAG,PAT,PNQ,TEZ,UDR IQ:BGW,BSR,EBL,ISU,NJF,XNH IS:KEF IT:FCO,MXP,PMO "
        "JM:KIN JO:AMM JP:FUK,KIX,NRT,OKA KE:MBA,NBO KG:FRU KH:PNH KR:ICN KW:KWI "
        "KZ:AKX,ALA,NQZ LA:VTE LB:BEY LK:CMB LT:VNO LU:LUX LV:RIX MD:KIV MG:TNR MK:SKP MN:ULN "
        "MO:MFM MT:MLA MU:MRU MV:MLE MW:LLW MX:GDL,MEX,MTY,QRO MY:JHB,KCH,KUL MZ:MPM NA:WDH "
        "NC:NOU NG:LOS NL:AMS NO:OSL NP:KTM NZ:AKL,CHC,WLG OM:MCT PA:PTY PE:LIM PF:PPT "
        "PH:CEB,CGY,CRK,MNL PK:ISB,KHI,LHE PL:WAW,WRO PR:SJU PS:ZDM PT:LIS PY:ASU QA:DOH "
        "RE:RUN RO:OTP RS:BEG RU:DME,LED RW:KGL SA:DMM,JED,RUH SE:ARN,GOT SG:SIN SI:LJU "
        "SK:BTS SN:DKR SR:PBM TH:BKK,CNX,URT TJ:DYU TN:TUN TR:ADB,IST TT:POS TW:KHH,TPE "
        "TZ:DAR UA:KBP UG:EBB "
        "US:ABQ,ANC,ATL,AUS,BGR,BNA,BOS,CLE,CLT,CMH,CVG,DEN,DFW,DTW,EWR,FSD,HNL,IAD "
        "US:IAH,IND,JAX,LAS,LAX,MCI,MEM,MIA,MSP,OKC,OMA,ORD,ORF,PDX,PHL,PHX,PIT,RDU "
        "US:RIC,SAN,SAT,SEA,SFO,SJC,SLC,SMF,STL,TLH,TPA VN:DAD,HAN,SGN XK:PRN ZA:CPT,DUR,JNB "
        "ZM:LUN ZW:HRE "
    ).split()
    for colo in item[3:].split(",")
}


def fetch_geo_colo(ip: str, timeout: float = 3.0) -> str:
    """Ask an edge IP which data centre answers there, e.g. 'FRA'. '' if unknown.

    /cdn-cgi/trace also has a loc= field, but that is the visitor's country."""
    host = f"[{ip}]" if ":" in ip else ip
    req = urllib.request.Request(f"http://{host}/cdn-cgi/trace", headers={
        "Host": "cp.cloudflare.com", "User-Agent": f"cfray/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            m = re.search(r"^colo=([A-Z]{3})\s*$", resp.read(4096).decode("latin-1"), re.M)
            return m.group(1) if m else ""
    except Exception:
        return ""


def _x25519_public(private: bytes) -> bytes:
    """X25519 public key of a 32-byte private key (RFC 7748)."""
    prime = 2 ** 255 - 19
    k = bytearray(private)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3 = 9, 1, 0, 9, 1
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        if bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        da, cb, aa, bb = d * a % prime, c * b % prime, a * a % prime, b * b % prime
        x3, z3 = pow(da + cb, 2, prime), x1 * pow(da - cb, 2, prime) % prime
        e = aa - bb
        x2, z2 = aa * bb % prime, e * (aa + 121665 * e) % prime
        if bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, prime - 2, prime) % prime).to_bytes(32, "little")


def _x25519_keypair() -> Tuple[bytes, bytes]:
    """Fresh (private, public) X25519 key pair."""
    k = bytearray(secrets.token_bytes(32))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    return bytes(k), _x25519_public(bytes(k))


def generate_warp_config() -> Tuple[bool, str, str]:
    """Register anonymous Cloudflare WARP client via API. Returns (ok, conf, info)."""
    try:
        priv, pub = _x25519_keypair()
        payload = {
            "install_id": deploy_generate_uuid(),
            "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            "key": base64.b64encode(pub).decode(),
            "fcm_token": f"{deploy_generate_uuid()}:APA91b{deploy_generate_uuid()[:10]}",
            "type": "Android", "locale": "en_US",
        }
        req = urllib.request.Request(
            "https://api.cloudflareclient.com/v0a2158/reg", data=json.dumps(payload).encode(),
            headers={"User-Agent": "okhttp/3.12.1", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read(1_000_000).decode())
        cfg = data.get("config") or {}
        peer = (cfg.get("peers") or [{}])[0]
        if not peer.get("public_key"):
            return False, "", "unexpected answer from the WARP API (no peer key)"
        # endpoint.host already contains the port: "engage.cloudflareclient.com:2408"
        endpoint = str((peer.get("endpoint") or {}).get("host") or "engage.cloudflareclient.com")
        if ":" not in endpoint:
            endpoint += ":2408"
        addrs = (cfg.get("interface") or {}).get("addresses") or {}
        address = ", ".join(a for a in (addrs.get("v4") or "172.16.0.2/32", addrs.get("v6")) if a)
        conf = (
            "[Interface]\n"
            f"PrivateKey = {base64.b64encode(priv).decode()}\n"
            f"Address = {address}\n"
            "DNS = 1.1.1.1, 2606:4700:4700::1111\n"
            "MTU = 1280\n\n"
            "[Peer]\n"
            f"PublicKey = {peer['public_key']}\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            f"Endpoint = {endpoint}\n"
            "PersistentKeepalive = 25\n"
        )
        return True, conf, f"Device ID: {data.get('id', '')}"
    except Exception as e:
        return False, "", str(e)


def _write_private(path: str, text: str):
    """Write a file only its owner can read (keys, client links)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), 0o600)  # the file may already exist with loose rights
        f.write(text)


# Xray treats any other value like "auto", the clients refuse the whole file
_VMESS_CIPHERS = {c: c for c in ("none", "zero", "aes-128-gcm", "chacha20-poly1305")}
_VMESS_CIPHERS["chacha20-ietf-poly1305"] = "chacha20-poly1305"
# Names that mihomo uses itself
_RESERVED_NAMES = ("DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE")
_VLESS_ENC_RE = re.compile(r"mlkem768x25519plus\.(?:native|xorpub|random)\.[01]rtt(?:\.[\w-]+)*"
                           r"\.(?:[\w-]{43}|[\w-]{1579})", re.ASCII)
_UTLS_NAMES = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android",
               "random", "randomized"}


def _reality_usable(p: dict) -> bool:
    """Are the REALITY key and short ID well-formed? The clients refuse the whole
    file if one node has a bad one."""
    try:
        return (len(_b64_decode(p["pbk"])) == 32
                and re.fullmatch(r"([0-9a-fA-F]{2}){0,8}", p["sid"]) is not None)
    except ValueError:
        return False


def _export_nodes(results: List[Result], top: int) -> List[Tuple[str, dict]]:
    """(unique name, parsed config) for the client exporters; at most *top* configs."""
    nodes: List[Tuple[str, dict]] = []
    used = set(_RESERVED_NAMES)
    next_no: Dict[str, int] = {}  # counting from 2 for each name takes minutes for long lists
    for r in results:
        for uri in r.uris:
            if 0 < top <= len(nodes):
                return nodes
            p = parse_full(uri)
            if not p:
                continue
            if p["security"] == "reality" and not _reality_usable(p):
                _dbg(f"client export: malformed REALITY key or short ID, skipped {p['name']}")
                continue
            base = "".join(c for c in p["name"] if c.isprintable()).strip() or f"cf-{r.ip}"
            name = base
            while name in used:
                next_no[base] = next_no.get(base, 1) + 1
                name = f"{base} {next_no[base]}"
            used.add(name)
            if p["security"] in ("tls", "reality"):
                p["sni"] = p["sni"] or _infer_orig_sni(p)
            fp = p.get("fp") or ("chrome" if p["security"] == "reality" else "")
            p["fp"] = fp if fp in _UTLS_NAMES or not fp else "chrome"
            nodes.append((name, p))
    return nodes


def _split_early_data(path: str) -> Tuple[str, int]:
    """'/ws?ed=2560' -> ('/ws', 2560)"""
    m = re.match(r"^([^?]*)\?ed=(\d{1,5})$", path)
    return (m.group(1) or "/", int(m.group(2))) if m else (path or "/", 0)


def export_singbox_json(results: List[Result], top: int = 50) -> str:
    """Generate Sing-box JSON profile outbounds list."""
    outbounds = []
    for name, p in _export_nodes(results, top):
        net, sec = p["type"], p["security"]
        if net not in ("tcp", "ws", "httpupgrade", "grpc", "h2", "http") or (
                net == "tcp" and p.get("headerType") == "http"):
            _dbg(f"sing-box export: no {net} transport, skipped {name}")
            continue
        if p.get("encryption", "none").lower() != "none":
            _dbg(f"sing-box export: no VLESS encryption, skipped {name}")
            continue
        p["path"] = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", p["path"])  # it must be a valid URL path
        ob: dict = {"type": p["protocol"], "tag": name, "server": p["address"],
                    "server_port": p["port"], "uuid": p["uuid"]}
        if p["protocol"] == "vmess":
            cipher = _VMESS_CIPHERS.get(p["scy"].lower(), "auto")
            ob["security"] = "aes-128-gcm" if cipher == "auto" else cipher
            ob["alter_id"] = p["aid"]
        elif p.get("flow"):
            ob["flow"] = "xtls-rprx-vision"
        host = p.get("host") or p["sni"]
        if net in ("ws", "httpupgrade"):
            path, early = _split_early_data(p["path"])
            tr: dict = {"type": net, "path": path}
            if net == "ws":
                if host:
                    tr["headers"] = {"Host": host}
                if early:
                    tr["max_early_data"] = early
                    tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
            elif host:
                tr["host"] = host
            ob["transport"] = tr
        elif net == "grpc":
            ob["transport"] = {"type": "grpc",
                               "service_name": p.get("serviceName") or p["path"].strip("/")}
        elif net in ("h2", "http"):
            ob["transport"] = {"type": "http", "path": p["path"]}
            if host:
                ob["transport"]["host"] = host.split(",")
        if sec in ("tls", "reality"):
            tls: dict = {"enabled": True, "server_name": p["sni"]}
            if p["fp"]:
                tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
            if p.get("alpn") and net not in ("ws", "httpupgrade"):
                tls["alpn"] = p["alpn"].split(",")
            if sec == "reality":
                tls["reality"] = {"enabled": True, "public_key": p["pbk"], "short_id": p["sid"]}
            ob["tls"] = tls
        outbounds.append(ob)
    return json.dumps({"outbounds": outbounds}, indent=2)


def export_clash_meta_yaml(results: List[Result], top: int = 50) -> str:
    """Generate Clash Meta YAML proxies list."""
    rows = []
    for name, p in _export_nodes(results, top):
        net, sec = p["type"], p["security"]
        if net not in ("tcp", "ws", "httpupgrade", "grpc", "h2", "http", "xhttp") or (
                net == "xhttp" and p["protocol"] == "vmess"):
            _dbg(f"clash export: no {p['protocol']}+{net}, skipped {name}")
            continue
        encryption = p.get("encryption", "none")
        if encryption.lower() != "none" and not _VLESS_ENC_RE.fullmatch(encryption):
            _dbg(f"clash export: malformed VLESS encryption, skipped {name}")
            continue
        px: dict = {"name": name, "type": p["protocol"], "server": p["address"],
                    "port": p["port"], "uuid": p["uuid"], "udp": True}
        if p["protocol"] == "vmess":
            px["alterId"] = p["aid"]
            px["cipher"] = _VMESS_CIPHERS.get(p["scy"].lower(), "auto")
        else:
            if p.get("flow"):
                px["flow"] = "xtls-rprx-vision"
            if encryption.lower() != "none":
                px["encryption"] = encryption
        host = p.get("host") or p["sni"]
        if net in ("ws", "httpupgrade"):
            path, early = _split_early_data(p["path"])
            opts: dict = {"path": path}
            if host:
                opts["headers"] = {"Host": host}
            if net == "httpupgrade":
                opts["v2ray-http-upgrade"] = True
            elif early:
                opts["max-early-data"] = early
                opts["early-data-header-name"] = "Sec-WebSocket-Protocol"
            px["network"], px["ws-opts"] = "ws", opts
        elif net == "grpc":
            px["network"] = "grpc"
            px["grpc-opts"] = {"grpc-service-name": p.get("serviceName") or p["path"].strip("/")}
        elif net in ("h2", "http"):
            px["network"], px["h2-opts"] = "h2", {"path": p["path"]}
            if host:
                px["h2-opts"]["host"] = host.split(",")
        elif net == "xhttp":
            px["network"] = "xhttp"
            px["xhttp-opts"] = {"path": p["path"], "mode": p["mode"] if p["mode"] in (
                "packet-up", "stream-up", "stream-one") else "auto"}
            if host:
                px["xhttp-opts"]["host"] = host
        elif p.get("headerType") == "http":
            px["network"], px["http-opts"] = "http", {"path": [p["path"]]}
            if host:
                px["http-opts"]["headers"] = {"Host": [host]}
        if sec in ("tls", "reality"):
            px["tls"] = True
            px["servername"] = p["sni"]
            if p["fp"]:
                px["client-fingerprint"] = p["fp"]
            if p.get("alpn") and net not in ("ws", "httpupgrade"):
                px["alpn"] = p["alpn"].split(",")
            if sec == "reality":
                px["reality-opts"] = {"public-key": p["pbk"], "short-id": p["sid"],
                                      "support-x25519mlkem768": True}
        # A JSON object is valid YAML and needs no hand-made quoting
        rows.append("  - " + json.dumps(px, ensure_ascii=False))
    return "proxies:\n" + "\n".join(rows) + "\n" if rows else "proxies: []\n"


def _find_sub_source() -> str:
    """Newest exported config list in results/, else the best local config file."""
    found = [p for pat in ("*_top*.txt", "*_all_sorted.txt", "*_full_sorted.txt", "cleaned_sub.txt")
             for p in globmod.glob(os.path.join(RESULTS_DIR, pat)) if _read_uris(p)]
    if found:
        # A scan writes several lists within the same moment: prefer the top list
        newest = max(os.path.getmtime(p) for p in found)
        recent = [p for p in found if newest - os.path.getmtime(p) < 5]
        return next((p for p in recent if "_top" in os.path.basename(p)), recent[0])
    return next((p for p, kind, _ in find_config_files() if kind == "configs"), "")


def _read_uris(path: str) -> List[str]:
    """All VLESS/VMess links in a file."""
    try:
        return [ln.strip() for ln in _read_text(path).splitlines()
                if ln.strip()[:8].lower() in ("vless://", "vmess://")]
    except OSError:
        return []


def _lan_ip() -> str:
    """This machine's address on the local network ('' if unknown)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # UDP connect sends nothing
            return s.getsockname()[0]
    except OSError:
        return ""


def run_sub_server(uris: List[str], port: int = 8080, lan: bool = False) -> bool:
    """Serve links over HTTP until Ctrl+C: "/" plain text, "/b64" base64.

    Only this computer can connect unless *lan* is set: the links contain the
    user IDs of the proxies. Call from the main thread. False if it cannot listen."""
    plain = "\n".join(uris).encode("utf-8")
    pages = {"/": plain, "/b64": base64.b64encode(plain)}

    class SubHandler(http.server.BaseHTTPRequestHandler):
        timeout = 15

        def do_GET(self):
            body = pages.get(self.path.split("?", 1)[0])
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, format, *args):
            pass

    try:
        server = http.server.ThreadingHTTPServer(("0.0.0.0" if lan else "127.0.0.1", port), SubHandler)
    except (OSError, OverflowError) as e:
        print(f"\n  Error: cannot listen on port {port}: {e}")
        return False
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"\n🚀 Subscription server: {len(uris)} links at http://localhost:{port}/  (base64: /b64)")
    if lan:
        print(f"   Other devices on your network: http://{_lan_ip() or '<this-computer>'}:{port}/")
        print("   Anyone on this network can read the links while it runs.")
    print("   Press Ctrl+C to stop.")
    # asyncio.run() on Python 3.11+ swallows the first Ctrl+C otherwise
    old = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n  Server stopped.")
    finally:
        signal.signal(signal.SIGINT, old)
        server.shutdown()
        server.server_close()
    return True


def clean_subscriptions(source_input: str, output_path: str) -> Tuple[int, int, str]:
    """Remove invalid and duplicate links. Returns (links read, kept, output path).

    Two links are duplicates only if everything except the name is equal."""
    if source_input.lower().startswith(("http://", "https://")):
        configs = fetch_sub(source_input)
    else:
        configs = load_input(source_input)
    unique: Dict[tuple, str] = {}
    total = 0
    for c in configs:
        parsed = parse_full(c.original_uri)
        if not parsed:
            continue
        total += 1
        key = tuple(sorted((k, str(v)) for k, v in parsed.items() if k != "name"))
        unique.setdefault(key, c.original_uri)
    if not unique:
        return 0, 0, ""
    out_p = output_path or _results_path("cleaned_sub.txt")
    with open(out_p, "w", encoding="utf-8", errors="replace") as f:
        f.write("\n".join(unique.values()) + "\n")
    return total, len(unique), out_p


def inspect_uri(uri: str) -> Tuple[bool, str]:
    """Inspect a VLESS/VMess URI. Returns (usable, report)."""
    if not uri.strip():
        return False, "  Empty URI provided."
    try:
        p = _parse_uri(uri)
    except ValueError as e:
        return False, f"  {A.RED}❌ Unusable link: {_clean(str(e))}{A.RST}"

    net, sec, addr = p["type"], p["security"], p["address"]
    pbk, flow, path = p.get("pbk", ""), p.get("flow", ""), p["path"]
    errors: List[str] = []
    warnings: List[str] = []

    if not re.match(r"^[0-9a-fA-F]{8}(-?)[0-9a-fA-F]{4}\1[0-9a-fA-F]{4}\1[0-9a-fA-F]{4}\1[0-9a-fA-F]{12}$", p["uuid"]):
        if len(p["uuid"].encode("utf-8")) <= 30:
            warnings.append("User ID is not a UUID. Xray accepts it, other clients may not.")
        else:
            errors.append(f"Invalid UUID: '{p['uuid']}'")
    if net in ("h2", "http", "quic"):
        errors.append(f"The {net} transport was removed from Xray. Use xhttp instead.")
    elif net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "mkcp"):
        errors.append(f"Unknown transport: '{net}'")
    if sec not in ("none", "tls", "reality"):
        errors.append(f"Unknown security: '{sec}'")
    if net in ("ws", "xhttp", "httpupgrade") and not path.startswith("/"):
        warnings.append(f"Path should start with '/': '{path}'")
    if net == "grpc" and not (p.get("serviceName") or path.strip("/")):
        warnings.append("gRPC without a serviceName.")
    if sec == "reality":
        try:
            if len(_b64_decode(pbk)) != 32:
                raise ValueError
        except ValueError:
            errors.append("REALITY public key (pbk) is missing or malformed.")
        if not re.match(r"^([0-9a-fA-F]{2}){0,8}$", p.get("sid", "")):
            errors.append(f"REALITY short ID must be 0-16 hex digits: '{p['sid']}'")
        if net not in ("tcp", "grpc", "xhttp"):
            errors.append(f"REALITY does not work with the {net} transport.")
    if flow and (net != "tcp" or sec not in ("tls", "reality")):
        errors.append(f"Flow '{flow}' needs the tcp transport with TLS or REALITY.")
    if sec == "tls":
        if not p["sni"] and _infer_orig_sni(p) == addr:
            try:
                ipaddress.ip_address(addr)
                warnings.append("No SNI: the server is an IP address, so the certificate check will fail.")
            except ValueError:
                pass
        if net in ("ws", "httpupgrade") and "h2" in p["alpn"]:
            warnings.append("ALPN offers h2, which breaks WebSocket on recent Xray. Use alpn=http/1.1.")
    if sec == "none" and p["protocol"] == "vless" and p["encryption"] == "none":
        warnings.append("VLESS without TLS is not encrypted. Recent Xray clients refuse it on public servers.")

    shown = f"[{addr}]" if ":" in addr else addr
    lines = [
        f"  {A.BOLD}{A.CYN}🔍 Proxy Configuration Inspector{A.RST}",
        "  ──────────────────────────────────────────",
        f"  {A.WHT}Protocol:{A.RST}   {A.GRN}{p['protocol'].upper()}{A.RST}",
        f"  {A.WHT}Address:{A.RST}    {_clean(shown)}:{p['port']}",
        f"  {A.WHT}User ID:{A.RST}    {_clean(p['uuid'])}",
        f"  {A.WHT}Network:{A.RST}    {_clean(net)}",
        f"  {A.WHT}Security:{A.RST}   {_clean(sec.upper())}"
        + (f" (SNI: {_clean(p['sni'])})" if p["sni"] else ""),
    ]
    if p["host"]:
        lines.append(f"  {A.WHT}Host:{A.RST}       {_clean(p['host'])}")
    if path != "/":
        lines.append(f"  {A.WHT}Path:{A.RST}       {_clean(path)}")
    if pbk:
        lines.append(f"  {A.WHT}REALITY Pbk:{A.RST} {_clean(pbk)}")
    lines.append("  ──────────────────────────────────────────")
    lines += [f"  {A.RED}❌ {_clean(e)}{A.RST}" for e in errors]
    lines += [f"  {A.YEL}⚠️ {_clean(w)}{A.RST}" for w in warnings]
    if not errors and not warnings:
        lines.append(f"  {A.GRN}✅ Syntax valid: no misconfigurations detected.{A.RST}")
    return not errors, "\n".join(lines)


def export_telegram_links(results: List[Result], top: int = 50) -> str:
    """Telegram proxy links for a client that runs one of the configs locally."""
    lines = [
        "# Telegram links for a local SOCKS5 proxy on 127.0.0.1:10808",
        "# (the default port of v2rayN / v2rayNG). Start one of the nodes below",
        "# in your client first, then open a link:",
        "",
        "https://t.me/socks?server=127.0.0.1&port=10808",
        "tg://socks?server=127.0.0.1&port=10808",
        "",
    ]
    limit = top if top > 0 else len(results)
    for idx, r in enumerate(results[:limit], 1):
        lines.append(f"# Node {idx}: {r.ip} (score {r.score:.1f})")
        lines.append(f"# {r.uris[0] if r.uris else 'N/A'}")
    return "\n".join(lines) + "\n"


def _socks5_open(socks_port: int, timeout: float, command: int, host: str, port: int) -> Tuple[socket.socket, Tuple[str, int]]:
    """SOCKS5 request on the local proxy. Returns (control socket, bound address)."""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        def recv_exact(n: int) -> bytes:
            buf = b""
            while len(buf) < n:
                chunk = s.recv(n - len(buf))
                if not chunk:
                    raise ConnectionError("SOCKS5 connection closed")
                buf += chunk
            return buf

        s.sendall(b"\x05\x01\x00")
        if recv_exact(2) != b"\x05\x00":
            raise ConnectionError("SOCKS5 auth refused")
        name = host.encode("idna")
        s.sendall(b"\x05" + bytes([command]) + b"\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
        head = recv_exact(4)
        if head[1] != 0:
            raise ConnectionError(f"SOCKS5 error {head[1]}")
        if head[3] == 1:
            bound = socket.inet_ntop(socket.AF_INET, recv_exact(4))
        elif head[3] == 4:
            bound = socket.inet_ntop(socket.AF_INET6, recv_exact(16))
        else:
            bound = recv_exact(recv_exact(1)[0]).decode("latin-1")
        return s, (bound, int.from_bytes(recv_exact(2), "big"))
    except BaseException:
        s.close()
        raise


def test_censorship_probe(socks_port: int, target_host: str = "www.youtube.com") -> bool:
    """Can a commonly blocked site be reached over HTTPS through the proxy?"""
    for _ in range(2):  # one dropped connection does not mean "blocked"
        try:
            s, _addr = _socks5_open(socks_port, 6.0, 1, target_host, 443)
            with s, _ssl_context(verify=True).wrap_socket(s, server_hostname=target_host) as t:
                t.sendall(f"HEAD / HTTP/1.1\r\nHost: {target_host}\r\nUser-Agent: Mozilla/5.0\r\n"
                          "Connection: close\r\n\r\n".encode())
                return bool(re.match(rb"HTTP/\S+ [23]\d\d", t.recv(512)))
        except (OSError, ValueError):
            continue
    return False


def test_udp_probe(socks_port: int, server: Tuple[str, int] = ("1.1.1.1", 53)) -> bool:
    """Does UDP pass through the proxy? Sends a real DNS query and waits for the answer."""
    query_id = secrets.token_bytes(2)
    query = query_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0acloudflare\x03com\x00\x00\x01\x00\x01"
    header = b"\x00\x00\x00\x01" + socket.inet_aton(server[0]) + server[1].to_bytes(2, "big")
    try:
        ctrl, (_, relay_port) = _socks5_open(socks_port, 4.0, 3, "0.0.0.0", 0)
        with ctrl, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(2.0)
            for _ in range(2):  # UDP may drop a packet
                u.sendto(header + query, ("127.0.0.1", relay_port))
                try:
                    if query_id in u.recv(2048)[:24]:
                        return True
                except socket.timeout:
                    continue
    except (OSError, ValueError):
        pass
    return False


def send_webhook_alert(url: str, st_obj) -> Tuple[bool, str]:
    """Send scan summary to a Discord or Telegram webhook. Returns (ok, message)."""
    if isinstance(st_obj, State):
        mode, total = st_obj.mode, len(st_obj.ips)
        alive, dead = st_obj.alive_n, st_obj.dead_n
    else:
        mode, total = "xray pipeline", len(st_obj.variations)
        alive = sum(1 for v in st_obj.variations if v.alive)
        dead = total - alive
    lines = [f"Mode: {mode}", f"Total tested: {total}", f"Alive: {alive}", f"Dead: {dead}"]
    if st_obj.best_speed > 0:
        lines.append(f"Fastest speed: {st_obj.best_speed:.2f} MB/s")
    if st_obj.interrupted:
        lines.append("The scan was stopped early.")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False, "the webhook URL is malformed"
    host = (parts.hostname or "").lower()
    if host.endswith(("discord.com", "discordapp.com")) and parts.path.startswith("/api/"):
        payload: dict = {"username": "cfray Bot", "embeds": [
            {"title": "⚡ cfray scan summary", "description": "\n".join(lines), "color": 5814783}]}
    elif host == "api.telegram.org" and parts.path.startswith("/bot"):
        payload = {"text": "⚡ cfray scan summary\n" + "\n".join(lines)}
        if not parts.path.endswith("/sendMessage") or "chat_id=" not in parts.query:
            return False, "Telegram URL must look like https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>"
    else:
        return False, "only Discord webhooks and Telegram bot URLs are supported"
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={
            "Content-Type": "application/json", "User-Agent": f"cfray/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10):
            pass
        return True, "alert sent"
    except Exception as e:
        # The URL holds a token: never put it in the message or the log
        reason = f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else type(e).__name__
        _dbg(f"Webhook alert failed: {reason}")
        return False, reason


# ─── Input Helpers ────────────────────────────────────────────────────────


def _flush_stdin():
    """Drain any stale bytes from stdin (e.g. leftover from multi-line paste)."""
    if sys.platform == "win32":
        import msvcrt
        time.sleep(0.05)  # let paste buffer settle
        try:
            while msvcrt.kbhit():
                msvcrt.getwch()  # getwch avoids echo
        except OSError:
            pass
    elif _is_tty():
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)


def _restore_console_input():
    """Restore Windows console input mode for proper input() line editing.

    After TUI raw-key reads (msvcrt.getch), the console input mode flags
    may be stripped.  Re-enable ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT |
    ENABLE_PROCESSED_INPUT so that input() works with arrow keys, backspace,
    etc.  No-op on non-Windows.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-10)  # STD_INPUT_HANDLE
        m = ctypes.c_ulong()
        k.GetConsoleMode(h, ctypes.byref(m))
        # ENABLE_LINE_INPUT=0x2 | ENABLE_ECHO_INPUT=0x4 | ENABLE_PROCESSED_INPUT=0x1
        need = 0x0007
        if (m.value & need) != need:
            k.SetConsoleMode(h, m.value | need)
    except (OSError, ValueError):
        pass


# ─── Xray Binary & Process Management ────────────────────────────────────


_XRAY_VERSIONS: Dict[str, Tuple[int, ...]] = {}


def _xray_version(xray_bin: str) -> Tuple[int, ...]:
    """(major, minor, patch) of an xray binary, () if it does not run."""
    if xray_bin not in _XRAY_VERSIONS:
        m = None
        try:
            out = subprocess.run([xray_bin, "version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, timeout=10).stdout
            m = re.search(rb"\b(\d+)\.(\d+)\.(\d+)\b", out)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        _XRAY_VERSIONS[xray_bin] = tuple(int(x) for x in m.groups()) if m else ()
    return _XRAY_VERSIONS[xray_bin]


def xray_find_binary(custom_path: Optional[str] = None) -> Optional[str]:
    """Find a working xray binary: custom_path, else PATH, else ~/.cfray/bin/xray.

    A custom_path that does not work is reported and gives None. Callers must
    then stop: the user asked for that binary, not for another one."""
    if custom_path:
        path = os.path.abspath(os.path.expanduser(custom_path))
        if _xray_version(path):
            return path
        why = "is not a working xray program" if os.path.exists(path) else "does not exist"
        print(f"  Error: --xray-bin {_clean(custom_path)} {why}.")
        return None
    xray_name = "xray.exe" if sys.platform == "win32" else "xray"
    for path in (shutil.which(xray_name), os.path.join(XRAY_BIN_DIR, xray_name)):
        if path and os.path.isfile(path) and _xray_version(path):
            return path
    return None


# (system, machine) -> name in the release files Xray-<name>.zip
_XRAY_ASSETS = {
    "linux": {
        "x86_64": "linux-64", "amd64": "linux-64",
        "i386": "linux-32", "i486": "linux-32", "i586": "linux-32", "i686": "linux-32",
        "aarch64": "linux-arm64-v8a", "arm64": "linux-arm64-v8a",
        "armv8l": "linux-arm32-v7a", "armv7l": "linux-arm32-v7a",
        "armv6l": "linux-arm32-v6", "armv5tel": "linux-arm32-v5", "armv5tejl": "linux-arm32-v5",
        "riscv64": "linux-riscv64", "loongarch64": "linux-loong64", "s390x": "linux-s390x",
        "ppc64": "linux-ppc64", "ppc64le": "linux-ppc64le",
    },
    "android": {"aarch64": "android-arm64-v8a", "x86_64": "android-amd64"},
    "darwin": {"x86_64": "macos-64", "arm64": "macos-arm64-v8a"},
    "win32": {"amd64": "windows-64", "x86_64": "windows-64", "x86": "windows-32",
              "arm64": "windows-arm64-v8a"},
    "freebsd": {"amd64": "freebsd-64", "i386": "freebsd-32", "arm64": "freebsd-arm64-v8a"},
    "openbsd": {"amd64": "openbsd-64", "i386": "openbsd-32", "arm64": "openbsd-arm64-v8a"},
}


def xray_install() -> Optional[str]:
    """Download xray-core to ~/.cfray/bin/. Returns binary path or None."""
    machine = _platform.machine().lower()
    asset = _XRAY_ASSETS.get(sys.platform.rstrip("0123456789") if "bsd" in sys.platform
                             else sys.platform, {}).get(machine)
    if not asset:
        print(f"  There is no xray-core download for {sys.platform}/{machine}. "
              "Install xray yourself and pass its path with --xray-bin.")
        return None

    xray_name = "xray.exe" if sys.platform == "win32" else "xray"
    bin_path = os.path.join(XRAY_BIN_DIR, xray_name)
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/Xray-{asset}.zip"
    tmp = ""
    try:
        os.makedirs(XRAY_BIN_DIR, exist_ok=True)
        # Unpack beside the old files and swap at the end: a broken download
        # must not destroy a working xray
        tmp = tempfile.mkdtemp(prefix="install_", dir=XRAY_BIN_DIR)
        zip_path = os.path.join(tmp, "xray.zip")
        print(f"  Downloading Xray-{asset}.zip...")
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, open(zip_path, "wb") as f:
            shutil.copyfileobj(resp, f)
        with zipfile.ZipFile(zip_path) as zf:
            names = [n for n in ("geoip.dat", "geosite.dat", "wintun.dll", xray_name)
                     if n in zf.namelist()]
            if xray_name not in names:
                print("  Install failed: the download does not contain xray")
                return None
            for name in names:
                zf.extract(name, tmp)
        new_bin = os.path.join(tmp, xray_name)
        os.chmod(new_bin, 0o755)
        if not _xray_version(new_bin):
            print("  Install failed: the downloaded xray does not run on this computer")
            return None
        for name in names:
            os.replace(os.path.join(tmp, name), os.path.join(XRAY_BIN_DIR, name))
    except (OSError, ValueError, http.client.HTTPException, zipfile.BadZipFile,
            zlib.error, EOFError, RuntimeError) as e:
        print(f"  Install failed: {e or type(e).__name__}")
        return None
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    _XRAY_VERSIONS.pop(bin_path, None)
    print(f"  Installed to {bin_path}")
    return bin_path


_XRAY_LOCK = threading.Lock()
_XRAY_PORTS: Dict[int, socket.socket] = {}  # SOCKS ports of the running tests
_XRAY_LIVE: set = set()   # running XrayProcess objects


def _reserve_port() -> int:
    """Reserve a free local port until _release_port(). 0 if none.

    Xray listens with SO_REUSEPORT: two of them on one port both start, and each
    gets some of the other's connections. So the port must be ours alone. On Linux
    a bound socket keeps other programs away and still lets our xray in. Elsewhere
    two running cfrays only start at different ports, by process ID."""
    with _XRAY_LOCK:
        for port in range(XRAY_BASE_PORT + os.getpid() % 200 * 100, 65536):
            if port in _XRAY_PORTS:
                continue
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                s.close()
                continue
            if sys.platform == "linux":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            else:
                s.close()
            _XRAY_PORTS[port] = s
            return port
    return 0


def _release_port(port: int):
    with _XRAY_LOCK:
        s = _XRAY_PORTS.pop(port, None)
    if s:
        s.close()


def _flatten_outbounds(cfg: dict):
    """Turn settings.vnext into the flat form. Xray 26 no longer accepts vnext."""
    for ob in cfg.get("outbounds", []):
        vnext = ob.get("settings", {}).get("vnext")
        if vnext:
            user = {k: v for k, v in vnext[0]["users"][0].items() if k != "alterId"}
            ob["settings"] = {"address": vnext[0]["address"], "port": vnext[0]["port"], **user}


def _xray_client_config(config: dict, xray_bin: str, port: int) -> dict:
    """The config as *xray_bin* wants it, with SOCKS on *port*."""
    cfg = copy.deepcopy(config)
    cfg["inbounds"][0]["port"] = port
    if _xray_version(xray_bin) >= (25, 12):  # both forms work from here up to 26.11
        _flatten_outbounds(cfg)
    return cfg


class XrayProcess:
    """A temporary xray client with its own SOCKS port and config file.

    run() blocks and belongs in a worker thread; abort() may be called from
    any other thread to end it early."""

    def __init__(self, binary: str, config: dict):
        self.binary = binary
        self.config = config
        self.port = 0
        self.config_path = ""
        self.proc: Optional[subprocess.Popen] = None
        self.error = ""
        self._stopped = False

    def run(self, job):
        """Start xray, return job(port), clean up. None if xray did not start (see .error)."""
        try:
            return job(self.port) if self._start() else None
        finally:
            self.stop()

    def _start(self) -> bool:
        self.port = _reserve_port()
        if not self.port:
            self.error = "no free local port"
            return False
        try:
            os.makedirs(XRAY_TMP_DIR, exist_ok=True)
            fd, self.config_path = tempfile.mkstemp(prefix="xray_", suffix=".json", dir=XRAY_TMP_DIR)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                cfg = _xray_client_config(self.config, self.binary, self.port)
                cfg["log"] = {"loglevel": "info"}  # some transports report failures only there
                json.dump(cfg, f)
            with open(self.config_path + ".log", "wb") as log, _XRAY_LOCK:
                if self._stopped:
                    return False
                self.proc = subprocess.Popen(
                    [self.binary, "run", "-c", self.config_path],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log,  # its errors go to stdout
                    creationflags=0x08000000 if sys.platform == "win32" else 0)  # CREATE_NO_WINDOW
                _XRAY_LIVE.add(self)
        except OSError as e:
            self.error = f"cannot run xray: {e.strerror or e}"
            return False
        deadline = time.monotonic() + XRAY_CONNECT_TIMEOUT
        while time.monotonic() < deadline and not self._stopped:
            if " started" in self._log():
                return True
            if self.proc.poll() is not None:
                self.error = self._log_error() or f"xray exited with code {self.proc.returncode}"
                return False
            time.sleep(0.03)
        self.error = "xray did not start in time"
        return False

    def _log(self) -> str:
        try:
            with open(self.config_path + ".log", encoding="utf-8", errors="replace") as f:
                return f.read(200_000)
        except OSError:
            return ""

    def _log_error(self) -> str:
        """Why xray failed. Warnings do not count: most are deprecation notices."""
        for line in reversed(self._log().splitlines()):
            if ("[Warning]" in line or "context canceled" in line or "closed pipe" in line
                    or not re.search(r"[Ff]ailed to |\[Error\]|^panic:", line)):
                continue
            m = re.search(r": (\d{3}) [^>]*> websocket: bad handshake", line)
            if m:
                return f"ws-{m.group(1)}"
            # "a > b > [c > reason] > common/retry: ...": the innermost part is the reason
            text = line.split("] > common/retry")[0].split(" > ")[-1]
            text = re.sub(r'.*desc = "|(Get|Post) "[^"]*": |transport: Error while dialing: ', "", text)
            text = re.sub(r"^(common/retry: \[)?[\w-]+(/[\w-]+)+: ", "", text)
            return _clean(text).strip(' "')[:160]
        return ""

    def abort(self):
        """Make run() return soon. Does not wait."""
        with _XRAY_LOCK:
            self._stopped = True
            if self.proc:
                self.proc.terminate()

    def stop(self):
        """End xray, remember its error, remove its files and free the port."""
        self.abort()
        if self.proc:
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.error = self.error or self._log_error()
        if self.config_path:
            for path in (self.config_path, self.config_path + ".log"):
                try:
                    os.remove(path)
                except OSError:
                    pass
        with _XRAY_LOCK:
            _XRAY_LIVE.discard(self)
        _release_port(self.port)


def _stop_all_xray():
    for xp in list(_XRAY_LIVE):
        xp.stop()


atexit.register(_stop_all_xray)


# ─── SOCKS5 Speed Test (stdlib only) ───────────────────────────────────────


def _socks_download(
    socks_port: int, host: str, path: str, size: int, timeout: float,
) -> Tuple[float, float, float, str]:
    """HTTPS download through the local SOCKS proxy. Connecting and downloading
    may take *timeout* seconds each. Returns (connect_ms, ttfb_ms, MB/s, error)."""
    connect_ms = ttfb_ms = -1.0
    t0 = time.monotonic()

    def recv(sock, until: float) -> bytes:
        left = until - time.monotonic()
        if left <= 0:
            raise socket.timeout("timed out")
        sock.settimeout(left)
        return sock.recv(65536)

    try:
        raw, _ = _socks5_open(socks_port, timeout, 1, host, 443)
        with raw, _ssl_context(verify=True).wrap_socket(raw, server_hostname=host) as tls:
            connect_ms = (time.monotonic() - t0) * 1000
            tls.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                        f"Range: bytes=0-{size - 1}\r\n\r\n".encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = recv(tls, t0 + timeout)
                if not chunk or len(buf) > 65536:
                    return connect_ms, -1, 0, "no valid HTTP answer"
                buf += chunk
            head, _, body = buf.partition(b"\r\n\r\n")
            m = re.match(rb"HTTP/\S+ (\d{3})", head)
            code = m.group(1).decode() if m else "?"
            if code not in ("200", "206"):
                return connect_ms, -1, 0, f"http:{code}"
            start = last = time.monotonic()
            ttfb_ms = (start - t0) * 1000 - connect_ms

            first = total = len(body)
            slow = False
            while total < size:
                try:
                    chunk = recv(tls, start + timeout)
                except socket.timeout:
                    # Out of time is fine for a slow link, not for a stalled one
                    slow = time.monotonic() - last < 3
                    break
                except OSError:
                    break
                if not chunk:
                    break
                total += len(chunk)
                last = time.monotonic()
            if total < size * 0.9 and not slow:
                return connect_ms, ttfb_ms, 0, f"incomplete:{total}"
            took = max(last - start, 0.001)
            return connect_ms, ttfb_ms, max(total - first, 1) / 1_000_000 / took, ""
    except socket.timeout:
        return connect_ms, -1, 0, "timeout"
    except (ConnectionError, ssl.SSLEOFError):
        return connect_ms, -1, 0, "closed by the server"
    except (OSError, ValueError) as e:
        return connect_ms, -1, 0, _clean(str(e))[:80] or type(e).__name__


def _xray_speed_test_blocking(
    socks_port: int, size: int, timeout: float,
) -> Tuple[float, float, float, str]:
    """Download *size* bytes through the local SOCKS proxy. Returns (connect_ms, ttfb_ms, MB/s, error)."""
    result = _socks_download(socks_port, SPEED_HOST, f"{SPEED_PATH}?bytes={size}", size, timeout)
    if result[3] == "http:429":
        # The speed host limits requests per address. That says nothing about the proxy.
        result = _socks_download(socks_port, *CDN_FALLBACK, size, timeout)
    return result


# ─── Python-native VLESS-over-WS speed test ───────────────────────────────


def _ws_frame_encode(data: bytes, opcode: int = 0x02) -> bytes:
    """Encode a masked WebSocket binary frame (client->server)."""
    mask = secrets.token_bytes(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    length = len(data)
    if length <= 125:
        header = bytes([0x80 | opcode, 0x80 | length])
    elif length <= 65535:
        header = bytes([0x80 | opcode, 0xFE]) + length.to_bytes(2, 'big')
    else:
        header = bytes([0x80 | opcode, 0xFF]) + length.to_bytes(8, 'big')
    return header + mask + masked


class _TunnelError(Exception):
    """The native VLESS test failed; the text is the reason."""


async def _ws_read_frame(reader: asyncio.StreamReader) -> Tuple[int, bytes]:
    """Read one WebSocket frame. Returns (opcode, payload)."""
    b0, b1 = await reader.readexactly(2)
    length = b1 & 0x7F
    if length >= 126:
        length = int.from_bytes(await reader.readexactly(2 if length == 126 else 8), "big")
    if length > 16 * 1024 * 1024:
        raise _TunnelError("ws-frame-too-big")
    mask = await reader.readexactly(4) if b1 & 0x80 else b""
    data = await reader.readexactly(length)
    if mask:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return b0 & 0x0F, data


def _vless_ws_params(config_json: dict) -> Optional[dict]:
    """Connection details if the Python tunnel can test this xray config, else None.

    It speaks plain VLESS over WebSocket. Fragments, flows and VLESS encryption
    need the real xray."""
    out = config_json["outbounds"][0]
    stream = out["streamSettings"]
    if (out["protocol"] != "vless" or stream["network"] != "ws"
            or stream["security"] not in ("tls", "none") or "sockopt" in stream):
        return None
    server = out["settings"]["vnext"][0]
    user = server["users"][0]
    if user.get("flow") or user["encryption"] != "none":
        return None
    return {
        "ip": server["address"],
        "port": server["port"],
        "id": user["id"],
        "tls": stream["security"] == "tls",
        "sni": stream.get("tlsSettings", {}).get("serverName", ""),
        "host": stream["wsSettings"]["host"],
        "path": stream["wsSettings"]["path"],
    }


async def _vless_ws_exchange(params: dict) -> Tuple[float, float]:
    """Fetch a small page through a VLESS+WS tunnel. Returns (connect_ms, ttfb_ms).

    The page is on cp.cloudflare.com:80, because server routing rules often
    block speed.cloudflare.com."""
    writer = None
    t0 = time.monotonic()
    try:
        host = params["host"]
        if re.search(r"[\s\x00-\x1f\x7f]", host):
            raise _TunnelError("bad host name")
        user_id = _vless_id_bytes(params["id"])
        tls = {"ssl": _ssl_context(True, ("http/1.1",)), "server_hostname": params["sni"]} if params["tls"] else {}
        reader, writer = await asyncio.open_connection(params["ip"], params["port"], **tls)

        path = urllib.parse.quote("/" + params["path"].lstrip("/"), safe="/?&=%:@!$'()*+,;~")
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        writer.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        head = await reader.readuntil(b"\r\n\r\n")
        m = re.match(rb"HTTP/\S+ (\d{3})", head)
        if not m or m.group(1) != b"101":
            raise _TunnelError(f"ws-{m.group(1).decode() if m else 'no-http'}")
        connect_ms = (time.monotonic() - t0) * 1000

        # version 0, ID, no addons, TCP, port 80, domain name, then the request itself
        dest = b"cp.cloudflare.com"
        writer.write(_ws_frame_encode(
            b"\x00" + user_id + b"\x00\x01" + (80).to_bytes(2, "big") + b"\x02" + bytes([len(dest)]) + dest
            + b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: " + dest + b"\r\nConnection: close\r\n\r\n"))

        buf = b""
        got_header = False
        ttfb_ms = -1.0
        while True:
            op, data = await _ws_read_frame(reader)
            if op == 8:
                raise _TunnelError(f"ws-close:{int.from_bytes(data[:2], 'big')}")
            if op not in (0, 2):
                continue
            buf += data
            if not got_header and len(buf) >= 2:  # VLESS answer: version, addon length, addons
                if buf[0] != 0:
                    raise _TunnelError(f"vless-bad:{buf[:6].hex()}")
                if len(buf) >= 2 + buf[1]:
                    buf = buf[2 + buf[1]:]
                    got_header = True
            if not got_header or b"\r\n\r\n" not in buf:
                if len(buf) > 65536:
                    raise _TunnelError("probe-too-big")
                continue
            head, _, body = buf.partition(b"\r\n\r\n")
            if ttfb_ms < 0:
                ttfb_ms = (time.monotonic() - t0) * 1000 - connect_ms
                m = re.match(rb"HTTP/\S+ (\d{3})", head)
                if not m or m.group(1) != b"200":
                    raise _TunnelError(f"probe-http:{m.group(1).decode() if m else '?'}")
            if len(body) > 50:  # the page has about 300 bytes
                return connect_ms, ttfb_ms
    except asyncio.IncompleteReadError:
        raise _TunnelError("closed by the server") from None
    except asyncio.LimitOverrunError:
        raise _TunnelError("ws-header-too-big") from None
    except ssl.SSLCertVerificationError as e:
        raise _TunnelError(f"tls-cert: {e.verify_message}") from None
    except (OSError, ValueError) as e:  # ValueError: SNI or ID that cannot be sent
        raise _TunnelError(_clean(str(e)) or type(e).__name__) from None
    finally:
        if writer:
            writer.transport.abort()


async def _vless_ws_test(params: dict, timeout: float) -> Tuple[float, float, str]:
    """Test a VLESS+WS tunnel without xray. Returns (connect_ms, ttfb_ms, error).

    This measures latency only. *timeout* covers the whole test."""
    try:
        connect_ms, ttfb_ms = await asyncio.wait_for(_vless_ws_exchange(params), timeout)
        return connect_ms, ttfb_ms, ""
    except asyncio.TimeoutError:
        return -1, -1, "timeout"
    except _TunnelError as e:
        return -1, -1, str(e)[:80]


# ─── Variation Generation ─────────────────────────────────────────────────


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _make_variation(
    parsed: dict, source_uri: str, ip: str, port: int, sni: str,
    fragment: Optional[dict] = None, label: str = "",
) -> XrayVariation:
    """Put another endpoint, SNI and fragment into a config. *label* names what else differs."""
    p = dict(parsed, address=ip, port=port)
    tag = f"{_endpoint(ip, port)}|{sni}|{fragment['length'] if fragment else 'none'}"
    if label:
        tag += f"|{label}"
    return XrayVariation(
        tag=tag, sni=sni, fragment=fragment, source_uri=source_uri,
        config_json=build_xray_config(p, sni, fragment, XRAY_BASE_PORT),
        result_uri=_build_uri(p, sni, tag),
        address=ip, port=port, net=p["type"], mode=p.get("mode") or "")


def generate_pipeline_variations(
    parsed: dict,
    source_uri: str,
    ips: List[str],
    snis: List[str],
    frag_preset: str,
    max_total: int = 200,
    ip_ports: Optional[Dict[str, List[int]]] = None,
    tested: Tuple[tuple, ...] = (),
) -> List[XrayVariation]:
    """Variations of one config on many endpoints, most promising first.

    Every endpoint gets the first kind of variation before any gets the second,
    so a small max_total still covers all of them. Keys in *tested* are skipped."""
    # Only a ClientHello of our own can be split, and XTLS Vision must not be
    can_split = parsed["security"] == "tls" and not (parsed.get("flow") or "").startswith("xtls-rprx-vision")
    fragments = XRAY_FRAG_PRESETS[frag_preset] if can_split else [None]
    net, mode = parsed["type"], parsed.get("mode") or "auto"

    # (config, SNI, fragment, label)
    kinds = [(parsed, sni, frag, "") for frag in fragments for sni in snis]
    if net == "xhttp":
        kinds += [(dict(parsed, mode=m), snis[0], fragments[0], m)
                  for m in ("auto", "packet-up", "stream-up", "stream-one") if m != mode]

    seen = set(tested)
    out: List[XrayVariation] = []
    for config, sni, frag, label in kinds:
        for ip in ips:
            for port in (ip_ports or {}).get(ip) or [parsed["port"]]:
                if len(out) >= max_total:
                    return out
                var = _make_variation(config, source_uri, ip, port, sni, frag, label)
                if var.key not in seen:
                    seen.add(var.key)
                    out.append(var)
    return out


def expand_custom_ips(raw_input: str) -> Tuple[List[str], str]:
    """Read IPs and networks from text or from a file.

    Entries are separated by spaces, commas, semicolons or lines; '#' starts a
    comment and a port ('1.2.3.4:443') is ignored. Returns (unique IPs, note);
    the note says what was left out, '' if nothing."""
    max_ips = 6666
    raw = raw_input.strip().strip("'\"")
    path = os.path.expanduser(raw)
    if "\0" not in path and os.path.isfile(path):
        try:
            raw = _read_text(path)
        except OSError as e:
            return [], f"cannot read the file: {e.strerror}"

    found: Dict[str, None] = {}
    skipped = cut = 0
    for line in raw.splitlines():
        for entry in re.split(r"[\s,;]+", line.split("#", 1)[0]):
            if not entry:
                continue
            m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+", entry)
            try:
                net = ipaddress.ip_network(m.group(1) or m.group(2) if m else entry, strict=False)
            except ValueError:
                skipped += 1
                continue
            # hosts() of a single address is empty on Python 3.8
            for ip in [net.network_address] if net.num_addresses == 1 else net.hosts():
                if len(found) >= max_ips and str(ip) not in found:
                    cut += 1
                    break
                found[str(ip)] = None
    notes = []
    if skipped:
        notes.append(f"{skipped} entr{'y' if skipped == 1 else 'ies'} skipped (not an IP or network)")
    if cut:
        notes.append(f"only the first {max_ips} IPs are used")
    return list(found), "; ".join(notes)


# ─── Xray Testing & Pipeline ─────────────────────────────────────────────


def _xray_calc_scores(xst: XrayTestState):
    """Score the working variations, all by the same formula."""
    alive = [v for v in xst.variations if v.alive]
    # The native test measures no speed. With such rows in the list, compare latency only
    latency_only = any(v.native_tested for v in alive)
    for v in alive:
        lat = max(0.0, 100.0 - v.connect_ms / 10.0)
        ttfb = max(0.0, 100.0 - v.ttfb_ms / 5.0)
        if latency_only:
            v.score = round(lat * 0.55 + ttfb * 0.45, 1)
        else:
            spd = min(100.0, v.speed_mbps * 20.0)
            v.score = round(lat * 0.35 + spd * 0.50 + ttfb * 0.15, 1)


async def _test_single_variation(
    var: XrayVariation, xray_bin: str,
    size: int = XRAY_QUICK_SIZE, timeout: float = XRAY_QUICK_TIMEOUT,
) -> bool:
    """Test one variation and store the result in it. Returns True if it works.

    Plain VLESS+WS is tested by a tunnel in Python, everything else through xray."""
    params = _vless_ws_params(var.config_json)
    if params:
        var.native_tested = True
        var.connect_ms, var.ttfb_ms, var.error = await _vless_ws_test(params, timeout)
        var.alive = not var.error
        return var.alive

    def job(port: int) -> Tuple[float, float, float, str]:
        answer = _xray_speed_test_blocking(port, size, timeout)
        if answer[0] < 0:
            time.sleep(0.2)  # xray logs the reason a moment after it closes the connection
        return answer

    xp = XrayProcess(xray_bin, var.config_json)
    try:
        result = await asyncio.get_running_loop().run_in_executor(None, xp.run, job)
    finally:
        xp.abort()  # ends the thread early when this task is cancelled
    if result is None:
        var.error = xp.error
        return False
    var.connect_ms, var.ttfb_ms, speed, err = result
    if err:
        # xray knows why there is no tunnel; once there is one, its log is only noise
        var.error = err if var.connect_ms >= 0 else xp.error or err
        return False
    var.speed_mbps = speed
    var.alive = True
    return True


async def _run_limited(jobs: list, limit: int):
    """Await coroutines, at most *limit* at a time. None is left running after an error or cancel."""
    sem = asyncio.Semaphore(limit)

    async def one(job):
        async with sem:
            return await job

    tasks = [asyncio.ensure_future(one(j)) for j in jobs]
    try:
        return await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for j in jobs:
            j.close()  # those that never started


def _explain_error(err: str, sni: str) -> str:
    """Plain words for the error of a test."""
    m = re.match(r"(?:ws|probe-http|http|cf-origin|bad status code)[-:](\d{3})\b", err)
    code = m.group(1) if m else ""
    if code in ("403", "421"):
        return f"HTTP {code}: Cloudflare refuses this SNI and Host, or the domain is not on Cloudflare"
    if code in ("502", "520", "521", "522", "523", "525", "526", "530"):
        return f"HTTP {code}: Cloudflare cannot reach your server"
    if err.startswith("ws-") and code:
        return f"HTTP {code} instead of a WebSocket: check path, host and server"
    if err.startswith("bad status") and code:
        return f"HTTP {code} from the server: check path, host and mode"
    if err.startswith("tls-cert") or "failed to verify certificate" in err:
        return f"the certificate is not valid for {sni} ({err.split(': ', 1)[-1]})"
    if "REALITY: processed invalid" in err:
        return "the REALITY key, short ID or SNI is wrong, or xray is older than the server"
    if err.startswith(("ws-close", "closed by", "vless-bad")):
        return f"the server closed the tunnel ({err}): check the user ID"
    return err


def _set_stage(xst: XrayTestState, name: str, status: str, label: str = ""):
    for stage in xst.pipeline_stages:
        if stage["name"] == name:
            stage["status"] = status
    if label:
        xst.phase_label = label


async def _run_variations(xst: XrayTestState, variations: List[XrayVariation], limit: int):
    """Test variations; each is added to the results as soon as it is done."""
    xst.total, xst.done_count = len(variations), 0

    async def one(var: XrayVariation):
        await _test_single_variation(var, xst.xray_bin)
        xst.variations.append(var)
        xst.done_count += 1

    await _run_limited([one(v) for v in variations], limit)


async def _xray_refusal(xst: XrayTestState, var: XrayVariation) -> str:
    """Warning if xray does not accept a config that the tunnel in Python passed, else ""."""
    xp = XrayProcess(xst.xray_bin, var.config_json)
    try:
        started = await asyncio.get_running_loop().run_in_executor(None, xp.run, lambda port: True)
    finally:
        xp.abort()
    if started:
        return ""
    version = ".".join(map(str, _xray_version(xst.xray_bin)))
    return f"The server works, but Xray {version} refuses this config: {xp.error}"


async def _pipeline_preflight(xst: XrayTestState, parsed: dict, uri: str, sni: str) -> str:
    """Try the config on one edge and warn about problems. Returns the SNI to use."""
    port, tls = parsed["port"], parsed["security"] == "tls"
    ip = parsed["address"] if _is_ip(parsed["address"]) else _CF_PREFLIGHT_IPS[0]
    xst.phase_label = f"Checking {sni}:{port}..."
    lat, is_cf, err = await _tls_probe(ip, sni, 5.0, True, port, tls=tls)
    if lat <= 0 and tls:
        # Address and Host can be two domains (fronting); the other one may get through
        for alt in (parsed["host"], parsed["address"]):
            if alt and alt != sni and not _is_ip(alt):
                lat2, is_cf2, err2 = await _tls_probe(ip, alt, 5.0, True, port)
                if lat2 > 0 and is_cf2:
                    sni, lat, is_cf, err = alt, lat2, is_cf2, err2

    params = _vless_ws_params(_make_variation(parsed, uri, ip, port, sni).config_json)
    if params and lat > 0:
        # A WebSocket server rightly answers 400 or 404 to the plain request above
        err = (await _vless_ws_test(params, XRAY_QUICK_TIMEOUT))[2]
        if err:
            xst.preflight_warning = _explain_error(err, sni)
    elif lat <= 0:
        xst.preflight_warning = f"No {'TLS ' if tls else ''}connection to {_endpoint(ip, port)} as {sni} ({err})"
    elif not is_cf:
        xst.preflight_warning = f"{_endpoint(ip, port)} does not answer like Cloudflare"
    elif re.match(r"cf-origin-(403|421|5)", err):
        xst.preflight_warning = _explain_error(err, sni)
    return sni


async def _pipeline_ip_scan(xst: XrayTestState, pcfg: PipelineConfig, sni: str):
    """Stage 1: fill live_ips and live_ip_ports with the endpoints that answer."""
    parsed = pcfg.parsed
    address, port = parsed["address"], parsed["port"]
    if parsed["security"] == "reality":
        # Only this server can work, and it answers as the site it imitates
        ips, ports, validate = [address], [port], False
    else:
        ips = list(dict.fromkeys([address, *(pcfg.custom_ips or CF_TEST_IPS)]))
        ports = list(dict.fromkeys(pcfg.probe_ports or [port]))
        sni, validate = SPEED_HOST, True
        outside = sum(1 for ip in pcfg.custom_ips if not _is_cf_address(ip))
        if outside * 2 > len(pcfg.custom_ips) and not xst.preflight_warning:
            xst.preflight_warning = f"{outside} of {len(pcfg.custom_ips)} custom IPs are outside Cloudflare's ranges"

    port_text = f"port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}"
    xst.total, xst.done_count = len(ips) * len(ports), 0
    _set_stage(xst, "ip_scan", "active", f"Scanning {len(ips)} IPs on {port_text}...")
    best: Dict[str, float] = {}

    async def probe(ip: str, p: int):
        lat, is_cf, _ = await _tls_probe(ip, sni, 4.0, validate, p, tls=parsed["security"] != "none")
        xst.done_count += 1
        if lat > 0 and is_cf:
            best[ip] = min(lat, best.get(ip, lat))
            xst.live_ip_ports.setdefault(ip, []).append(p)

    await _run_limited([probe(ip, p) for ip in ips for p in ports], min(200, max(50, xst.total // 20)))
    xst.live_ips = sorted(best.items(), key=lambda x: x[1])
    if xst.live_ips:
        _set_stage(xst, "ip_scan", "done")
    elif not validate:
        _set_stage(xst, "ip_scan", "failed", f"The server {_endpoint(address, port)} does not answer")
    else:
        _set_stage(xst, "ip_scan", "failed", f"No Cloudflare IP answers on {port_text}: "
                   + ("check your IP list and ports" if pcfg.custom_ips else "check your network"))


async def _pipeline_stages(xst: XrayTestState, pcfg: PipelineConfig):
    parsed = dict(pcfg.parsed)
    tls = parsed["security"] == "tls"
    sni = _infer_orig_sni(parsed)
    if not parsed["host"] and parsed["type"] != "tcp":
        parsed["host"] = sni  # must stay the same when the SNI changes
    address, port = parsed["address"], parsed["port"]

    if parsed["security"] != "reality":
        sni = await _pipeline_preflight(xst, parsed, pcfg.uri, sni)
    await _pipeline_ip_scan(xst, pcfg, sni)
    if not xst.live_ips:
        return

    # -- Stage 2: the config as it is, on every live IP --
    _set_stage(xst, "base_test", "active", "Testing your config on the live IPs...")
    ips = [ip for ip, _ in xst.live_ips[:pcfg.max_stage2_ips]]
    if address not in ips:
        ips.insert(0, address)
    base = []
    for ip in ips:
        ports = xst.live_ip_ports.get(ip) or [port]
        base.append(_make_variation(parsed, pcfg.uri, ip, port if port in ports else ports[0], sni))
    await _run_variations(xst, base, 10)
    if tls and not xst.alive_count:
        for alt in dict.fromkeys([parsed["host"], address, SPEED_HOST, "dash.cloudflare.com", "chatgpt.com"]):
            if alt and alt != sni and not _is_ip(alt):
                xst.phase_label = f"Trying the SNI {alt}..."
                await _run_variations(xst, [_make_variation(parsed, pcfg.uri, address, port, alt)], 1)
                if xst.alive_count:
                    sni = alt
                    break
    working = sorted((v for v in xst.variations if v.alive), key=lambda v: v.connect_ms)
    xst.working_ips = list(dict.fromkeys(v.address for v in working))
    notes = [xst.preflight_warning]
    if working:  # it works, whatever the first check said
        notes = [await _xray_refusal(xst, working[0]) if working[0].native_tested else ""]
    if pcfg.custom_ips and len(xst.live_ips) > pcfg.max_stage2_ips:
        notes.append(f"Only the {pcfg.max_stage2_ips} fastest of the {len(xst.live_ips)} IPs that answer were tested")
    xst.preflight_warning = ". ".join(filter(None, notes))
    _set_stage(xst, "base_test", "done" if working else "failed")

    # -- Stage 3: other settings. If nothing works yet, fragments may still get through --
    snis = [sni]
    if tls:
        # Cloudflare wants an SNI from the zone of the Host, so that one comes first
        snis += [s for s in dict.fromkeys([parsed["host"], _infer_orig_sni(parsed)])
                 if s and s != sni and not _is_ip(s)]
    more = generate_pipeline_variations(
        parsed, pcfg.uri, xst.working_ips or [ip for ip, _ in xst.live_ips[:20]],
        snis, pcfg.frag_preset,
        pcfg.max_expansion, xst.live_ip_ports, tuple(v.key for v in xst.variations))
    if more:
        _set_stage(xst, "expansion", "active", "Testing other settings...")
        await _run_variations(xst, more, 20)
        _set_stage(xst, "expansion", "done")
    else:
        _set_stage(xst, "expansion", "skipped")

    # -- Extra checks, on the rows that will be exported --
    best = _best_variations(xst, xst.keep)
    if best and (xst.check_udp or xst.check_censorship):
        xst.total, xst.done_count = len(best), 0
        _set_stage(xst, "checks", "active", "Checking UDP and blocked sites...")
        await _run_limited([_check_variation(xst, v) for v in best], 5)
        _set_stage(xst, "checks", "done")


async def _check_variation(xst: XrayTestState, var: XrayVariation):
    """Try UDP and a commonly blocked site through a working variation."""
    def job(port: int) -> Tuple[Optional[bool], Optional[bool]]:
        return (test_udp_probe(port) if xst.check_udp else None,
                test_censorship_probe(port) if xst.check_censorship else None)

    xp = XrayProcess(xst.xray_bin, var.config_json)
    try:
        var.udp_ok, var.censorship_ok = await asyncio.get_running_loop().run_in_executor(
            None, xp.run, job) or (None, None)
    finally:
        xp.abort()
    if xp.error and var.udp_ok is None and var.censorship_ok is None:
        xst.message = f"Checks failed: {xp.error}"
    xst.done_count += 1


def _best_variations(xst: XrayTestState, top: int = 0) -> List[XrayVariation]:
    """The best working variation of each endpoint, best first (top 0 = all).

    One without a fragment is preferred, because a URI cannot carry fragments."""
    _xray_calc_scores(xst)
    best: Dict[tuple, XrayVariation] = {}
    for v in sorted((v for v in xst.variations if v.alive), key=lambda v: (bool(v.fragment), -v.score)):
        best.setdefault((v.address, v.port), v)
    rows = sorted(best.values(), key=lambda v: -v.score)
    return rows[:top] if top > 0 else rows


async def xray_pipeline_test(xst: XrayTestState, pcfg: PipelineConfig):
    """Progressive pipeline for testing one proxy config.

    Stage 1: IP Scan    -- which Cloudflare IPs answer
    Stage 2: Base Test  -- the config as it is, on the live IPs
    Stage 3: Expansion  -- fragments, SNIs and modes on the working IPs
    """
    xst.start_time = time.monotonic()
    if xst.check_udp or xst.check_censorship:
        xst.pipeline_stages.append({"name": "checks", "label": "Extra Checks", "status": "pending"})
    # Left over after a crash. Younger files may belong to a second cfray
    for stale in globmod.glob(os.path.join(XRAY_TMP_DIR, "xray_*.json*")):
        try:
            if time.time() - os.path.getmtime(stale) > 86400:
                os.remove(stale)
        except OSError:
            pass

    ended = "failed"
    try:
        await _pipeline_stages(xst, pcfg)
        n = xst.alive_count
        if n:
            xst.phase_label = f"Done: {n} of {len(xst.variations)} variations work"
        elif xst.variations:
            sni = xst.variations[0].sni  # other SNIs are long shots, their errors say little
            err, _ = Counter(v.error for v in xst.variations if v.sni == sni).most_common(1)[0]
            xst.phase_label = f"Nothing works: {_explain_error(err, sni)}"
            if xst.preflight_warning in xst.phase_label:
                xst.preflight_warning = ""  # do not say it twice
    except asyncio.CancelledError:
        ended = "interrupted"
        xst.interrupted = True
        xst.phase_label = f"Stopped. {xst.alive_count} of {len(xst.variations)} tested variations work"
        raise
    except Exception as e:
        _dbg(f"pipeline: {traceback.format_exc()}")
        xst.phase_label = _clean(f"Internal error: {type(e).__name__}: {e}")
    finally:
        for stage in xst.pipeline_stages:
            stage["status"] = {"active": ended, "pending": "skipped"}.get(stage["status"], stage["status"])
        _xray_calc_scores(xst)
        xst.best_speed = max([0.0, *(v.speed_mbps for v in xst.variations if v.alive)])
        xst.end_time = time.monotonic()
        xst.finished = True


# A name with at least one dot whose last label starts with a letter, so that
# "23ms", "45.2" or "FRA" in an address list are not taken for host names.
_HOST_RE = re.compile(r"(?:\w(?:[\w-]*\w)?\.)+[^\W\d_][\w-]*\w\.?")
_HOST_KEYS = ("domain", "host", "address", "ipv4", "ip", "ipv6")
MAX_CIDR_ADDRESSES = 10_000  # taken from the CIDR ranges of one address list
MAX_SUBNET_ADDRESSES = 1 << 22  # for --subnets (all of Cloudflare is 1.5 million)
SUB_MAX_BYTES = 20_000_000
SUB_MAX_SECONDS = 60


def _parse_address(text: str) -> Tuple[str, int]:
    """'1.2.3.4', 'a.com:8443', '[2606::1]:443' -> (host, port), port 0 = not given.

    ValueError if it is neither an IP address nor a domain name."""
    if "/" in text:
        raise ValueError("not an address")
    host, port = _split_hostport(text)
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if len(host) > 253 or not _HOST_RE.fullmatch(host):
            raise ValueError("not an address") from None
    return host, port if "]:" in text or text.count(":") == 1 else 0


def _join_hostport(host: str, port: int) -> str:
    """Opposite of _parse_address."""
    if not port:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _is_link(text: str) -> bool:
    return text.strip()[:8].lower() in ("vless://", "vmess://")


def _json_items(node):
    """Yield the proxy links, address objects and list strings of any JSON document."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from _json_items(item)
    elif isinstance(node, dict):
        links = [v for v in node.values() if isinstance(v, str) and _is_link(v)]
        yield from links
        if not links and any(isinstance(node.get(k), str) for k in _HOST_KEYS):
            yield node
        else:
            for item in node.values():
                if isinstance(item, (dict, list)):
                    yield from _json_items(item)


def _json_entries(text: str) -> Optional[list]:
    """_json_items of a JSON object or list, None if *text* is something else."""
    if not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return list(_json_items(json.loads(text)))
    except (ValueError, RecursionError):
        return None


def _json_address(item) -> Tuple[str, str, int]:
    """(name, ip, port) of a string or address object; name and ip may be ''."""
    values = [item] if isinstance(item, str) else []
    if isinstance(item, dict):
        for key in _HOST_KEYS:
            value = item.get(key)
            values += value if isinstance(value, list) else [value]
    name = ip = ""
    port = 0
    for value in values:
        try:
            host, p = _parse_address(value.strip()) if isinstance(value, str) else ("", 0)
        except ValueError:
            continue
        port = port or p
        if host and _is_ip(host):
            ip = ip or host
        else:
            name = name or host
    if isinstance(item, dict) and str(item.get("port", "")).isdigit():
        port = port or int(item["port"])
    return name, ip, port if port <= 65535 else 0


def _report_skipped(what: str, problems: List[str]):
    if problems:
        more = f" and {len(problems) - 3} more" if len(problems) > 3 else ""
        print(_clean(f"  Skipped {len(problems)} {what}: {'; '.join(problems[:3])}{more}"))


def _parse_configs(text: str) -> List[ConfigEntry]:
    """Configs in a JSON document, a base64 subscription or a plain list of links."""
    items = _json_entries(text)
    is_json = items is not None
    if items is None:
        if "://" not in text:
            try:
                decoded = _b64_decode(text).decode("utf-8", errors="replace")
                if "://" in decoded:
                    text = decoded.lstrip("\ufeff")
            except ValueError:
                pass
        items = text.split("\n")
    out: List[ConfigEntry] = []
    problems: List[str] = []
    for i, item in enumerate(items, 1):
        if isinstance(item, str):
            item = item.strip()
            if not item or item.startswith(("#", "//", ";")):
                continue
            entry = parse_config(item)
            if entry:
                out.append(entry)
                continue
        if is_json:
            name, ip, port = _json_address(item)
            if name or ip:
                out.append(ConfigEntry(address=name or ip, name=f"d-{i}", ip=ip, port=port or 443))
                continue
        try:
            _parse_uri(item if isinstance(item, str) else "")
        except ValueError as e:
            problems.append(f"{'entry' if is_json else 'line'} {i} ({e})")
    _report_skipped("unusable entries", problems)
    return out


def _read_input(path: str) -> Optional[str]:
    try:
        return _read_text(path)
    except (OSError, ValueError) as e:  # ValueError: NUL character in the name
        print(_clean(f"  Error: cannot read {path}: {getattr(e, 'strerror', None) or e}"))
        return None


def load_input(path: str) -> List[ConfigEntry]:
    text = _read_input(path)
    return _parse_configs(text) if text is not None else []


def _url_label(url: str) -> str:
    """Host name of a subscription URL. The rest often holds a secret token, so
    only this part may be shown, logged or used in file names."""
    try:
        return _clean(urllib.parse.urlsplit(url).hostname or "subscription")
    except ValueError:
        return "subscription"


def fetch_sub(url: str) -> List[ConfigEntry]:
    """Fetch configs from a subscription URL (plain, base64 or JSON)."""
    url = url.strip()
    if not url.lower().startswith(("http://", "https://")):
        print("  Error: a subscription address must start with http:// or https://")
        return []
    label = _url_label(url)
    _dbg(f"Fetching subscription from {label}")
    deadline = time.monotonic() + SUB_MAX_SECONDS
    raw = b""
    error = ""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            while not error:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > SUB_MAX_BYTES:
                    error = f"larger than {SUB_MAX_BYTES // 1_000_000} MB"
                elif time.monotonic() > deadline:
                    error = f"not finished after {SUB_MAX_SECONDS} seconds"
            size = resp.headers.get("Content-Length", "")
            if not error and size.isdigit() and len(raw) < int(size):
                print("  Warning: the connection broke, only a part of the subscription arrived")
    except urllib.error.HTTPError as e:
        error = f"HTTP {e.code} {http.client.responses.get(e.code, '')}"
    except urllib.error.URLError as e:
        error = str(e.reason)
    except (OSError, http.client.HTTPException, ValueError) as e:
        # The text of some of these errors contains the URL
        error = "timed out" if isinstance(e, socket.timeout) else type(e).__name__
    if error:
        _dbg(f"Subscription failed: {error}")
        print(_clean(f"  Error: cannot load the subscription from {label}: {error}"))
        return []
    configs = _parse_configs(raw.decode("utf-8-sig", errors="replace"))
    _dbg(f"Subscription loaded: {len(configs)} configs")
    return configs


def template_error(template: str) -> str:
    """Why a --template cannot be used, '' if it is fine."""
    try:
        _parse_uri(template)
        return ""
    except ValueError as e:
        return str(e)


def generate_from_template(template: str, addresses: List[str]) -> List[ConfigEntry]:
    """One config per address: the template with its server address (or the
    placeholder {ip}) replaced, and its port too if the address has one."""
    template = template.strip()
    parsed = parse_full(template)
    if not parsed:
        return []
    # Clients take a missing SNI or Host from the server address. That domain is
    # replaced here, so write it down.
    domain = parsed["address"] if _HOST_RE.fullmatch(parsed["address"]) else ""
    extra = {}
    if domain and not parsed["sni"] and parsed["security"] in ("tls", "reality"):
        extra["sni"] = domain
    if not parsed["host"] and parsed["type"] in ("ws", "httpupgrade", "xhttp", "h2", "http"):
        if domain or parsed["sni"]:
            extra["host"] = domain or parsed["sni"]
    vmess = parsed["protocol"] == "vmess"
    if vmess:
        obj = json.loads(_b64_decode(template[8:].partition("#")[0]).decode("utf-8", errors="replace"))
        obj.update(extra)
    else:
        body, _, query = template[8:].partition("#")[0].partition("?")
        user, _, server = body.partition("@")
        query = "&".join([query] * bool(query) + [
            f"{k}={urllib.parse.quote(v, safe='')}" for k, v in extra.items()])
        rest = "".join(server.partition("/")[1:]) + (f"?{query}" if query else "")
    out = []
    seen = set()
    for i, addr in enumerate(addresses, 1):
        try:
            host, port = _parse_address(addr.strip())
        except ValueError:
            continue
        port = port or parsed["port"]
        if (host, port) in seen:
            continue
        seen.add((host, port))
        name = f"cfg-{i}-{host}"
        if vmess:
            obj.update(add=host, port=str(port), ps=name)
            uri = "vmess://" + base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()
        else:
            uri = f"vless://{user}@{_join_hostport(host, port)}{rest.replace('{ip}', host)}#{name}"
        out.append(ConfigEntry(address=host, name=name, original_uri=uri,
                               port=_probe_port({"port": port, "security": parsed["security"]})))
    return out


def _cidr_addresses(net, limit: int) -> List[str]:
    """Host addresses of a network; a random selection if there are more than *limit*."""
    first, last = int(net.network_address), int(net.broadcast_address)
    if net.version == 4 and net.prefixlen < 31:
        first, last = first + 1, last - 1
    if last - first < limit:
        picks = range(first, last + 1)
    else:
        picks = sorted({random.randint(first, last) for _ in range(limit)})
    make = type(net.network_address)
    return [str(make(n)) for n in picks]


def load_addresses(path: str) -> List[str]:
    """Load the addresses for a template: IPs, domains, either with :port, and CIDR
    ranges, several per line, or JSON. '#' starts a comment."""
    text = _read_input(path)
    if text is None:
        return []
    entries = _json_entries(text)
    rows = text.split("\n") if entries is None else entries
    out: Dict[str, None] = {}  # keeps the order, drops duplicates
    room = MAX_CIDR_ADDRESSES
    problems: List[str] = []
    for i, row in enumerate(rows, 1):
        if isinstance(row, dict):
            name, ip, port = _json_address(row)
            row = _join_hostport(ip or name, port) if ip or name else "?"
        elif _is_link(row):
            entry = parse_full(row)
            row = _join_hostport(entry["address"], entry["port"]) if entry else "?"
        row = row.split("#", 1)[0].strip()
        if not row or row.startswith(("//", ";")):
            continue
        ips: List[str] = []
        names: List[str] = []
        for token in re.split(r"[\s,;|]+", row):
            try:
                net = ipaddress.ip_network(token, strict=False) if "/" in token else None
            except ValueError:
                net = None
            if net is not None and net.num_addresses == 1:
                token = str(net.network_address)
            elif net is not None:
                found = _cidr_addresses(net, room)
                room -= len(found)
                if len(found) < net.num_addresses - 2:
                    print(f"  {net} is large: using {len(found):,} random addresses of it "
                          f"(at most {MAX_CIDR_ADDRESSES:,} per list; --find-clean scans whole ranges)")
                ips += found
                continue
            try:
                host, port = _parse_address(token)
            except ValueError:
                continue
            (ips if _is_ip(host) else names).append(_join_hostport(host, port))
        # A name next to an IP is a label or a CSV column, not another address
        out.update(dict.fromkeys(ips or names))
        if not ips and not names:
            problems.append(f"{'line' if entries is None else 'entry'} {i}")
    _report_skipped("entries without an address", problems)
    return list(out)


def load_subnets(spec: str) -> Tuple[List[str], List[str]]:
    """Read --subnets: a file or a comma-separated list of IPv4 CIDR ranges.

    Returns (usable ranges, reasons why others were ignored)."""
    text = spec
    if os.path.isfile(spec):
        try:
            text = _read_text(spec)
        except OSError as e:
            return [], [f"cannot read {spec}: {e.strerror}"]
    nets: List[str] = []
    problems: List[str] = []
    total = 0
    for line in text.split("\n"):
        for item in re.split(r"[\s,;]+", line.split("#", 1)[0].strip()):
            if not item:
                continue
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                problems.append(f"'{item}' is not a CIDR range"
                                + (" or an existing file" if item == spec else ""))
                continue
            if net.version == 6:
                problems.append(f"{net}: IPv6 ranges are too large to scan")
            elif total + net.num_addresses > MAX_SUBNET_ADDRESSES:
                problems.append(f"{net}: more than {MAX_SUBNET_ADDRESSES:,} addresses in total")
            else:
                total += net.num_addresses
                nets.append(str(net))
    return nets, problems


def _split_to_24s(subnets: List[str]) -> list:
    """Split IPv4 CIDR subnets into blocks of at most /24, without overlaps."""
    nets = []
    for sub in subnets:
        try:
            nets.append(ipaddress.IPv4Network(sub.strip(), strict=False))
        except ValueError:
            continue
    blocks = []
    for net in ipaddress.collapse_addresses(nets):
        if net.prefixlen <= 24:
            blocks.extend(net.subnets(new_prefix=24))
        else:
            blocks.append(net)
    return blocks


def generate_cf_ips(subnets: List[str], sample_per_24: int = 0) -> List[str]:
    """Generate IPs from CIDR subnets. sample_per_24=0 means all hosts."""
    blocks = _split_to_24s(subnets)
    random.shuffle(blocks)
    ips: List[str] = []
    for net in blocks:
        prefix, _, first = str(net.network_address).rpartition(".")
        hosts = range(int(first), int(first) + net.num_addresses)
        if net.prefixlen < 31:
            hosts = hosts[1:-1]
        if 0 < sample_per_24 < len(hosts):
            hosts = random.sample(hosts, sample_per_24)
        ips.extend([f"{prefix}.{h}" for h in hosts])
    return ips


async def _connect(ip: str, port: int, limit: float, **tls):
    """asyncio.open_connection with a time limit."""
    try:
        return await asyncio.wait_for(asyncio.open_connection(ip, port, **tls), limit)
    except Exception as e:
        # Its traceback and the connection keep each other alive, with a TLS buffer of
        # 256 KB. A scan with many failed handshakes would fill the memory.
        e.__traceback__ = None
        raise


async def _tls_probe(
    ip: str, sni: str, timeout: float, validate: bool = True, port: int = 443,
    tls: bool = True,
) -> Tuple[float, bool, str]:
    """TLS (or plain TCP) probe with optional Cloudflare header validation.
    Returns (latency_ms, is_cloudflare, error)."""
    w = None
    err = ""
    try:
        opts = {"ssl": _ssl_context(verify=False), "server_hostname": sni} if tls else {}
        t0 = time.monotonic()
        r, w = await _connect(ip, port, timeout, **opts)
        ms = max((time.monotonic() - t0) * 1000, 0.01)
        if not validate:
            return ms, True, ""
        head = b""
        try:
            w.write(f"GET / HTTP/1.1\r\nHost: {_clean(sni)}\r\nConnection: close\r\n\r\n".encode())
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=min(timeout, 3))
        except asyncio.IncompleteReadError as e:
            head = e.partial
        except (OSError, asyncio.TimeoutError, asyncio.LimitOverrunError):
            pass
        text = head.decode("latin-1").lower()
        is_cf = "\nserver: cloudflare" in text or "\ncf-ray:" in text
        m = re.match(r"http/\S+ ([45]\d\d)", text)
        if is_cf and m:
            err = f"cf-origin-{m.group(1)}"
        return ms, is_cf, err
    except asyncio.TimeoutError:
        return -1, False, "timeout"
    except (OSError, ValueError) as e:  # ValueError: a name that cannot be an SNI
        return -1, False, _clean(str(e))[:60] or type(e).__name__
    finally:
        if w:
            w.transport.abort()  # do not wait for a peer that never closes


def _cap_sockets(workers: int) -> int:
    """How many connections may be open at once; raises the limit if possible.

    Without this, "too many open files" makes good IPs look dead."""
    reserve = 60  # log, result files, event loop, DNS
    if sys.platform == "win32":
        return min(workers, 512 - reserve)  # limit of select()
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        unlimited = resource.RLIM_INFINITY
        want = workers + reserve
        if soft != unlimited and soft < want:
            raised = want if hard == unlimited else min(want, hard)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (raised, hard))
                soft = raised
            except (ValueError, OSError):
                pass
        if soft != unlimited:
            return max(1, min(workers, soft - reserve))
    except (ImportError, OSError):
        pass
    return workers


async def _pool(func, items, workers: int):
    """Await func(item) for all items, *workers* at a time."""
    todo = iter(items)

    async def worker():
        for item in todo:
            await func(item)

    tasks = [asyncio.ensure_future(worker()) for _ in range(max(1, workers))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()


async def _probe_pool(func, items, workers: int):
    """Like _pool, but with fewer workers while the CPU cannot keep up.

    Hundreds of TLS handshakes at once keep a CPU busy for seconds. That time would
    count as latency of the IPs, and good IPs would time out."""
    todo = iter(items)
    tasks = set()
    limit = min(50, max(1, workers))
    empty = False

    async def worker():
        nonlocal empty
        for item in todo:
            await func(item)
            if len(tasks) > limit:
                return
        empty = True

    try:
        while tasks or not empty:
            while len(tasks) < limit and not empty:
                task = asyncio.ensure_future(worker())
                tasks.add(task)
                task.add_done_callback(tasks.discard)
            start = time.monotonic()
            await asyncio.sleep(0.05)
            if time.monotonic() - start < 0.07:
                limit = min(workers, limit + limit // 4 + 1)
            else:
                limit = max(min(10, workers), limit * 2 // 3)
    finally:
        for t in tasks:
            t.cancel()


async def _in_threads(func, items, workers: int, progress=None):
    """Run the blocking func(item) for all items without blocking the event loop.

    Daemon threads, not an executor: the program must be able to exit while a
    DNS or HTTP request still hangs."""
    todo = deque(items)

    def work():
        while True:
            try:
                item = todo.popleft()
            except IndexError:
                return
            func(item)

    threads = [threading.Thread(target=work, daemon=True)
               for _ in range(min(workers, len(todo)))]
    for t in threads:
        t.start()
    try:
        while any(t.is_alive() for t in threads):
            if progress:
                progress()
            await asyncio.sleep(0.05)
    finally:
        todo.clear()


@dataclass
class CleanScanState:
    """State for clean IP scanning progress."""
    total: int = 0
    done: int = 0
    found: int = 0
    interrupted: bool = False
    results: List[Tuple[str, float]] = field(default_factory=list)  # top 20 for display
    all_results: List[Tuple[str, float]] = field(default_factory=list)  # full reference
    start_time: float = 0.0


async def scan_clean_ips(
    ips: List[str],
    sni: str = "speed.cloudflare.com",
    workers: int = 500,
    timeout: float = 3.0,
    validate: bool = True,
    cs: Optional[CleanScanState] = None,
    ports: Optional[List[int]] = None,
) -> List[Tuple[str, float]]:
    """Scan IPs for TLS + optional CF validation. Returns [(addr, latency_ms)] sorted.
    addr is 'ip' for port 443, or 'ip:port' for other ports.
    When cancelled it returns what was found so far."""
    ports = ports or [443]
    cs = cs or CleanScanState()
    results: List[Tuple[str, float]] = []
    cs.all_results = results
    cs.results = []
    cs.total = len(ips) * len(ports)
    cs.done = cs.found = 0
    cs.start_time = time.monotonic()

    def probes():
        # In portions: a list of all 3 million probes would need 300 MB
        for i in range(0, len(ips), 10_000):
            part = [(ip, port) for ip in ips[i:i + 10_000] for port in ports]
            random.shuffle(part)
            yield from part

    async def probe(target: Tuple[str, int]):
        if cs.interrupted:
            return
        ip, port = target
        try:
            lat, is_cf, _err = await _tls_probe(ip, sni, timeout, validate, port)
        except Exception as e:
            _dbg(f"CLEAN: probe {ip}:{port} failed: {type(e).__name__}: {e}")
            lat, is_cf = -1, False
        if lat > 0 and is_cf:
            results.append((_endpoint(ip, port), lat))
            cs.found += 1
            if len(cs.results) < 20 or lat < cs.results[-1][1]:
                cs.results = sorted(cs.results + results[-1:], key=lambda x: x[1])[:20]
        cs.done += 1

    try:
        await _probe_pool(probe, probes(), min(_cap_sockets(workers), max(1, cs.total)))
    except asyncio.CancelledError:
        pass
    return sorted(results, key=lambda x: x[1])


def load_configs_from_args(args) -> Tuple[List[ConfigEntry], str]:
    """Load configs based on CLI args. Returns (configs, source_label)."""
    if args.sub:
        return fetch_sub(args.sub), _url_label(args.sub)
    if args.template:
        addrs = load_addresses(args.input)
        return generate_from_template(args.template, addrs), f"{args.input} ({len(addrs)} addresses)"
    return load_input(args.input), args.input


def parse_size(s: str) -> int:
    """'1.5MB', '500 KB', '2G' or '1000' -> bytes. ValueError if invalid."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(?:([KMG])B?|B)?", s.strip().upper(), re.ASCII)
    size = int(float(m.group(1)) * {None: 1, "K": 1e3, "M": 1e6, "G": 1e9}[m.group(2)]) if m else 0
    if size < 1:
        raise ValueError(f"'{s.strip()}' is not a size such as 500KB or 5MB")
    return size


def parse_rounds_str(s: str) -> List[RoundCfg]:
    """'1MB:200,5MB:50' -> rounds. ValueError if any part is malformed."""
    out = []
    for part in s.split(","):
        size, colon, keep = part.partition(":")
        keep = keep.strip()
        if not colon or not (keep.isascii() and keep.isdigit()) or int(keep) < 1:
            raise ValueError(f"'{part.strip()}' is not SIZE:COUNT, e.g. 5MB:50")
        out.append(RoundCfg(parse_size(size), int(keep)))
    return out


def find_config_files() -> List[Tuple[str, str, int]]:
    """Find config files in cwd. Returns [(path, type, count)]."""
    results = []
    for pat in ("*.txt", "*.json", "*.conf", "*.lst"):
        for p in globmod.glob(pat):
            try:
                if not os.path.isfile(p) or os.path.getsize(p) > 100_000_000:
                    continue
                text = _read_text(p)
            except OSError:
                continue
            kind = "configs"
            count = len(re.findall(r"^\s*(?:vless|vmess)://", text, re.M | re.I))
            # Other JSON objects (package.json, ...) are not address lists
            if not count and re.match(r'\s*(?:\[|\{\s*"data"\s*:)', text):
                kind = "json"
                count = sum(1 for item in _json_entries(text) or []
                            if isinstance(item, str) and _is_link(item) or any(_json_address(item)))
            if count:
                results.append((p, kind, count))
    results.sort(key=lambda x: x[2], reverse=True)
    return results


def _lookup(name: str, use_doh: bool) -> str:
    """IP address of a host name (IPv4 if it has one), '' if it cannot be resolved."""
    if use_doh:
        found = resolve_doh(name)
        if found:
            return found[0]
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (OSError, ValueError):  # ValueError: not a possible domain name
        return ""
    infos.sort(key=lambda info: info[0] != socket.AF_INET)
    return infos[0][4][0] if infos else ""


def _endpoint(ip: str, port: int) -> str:
    """Key of a result: the IP, with the port only if that is not 443."""
    return ip if port == 443 else _join_hostport(ip, port)


async def resolve_all(st: State, workers: int = 50):
    """Resolve all names, then group the configs by endpoint (IP and port)."""
    tty = sys.stdout is not None and sys.stdout.isatty()  # None: closed by the caller
    found: Dict[str, str] = {}
    names = []
    for c in st.configs:
        if not c.ip:
            if _is_ip(c.address):
                c.ip = c.address
            elif c.address not in found:
                found[c.address] = ""
                names.append(c.address)
    use_doh = st.use_doh and bool(names)
    if use_doh:
        probe: List[str] = []
        await _in_threads(lambda name: probe.extend(resolve_doh(name)), ["one.one.one.one"], 1)
        if not probe:
            print("  DNS over HTTPS (1.1.1.1) cannot be reached: using the system DNS")
            use_doh = False
    done: List[str] = []

    def resolve(name: str):
        found[name] = _lookup(name, use_doh)
        done.append(name)

    def progress():
        if tty:
            _w(f"\r  Resolving DNS... {len(done)}/{len(names)}  ")
            _fl()

    await _in_threads(resolve, names, workers, progress)
    if tty and names:
        _w("\r" + A.EL)
    for c in st.configs:
        c.ip = c.ip or found[c.address]
        if c.ip:
            st.ip_map[_endpoint(c.ip, c.port)].append(c)
        else:
            st.unresolved.append(c)
    st.ips = list(st.ip_map)
    for label, group in st.ip_map.items():
        st.res[label] = Result(
            ip=label,
            addr=group[0].ip,
            port=group[0].port,
            domains=[c.address for c in group],
            uris=[c.original_uri for c in group if c.original_uri],
        )
    print(f"  {len(st.configs)} configs -> {len(st.ips)} different IPs")
    missing = [n for n in names if not found[n]]
    if missing:
        more = f" and {len(missing) - 5} more" if len(missing) > 5 else ""
        print(_clean(f"  {len(missing)} name(s) without an IP address: {', '.join(missing[:5])}{more}"))


H2_HOST = "www.cloudflare.com"  # speed.cloudflare.com itself never offers HTTP/2


async def _drop(w: asyncio.StreamWriter):
    """Close a connection now; close() would wait for the server's TLS goodbye.
    Waits until the socket is free, or the open-file limit could be exceeded."""
    w.transport.abort()
    try:
        await w.wait_closed()
    except OSError:
        pass


async def _lat_one(
    ip: str, sni: str, timeout: float, measure_jitter: bool = False,
    port: int = 443, probe_h2: bool = False,
) -> Tuple[float, float, str, bool, float, float]:
    """Returns (TCP ms, TCP+TLS ms, error, HTTP/2 offered, jitter ms, loss %)."""

    async def connect(limit: float, **tls) -> Tuple[float, bool]:
        t0 = time.monotonic()
        _, w = await _connect(ip, port, limit, **tls)
        ms = (time.monotonic() - t0) * 1000
        ssl_obj = w.get_extra_info("ssl_object")
        h2 = bool(ssl_obj) and ssl_obj.selected_alpn_protocol() == "h2"
        await _drop(w)
        return ms, h2

    tcp = -1.0
    stage = "tcp"
    try:
        tcp, _ = await connect(timeout)
        stage = "tls"
        tls, _ = await connect(timeout, ssl=_ssl_context(False), server_hostname=sni)
    except asyncio.TimeoutError:
        return tcp, -1, f"{stage}-timeout", False, 0.0, 0.0
    except Exception as e:
        return tcp, -1, f"{stage}:{str(e)[:50] or type(e).__name__}", False, 0.0, 0.0
    h2 = False
    if probe_h2:
        try:
            _, h2 = await connect(timeout, ssl=_ssl_context(False, ("h2", "http/1.1")),
                                  server_hostname=H2_HOST)
        except (asyncio.TimeoutError, OSError):
            pass
    jitter = loss = 0.0
    if measure_jitter:
        pings = []
        for _ in range(4):
            try:
                pings.append((await connect(max(timeout / 2, 1.5)))[0])
            except (asyncio.TimeoutError, OSError):
                loss += 25.0
        jitter = statistics.pstdev(pings) if pings else 0.0
    return tcp, tls, "", h2, jitter, loss


async def phase1(st: State, workers: int, timeout: float):
    st.phase = "latency"
    st.phase_label = "Testing latency"
    st.total = len(st.ips)
    st.done_count = 0

    async def go(ip: str):
        if st.interrupted:
            return
        res = st.res[ip]
        # speed.cloudflare.com as SNI: servers that are not Cloudflare's usually
        # refuse it, so they are sorted out here
        res.tcp_ms, res.tls_ms, res.error, res.h2, res.jitter, res.loss = await _lat_one(
            res.addr, SPEED_HOST, timeout, st.measure_jitter, res.port, st.probe_h2)
        res.alive = res.tls_ms > 0
        st.done_count += 1
        if res.alive:
            st.alive_n += 1
        else:
            st.dead_n += 1

    await _probe_pool(go, st.ips, min(_cap_sockets(workers), len(st.ips)))


def _is_steady(samples: List[Tuple[int, float]]) -> bool:
    """Did the download speed change by less than 10% over the last samples?"""
    recent = samples[-4:]
    speeds = [(b[0] - a[0]) / (b[1] - a[1]) for a, b in zip(recent, recent[1:]) if b[1] > a[1]]
    return len(speeds) >= 2 and statistics.stdev(speeds) < 0.10 * statistics.mean(speeds)


async def _dl_one(
    ip: str, size: int, timeout: float,
    host: str = "", path: str = "", port: int = 443,
) -> Tuple[float, float, int, str, str]:
    """Download *size* bytes, for at most *timeout* seconds.

    Returns (ttfb_ms, mbps, bytes, colo, error). The error "429:<seconds>" means
    rate-limited. A download that runs out of time still gives a speed."""
    host = host or SPEED_HOST
    path = path or f"{SPEED_PATH}?bytes={size}"
    deadline = time.monotonic() + timeout

    def fail(error: str) -> Tuple[float, float, int, str, str]:
        _dbg(f"DL {_endpoint(ip, port)} {size}: {error} host={host}")
        return -1, 0, 0, "", error

    def left(most: float) -> float:
        return max(0.01, min(most, deadline - time.monotonic()))

    w = None
    try:
        # Not verified: latency is measured the same way, and nothing here is secret
        r, w = await _connect(ip, port, left(15), ssl=_ssl_context(False), server_hostname=host)
        t_req = time.monotonic()
        # No "Connection: close": when the server closes first, asyncio may drop data
        # that arrived but was not read yet
        byte_range = "" if "bytes=" in path else f"Range: bytes=0-{size - 1}\r\n"
        w.write((
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/120\r\n"
            f"Accept: */*\r\n"
            f"{byte_range}\r\n"
        ).encode())
        try:
            head = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), left(10))).decode("latin-1")
        except asyncio.IncompleteReadError as e:
            return fail("not-http" if e.partial else "empty")
        except asyncio.LimitOverrunError:
            return fail("hdr-too-big")
        ttfb = (time.monotonic() - t_req) * 1000

        status = re.match(r"HTTP/\S+ (\d{3})", head)
        if not status:
            return fail("not-http")
        if status.group(1) == "429":
            wait = re.search(r"^retry-after:\s*(\d+)\s*$", head, re.M | re.I)
            return fail(f"429:{wait.group(1) if wait else ''}")
        if status.group(1) not in ("200", "206"):
            return fail(f"http:{status.group(1)}")
        length = re.search(r"^content-length:\s*(\d+)\s*$", head, re.M | re.I)
        if length and int(length.group(1)) < size * 0.9:
            return fail(f"short:{length.group(1)}")  # block page
        ray = re.search(r"^cf-ray:\s*\S+-([A-Z]{3})\s*$", head, re.M | re.I)

        # Small bodies arrive together with the headers, so measure from the request
        start = time.monotonic() if size >= 1_000_000 else t_req
        total = 0
        complete = timed_out = False
        # From 5 MB on, stop early once the speed is steady: it saves data
        min_samples = 5 if size >= 10_000_000 else 3
        min_bytes = min(size // 2, 20_000_000)
        samples: List[Tuple[int, float]] = []
        while not complete:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(r.read(65536), left(10))
            except asyncio.TimeoutError:
                timed_out = True
                break
            except OSError:
                break
            except AttributeError:
                continue  # Python 3.8: the server has closed, but buffered data is left
            if not chunk:
                break
            total += len(chunk)
            if size >= 5_000_000 and total >= (len(samples) + 1) * 1_000_000:
                samples.append((total, time.monotonic()))
                complete = (len(samples) >= min_samples and total >= min_bytes
                            and _is_steady(samples))
            complete = complete or total >= size
        secs = max(time.monotonic() - start, 1e-6)
        if timed_out and total < min(size, 50_000):
            return fail(f"stalled:{total}" if total else "timeout")
        if not timed_out and not complete and total < size * 0.9:
            return fail(f"short:{total}")
        mbps = total / 1_000_000 / secs
        _dbg(f"DL {_endpoint(ip, port)} {size}: OK {mbps:.2f}MB/s total={total} dt={secs:.1f}s host={host}")
        return ttfb, mbps, total, ray.group(1).upper() if ray else "", ""
    except asyncio.TimeoutError:
        return fail("timeout")
    except Exception as e:
        return fail(str(e)[:60] or type(e).__name__)
    finally:
        if w is not None:
            await _drop(w)


async def phase2_round(
    st: State,
    rcfg: RoundCfg,
    candidates: List[str],
    workers: int,
    timeout: float,
    rlim: CFRateLimiter,
):
    st.total = len(candidates)
    st.done_count = 0
    if rcfg.size >= 50_000_000:
        workers = min(workers, 6)
    elif rcfg.size >= 10_000_000:
        workers = min(workers, 8)

    async def go(ip: str):
        res = st.res[ip]
        refused = False  # speed.cloudflare.com said no to this IP
        ttfb, mbps, colo, err = -1.0, 0.0, "", ""
        for _attempt in range(2):
            # Decided here, with a free worker, and not in advance: the limit may
            # have been reached while this IP was waiting for its turn
            if CDN_FALLBACK and (refused or rlim.would_block()):
                host, path = CDN_FALLBACK
            else:
                host, path = SPEED_HOST, ""
                await rlim.acquire(st)
            if st.interrupted:
                return
            ttfb, mbps, _total, colo, err = await _dl_one(
                res.addr, rcfg.size, timeout, host, path, res.port)
            if mbps > 0 or err.startswith(("timeout", "stalled")):
                break
            if host == SPEED_HOST:
                if err.startswith("429"):
                    rlim.report_429(int(err[4:] or 60))
                refused = err.startswith(("429", "http:", "short:"))
        res.speeds.append(mbps)
        res.error = err
        if mbps > 0:
            res.best_mbps = max(res.best_mbps, mbps)
            if res.ttfb_ms < 0 or ttfb < res.ttfb_ms:
                res.ttfb_ms = ttfb
            res.colo = res.colo or colo
            st.best_speed = max(st.best_speed, mbps)
        st.done_count += 1

    await _pool(go, candidates, min(_cap_sockets(workers), max(1, len(candidates))))


def calc_scores(st: State):
    has_speed = any(r.best_mbps > 0 for r in st.res.values())
    for r in st.res.values():
        if not r.alive:
            r.score = 0
            continue
        lat = max(0, 100 - r.tls_ms / 10) if r.tls_ms > 0 else 0
        spd = min(100, r.best_mbps * 20) if r.best_mbps > 0 else 0
        ttfb = max(0, 100 - r.ttfb_ms / 5) if r.ttfb_ms > 0 else 0
        if r.best_mbps > 0:
            score = lat * 0.35 + spd * 0.50 + ttfb * 0.15
        elif has_speed:
            # Speed rounds ran but this IP wasn't tested - rank below tested ones
            score = lat * 0.35
        else:
            # No speed rounds at all (latency-only mode)
            score = lat
        if st.probe_h2 and r.h2:
            score += 5
        if st.measure_jitter:
            score -= r.loss * 0.5 + min(15.0, max(0.0, r.jitter - 10) * 0.2)
        r.score = round(min(100.0, max(0.0, score)), 1)


def sorted_alive(st: State, key: str = "score") -> List[Result]:
    alive = [r for r in st.res.values() if r.alive]
    if key == "score":
        alive.sort(key=lambda r: r.score, reverse=True)
    elif key == "latency":
        alive.sort(key=lambda r: r.tls_ms)
    elif key == "speed":
        alive.sort(key=lambda r: r.best_mbps, reverse=True)
    return alive


def sorted_all(st: State, key: str = "score") -> List[Result]:
    """Return all results: alive sorted by key, then dead at the bottom."""
    alive = sorted_alive(st, key)
    dead = [r for r in st.res.values() if not r.alive]
    dead.sort(key=lambda r: r.ip)
    return alive + dead


def draw_menu_header(cols: int) -> List[str]:
    return [
        f"{A.CYN}╔{'═' * (cols - 2)}╗{A.RST}",
        draw_box_line(f" {A.BOLD}{A.WHT}CF Config Scanner{A.RST} {A.DIM}v{VERSION}{A.RST}", cols),
        draw_box_sep(cols),
    ]


def draw_box_line(content: str, cols: int) -> str:
    # The border goes to a fixed column: some terminals draw emoji narrower than others
    return f"{A.CYN}║{A.RST}{_fit(content, cols - 2)}\033[{cols}G{A.CYN}║{A.RST}"


def draw_box_sep(cols: int) -> str:
    return f"{A.CYN}╠{'═' * (cols - 2)}╣{A.RST}"


def draw_box_bottom(cols: int) -> str:
    return f"{A.CYN}╚{'═' * (cols - 2)}╝{A.RST}"


def _draw_screen(content: List[Optional[str]]):
    """Draw a boxed screen. None is a separator, "" a blank row.

    In a small terminal the blank rows go first, then the rows above the footer."""
    cols, rows = term_size()
    room = rows - 2
    content = list(content)
    for i in range(len(content) - 1, -1, -1):
        if len(content) <= room:
            break
        if content[i] == "":
            del content[i]
    if len(content) > room:
        content[room - 2:] = content[-2:]
    _draw_frame(
        [f"{A.CYN}╔{'═' * (cols - 2)}╗{A.RST}"]
        + [draw_box_sep(cols) if c is None else draw_box_line(c, cols) for c in content]
        + [draw_box_bottom(cols)])


def _wait_key(until: float = 0) -> str:
    """Next key. '' when the window was resized or the time *until* has come."""
    size = term_size()
    with _quiet_input():
        while True:
            key = _read_key_nb(0.1)
            if key is not None:
                return key
            if term_size() != size or 0 < until <= time.monotonic():
                return ""


def _scroll(key: str, offset: int, total: int, vis: int) -> int:
    """New first row of a list after a scroll key."""
    step = {
        "j": 1, "down": 1, "k": -1, "up": -1, "n": vis, "pagedown": vis,
        "p": -vis, "pageup": -vis, "home": -total, "end": total,
    }.get(key, 0)
    return max(0, min(offset + step, total - vis))


def _form(title: str, *text: str):
    """Clear the screen and show the head of an input form."""
    _w(f"{A.CLR}{A.SHOW}\n {A.BOLD}{A.CYN}{title}{A.RST}\n")
    for line in text:
        _w(f" {A.DIM}{line}{A.RST}\n")
    _fl()


def _notice(msg: str, color: str = A.RED):
    """Show a message until a key is pressed."""
    text = "\n ".join(_clean(line) for line in msg.split("\n"))
    _w(f"\n {color}{text}{A.RST}\n")
    _pause("Press any key to go back...")


async def _run_live(coro, draw, on_stop):
    """Await a scan while redrawing its screen. Ctrl+C stops the scan only.

    Returns the result, or None if the scan was stopped."""
    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(coro)
    ending = False

    def _sig(sig, frame):
        nonlocal ending
        ending = ending or sig != signal.SIGINT
        on_stop()
        loop.call_soon_threadsafe(task.cancel)

    old = signal.signal(signal.SIGINT, _sig)
    old_term = _signals_on(_sig, ("SIGTERM", "SIGHUP"))
    try:
        with _quiet_input():
            while not task.done():
                if draw:
                    try:
                        draw()
                    except Exception as e:  # a display fault must not end a long scan
                        _dbg(f"draw failed: {e!r}")
                await asyncio.wait([task], timeout=0.3)
        if ending:
            # Not in _sig: an exit in the middle of the event loop can leave tasks that never end
            sys.exit(143)
        return None if task.cancelled() else task.result()
    finally:
        task.cancel()
        signal.signal(signal.SIGINT, old)
        for sig, handler in old_term.items():
            signal.signal(sig, handler)
        _flush_stdin()  # keys typed during the scan are not commands


def _help_show_page(title: str, content: List[str]):
    """Show a scrollable text page until the user goes back."""
    offset = 0
    while True:
        _, rows = term_size()
        vis = max(1, rows - 6)
        offset = _scroll("", offset, len(content), vis)
        page = content[offset:offset + vis]
        nav = f" {A.CYN}[B]{A.RST} Back"
        if len(content) > vis:
            nav += (f"  {A.CYN}[J/K ↓/↑]{A.RST} Scroll  {A.CYN}[N/P]{A.RST} Page  "
                    f"{A.DIM}{offset + 1}-{offset + len(page)} of {len(content)}{A.RST}")
        _draw_screen([f" {A.BOLD}{A.WHT}{title}{A.RST}", None, *page,
                      *[""] * (vis - len(page)), None, nav])
        key = _wait_key()
        if key in ("q", "esc", "b", "ctrl-c", "h"):
            return
        offset = _scroll(key, offset, len(content), vis)


def _help_getting_started() -> List[str]:
    linux = sys.platform == "linux"
    return [
        "",
        f" {A.BOLD}{A.CYN}What is cfray?{A.RST}",
        "   A tool for VLESS/VMess configs behind Cloudflare. It",
        "   finds the Cloudflare IPs that work best on your line,",
        "   tests configs, and can install an Xray server.",
        "",
        f" {A.BOLD}{A.CYN}How to start{A.RST}",
        f"   {A.WHT}Menu:{A.RST}         python3 scanner.py",
        f"   {A.WHT}No menu:{A.RST}      python3 scanner.py -i file.txt --no-tui",
        f"   {A.WHT}All options:{A.RST}  python3 scanner.py --help",
        "",
        f" {A.BOLD}{A.CYN}What a scan does{A.RST}",
        f"   {A.WHT}1.{A.RST} Resolves the addresses in your configs to IPs",
        f"   {A.WHT}2.{A.RST} Measures TCP + TLS connection time of every IP",
        f"   {A.WHT}3.{A.RST} Speed-tests the best IPs in rounds, with bigger",
        "      downloads for fewer IPs each time",
        f"   {A.WHT}4.{A.RST} Ranks the IPs and saves your configs in that order",
        "   A scan tests the Cloudflare IP, not your server behind",
        "   it. The Xray Pipeline Test checks the whole config.",
        "",
        f" {A.BOLD}{A.CYN}Score{A.RST}",
        "   connection 35% + speed 50% + first byte 15%, at most",
        "   100. Without a speed test only the connection counts.",
        "",
        f" {A.BOLD}{A.CYN}Files in the results/ folder{A.RST}",
        f"   {A.WHT}*_results.csv{A.RST}      every working IP with all numbers",
        f"   {A.WHT}*_top50.txt{A.RST}        links of the best configs (--top N)",
        f"   {A.WHT}*_full_sorted.txt{A.RST}  links of all configs, dead ones last",
        f"   {A.WHT}*_singbox.json{A.RST}     sing-box profile",
        f"   {A.WHT}*_clash.yaml{A.RST}       Clash Meta / Mihomo profile",
        "",
        f" {A.BOLD}{A.CYN}Main menu keys{A.RST}",
        f"   {A.WHT}1-9{A.RST}  Scan a config file from this folder",
        f"   {A.WHT} s {A.RST}  Scan a subscription URL",
        f"   {A.WHT} p {A.RST}  Scan a file from another folder",
        f"   {A.WHT} t {A.RST}  One config with many addresses",
        f"   {A.WHT} f {A.RST}  Find clean Cloudflare IPs",
        f"   {A.WHT} x {A.RST}  Xray pipeline test",
        *([f"   {A.WHT} d {A.RST}  Install Xray on this server"] if linux else []),
        f"   {A.WHT} o {A.RST}  Worker proxy",
        f"   {A.WHT} w {A.RST}  WARP WireGuard profile",
        f"   {A.WHT} g {A.RST}  Local subscription server",
        f"   {A.WHT} l {A.RST}  Clean a subscription",
        f"   {A.WHT} i {A.RST}  Inspect a link",
        *([f"   {A.WHT} c {A.RST}  Connection manager"] if linux else []),
        f"   {A.WHT} h {A.RST}  This help",
        f"   {A.WHT} q {A.RST}  Quit",
        "   Esc or b goes back; at a text question use Ctrl+C.",
        "   Ctrl+C also stops a running scan and keeps its results.",
        "",
    ]


def _help_scan_modes() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}[1-9] Local files{A.RST}",
        "   Files with configs in the folder where you start cfray",
        f"   are listed: {A.WHT}.txt .json .conf .lst{A.RST}",
        "",
        f"   {A.BOLD}Text file{A.RST}, one link per line:",
        f"     {A.GRN}vless://uuid@domain:443?type=ws&security=tls#name{A.RST}",
        f"     {A.GRN}vmess://eyJ2IjoiMiIs...{A.RST}",
        f"   {A.BOLD}JSON file{A.RST}, a list of domains (tests only the IPs):",
        f'     {A.GRN}{{"data":[{{"domain":"x.ir","ipv4":"1.2.3.4"}}]}}{A.RST}',
        "",
        f" {A.BOLD}{A.CYN}[P] File from another folder{A.RST}",
        f"   {A.GRN}Example:{A.RST} /home/user/configs/my_vless.txt",
        "",
        f" {A.BOLD}{A.CYN}[S] Subscription URL{A.RST}",
        "   Plain text and base64 subscriptions both work.",
        f"   {A.GRN}python3 scanner.py --sub https://example.com/sub.txt{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}[T] Template + address list{A.RST}",
        "   You have one working config and want to try it with",
        "   many IPs: paste the config, then give a file with one",
        "   IP or domain per line. cfray puts each address into",
        "   the config and tests them all.",
        f"   {A.GRN}python3 scanner.py --template 'vless://...' -i ips.txt{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}Scan modes{A.RST}",
        *[f"   {A.WHT}{p['label'] + ':':<10}{A.RST}{len(p['round_sizes'])} rounds, {p['data']}, {p['time']}"
          for p in PRESETS.values()],
        "   With more than 50 working IPs the slowest part is left",
        "   out before the speed test. --skip-download measures",
        "   only the connection time.",
        "",
        f" {A.BOLD}{A.CYN}When Cloudflare limits the speed test{A.RST}",
        "   After too many downloads Cloudflare answers with an",
        "   error for some minutes. cfray then downloads from",
        "   cloudflaremirrors.com, through the same IPs.",
        "",
    ]


def _help_xray_test() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}What is it?{A.RST}",
        "   It connects through your config with Xray-core and so",
        "   tests the whole way: Cloudflare IP, your server and the",
        "   Internet behind it. It looks for the IP and the",
        "   settings that work best on your line.",
        "   Your server must be behind Cloudflare, or use REALITY.",
        "",
        f" {A.BOLD}{A.CYN}The three stages{A.RST}",
        f"   {A.WHT}1. IP scan{A.RST}     finds Cloudflare IPs that answer",
        f"   {A.WHT}2. Base test{A.RST}   tries your config on these IPs",
        f"   {A.WHT}3. Expansion{A.RST}   tries fragments on the working IPs, and",
        "                  with XHTTP also its other modes",
        "   Of the IPs that answer, the 120 fastest are tested.",
        "   A REALITY config connects straight to its own server,",
        "   so only that address is tested.",
        "",
        f" {A.BOLD}{A.CYN}How to use{A.RST}",
        f"   Press {A.WHT}x{A.RST} in the main menu, paste the link, answer the",
        "   questions. Or start it directly:",
        f"   {A.GRN}python3 scanner.py --xray 'vless://...'{A.RST}",
        "   Add --no-tui for plain output without questions.",
        "",
        f" {A.BOLD}{A.CYN}What are fragments?{A.RST}",
        "   The first message of a TLS connection holds the server",
        "   name. Some filters read it to block sites. Fragments",
        "   send it in small pieces, which some filters miss.",
        f"   {A.WHT}none{A.RST}    no fragments",
        f"   {A.WHT}light{A.RST}   pieces of 100-200 bytes",
        f"   {A.WHT}medium{A.RST}  2 settings, 50-200 bytes",
        f"   {A.WHT}heavy{A.RST}   3 settings, 10-300 bytes",
        f"   {A.WHT}all{A.RST}     without and with fragments (default)",
        "   A link cannot hold fragment settings. Such a result is",
        f"   also saved as a client config for {A.WHT}xray run -c FILE{A.RST},",
        "   with a SOCKS proxy on 127.0.0.1:10808.",
        "",
        f" {A.BOLD}{A.CYN}Numbers{A.RST}",
        "   VLESS over WebSocket without fragments is tested by",
        "   cfray itself: this measures delay, not speed.",
        "",
        f" {A.BOLD}{A.CYN}Xray-core{A.RST}",
        f"   Installed to {A.WHT}~/.cfray/bin/{A.RST} when it is needed. An Xray",
        "   that you installed yourself is not changed.",
        f"   {A.WHT}--xray-install{A.RST} installs it now, {A.WHT}--xray-bin{A.RST} uses yours.",
        "",
    ]


def _help_clean_finder() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}What is it?{A.RST}",
        "   Looks for Cloudflare IPs that you can reach from your",
        "   network. Such a 'clean' IP can replace the address in",
        "   a config that runs behind Cloudflare.",
        "",
        f" {A.BOLD}{A.CYN}How to use{A.RST}",
        f"   Press {A.WHT}f{A.RST} in the main menu and pick a mode:",
        *[line for m in CLEAN_MODES.values()
          for line in (f"   {A.WHT}{m['label']}{A.RST}", f"     {m['desc']}")],
        "",
        "   cfray makes a TLS connection to each IP. All modes but",
        "   Quick also check that Cloudflare answers there.",
        "",
        f" {A.BOLD}{A.CYN}Results{A.RST}",
        "   Sorted by connection time and saved to",
        f"   {A.WHT}results/clean_ips.txt{A.RST}. Press {A.WHT}t{A.RST} to put them into a",
        "   config and speed-test it on each IP.",
        "   Ctrl+C stops the search and keeps what it found.",
        "",
        f" {A.BOLD}{A.CYN}Your own ranges{A.RST}",
        "   A list, or a file with one range per line:",
        f"   {A.GRN}python3 scanner.py --find-clean --subnets 104.16.0.0/16{A.RST}",
        f"   {A.GRN}python3 scanner.py --find-clean --subnets ranges.txt{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}Without the menu{A.RST}",
        f"   {A.GRN}python3 scanner.py --find-clean --no-tui{A.RST}",
        "   Add --clean-mode MODE for another mode, --template",
        "   'vless://...' to speed-test a config on the IPs found.",
        "",
    ]


def _help_deploy() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}[D] Deploy Xray Server{A.RST}",
        "   Installs Xray on the machine where cfray runs, writes",
        "   its config, starts it as a systemd service and shows",
        "   the client links.",
        "",
        f"   {A.BOLD}You need{A.RST} a Linux server with systemd, root rights and",
        "   a free port that is open in the firewall.",
        "",
        f"   {A.BOLD}Security{A.RST}",
        f"   {A.WHT}REALITY{A.RST}  no domain needed, clients connect directly",
        f"   {A.WHT}TLS{A.RST}      needs a domain that points to the server. The",
        "            certificate comes from certbot (port 80 must",
        "            stay reachable), or you give your own",
        f"   {A.WHT}None{A.RST}     no encryption, for tests only",
        f"   {A.BOLD}Transport{A.RST}",
        "   TCP, WebSocket, gRPC or XHTTP. REALITY works with TCP,",
        "   gRPC and XHTTP. Behind Cloudflare use WebSocket, gRPC",
        "   or XHTTP with TLS.",
        "",
        "   You can add several configs, each on its own port.",
        "",
        f"   {A.BOLD}Without questions:{A.RST} give options or a link",
        f"   {A.GRN}python3 scanner.py --deploy --deploy-security reality{A.RST}",
        f"   {A.GRN}python3 scanner.py --deploy 'vless://...'{A.RST}",
        f"   {A.GRN}python3 scanner.py --deploy --deploy-security tls \\{A.RST}",
        f"   {A.GRN}  --deploy-transport ws --deploy-sni my.domain{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}[C] Connection Manager{A.RST}",
        "   Manages the Xray config on this machine.",
        f"   {A.WHT}A{A.RST}  Add an inbound (protocol + port)",
        f"   {A.WHT}V{A.RST}  View an inbound as JSON",
        f"   {A.WHT}U{A.RST}  Add a user to an inbound",
        f"   {A.WHT}X{A.RST}  Delete an inbound",
        f"   {A.WHT}S{A.RST}  Show all client links",
        f"   {A.WHT}R{A.RST}  Restart Xray",
        f"   {A.WHT}L{A.RST}  Show the Xray log",
        f"   {A.WHT}D{A.RST}  Uninstall",
        f"   {A.WHT}B{A.RST}  Back",
        "   Every change is checked. If Xray does not start with",
        "   it, the old config comes back.",
        "",
        f" {A.BOLD}{A.CYN}Uninstall{A.RST}",
        "   Removes only what cfray installed, after a question.",
        f"   {A.GRN}python3 scanner.py --uninstall{A.RST}   (--yes: do not ask)",
        "",
    ]


def _help_tools() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}[W] WARP WireGuard profile{A.RST}",
        "   Registers a free, anonymous Cloudflare WARP device and",
        f"   saves a WireGuard profile to {A.WHT}results/warp.conf{A.RST}.",
        "   The file holds a private key: do not share it.",
        f"   {A.GRN}python3 scanner.py --warp{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}[G] Local subscription server{A.RST}",
        "   Serves the links of the last export over HTTP, so an",
        "   app can load them as a subscription.",
        f"   {A.WHT}http://localhost:8080/{A.RST}     plain links",
        f"   {A.WHT}http://localhost:8080/b64{A.RST}  the same in base64",
        "   Only this computer can connect, unless you allow your",
        "   network. For a phone allow it and use the address that",
        "   cfray shows. Ctrl+C stops the server.",
        f"   {A.GRN}python3 scanner.py --serve-sub 8080 --serve-lan{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}[L] Subscription cleaner{A.RST}",
        "   Removes broken links and duplicates. Two links are",
        "   duplicates if they differ only in the name.",
        f"   Saved to {A.WHT}results/cleaned_sub.txt{A.RST}",
        f"   {A.GRN}python3 scanner.py --clean-subs URL_OR_FILE{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}[I] Config inspector{A.RST}",
        "   Shows what is in a link and what is wrong with it: ID,",
        "   port, transport, path, REALITY key. It does not connect",
        "   to the server.",
        f"   {A.GRN}python3 scanner.py --inspect 'vless://...'{A.RST}",
        "",
    ]


def _help_worker_proxy() -> List[str]:
    return [
        "",
        f" {A.BOLD}{A.CYN}What is it?{A.RST}",
        "   A small program on your own Cloudflare account that",
        "   passes your traffic on to your server. Your config then",
        f"   uses a {A.WHT}*.workers.dev{A.RST} name instead of your domain.",
        "   Useful when your domain is blocked.",
        "",
        f"   {A.WHT}You{A.RST} -> {A.CYN}Cloudflare Worker{A.RST} -> {A.WHT}your server{A.RST}",
        "",
        f" {A.BOLD}{A.CYN}You need{A.RST}",
        "   - a VLESS or VMess config that uses WebSocket",
        "   - a Cloudflare account (the free plan is limited to",
        "     100,000 requests a day)",
        "",
        f" {A.BOLD}{A.CYN}How to use{A.RST}",
        f"   1. Press {A.WHT}o{A.RST} in the main menu and paste the config",
        "   2. cfray writes the Worker script",
        f"   3. Create a Worker on {A.WHT}dash.cloudflare.com{A.RST} and paste the",
        "      script there. cfray does not do this for you.",
        "   4. Enter the address of the Worker in cfray",
        "   5. cfray shows the new config and can test it",
        "",
        "   workers.dev itself is blocked in some networks. Then a",
        "   Worker on your own domain can help.",
        "",
    ]


def _help_cli_reference() -> List[str]:
    def opt(flag: str, text: str) -> str:
        return f"   {A.WHT}{flag:<23}{A.RST} {text}"

    def head(text: str) -> str:
        return f" {A.BOLD}{A.CYN}{text}{A.RST}"

    return [
        "",
        head("Input"),
        opt("-i, --input FILE", "File with links or domains"),
        opt("--sub URL", "Subscription URL"),
        opt("--template URI", "One config for the list in -i"),
        "",
        head("Scan"),
        opt("-m, --mode MODE", "quick, normal, thorough"),
        opt("--rounds SPEC", "e.g. 1MB:200,5MB:50,20MB:20"),
        opt("--skip-download", "Connection time only"),
        opt("-w, --workers N", f"Parallel probes ({LATENCY_WORKERS})"),
        opt("--speed-workers N", f"Parallel downloads ({SPEED_WORKERS})"),
        opt("--timeout SEC", f"For a connection ({LATENCY_TIMEOUT:g})"),
        opt("--speed-timeout SEC", f"For a download ({SPEED_TIMEOUT:g})"),
        opt("--jitter", "Jitter and loss, lower score"),
        opt("--alpn-h2", "HTTP/2 check, 5 points"),
        opt("--geo", "Data centre and its country"),
        opt("--doh", "Resolve names over HTTPS"),
        "",
        head("Output"),
        opt("--no-tui", "Plain text, no menu"),
        opt("--top N", "Best N configs (50, 0 = all)"),
        opt("-o, --output FILE", "CSV file (with --no-tui)"),
        opt("--output-configs FILE", "Best links (with --no-tui)"),
        opt("--export-client APP", "Only singbox or only clash"),
        opt("--export-tg", "Also a Telegram proxy file"),
        opt("--notify URL", "Discord/Telegram message"),
        opt("--watch SEC", "Repeat, with --no-tui"),
        "",
        head("Clean IP Finder"),
        opt("--find-clean", "Find clean Cloudflare IPs"),
        opt("--clean-mode MODE", "quick, normal, full, mega"),
        opt("--subnets LIST", "Own ranges, or a file"),
        "",
        head("Xray Pipeline Test"),
        opt("--xray URI", "Config to test"),
        opt("--xray-frag PRESET", "none light medium heavy all"),
        opt("--xray-keep N", "Best N results (10, 0 = all)"),
        opt("--xray-bin PATH", "Use this Xray program"),
        opt("--xray-install", "Install Xray for cfray"),
        opt("--udp", "With --xray: also test UDP"),
        opt("--check-censorship", "And a commonly blocked site"),
        *([
            "",
            head("Deploy"),
            opt("--deploy [URI|FILE]", "Install an Xray server"),
            opt("--deploy-port N", "Port (443)"),
            opt("--deploy-protocol P", "vless, vmess"),
            opt("--deploy-transport T", "tcp, ws, grpc, xhttp"),
            opt("--deploy-security S", "reality, tls, none"),
            opt("--deploy-sni DOMAIN", "Name for TLS or REALITY"),
            opt("--deploy-cert PATH", "TLS certificate"),
            opt("--deploy-key PATH", "TLS private key"),
            opt("--deploy-ip IP", "Address for the links"),
            opt("--uninstall", "Remove cfray's server"),
            opt("--yes", "Do not ask (--uninstall)"),
        ] if sys.platform == "linux" else []),
        "",
        head("Other tools"),
        opt("--warp", "WARP WireGuard profile"),
        opt("--serve-sub [PORT]", "Subscription server (8080)"),
        opt("--serve-lan", "Open it to your network"),
        opt("--clean-subs SRC", "Clean a URL or file"),
        opt("--inspect URI", "Check a link"),
        "",
        head("Exit codes"),
        "   0 done, 1 error or nothing found, 2 wrong options,",
        "   130 stopped with Ctrl+C, 143 stopped by the system",
        "",
        head("Examples"),
        f"   {A.GRN}python3 scanner.py -i configs.txt --no-tui{A.RST}",
        f"   {A.GRN}python3 scanner.py --sub https://example.com/s --top 20{A.RST}",
        f"   {A.GRN}python3 scanner.py --template 'vless://...' -i ips.txt{A.RST}",
        f"   {A.GRN}python3 scanner.py --xray 'vless://...' --no-tui{A.RST}",
        f"   {A.GRN}python3 scanner.py --find-clean --clean-mode quick{A.RST}",
        "",
    ]


def tui_show_guide():
    """Multi-page help system. Shows topic hub, dispatches to sub-pages."""
    pages = [
        ("🚀", "Getting Started", "First steps, score, files", _help_getting_started),
        ("📡", "Scan & Test Modes", "Files, URLs, templates", _help_scan_modes),
        ("⚡", "Xray Pipeline Test", "Test through a real tunnel", _help_xray_test),
        ("🔍", "Clean IP Finder", "Reachable Cloudflare IPs", _help_clean_finder),
        ("🧰", "Other Tools", "WARP, server, cleaner, check", _help_tools),
        ("☁", "Worker Proxy", "A new workers.dev address", _help_worker_proxy),
        ("💻", "CLI Reference", "All command-line options", _help_cli_reference),
    ]
    if sys.platform == "linux":
        pages.insert(4, ("🛠", "Deploy & Manage", "Install an Xray server", _help_deploy))
    while True:
        _, rows = term_size()
        content: List[Optional[str]] = [f" {A.BOLD}{A.WHT}Help & Guide{A.RST}", None, ""]
        for i, (icon, title, desc, _) in enumerate(pages, 1):
            head = f"  {A.CYN}{A.BOLD}{i}{A.RST}.  {_fit(icon, 2)} {A.BOLD}{A.WHT}{title}{A.RST}"
            if rows >= 2 * len(pages) + 8:
                content += [head, f"         {A.DIM}{desc}{A.RST}", ""]
            else:
                content.append(f"{_fit(head, 30)} {A.DIM}{desc}{A.RST}")
        content += [
            None,
            f" {A.CYN}[1-{len(pages)}]{A.RST} Open topic  {A.CYN}[B]{A.RST} Back",
            f" {A.DIM}Made by Sam, SamNet Technologies{A.RST}",
            f" {A.DIM}https://github.com/SamNet-dev/cfray{A.RST}",
        ]
        _draw_screen(content)
        key = _wait_key()
        if key in ("q", "b", "esc", "ctrl-c"):
            return
        if key in tuple("123456789"[:len(pages)]):
            _, title, _, fn = pages[int(key) - 1]
            _help_show_page(title, fn())


def _clean_pick_mode() -> Optional[str]:
    """Pick scan scope for clean IP finder. Returns mode, '__back__' or None (quit)."""
    names = ["quick", "normal", "full", "mega"]
    while True:
        content: List[Optional[str]] = [
            f" {A.BOLD}{A.WHT}Find Clean Cloudflare IPs{A.RST}",
            f" {A.DIM}Finds Cloudflare IPs that you can reach from here{A.RST}", None, "",
        ]
        for key, name in enumerate(names, 1):
            cfg = CLEAN_MODES[name]
            hint = f" {A.GRN}(recommended){A.RST}" if name == "normal" else ""
            content += [f"   {A.CYN}{A.BOLD}{key}{A.RST}  {A.BOLD}{cfg['label']}{A.RST}{hint}",
                        f"      {A.DIM}{cfg['desc']}{A.RST}", ""]
        content += [None, f" {A.CYN}[1-4]{A.RST} Select  {A.CYN}[B]{A.RST} Back  {A.CYN}[Q]{A.RST} Quit"]
        _draw_screen(content)
        key = _wait_key()
        if key in ("q", "ctrl-c"):
            return None
        if key in ("b", "esc"):
            return "__back__"
        if key == "enter":
            return "normal"
        if key in tuple("1234"):
            return names[int(key) - 1]


def _draw_clean_progress(cs: CleanScanState):
    """Draw live progress screen for clean IP scan."""
    cols, rows = term_size()
    W = cols - 2
    elapsed = _fmt_elapsed(time.monotonic() - cs.start_time) if cs.start_time else "0s"
    title = f" {A.BOLD}{A.WHT}Finding Clean Cloudflare IPs{A.RST}"
    pct = cs.done * 100 // max(1, cs.total)
    count = f"{cs.done:,}/{cs.total:,}  {pct}%"
    bw = max(5, min(30, W - 14 - len(count)))
    filled = bw * pct // 100
    found = f" {A.GRN}Found: {cs.found:,} clean IPs{A.RST}"
    if cs.results:
        found += f"   {A.DIM}Best: {cs.results[0][1]:.0f}ms{A.RST}"
    vis = max(1, rows - 11)
    top = [f"   {A.CYN}{i:>3}.{A.RST} {ip:<22} {A.GRN}{lat:>6.0f}ms{A.RST}"
           for i, (ip, lat) in enumerate(cs.results[:vis], 1)] or [f"   {A.DIM}Scanning...{A.RST}"]
    _draw_screen([
        _fit(title, W - len(elapsed) - 1) + f"{A.DIM}{elapsed}{A.RST}", None,
        f" Probing [{A.GRN}{'█' * filled}{A.DIM}{'░' * (bw - filled)}{A.RST}] {count}",
        found, None, f" {A.BOLD}Fastest so far:{A.RST}", *top, *[""] * (vis - len(top)), None,
        f" {A.DIM}Press Ctrl+C to stop early and keep the results{A.RST}",
    ])


def _clean_show_results(results: List[Tuple[str, float]], elapsed: str,
                        saved: str, template: str = "") -> Optional[Tuple[str, str]]:
    """Scrollable list of clean IPs. Returns ("template", uri), or None to go back.

    *saved* says where the list was stored."""
    offset = 0
    while True:
        _, rows = term_size()
        vis = max(1, rows - 11)
        offset = _scroll("", offset, len(results), vis)
        page = results[offset:offset + vis]
        if results:
            content: List[Optional[str]] = [
                f" {A.BOLD}{A.GRN}Found {len(results):,} clean IPs{A.RST} in {elapsed}",
                f" {saved}", None,
                f" {A.BOLD}{'#':>6}  {'Address':<22} {'Latency':>8}{A.RST}",
                f" {A.DIM}{'─' * 6}  {'─' * 22} {'─' * 8}{A.RST}",
            ]
            keys = (f" {A.CYN}[T]{A.RST} Speed test with a config  {A.CYN}[S]{A.RST} Save as  "
                    f"{A.CYN}[B]{A.RST} Back")
        else:
            content = [f" {A.YEL}No clean IPs found{A.RST} in {elapsed}", None]
            keys = f" {A.CYN}[B]{A.RST} Back"
        content += [f" {i:>6}  {ip:<22} {A.GRN}{lat:>6.0f}ms{A.RST}"
                    for i, (ip, lat) in enumerate(page, offset + 1)]
        content += [None, keys]
        if len(results) > vis:
            content.append(f" {A.CYN}[J/K ↓/↑]{A.RST} Scroll  {A.CYN}[N/P]{A.RST} Page  "
                           f"{A.DIM}{offset + 1}-{offset + len(page)} of {len(results):,}{A.RST}")
        _draw_screen(content)

        key = _wait_key()
        if key in ("b", "esc", "q", "ctrl-c"):
            return None
        offset = _scroll(key, offset, len(results), vis)
        if key == "s" and results:
            _form("Save clean IPs")
            path = _tui_prompt_text("File name:")
            if path:
                saved = _save_clean_ips(results, os.path.expanduser(path))
        elif key == "t" and results:
            if not template:
                _form("Speed test with clean IPs",
                      "Paste a VLESS/VMess link. Its address is replaced with",
                      "each clean IP, then all of them get tested.")
                template = _tui_prompt_text("Link:") or ""
                if template and not parse_config(template):
                    _notice("This is not a valid VLESS/VMess link.")
                    template = ""
            if template:
                return "template", template


def _save_clean_ips(results: List[Tuple[str, float]], path: str) -> str:
    """Write one address per line. Returns a line that says how it went."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(f"{ip}\n" for ip, _ in results)
    except OSError as e:
        return f"{A.RED}Could not save {_clean(path)}: {e.strerror}{A.RST}"
    return f"{A.DIM}Saved to {_clean(path)}{A.RST}"


async def tui_run_clean_finder(args) -> Optional[Tuple[str, object]]:
    """Run the clean IP finder. Returns the next menu action, or None to go back."""
    subnets = CF_SUBNETS
    if args.subnets:
        subnets, _ = load_subnets(args.subnets)
        if not subnets:
            _notice("--subnets has no usable IPv4 range.")
            return None
    mode = args.clean_mode
    if not args._clean_mode_set:
        mode = _clean_pick_mode()
        if mode is None:
            return "quit", ""
        if mode == "__back__":
            return None
    scan_cfg = CLEAN_MODES[mode]

    _draw_screen([f" {A.BOLD}{A.WHT}Find Clean Cloudflare IPs{A.RST}", None,
                  f" Preparing the IP list from {len(subnets)} range(s)..."])
    ips = generate_cf_ips(subnets, scan_cfg["sample"])
    ports = scan_cfg["ports"]
    _dbg(f"CLEAN: Generated {len(ips):,} IPs × {len(ports)} port(s), sample={scan_cfg['sample']}")

    cs = CleanScanState()

    def _stop():
        cs.interrupted = True

    results = await _run_live(
        scan_clean_ips(ips, workers=scan_cfg["workers"], timeout=args.timeout,
                       validate=scan_cfg["validate"], cs=cs, ports=ports),
        lambda: _draw_clean_progress(cs), _stop)
    if results is None:
        results = sorted(cs.all_results or cs.results, key=lambda x: x[1])
    elapsed = _fmt_elapsed(time.monotonic() - cs.start_time) if cs.start_time else "0s"
    _dbg(f"CLEAN: Done in {elapsed}. Found {len(results):,} / {len(ips):,}")

    path = os.path.join(RESULTS_DIR, "clean_ips.txt")
    saved = _save_clean_ips(results, path) if results else ""
    action = _clean_show_results(results, elapsed, saved, args.template or "")
    # The list itself goes along: the file may not exist (read-only folder)
    return ("template", (action[1], path, [ip for ip, _ in results])) if action else None


def _tui_prompt_text(label: str, default: Optional[str] = None) -> Optional[str]:
    """Ask for a line of text. Returns *default* for an empty line, None if cancelled."""
    _w(A.SHOW)
    _restore_console_input()
    _w(f"\n {A.CYN}{label}{A.RST} ")
    _fl()
    try:
        val = _ask()
    except (EOFError, KeyboardInterrupt, OSError):
        return None
    _flush_stdin()  # further lines of a paste are not menu keys
    return None if val == "\x1b" else val or default  # Esc, Enter


def _tui_prompt_file(label: str) -> Optional[str]:
    """Ask for an existing file. Returns its path or None."""
    path = _tui_prompt_text(label)
    if path is None:
        return None
    path = os.path.expanduser(path.strip("'\""))
    if os.path.isfile(path):
        return path
    _notice(f"File not found: {path}")
    return None


def tui_pick_file() -> Optional[Tuple[str, object]]:
    """Main menu. Returns (action, value) or None to quit.

    The value is a path for 'file', a URL for 'sub', (link, address file) for
    'template' and '' for the tools."""
    linux = sys.platform == "linux"
    remote = [
        ("s", "🔗", "Subscription URL", "Fetch configs from a URL", "sub"),
        ("p", "📂", "Enter File Path", "Load a file from anywhere", "file"),
    ]
    tools = [
        ("t", "🧩", "Template + Addresses", "Test one config against many IPs", "template"),
        ("f", "🔍", "Clean IP Finder", "Scan Cloudflare IP ranges", "find_clean"),
        ("x", "⚡", "Xray Pipeline Test", "Test a config through a real tunnel", "pipeline"),
        *([("d", "🚀", "Deploy Xray Server", "Install Xray on this Linux server", "deploy")] if linux else []),
        ("o", "☁", "Worker Proxy", "New workers.dev address for a config", "worker_proxy"),
        ("w", "🛡️", "WARP WireGuard Gen", "Create a free WARP WireGuard profile", "warp_gen"),
        ("g", "📡", "Local Sub Server", "Serve the best configs over HTTP", "serve_sub"),
        ("l", "🧹", "Sub Deduplicator", "Remove duplicate and broken links", "clean_subs"),
        ("i", "🕵️", "Config Inspector", "Check a link for mistakes", "inspect"),
        *([("c", "🔧", "Connection Manager", "Manage the Xray server on this machine", "connection_manager")]
          if linux else []),
    ]
    actions = {key: action for key, _, _, _, action in remote + tools}
    files = find_config_files()

    while True:
        cols, rows = term_size()
        W = cols - 2

        def section(title: str) -> str:
            return f" {A.DIM}── {A.BOLD}{A.WHT}{title}{A.RST} {A.DIM}{'─' * max(1, W - 6 - _vl(title))}{A.RST}"

        def item(key: str, icon: str, name: str) -> str:
            return f"  {A.CYN}{A.BOLD}{key}{A.RST}.  {_fit(icon, 2)} {A.WHT}{name}{A.RST}"

        # Without room for a row per tool, show the names in two columns
        want = min(10, len(files)) or 1
        compact = 8 + len(remote) + len(tools) + want > rows
        used = 7 + (len(remote) + len(tools) + 1) // 2 if compact else 8 + len(remote) + len(tools)
        room = max(1, rows - used)
        shown = files[:9] if len(files) <= min(9, room) else files[:min(9, max(1, room - 1))]

        content: List[Optional[str]] = [
            f" ⚡ {A.BOLD}{A.WHT}cfray{A.RST} {A.DIM}v{VERSION}  Cloudflare Config Scanner{A.RST}",
            "", section("📁 LOCAL FILES"),
        ]
        name_w = max(20, min(60, W - 32))
        for i, (path, ftype, count) in enumerate(shown, 1):
            content.append(_fit(item(str(i), "📄", _clean(os.path.basename(path))), name_w + 9)
                           + f" {A.DIM}{ftype} ({count}){A.RST}")
        if len(files) > len(shown):
            content.append(f"      {A.DIM}+{len(files) - len(shown)} more: use [p] and type the name{A.RST}")
        if not files:
            content.append(f"    {A.DIM}No config files (.txt, .json) in this folder{A.RST}")
        content.append("")
        if compact:
            both = [item(key, icon, name) for key, icon, name, _, _ in remote + tools]
            both.append("")
            content.append(section("🔧 SOURCES & TOOLS"))
            content += [_fit(both[i], W // 2) + both[i + 1] for i in range(0, len(both) - 1, 2)]
        else:
            for title, items in (("🌐 REMOTE SOURCES", remote), ("🔧 TOOLS", tools)):
                content.append(section(title))
                content += [f"{_fit(item(key, icon, name), 34)}{A.DIM}{desc}{A.RST}"
                            for key, icon, name, desc, _ in items]
                content.append("")
        content += [f" {A.DIM}{'─' * (W - 2)}{A.RST}", f" {A.DIM}[h] ❓ Help    [q] 🚪 Quit{A.RST}"]
        _draw_screen(content)

        key = _wait_key()
        if key in ("q", "ctrl-c"):
            return None
        if key == "h":
            tui_show_guide()
            files = find_config_files()
        elif key == "p":
            _form("Load a config file")
            path = _tui_prompt_file("Path:")
            if path:
                return "file", path
        elif key == "s":
            _form("Subscription URL",
                  "A URL that returns VLESS/VMess links (plain or base64).",
                  "Example: https://example.com/sub.txt")
            url = _tui_prompt_text("URL:")
            if url and url.lower().startswith(("http://", "https://")):
                return "sub", url
            if url:
                _notice("The URL must start with http:// or https://")
        elif key == "t":
            _form("Template + Address List",
                  "Takes one working config and a list of IPs or domains,",
                  "puts each address into the config and tests them all.")
            tpl = _tui_prompt_text("Step 1, VLESS/VMess link:")
            if tpl and not parse_config(tpl):
                _notice("This is not a valid VLESS/VMess link.")
            elif tpl:
                path = _tui_prompt_file("Step 2, file with one address per line:")
                if path:
                    return "template", (tpl, path)
        elif key in actions:
            return actions[key], ""
        elif key in tuple("123456789"[:len(shown)]):
            return "file", files[int(key) - 1][0]


def tui_pick_mode() -> Optional[str]:
    """Interactive mode picker. Returns mode, '__back__' or None (quit)."""
    names = ["quick", "normal", "thorough"]
    while True:
        content: List[Optional[str]] = [f" {A.BOLD}{A.WHT}Select scan mode{A.RST}", None, ""]
        for key, name in enumerate(names, 1):
            p = PRESETS[name]
            hint = f" {A.GRN}(recommended){A.RST}" if name == "normal" else ""
            content += [f"   {A.CYN}{A.BOLD}{key}{A.RST}  {A.BOLD}{p['label']}{A.RST}{hint}",
                        f"      {A.DIM}{p['desc']}{A.RST}",
                        f"      {A.DIM}Data: {p['data']}  |  Est. time: {p['time']}{A.RST}", ""]
        content += [None, f" {A.CYN}[1-3]{A.RST} Select  {A.CYN}[B]{A.RST} Back  {A.CYN}[Q]{A.RST} Quit"]
        _draw_screen(content)
        key = _wait_key()
        if key in ("q", "ctrl-c"):
            return None
        if key in ("b", "esc"):
            return "__back__"
        if key == "enter":
            return "normal"
        if key in tuple("123"):
            return names[int(key) - 1]


class XrayDashboard:
    """TUI dashboard for xray proxy test progress."""

    def __init__(self, xst: XrayTestState):
        self.xst = xst
        self.sort = "score"
        self.offset = 0
        self.page = 1  # rows of the table that fit on the screen
        self.size = (0, 0)

    def _bar(self, cur: int, tot: int, w: int = 24) -> str:
        if tot == 0:
            return "░" * w
        p = min(1.0, cur / tot)
        f = int(w * p)
        return f"{A.GRN}{'█' * f}{A.DIM}{'░' * (w - f)}{A.RST}"

    def _rows(self) -> List[XrayVariation]:
        """Variations in display order; the ones that work come first."""
        if self.sort == "latency":
            return sorted(self.xst.variations, key=lambda v: (not v.alive, v.connect_ms))
        return sorted(self.xst.variations, key=lambda v: (not v.alive, -v.score))

    def _stage_line(self, stage: dict, bar_w: int) -> str:
        xst, status = self.xst, stage["status"]
        label = f"{stage['label']:<18}"
        if status == "pending":
            return f" {A.DIM}o {label} waiting{A.RST}"
        if status == "active":
            pct = xst.done_count * 100 // max(1, xst.total)
            return (f" {A.GRN}>{A.RST} {A.BOLD}{label}{A.RST}[{self._bar(xst.done_count, xst.total, bar_w)}] "
                    f"{xst.done_count}/{xst.total}  {pct}%")
        text = {
            "ip_scan": f"{len(xst.live_ip_ports)} IPs answer",
            "base_test": f"{len(xst.working_ips)} IPs work",
            "expansion": f"{xst.alive_count} variations work in total",
        }.get(stage["name"], "done")
        mark, color = {"done": ("v", A.GRN), "failed": ("x", A.RED), "skipped": ("-", A.DIM)}.get(status, ("!", A.YEL))
        if status in ("interrupted", "skipped"):
            text = "stopped" if status == "interrupted" else "nothing to do"
        return f" {color}{mark}{A.RST} {label}{color}{text}{A.RST}"

    def draw(self):
        cols, rows = term_size()
        W = cols - 2
        xst = self.xst
        _xray_calc_scores(xst)
        sep = f"{A.CYN}╠{'═' * W}╣{A.RST}"

        def bx(c: str) -> str:
            return f"{A.CYN}║{A.RST}{_fit(c, W)}{A.CYN}║{A.RST}"

        def wrap(text: str) -> List[str]:
            return textwrap.wrap(_clean(text), max(10, W - 2))[:3]

        secs = (xst.end_time or time.monotonic()) - xst.start_time if xst.start_time else 0
        right = f"{A.DIM}{_fmt_elapsed(secs)}{'' if xst.finished else '  |  ^C stop'} {A.RST}"
        n_alive = xst.alive_count
        top = [
            f"{A.CYN}╔{'═' * W}╗{A.RST}",
            bx(_fit(f" {A.BOLD}{A.WHT}Xray Pipeline Test{A.RST}", W - _vl(right)) + right),
            sep,
            bx(f" {A.DIM}Config:{A.RST} {_clean(xst.source_uri)}"),
            bx(f" {A.DIM}Tested:{A.RST} {len(xst.variations)}  {A.GRN}{n_alive} work{A.RST}  "
               f"{A.RED}{len(xst.variations) - n_alive} dead{A.RST}"),
        ]
        top += [bx(self._stage_line(s, max(1, min(24, W - 50)))) for s in xst.pipeline_stages]
        if xst.preflight_warning:
            top += [bx(f" {A.YEL}{line}{A.RST}") for line in wrap("! " + xst.preflight_warning)]
        label = _clean(xst.phase_label)
        top += [bx(f" {A.BOLD if xst.finished else A.DIM}{label}{A.RST}"), sep]

        bottom = [sep]
        if xst.finished:
            keys = [("S", f"Sort: {self.sort}"), ("E", "Export"), ("C", "View URIs"),
                    ("J/K", "Scroll"), ("N/P", "Page"), ("Esc", "Back"), ("Q", "Quit")]
            if W < 90:
                keys = [("S", "ort"), ("E", "xport"), ("C", " URIs"), ("J/K", " Scroll"),
                        ("N/P", " Page"), ("Esc", " Back"), ("Q", "uit")]
            if W < 74:
                keys = keys[:3] + keys[5:]
            gap = " " if W >= 90 else ""
            bottom.append(bx(" " + "  ".join(f"{A.CYN}[{k}]{A.RST}{gap}{t}" for k, t in keys)))
            if xst.message:
                bottom += [bx(f" {line}") for line in wrap(xst.message)]
        else:
            bottom.append(bx(f" {A.DIM}Press Ctrl+C to stop and keep the results so far{A.RST}"))
        bottom.append(f"{A.CYN}╚{'═' * W}╝{A.RST}")

        checks = [(n, a) for n, a, on in (("UDP", "udp_ok", xst.check_udp),
                                          ("Open", "censorship_ok", xst.check_censorship)) if on]
        items = self._rows()
        # The SNI column takes what is left, gives some of it to long IPv6 addresses,
        # and goes away on a narrow screen.
        sni_w = W - 68 - 6 * len(checks)
        longest = max((v.tag.find("|") for v in items), default=0)
        ip_w = 21 + max(0, min(longest - 21, sni_w - 6))
        sni_w -= ip_w - 21
        narrow = W < 65 + 6 * len(checks)  # then there is no room for the TTFB
        if narrow:
            ip_w = max(14, W - 38 - 6 * len(checks))

        def ms(connect: str, ttfb: str) -> str:
            return f"{connect:>5} " + ("" if narrow else f"{ttfb:>5} ")

        def left_part(rank, ip: str, sni: str, variant: str) -> str:
            sni_col = f"{_fit(sni, sni_w)}  " if sni_w >= 4 else ""
            return f" {rank:>4}  {_fit(ip, ip_w)}  {sni_col}{_fit(variant, 10)}  "

        head = (left_part("#", "IP", "SNI", "Variant") +
                ms("Conn", "TTFB") + f"{'MB/s':>5} {'Score':>5}" + "".join(f"  {n:>4}" for n, _ in checks))
        top.append(bx(f"{A.BOLD}{head}{A.RST}"))

        self.page = max(1, rows - len(top) - len(bottom))
        self.offset = max(0, min(self.offset, len(items) - self.page))
        body = []
        for rank, v in enumerate(items[self.offset:self.offset + self.page], self.offset + 1):
            parts = v.tag.split("|")
            variant = parts[-1] if v.fragment is None or len(parts) < 4 else f"{parts[2]} {parts[3]}"
            left = left_part(rank, parts[0], _clean(v.sni), variant)
            if not v.alive:
                body.append(bx(f"{A.DIM}{left}{A.RST}{A.RED}{_clean(v.error)}{A.RST}"))
                continue
            color = A.GRN if v.score >= 70 else A.YEL if v.score >= 40 else ""
            speed = f"{v.speed_mbps:.2f}" if v.speed_mbps > 0 else "-"
            marks = "".join("  " + {None: "   -", True: f"{A.GRN} yes{A.RST}", False: f"{A.RED}  no{A.RST}"}[getattr(v, a)]
                            for _, a in checks)
            body.append(bx(f"{left}{ms(f'{v.connect_ms:.0f}', f'{v.ttfb_ms:.0f}')}{speed:>5} "
                           f"{color}{v.score:5.1f}{A.RST}{marks}"))
        body += [bx("")] * (self.page - len(body))

        _draw_frame(top + body + bottom, clear=self.size != (cols, rows))
        self.size = (cols, rows)

    def handle(self, key: str) -> Optional[str]:
        move = {"j": 1, "down": 1, "k": -1, "up": -1, "n": self.page, "pagedown": self.page,
                "p": -self.page, "pageup": -self.page, "home": -10**9, "end": 10**9}
        if key == "s":
            self.sort = "latency" if self.sort == "score" else "score"
            self.offset = 0
        elif key in move:
            self.offset += move[key]  # draw() keeps it in range
        elif key == "e":
            return "export"
        elif key == "c":
            return "view_uri"
        elif key in ("b", "esc"):
            return "back"
        elif key in ("q", "ctrl-c"):
            return "quit"
        return None


def xray_save_results(
    xst: XrayTestState, top: int = 10, csv_path: str = "", uri_path: str = "",
) -> Tuple[str, str]:
    """Save the working variations: all as CSV, the best endpoints as URIs (top 0 = all).

    A URI cannot carry fragments. An endpoint that needs them also gets a complete
    client JSON beside the URI file. Returns (csv_path, uri_path), ("", "") without
    writing if nothing works."""
    best = _best_variations(xst, top)
    if not best:
        return "", ""
    stem = f"xray_{xst.stamp}"
    client_stem = os.path.splitext(uri_path)[0] if uri_path else os.path.join(RESULTS_DIR, stem)
    csv_path = csv_path or _results_path(f"{stem}_results.csv")
    uri_path = uri_path or _results_path(f"{stem}_top{top}.txt" if top > 0 else f"{stem}_all.txt")

    def yes_no(value: Optional[bool]) -> str:
        return "" if value is None else "yes" if value else "no"

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Rank", "Tag", "SNI", "Fragment", "Connect_ms", "TTFB_ms", "Speed_MBps",
                    "Score", "UDP", "Censored_site", "URI"])
        alive = sorted((v for v in xst.variations if v.alive), key=lambda v: -v.score)
        for rank, v in enumerate(alive, 1):
            w.writerow([
                rank, v.tag, v.sni, json.dumps(v.fragment) if v.fragment else "",
                f"{v.connect_ms:.0f}", f"{v.ttfb_ms:.0f}",
                f"{v.speed_mbps:.3f}" if v.speed_mbps > 0 else "",
                f"{v.score:.1f}", yes_no(v.udp_ok), yes_no(v.censorship_ok), v.result_uri,
            ])

    with open(uri_path, "w", encoding="utf-8") as f:
        for i, v in enumerate(best, 1):
            if v.fragment:
                json_path = f"{client_stem}_client{i}.json"
                with open(json_path, "w", encoding="utf-8") as jf:
                    json.dump(_xray_client_config(v.config_json, xst.xray_bin, 10808), jf, indent=2)
                f.write(f"# The next one only works with TLS fragments {json.dumps(v.fragment)}\n"
                        f"# Set them in your client, or run: xray run -c {json_path}\n")
            f.write(v.result_uri + "\n")
    return csv_path, uri_path


async def _run_pipeline(xst: XrayTestState, pcfg: PipelineConfig, xray_bin: str, show, every: float,
                        csv_path: str = "", uri_path: str = ""):
    """Run the pipeline, call show() every few seconds and save the results.
    Ctrl+C, SIGTERM and SIGHUP end it early and keep the results so far."""
    xst.source_uri = pcfg.uri
    xst.xray_bin = xray_bin
    task = asyncio.ensure_future(xray_pipeline_test(xst, pcfg))
    loop = asyncio.get_running_loop()

    def stop(signum, _frame):
        xst.exit_code = 130 if signum == signal.SIGINT else 143
        loop.call_soon_threadsafe(task.cancel)

    old = _signals_on(stop)
    try:
        while not task.done():
            try:
                show()
            except OSError:  # the terminal or the pipe is gone
                task.cancel()
            await asyncio.wait([task], timeout=every)
        if not task.cancelled():
            task.result()
        # Before the old handlers are back: a second Ctrl+C must not stop the saving
        saved = _save_and_describe(xst, xst.keep, csv_path, uri_path)
        xst.message = " | ".join(filter(None, [xst.message, saved]))
    finally:
        task.cancel()
        for sig, handler in old.items():
            signal.signal(sig, handler)


async def _run_pipeline_core(
    xst: "XrayTestState", pcfg: "PipelineConfig", xray_bin: str,
) -> "XrayDashboard":
    """Run pipeline test with dashboard. Returns the dashboard for post-test use."""
    xdash = XrayDashboard(xst)
    with _quiet_input():
        await _run_pipeline(xst, pcfg, xray_bin, xdash.draw, 0.3)
    _flush_stdin()
    return xdash


def _save_and_describe(xst: XrayTestState, top: int, csv_path: str = "", uri_path: str = "") -> str:
    """Save the results; returns the message for the user."""
    try:
        csv_path, uri_path = xray_save_results(xst, top, csv_path, uri_path)
    except OSError as e:
        return f"Could not save the results: {e}"
    xst.saved = bool(uri_path)
    return f"Saved: {uri_path} and {csv_path}" if uri_path else "Nothing was saved"


def _pipeline_notify(xst: XrayTestState, url: str) -> str:
    """Send the webhook; returns a message, '' without a URL."""
    if not url:
        return ""
    ok, msg = send_webhook_alert(url, xst)
    return "Webhook alert sent" if ok else f"Webhook alert failed: {msg}"


def _view_pipeline_uris(xst: XrayTestState):
    """List the best endpoints and show the full URI of a chosen one."""
    best = _best_variations(xst)
    error = ""
    while True:
        cols, rows = term_size()
        shown = best[:max(1, min(10, rows - 9))]
        lines = [f" {A.BOLD}Best endpoints{A.RST} {A.DIM}(1-{len(best)}){A.RST}", ""]
        for i, v in enumerate(shown, 1):
            frag = f"  needs fragments {v.fragment['length']}" if v.fragment else ""
            lines.append(f"  {A.CYN}{i:>3}{A.RST}  {_endpoint(v.address, v.port):<21} {_clean(v.sni)}  "
                         f"score {v.score:.1f}{A.YEL}{frag}{A.RST}")
        if len(best) > len(shown):
            lines.append(f"  {A.DIM}... and {len(best) - len(shown)} more{A.RST}")
        lines += ["", f" {A.RED}{error}{A.RST}" if error else ""]
        _draw_frame([_clip(line, cols) for line in lines], clear=True)
        _w(f"{A.SHOW} Number to see the full URI, Enter to go back: ")
        _fl()
        _restore_console_input()
        try:
            choice = _ask()
        except (EOFError, KeyboardInterrupt, OSError):
            return
        if not choice or choice == "\x1b":
            return
        if not (choice.isascii() and choice.isdigit() and 1 <= int(choice[:9]) <= len(best)):
            error = f"Enter a number from 1 to {len(best)}"
            continue
        error = ""
        v = best[int(choice) - 1]
        _w(f"\n {A.GRN}{_clean(v.result_uri)}{A.RST}\n")
        if v.fragment:
            _w(f"\n {A.YEL}This one only works with these TLS fragments:{A.RST} {json.dumps(v.fragment)}\n"
               f" {A.DIM}A URI cannot carry them. Export writes a complete client JSON too.{A.RST}\n")
        _pause()


async def _post_pipeline_results(
    xst: "XrayTestState", xdash: "XrayDashboard", args,
) -> str:
    """Show the results. Returns "quit" if the user pressed Q, else ""."""
    if xst.exit_code == 143:
        sys.exit(143)
    notify = getattr(args, "notify", "")
    if not _is_tty():
        print("\n".join(filter(None, [xst.phase_label, xst.message, _pipeline_notify(xst, notify)])))
        return ""
    xdash.draw()
    if notify:
        xst.message += f" | {_pipeline_notify(xst, notify)}"
        xdash.draw()
    try:
        while True:
            key = _read_key_nb(0.2)
            if key is None:
                if term_size() != xdash.size:
                    xdash.draw()
                continue
            act = xdash.handle(key)
            if act in ("quit", "back"):
                return "quit" if act == "quit" else ""
            if act == "export":
                xst.message = _save_and_describe(xst, xst.keep)
            elif act == "view_uri":
                if xst.alive_count:
                    _view_pipeline_uris(xst)
                    xdash.size = (0, 0)
                else:
                    xst.message = "Nothing works, so there is no URI to show"
            xdash.draw()
    except (KeyboardInterrupt, EOFError, OSError):
        return "quit"
    finally:
        _w(A.SHOW)
        _fl()


def _pipeline_from_uri(uri: str, frag_preset: str = "all") -> Tuple[Optional[PipelineConfig], str]:
    """Check a config for the pipeline. Returns (settings, "") or (None, what is wrong)."""
    try:
        parsed = _parse_uri(uri)
    except ValueError as e:
        return None, f"This link cannot be used: {e}"
    net, sec, addr = parsed["type"], parsed["security"], parsed["address"]
    if net in ("h2", "http", "quic"):
        return None, f"Xray has removed the {net} transport. Use xhttp on your server and in the link."
    if sec not in ("tls", "reality", "none"):
        return None, f"Unknown security '{sec}' in the link"
    if sec != "reality" and not (_resolve_is_cf(addr) or not _is_ip(addr) and any(
            map(_is_cf_address, resolve_doh(addr)))):  # local DNS may be poisoned
        return None, (f"{addr} is not a Cloudflare address{'' if _is_ip(addr) else ' or cannot be resolved'}. The pipeline swaps Cloudflare IPs, "
                      "so your server must be behind the Cloudflare CDN (REALITY works without).")
    return PipelineConfig(uri=uri.strip(), parsed=parsed, frag_preset=frag_preset), ""


def _wizard_draw(title: str, body: List[str]):
    cols, _ = term_size()
    lines = draw_menu_header(cols)
    for text in (f" {A.BOLD}{title}{A.RST}", "", *body, ""):
        lines.append(draw_box_line(_clip(text, cols - 2), cols))
    lines.append(draw_box_bottom(cols))
    _draw_frame(lines, clear=True)


def _wizard_choice(title: str, options: List[str], default: int = 1, notes: Tuple[str, ...] = ()) -> int:
    """Pick one of the options with a key. Returns 1..n, 0 for Esc (back), -1 for Ctrl+C."""
    body = [*notes, *([""] if notes else [])]
    for i, text in enumerate(options, 1):
        body.append(f"  {A.CYN}{i}{A.RST}  {text}" + (f" {A.GRN}(recommended){A.RST}" if i == default else ""))
    _wizard_draw(title, [*body, "", f" {A.DIM}[1-{len(options)}] Select   [Enter] Recommended   [Esc] Back{A.RST}"])
    while True:
        key = _read_key_blocking()
        if key == "enter":
            return default
        if key in ("esc", "ctrl-c", "b", "q"):
            return -1 if key in ("ctrl-c", "q") else 0
        if len(key) == 1 and key in "123456789"[:len(options)]:
            return int(key)


def _wizard_text(title: str, notes: List[str], error: str = "") -> Optional[str]:
    """Ask for a line of text. '' = back, None = cancelled with Ctrl+C."""
    cols, _ = term_size()
    if error:
        notes = [*notes, "", *(f" {A.RED}{part}{A.RST}" for part in textwrap.wrap(_clean(error), cols - 4))]
    _wizard_draw(title, [*notes, "", f" {A.DIM}[Enter] on an empty line goes back{A.RST}"])
    _w(f"{A.SHOW} > ")
    _fl()
    _restore_console_input()
    try:
        text = _ask()
    except (EOFError, KeyboardInterrupt, OSError):
        return None
    _flush_stdin()  # the rest of a paste with several lines
    return "" if text == "\x1b" else text


def _wizard_fragments(pcfg: PipelineConfig, step: str) -> int:
    presets = ["all", "none", "light", "medium", "heavy"]
    pick = _wizard_choice(f"{step}: TLS fragments", [
        "All: no fragments and three sizes", "No fragments", "Light", "Medium", "Heavy",
    ], notes=(f" {A.DIM}Splitting the TLS hello can get past filters that look at the SNI.{A.RST}",))
    if pick > 0:
        pcfg.frag_preset = presets[pick - 1]
    return pick


def _wizard_ips(pcfg: PipelineConfig, step: str) -> int:
    clean_path = os.path.join(RESULTS_DIR, "clean_ips.txt")
    clean = expand_custom_ips(clean_path)[0] if os.path.isfile(clean_path) else []
    note = ""
    while True:
        pick = _wizard_choice(f"{step}: IP addresses to test", [
            f"Random Cloudflare IPs ({len(CF_TEST_IPS)}, one per /24)",
            f"Results of the Clean IP Finder ({len(clean)} IPs)" if clean
            else f"{A.DIM}Results of the Clean IP Finder (none yet){A.RST}",
            "Load a file", "Type IPs or networks",
        ], notes=(f" {A.RED}{note}{A.RST}",) if note else ())
        note = ""
        if pick <= 0:
            return pick
        if pick == 1:
            pcfg.custom_ips = []
            return pick
        if pick == 2:
            if clean:
                pcfg.custom_ips = clean
                return pick
            note = "Run the Clean IP Finder from the main menu first."
            continue
        text = _wizard_text(f"{step}: " + ("Path of the file" if pick == 3 else "IPs and networks"), [
            f" {A.DIM}One or more per line, for example results/clean_ips.txt{A.RST}" if pick == 3
            else f" {A.DIM}For example: 104.16.0.0/24, 172.67.1.1{A.RST}"])
        if text is None:
            return -1
        if not text:
            continue
        if pick == 3 and not os.path.isfile(os.path.expanduser(text.strip("'\""))):
            note = f"There is no file {_clean(text)}"
            continue
        ips, note = expand_custom_ips(text)
        if not ips:
            note = "No usable IPs. " + note
            continue
        pcfg.custom_ips = ips
        if note:
            pick = _wizard_choice(f"{step}: {len(ips)} IPs loaded", ["Continue"], notes=(f" {A.YEL}{note}{A.RST}",))
            if pick == 0:
                note = ""
                continue
        return pick


def _wizard_ports(pcfg: PipelineConfig, step: str) -> int:
    own = pcfg.parsed["port"]
    all_ports = CF_HTTP_PORTS if pcfg.parsed["security"] == "none" else CF_HTTPS_PORTS
    error = ""
    while True:
        pick = _wizard_choice(f"{step}: Ports", [
            f"The port of your config ({own})",
            f"All Cloudflare ports ({', '.join(map(str, all_ports))})", "Other ports"])
        if pick <= 0:
            return pick
        if pick == 1:
            pcfg.probe_ports = [own]
            return pick
        if pick == 2:
            pcfg.probe_ports = list(dict.fromkeys([own, *all_ports]))
            return pick
        while True:
            text = _wizard_text(f"{step}: Ports", [f" {A.DIM}For example: 443, 8443{A.RST}"], error)
            if text is None:
                return -1
            if not text:
                break
            parts = [p for p in re.split(r"[\s,;]+", text) if p]
            if parts and all(p.isascii() and p.isdigit() and 1 <= int(p[:9]) <= 65535 for p in parts):
                pcfg.probe_ports = list(dict.fromkeys(map(int, parts)))
                return pick
            error = "Ports are numbers from 1 to 65535"


def _wizard_intensity(pcfg: PipelineConfig, step: str) -> int:
    limits = [500, 1500, 3000, 7500]
    pick = _wizard_choice(f"{step}: How many combinations of IP and fragment to test at most", [
        "500", "1,500", "3,000", "7,500",
    ], default=2, notes=(f" {A.DIM}More takes longer. Ctrl+C stops the test and keeps the results.{A.RST}",))
    if pick > 0:
        pcfg.max_expansion = limits[pick - 1]
    return pick


def tui_pipeline_input() -> Optional[PipelineConfig]:
    """Wizard for the pipeline. Returns its settings, or None if cancelled."""
    error = ""
    while True:
        uri = _wizard_text("Xray Pipeline Test: your config", [
            " Finds the Cloudflare IPs and fragment settings that work best with your",
            " own config. The config must be behind Cloudflare (CDN, Tunnel or Worker),",
            " or use REALITY.", "", f" {A.CYN}Paste your vless:// or vmess:// link:{A.RST}"], error)
        if not uri:
            return None
        pcfg, error = _pipeline_from_uri(uri)
        if pcfg is None:
            continue
        sec = pcfg.parsed["security"]
        if sec == "reality":
            return pcfg  # one server, and its SNI belongs to its key: nothing to choose
        steps = [_wizard_ips, _wizard_ports]
        if sec == "tls":
            steps = [_wizard_fragments, *steps, _wizard_intensity]
        i = 0
        while 0 <= i < len(steps):
            pick = steps[i](pcfg, f"Step {i + 1} of {len(steps)}")
            if pick < 0:
                return None
            i += 1 if pick else -1
        if i > 0:
            return pcfg


def _pipeline_from_args(args, uri: str) -> Tuple[Optional[PipelineConfig], str]:
    """Pipeline settings from the command line (--xray and its options)."""
    pcfg, error = _pipeline_from_uri(uri, args.xray_frag)
    if pcfg:
        pcfg.max_expansion = 1500
        if getattr(args, "subnets", None):
            pcfg.custom_ips, note = expand_custom_ips(args.subnets)
            if note:
                print(f"  --subnets: {note}")
            if not pcfg.custom_ips:
                return None, "--subnets has no usable IPs"
    return pcfg, error


def _pipeline_xray(args) -> Optional[str]:
    """The xray to use; installs one if there is none. None after printing the reason."""
    custom = getattr(args, "xray_bin", None)
    path = xray_find_binary(custom)
    if path or custom:
        return path
    print("  xray-core not found, installing it to ~/.cfray/bin/")
    return xray_install()


def _new_pipeline_state(args) -> XrayTestState:
    xst = XrayTestState()
    xst.check_udp = bool(getattr(args, "udp", False))
    xst.check_censorship = bool(getattr(args, "check_censorship", False))
    xst.keep = max(0, args.xray_keep)
    return xst


async def _tui_run_pipeline(args, uri: str = "") -> str:
    """Run the pipeline with a dashboard, for --xray or after the wizard.
    Returns "quit" if the user pressed Q in the results, else ""."""
    if uri:
        pcfg, error = _pipeline_from_args(args, uri)
        if pcfg is None:
            print(f"\n  Error: {_clean(error)}")
    else:
        pcfg = tui_pipeline_input()
        _w(A.CLR + A.HOME)
    _w(A.SHOW)
    if pcfg is None:
        if uri and _is_tty():
            _pause()
        return ""
    xray_bin = _pipeline_xray(args)
    if not xray_bin:
        if _is_tty():
            _pause()
        return ""
    xst = _new_pipeline_state(args)
    xdash = await _run_pipeline_core(xst, pcfg, xray_bin)
    return await _post_pipeline_results(xst, xdash, args)


def run_headless_pipeline(args) -> int:
    """--xray URI --no-tui: run the pipeline with plain text output.
    Returns the exit code: 0 if something works and is saved, else 1; 130 or 143 after a signal."""
    pcfg, error = _pipeline_from_args(args, args.xray)
    if pcfg is None:
        print(f"Error: {_clean(error)}")
        return 1
    xray_bin = _pipeline_xray(args)
    if not xray_bin:
        return 1
    p = pcfg.parsed
    print(f"Config: {p['protocol']}/{p['type']}/{p['security']} at {_endpoint(p['address'], p['port'])}")
    print(f"Xray:   {'.'.join(map(str, _xray_version(xray_bin)))} ({xray_bin})")
    xst = _new_pipeline_state(args)
    shown = {"line": "", "warning": ""}

    def warn():
        if xst.preflight_warning and xst.preflight_warning != shown["warning"]:
            shown["warning"] = xst.preflight_warning
            print(f"Warning: {_clean(xst.preflight_warning)}")

    def show():
        warn()
        stage = next((s for s in xst.pipeline_stages if s["status"] == "active"), None)
        line = f"{stage['label']}: {xst.done_count}/{xst.total}" if stage else _clean(xst.phase_label)
        if xst.variations:
            line += f", {xst.alive_count} work"
        elif xst.live_ip_ports:
            line += f", {len(xst.live_ip_ports)} IPs answer"
        if line != shown["line"]:
            shown["line"] = line
            print(line, flush=True)

    asyncio.run(_run_pipeline(xst, pcfg, xray_bin, show, 2.0, args.output or "", args.output_configs or ""))
    warn()
    print(_clean(xst.phase_label))
    for i, v in enumerate(_best_variations(xst, xst.keep), 1):
        extra = [f"speed {v.speed_mbps:.2f} MB/s"] if v.speed_mbps > 0 else []
        extra += [f"fragments {v.fragment['length']}"] if v.fragment else []
        extra += [f"{name} {'yes' if ok else 'no'}" for name, ok in (
            ("UDP", v.udp_ok), ("blocked site opens", v.censorship_ok)) if ok is not None]
        print("  ".join([f"{i:>3}. {_endpoint(v.address, v.port):<21} {_clean(v.sni)}", f"connect {v.connect_ms:.0f} ms",
                         f"TTFB {v.ttfb_ms:.0f} ms", *extra, f"score {v.score:.1f}"]))
    print("\n".join(filter(None, [_clean(xst.message), _pipeline_notify(xst, getattr(args, "notify", ""))])))
    return xst.exit_code or (0 if xst.saved else 1)


# ─── Xray Server Deploy — Core Functions ──────────────────────────────────────


def deploy_check_prerequisites() -> Tuple[bool, str]:
    """Check that we're on Linux as root with systemd."""
    if sys.platform != "linux":
        return False, f"Server deploy is Linux-only (detected: {sys.platform})"
    try:
        if os.geteuid() != 0:
            return False, "Must run as root (try: sudo python3 scanner.py --deploy)"
    except AttributeError:
        return False, "Cannot detect root status"
    if not shutil.which("systemctl"):
        return False, "systemd not found (systemctl not in PATH)"
    if not os.path.isdir("/run/systemd/system"):
        return False, "systemd is not running on this system (container or WSL without systemd?)"
    return True, ""


def deploy_detect_server_ip() -> str:
    """Detect server's public IP by querying external services."""
    for url in ("https://ifconfig.me/ip", "https://api.ipify.org", "https://icanhazip.com"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/7.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                ip = resp.read(1024).decode().strip()
                if ip:
                    try:
                        ipaddress.ip_address(ip)
                        return ip
                    except ValueError:
                        continue
        except (OSError, ValueError, http.client.HTTPException):
            continue
    return ""


def deploy_check_port(port: int) -> bool:
    """Check if a TCP port is free (IPv4 and IPv6)."""
    if not 1 <= port <= 65535:
        return False
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue  # no IPv6 on this system
        with s:
            try:
                # Like the server itself: a port in TIME_WAIT is free
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind(("", port))
            except OSError:
                return False
    return True


def deploy_generate_uuid() -> str:
    """Generate a random UUID v4."""
    return str(uuid_mod.uuid4())


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def deploy_generate_reality_keys() -> Tuple[str, str]:
    """New REALITY key pair (private, public), as Xray writes them."""
    priv, pub = _x25519_keypair()
    return _b64url(priv), _b64url(pub)


def deploy_reality_public(priv: str) -> str:
    """Public key of a REALITY private key; '' if the key is invalid."""
    try:
        raw = _b64_decode(priv)
    except (ValueError, TypeError):
        return ""
    return _b64url(_x25519_public(raw)) if len(raw) == 32 else ""


def deploy_generate_short_id() -> str:
    """Generate a random short ID (8 hex chars) for REALITY."""
    return os.urandom(4).hex()


def _deploy_hostname(text: str) -> str:
    """Domain name in its ASCII form. A pasted scheme, path or port is dropped."""
    host = re.sub(r"^[a-z]+://", "", text.strip().lower()).split("/")[0]
    host = re.sub(r":\d+$", "", host).rstrip(".")
    try:
        name = host.encode("idna").decode()
    except UnicodeError:
        name = ""
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(name) > 253 or not re.fullmatch(rf"(?:{label}\.)+(?!\d+$){label}", name):
        raise ValueError(f"'{text.strip()}' is not a domain name (example: www.example.com)")
    return name


def _deploy_address(text: str) -> str:
    """Server address for the client links: IPv4, IPv6 (with or without []) or a domain."""
    text = text.strip()
    try:
        ip = ipaddress.ip_address(re.sub(r"^\[(.*)\]$", r"\1", text))
    except ValueError:
        try:
            return _deploy_hostname(text)
        except ValueError:
            raise ValueError(f"'{text}' is not an IP address or domain name") from None
    if "%" in text or ip.is_unspecified or ip.is_multicast or ip.is_loopback or (
            ip.version == 6 and ip.is_link_local):
        raise ValueError(f"clients cannot connect to {text}")
    return str(ip)


def _deploy_dest_problem(domain: str) -> str:
    """REALITY borrows the TLS 1.3 handshake of a real site; '' if *domain* offers one."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        with socket.create_connection((domain, 443), timeout=5) as raw, \
                ctx.wrap_socket(raw, server_hostname=domain):
            return ""
    except (OSError, ValueError) as e:
        return (f"{domain}:443 does not answer with TLS 1.3 from this server ({e}). "
                "REALITY clients could not connect")


def _deploy_prepare(parsed: dict) -> Tuple[dict, List[str]]:
    """Turn a parsed link into a config this server can offer. Returns (config, notes).

    Server config and client link are both built from the result, so they agree.
    ValueError says why a link cannot be deployed."""
    p, notes = copy.deepcopy(parsed), []
    net, sec = p.get("type") or "tcp", p.get("security") or "none"
    if net in ("h2", "http"):
        raise ValueError("the HTTP/2 transport was removed from Xray; use xhttp")
    if net not in ("tcp", "ws", "httpupgrade", "grpc", "xhttp"):
        raise ValueError(f"transport '{net}' cannot be deployed (use tcp, ws, grpc or xhttp)")
    if sec not in ("reality", "tls", "none"):
        raise ValueError(f"security '{sec}' cannot be deployed (use reality, tls or none)")
    if (p.get("encryption") or "none") != "none":
        raise ValueError("the link uses VLESS encryption and the matching private key exists "
                         "only on its original server; remove encryption= from the link")
    _vless_id_bytes(p["uuid"])
    if sec == "reality" and p["protocol"] == "vmess":
        raise ValueError("REALITY needs VLESS; use security tls or none for VMess")
    if sec == "reality" and net in ("ws", "httpupgrade"):
        raise ValueError(f"REALITY does not work with {net}; use tcp, grpc or xhttp")

    if sec == "none" and p["protocol"] == "vless":
        notes.append("Xray clients refuse VLESS without TLS or REALITY: using VMess instead")
        p.update(protocol="vmess", scy="auto", extra_params={})
    if p["protocol"] == "vmess":
        p.update(aid=0, flow="")

    http_header = net == "tcp" and p.get("headerType") == "http"
    if net == "tcp" and (p.get("headerType") or "none") not in ("none", "http"):
        raise ValueError(f"header type '{p['headerType']}' cannot be deployed")
    if net == "grpc":
        if p.get("headerType") == "multi":
            p["mode"] = "multi"
        # VMess links keep the service name in "path"
        service = p.get("serviceName") or p.get("path") or ""
        if service.count("/") == 1:  # Xray takes "/x" for a path without a service name
            service = service.lstrip("/")
        p.update(serviceName=service if service.strip("/") else "grpc", path="/",
                 headerType="multi" if p.get("mode") == "multi" else "")
    else:
        path = p.get("path") or "/"
        p.update(serviceName="", path=path if path.startswith("/") else "/" + path,
                 headerType="http" if http_header else "")

    flow = p.get("flow") or ""
    if flow and (net != "tcp" or sec == "none" or http_header):
        notes.append("flow removed: it needs tcp with TLS or REALITY")
        p["flow"] = ""
    elif flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
        raise ValueError(f"flow '{flow}' is not supported by Xray")

    if sec == "none":
        p.update(sni="", alpn="")
    elif sec == "reality":
        p.update(sni=_deploy_hostname(p.get("sni") or DEPLOY_REALITY_DEST), alpn="",
                 fp=p.get("fp") or "chrome")
    else:
        try:
            p["sni"] = _deploy_hostname(_infer_orig_sni(p))
        except ValueError:
            raise ValueError("TLS needs a domain name that belongs to this server") from None
        # The upgrade needs HTTP/1.1 and gRPC needs h2, whatever the link says
        if net in ("ws", "httpupgrade"):
            p["alpn"] = "http/1.1"
        elif net == "grpc" and "h2" not in (p.get("alpn") or "h2").split(","):
            p["alpn"] = "h2"

    # Of the unknown link parameters only these fit another server; the rest
    # (pinned certificates, ECH, ...) describes the original one.
    old, extra = p.get("extra_params") or {}, {}
    if net == "grpc" and old.get("authority"):
        extra["authority"] = old["authority"]
    if net == "xhttp" and old.get("extra"):
        try:
            xhttp = json.loads(old["extra"])
        except (ValueError, RecursionError):
            xhttp = None
        if not isinstance(xhttp, dict):
            raise ValueError("the xhttp 'extra' parameter is not a JSON object")
        for name in [k for k in xhttp if k.lower() == "downloadsettings"]:  # Xray ignores the case
            del xhttp[name]
            notes.append("separate xhttp download server removed")
        if xhttp:
            extra["extra"] = json.dumps(xhttp, separators=(",", ":"))
    p.update(type=net, security=sec, extra_params=extra, pbk="", sid="")
    return p, notes


def _build_single_inbound(parsed: dict, ds: "DeployState", index: int) -> dict:
    """Server inbound for a config from _deploy_prepare."""
    net, sec = parsed["type"], parsed["security"]
    client = {"id": parsed["uuid"]}
    settings: dict = {"clients": [client]}
    if parsed["protocol"] == "vless":
        settings["decryption"] = "none"
        if parsed.get("flow"):
            client["flow"] = "xtls-rprx-vision"  # "-udp443" is a client-only option

    stream: dict = {"network": net, "security": sec}
    if sec == "reality":
        stream["realitySettings"] = {
            "show": False,
            "dest": f"{parsed['sni']}:443",
            "xver": 0,
            "serverNames": [parsed["sni"]],
            "privateKey": ds.reality_private_key,
            "shortIds": [ds.reality_short_id],
        }
    elif sec == "tls":
        cert, key = ds.certs[parsed["sni"]]
        # serverName has no effect here; it lets the Connection Manager rebuild the links
        stream["tlsSettings"] = {
            "serverName": parsed["sni"],
            "certificates": [{"certificateFile": cert, "keyFile": key}],
        }
        if parsed.get("alpn"):
            stream["tlsSettings"]["alpn"] = parsed["alpn"].split(",")

    if net == "ws":
        stream["wsSettings"] = {"path": parsed["path"]}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": parsed["path"]}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": parsed["serviceName"]}
    elif net == "xhttp":
        stream["xhttpSettings"] = {"path": parsed["path"]}
        if parsed.get("mode") and parsed["mode"] != "auto":
            stream["xhttpSettings"]["mode"] = parsed["mode"]
        if parsed["extra_params"].get("extra"):
            stream["xhttpSettings"]["extra"] = json.loads(parsed["extra_params"]["extra"])
    elif parsed.get("headerType") == "http":
        stream["tcpSettings"] = {"header": {
            "type": "http",
            "request": {"path": [parsed["path"]]},
            "response": {"version": "1.1", "status": "200", "reason": "OK"},
        }}

    return {
        "tag": f"inbound-{index}",
        "port": parsed["port"],
        "listen": "::",
        "protocol": parsed["protocol"],
        "settings": settings,
        "streamSettings": stream,
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def build_server_config(ds: "DeployState") -> dict:
    """Build Xray server JSON config from DeployState."""
    if not ds.reality_private_key and any(p["security"] == "reality" for p in ds.parsed_configs):
        ds.reality_private_key, ds.reality_public_key = deploy_generate_reality_keys()
        ds.reality_short_id = deploy_generate_short_id()
    ds.server_config = {
        "log": {"loglevel": "warning"},
        "inbounds": [_build_single_inbound(p, ds, i) for i, p in enumerate(ds.parsed_configs)],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            # Names are resolved first, so "localhost" cannot get around the rule
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": list(DEPLOY_PRIVATE_NETS), "outboundTag": "block"},
            ],
        },
    }
    return ds.server_config


def build_client_uri_for_server(parsed: dict, ds: "DeployState", tag: str) -> str:
    """Build a client URI pointing to the deployed server."""
    p = dict(parsed, address=ds.server_ip)
    if p["security"] == "reality":
        p.update(pbk=ds.reality_public_key, sid=ds.reality_short_id)
    return _build_uri(p, p["sni"], tag)


def deploy_fresh_config(protocol: str, transport: str, security: str,
                        port: int, uuid_val: str, sni: str) -> dict:
    """Parsed-config dict for a from-scratch deployment (see _deploy_prepare)."""
    vision = protocol == "vless" and security == "reality" and transport == "tcp"
    return {
        "protocol": protocol,
        "uuid": uuid_val,
        "address": "",
        "port": port,
        "type": transport,
        "security": security,
        "sni": sni,
        "host": sni,
        "path": {"ws": "/ws", "xhttp": "/xhttp"}.get(transport, "/"),
        "fp": "" if security == "none" else "chrome",
        "flow": "xtls-rprx-vision" if vision else "",
        "alpn": "h2,http/1.1" if security == "tls" else "",
        "scy": "auto",
        "mode": "auto",
    }


# ─── Xray Server Deploy — Pipeline Functions ─────────────────────────────


def _deploy_mark(paths: List[str], certbot_domain: str = ""):
    """Remember what cfray created on this server, so that uninstall removes only that."""
    data: dict = {}
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(_read_text(DEPLOY_MARKER))
    if not isinstance(data, dict):
        data = {}
    if not os.path.isdir(DEPLOY_XRAY_CONFIG_DIR):
        os.makedirs(DEPLOY_XRAY_CONFIG_DIR)
        paths = [DEPLOY_XRAY_CONFIG_DIR, *paths]
    created = data.get("created") or []
    domains = data.get("certbot_domains") or []
    data["created"] = created + [p for p in paths if p not in created]
    data["certbot_domains"] = domains + [d for d in [certbot_domain] if d and d not in domains]
    _write_private(DEPLOY_MARKER, json.dumps(data, indent=2) + "\n")


def _xray_version_line(path: str) -> str:
    """First line of `xray version`; '' if the file is missing or does not run."""
    try:
        r = subprocess.run([path, "version"], capture_output=True, text=True,
                           errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip().splitlines()[0] if r.returncode == 0 and r.stdout.startswith("Xray") else ""


def _deploy_copy(src: str, dst: str, mode: int):
    """Copy in one step: *dst* may be a running program and is never half-written."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".cfray-new"
    try:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp)


def deploy_install_xray_system() -> Tuple[bool, str]:
    """Install xray to /usr/local/bin/ with geo files. Returns (ok, message)."""
    ver = _xray_version_line(DEPLOY_XRAY_BIN)
    if ver:
        return True, f"Xray already installed: {ver}"

    found = [shutil.which("xray"), os.path.join(XRAY_BIN_DIR, "xray")]
    src = next((b for b in found if b and b != DEPLOY_XRAY_BIN and _xray_version_line(b)), None)
    src = src or xray_install()
    if not src:
        return False, "Failed to download Xray"
    ver = _xray_version_line(src)
    if not ver:
        return False, f"{src} does not run on this system"
    created = [DEPLOY_XRAY_BIN]
    if not os.path.isdir(DEPLOY_XRAY_SHARE):
        created.append(DEPLOY_XRAY_SHARE)
    try:
        _deploy_copy(src, DEPLOY_XRAY_BIN, 0o755)
        # Our config does not need the geo files, but configs edited by hand may
        for name in ("geoip.dat", "geosite.dat"):
            geo, dst = os.path.join(XRAY_BIN_DIR, name), os.path.join(DEPLOY_XRAY_SHARE, name)
            if os.path.isfile(geo) and not os.path.exists(dst):
                _deploy_copy(geo, dst, 0o644)
                created.append(dst)
        _deploy_mark(created)
    except OSError as e:
        return False, f"Failed to install Xray: {e}"
    return True, f"Installed {ver}"


def _xray_failure(output: str) -> str:
    """The line of xray's output that says why it stopped."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    # with the colon: systemd has its own "Failed to start xray.service"
    why = next((ln for ln in reversed(lines) if "Failed to start:" in ln), lines[-1] if lines else "no output")
    return _clean(why.rstrip(" |.")[-400:])


def deploy_validate_config(path: str = "") -> Tuple[bool, str]:
    """Let xray check a config file (default: the live one)."""
    try:
        result = subprocess.run(
            [DEPLOY_XRAY_BIN, "run", "-test", "-c", path or DEPLOY_XRAY_CONFIG],
            capture_output=True, text=True, errors="replace", timeout=20,
        )
        if result.returncode == 0:
            return True, "Config validated OK"
        return False, f"Xray rejects the config: {_xray_failure(result.stdout + result.stderr)}"
    except FileNotFoundError:
        return False, "Xray binary not found, cannot validate config"
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"Validation error: {e}"


def _deploy_check_cert(cert: str, key: str, domain: str) -> str:
    """Do a TLS handshake with the certificate in memory, like a client would.

    ValueError if clients cannot use it; returns a warning or ''."""
    for path in (cert, key):
        if not os.path.isfile(path):
            raise ValueError(f"file not found: {path}")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        server.load_cert_chain(cert, key, password=lambda: "")
    except ssl.SSLError as e:
        if e.reason == "KEY_VALUES_MISMATCH":
            raise ValueError("the private key does not belong to the certificate") from None
        raise ValueError(f"not a usable PEM certificate and unencrypted key ({e.reason or e})") from None
    except OSError as e:
        raise ValueError(f"cannot read certificate or key: {e}") from None

    def problem(client: ssl.SSLContext) -> str:
        to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
        c = client.wrap_bio(to_client, to_server, server_hostname=domain)
        s = server.wrap_bio(to_server, to_client, server_side=True)
        try:
            for _ in range(5):
                with contextlib.suppress(ssl.SSLWantReadError):
                    c.do_handshake()
                    return ""
                with contextlib.suppress(ssl.SSLWantReadError):
                    s.do_handshake()
        except ssl.SSLCertVerificationError as e:
            return e.verify_message
        except ssl.SSLError as e:
            return e.reason or str(e)
        return "TLS handshake failed"

    itself = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    itself.load_verify_locations(cert)
    itself.verify_flags |= 0x80000  # X509_V_FLAG_PARTIAL_CHAIN: the certificate is its own root
    why = problem(itself)
    if why:
        raise ValueError(f"certificate cannot be used for {domain}: {why}")
    public = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    public.load_default_certs()
    why = problem(public)
    return why and (f"this system does not trust the certificate ({why}). Clients will refuse it "
                    "unless a CDN is in front. Use the full chain file, not only the certificate")


def deploy_setup_certbot(domain: str) -> Tuple[str, str]:
    """Get a Let's Encrypt certificate. Returns (cert, key); ValueError says what failed.

    The live files are used directly, so the server gets renewed certificates."""
    live = f"/etc/letsencrypt/live/{domain}"
    cert, key = f"{live}/fullchain.pem", f"{live}/privkey.pem"
    restart = "systemctl restart xray"
    try:
        _deploy_check_cert(cert, key, domain)
    except ValueError:
        pass
    else:  # already there: only make sure that xray sees a renewed certificate
        hook = "/etc/letsencrypt/renewal-hooks/deploy/cfray-xray"
        try:
            with contextlib.suppress(FileNotFoundError):
                if restart in _read_text(f"/etc/letsencrypt/renewal/{domain}.conf"):
                    return cert, key
            if not os.path.exists(hook):
                os.makedirs(os.path.dirname(hook), exist_ok=True)
                with open(hook, "w", encoding="utf-8") as f:
                    f.write(f"#!/bin/sh\n{restart}\n")
                os.chmod(hook, 0o755)
                _deploy_mark([hook])
        except OSError as e:
            raise ValueError(f"cannot write {hook}: {e}") from None
        return cert, key

    def last_line(r) -> str:
        lines = [ln.strip() for ln in (r.stdout + "\n" + r.stderr).splitlines() if ln.strip()]
        lines = [ln for ln in lines if not ln.startswith(("Ask for help", "See the logfile"))]
        why = next((ln for ln in lines if ln.startswith("Detail:")), lines[-1] if lines else "no output")
        return why[-300:]

    def run(cmd: List[str], timeout: int):
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                              env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))

    if not deploy_check_port(80):
        raise ValueError("port 80 is in use, certbot needs it for the domain check")
    try:
        if not shutil.which("certbot"):
            manager = next((m for m in ("apt-get", "dnf", "yum") if shutil.which(m)), "")
            if not manager:
                raise ValueError("certbot is not installed")
            if manager == "apt-get":
                run(["apt-get", "update"], 300)  # fresh images have empty package lists
            r = run([manager, "install", "-y", "certbot"], 600)
            if r.returncode != 0 or not shutil.which("certbot"):
                raise ValueError(f"could not install certbot: {last_line(r)}")
        r = run(["certbot", "certonly", "--standalone", "--non-interactive", "--agree-tos",
                 "--register-unsafely-without-email", "--cert-name", domain, "-d", domain,
                 "--deploy-hook", restart], 300)
        if r.returncode != 0:
            raise ValueError(f"certbot: {last_line(r)}")
        _deploy_mark([], domain)
    except (OSError, subprocess.SubprocessError) as e:
        raise ValueError(f"certbot: {e}") from None
    _deploy_check_cert(cert, key, domain)
    return cert, key


def _deploy_start_service() -> Tuple[bool, str]:
    """Install the systemd unit and start xray. On failure the previous unit comes back."""
    unit = DEPLOY_XRAY_SERVICE
    new, old = unit + ".cfray-new", unit + ".cfray-old"
    was_enabled = _systemctl("is-enabled", "xray")[0]
    replaced = ok = False
    msg = "interrupted"
    try:
        current = saved = ""
        with contextlib.suppress(FileNotFoundError):
            current = _read_text(unit)
        if current != DEPLOY_SYSTEMD_UNIT:
            if current and not current.startswith(DEPLOY_SYSTEMD_UNIT.split("\n")[0]):
                saved = f"; your old xray.service is saved as {_backup_file(unit)}"
            with open(new, "w", encoding="utf-8") as f:
                f.write(DEPLOY_SYSTEMD_UNIT)
            os.chmod(new, 0o644)
            replaced = True
            if os.path.lexists(unit):  # rename, because it can be a symlink (masked unit)
                os.replace(unit, old)
            os.replace(new, unit)
        for cmd in (["daemon-reload"], ["enable", "xray"]):
            done, out = _systemctl(*cmd)
            if not done:
                msg = f"systemctl {cmd[0]} failed: {out[:200]}"
                break
        else:
            ok, msg = _restart_xray_service()
            if ok:
                msg += saved
    except OSError as e:
        msg = f"cannot write {unit}: {e}"
    finally:
        if not ok:
            with _signals_ignored():
                if not was_enabled:
                    _systemctl("disable", "--now", "xray")
                if replaced:
                    with contextlib.suppress(OSError):
                        os.remove(unit)
                    with contextlib.suppress(OSError):
                        os.replace(old, unit)
                    _systemctl("daemon-reload")
                _systemctl("reset-failed", "xray")
        for path in (new, old) if ok else (new,):
            with contextlib.suppress(OSError):
                os.remove(path)
    return ok, msg


def deploy_run_pipeline(ds: "DeployState", print_fn) -> bool:
    """Install and start the server for ds.parsed_configs. Returns True on success."""
    def failed(msg: str) -> bool:
        ds.error = msg
        print_fn(f"    FAILED: {msg}")
        return False

    try:
        build_server_config(ds)
        ds.client_uris = [
            build_client_uri_for_server(p, ds, f"cfray-{p['protocol']}-{i + 1}")
            for i, p in enumerate(ds.parsed_configs)]
        paths: List[str] = []
        if not os.path.exists(DEPLOY_MARKER):
            # Servers deployed by cfray before it kept a marker have exactly this unit
            with contextlib.suppress(FileNotFoundError):
                before = DEPLOY_SYSTEMD_UNIT.split("\n", 1)[1].replace(" CAP_DAC_READ_SEARCH", "")
                if _read_text(DEPLOY_XRAY_SERVICE) == before:
                    paths = [DEPLOY_XRAY_BIN, DEPLOY_XRAY_CONFIG_DIR, DEPLOY_XRAY_SHARE]
        _deploy_mark(paths)
    except OSError as e:
        return failed(f"Cannot prepare the server: {e}")

    print_fn("  [Installing Xray]...")
    ok, msg = deploy_install_xray_system()
    if not ok:
        return failed(msg)
    print_fn(f"    OK: {msg}")

    print_fn("  [Checking config and starting the service]...")
    ok, msg, ds.backup = _apply_server_config(ds.server_config, restart=_deploy_start_service)
    if ds.backup:
        print_fn(f"    Previous config saved as {ds.backup}")
    if not ok:
        return failed(msg)
    print_fn(f"    OK: {msg}")
    with contextlib.suppress(OSError):
        _deploy_mark([DEPLOY_XRAY_CONFIG, DEPLOY_XRAY_SERVICE])
        # An older config may have been readable for everybody; ours holds keys and runs as root
        os.chown(DEPLOY_XRAY_CONFIG, 0, 0)
        os.chmod(DEPLOY_XRAY_CONFIG, 0o600)
    return True


def deploy_save_results(ds: "DeployState") -> str:
    """Save client URIs and deployment info to results/deploy_<ts>.txt."""
    try:
        path = _results_path(f"deploy_{time.strftime('%Y%m%d_%H%M%S')}.txt")
        _write_private(path, "\n".join([
            f"# Xray Server Deploy - {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"# Server: {ds.server_ip}",
            f"# Ports: {', '.join(str(p['port']) for p in ds.parsed_configs)}",
            f"# Config: {DEPLOY_XRAY_CONFIG}",
            "", "# Client URIs (paste into v2rayNG / Nekobox / Hiddify):", "",
            *ds.client_uris,
            "", "# Server config JSON:", json.dumps(ds.server_config, indent=2), ""]))
        return path
    except OSError as e:
        _dbg(f"deploy_save_results failed: {e}")
        return ""


def _deploy_existing() -> Tuple[str, set]:
    """What a deploy would replace: (description or '', ports of the running server)."""
    cfg, err = _read_server_config()
    running = _systemctl("is-active", "xray")[0]
    if err:
        return err, set()
    inbounds = (cfg or {}).get("inbounds")
    inbounds = [ib for ib in inbounds if isinstance(ib, dict)] if isinstance(inbounds, list) else []
    if not inbounds:
        return ("a running xray service with its own config file" if running and cfg is None else ""), set()
    ports: set = set()
    for ib in inbounds:
        for m in re.finditer(r"(\d+)(?:-(\d+))?", str(ib.get("port", ""))):
            low, high = int(m.group(1)), int(m.group(2) or m.group(1))
            ports.update(range(low, min(high, 65535) + 1))
    names = ", ".join(f"{ib.get('protocol', '?')}:{ib.get('port', '?')}" for ib in inbounds[:10])
    more = ", ..." if len(inbounds) > 10 else ""
    return _clean(f"{len(inbounds)} inbound(s): {names}{more}"), ports if running else set()


def _deploy_port(text: str, ds: "DeployState") -> int:
    """Port number that a new config can use; ValueError says why not."""
    text = str(text).strip()
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise ValueError(f"'{text}' is not a port (1-65535)")
    port = int(text)
    if any(p["port"] == port for p in ds.parsed_configs):
        raise ValueError(f"port {port} is already used by another config of this deploy")
    # The ports of the server that gets replaced become free
    if port not in ds.own_ports and not deploy_check_port(port):
        raise ValueError(f"port {port} is already in use by another program")
    return port


def _deploy_next_port(start: int, ds: "DeployState") -> int:
    """First usable port from *start* upwards."""
    for port in [*range(start, 65536), *range(1024, start)]:
        with contextlib.suppress(ValueError):
            return _deploy_port(str(port), ds)
    raise ValueError("no free port left")


# ─── Xray Server Deploy — Command Line ───────────────────────────────────────


def _deploy_source_configs(source: str, sni: str) -> List[dict]:
    """Deployable configs of a link or a file with links; duplicates count once.

    *sni* replaces the domain of the links, if given."""
    def load(uri: str) -> Tuple[dict, List[str]]:
        parsed = _parse_uri(uri)
        if sni:
            parsed["sni"] = parsed["host"] = sni
        return _deploy_prepare(parsed)

    if "://" in source:
        parsed, notes = load(source)
        for note in notes:
            print(f"  Note: {note}")
        return [parsed]
    path = os.path.expanduser(source)
    if not os.path.isfile(path):
        raise ValueError(f"'{source}' is not a vless:// or vmess:// link and not a file")
    uris = _read_uris(path)
    if not uris:
        raise ValueError(f"no vless:// or vmess:// links in {path}")
    out: List[dict] = []
    seen = set()
    for n, uri in enumerate(uris, 1):
        try:
            parsed, notes = load(uri)
        except ValueError as e:
            print(f"  Skipped link {n}: {_clean(str(e))}")
            continue
        # Links of a scan differ only in the Cloudflare address: one server config
        same = json.dumps({k: v for k, v in parsed.items() if k not in ("address", "name")}, sort_keys=True)
        if same in seen:
            continue
        seen.add(same)
        for note in notes:
            print(f"  Note for link {n}: {note}")
        out.append(parsed)
    if not out:
        raise ValueError(f"none of the {len(uris)} links can be deployed")
    return out


def _deploy_state_from_args(args) -> "DeployState":
    """Everything the wizard would ask, from the --deploy-* flags. ValueError = wrong input."""
    ds = DeployState()
    source = args.deploy if args.deploy not in (None, "", "interactive") else ""
    sni = _deploy_hostname(args.deploy_sni) if args.deploy_sni else ""
    if source:
        configs = _deploy_source_configs(source, sni)
        flags = [("protocol", args.deploy_protocol, "vless"), ("transport", args.deploy_transport, "tcp"),
                 ("security", args.deploy_security, "reality")]
        for name, value, default in flags:
            if value not in (None, default):
                print(f"  Note: --deploy-{name} is ignored, the link decides")
    else:
        security = args.deploy_security or "reality"
        if security == "tls" and not sni:
            try:  # a domain given as server address will do
                sni = _deploy_hostname(args.deploy_ip or "")
            except ValueError:
                raise ValueError("TLS needs --deploy-sni DOMAIN") from None
        parsed, notes = _deploy_prepare(deploy_fresh_config(
            args.deploy_protocol or "vless", args.deploy_transport or "tcp", security,
            443, deploy_generate_uuid(), sni))
        for note in notes:
            print(f"  Note: {note}")
        configs = [parsed]

    replaced, ds.own_ports = _deploy_existing()
    for p in configs:
        if args.deploy_port is not None:
            first = not ds.parsed_configs
            want = args.deploy_port if first else ds.parsed_configs[-1]["port"] + 1
            p["port"] = _deploy_port(want, ds) if first else _deploy_next_port(want, ds)
        elif any(q["port"] == p["port"] for q in ds.parsed_configs):
            want, p["port"] = p["port"], _deploy_next_port(p["port"], ds)
            print(f"  Note: port {want} is taken by an earlier link, using {p['port']}")
        else:
            try:
                p["port"] = _deploy_port(p["port"], ds)
            except ValueError as e:
                raise ValueError(f"{e}; choose one with --deploy-port") from None
        ds.parsed_configs.append(p)

    if args.deploy_ip:
        ds.server_ip = _deploy_address(args.deploy_ip)
    else:
        ds.server_ip = deploy_detect_server_ip()
        if not ds.server_ip:
            raise ValueError("could not detect the server address; use --deploy-ip")
        print(f"  Server address: {ds.server_ip}")

    for domain in dict.fromkeys(p["sni"] for p in configs if p["security"] == "reality"):
        why = _deploy_dest_problem(domain)
        if why:
            print(f"  Warning: {_clean(why)}")
    domains = list(dict.fromkeys(p["sni"] for p in configs if p["security"] == "tls"))
    if bool(args.deploy_cert) != bool(args.deploy_key):
        raise ValueError("--deploy-cert and --deploy-key belong together")
    if args.deploy_cert and not domains:
        print("  Note: --deploy-cert and --deploy-key are ignored, nothing uses TLS")
    for domain in domains:
        if args.deploy_cert:
            cert, key = (os.path.abspath(os.path.expanduser(f)) for f in (args.deploy_cert, args.deploy_key))
            warning = _deploy_check_cert(cert, key, domain)
            if warning:
                print(f"  Warning: {warning}")
        else:
            print(f"  Getting a certificate for {domain} with certbot...", flush=True)
            cert, key = deploy_setup_certbot(domain)
            print("  Certificate ready. Keep port 80 reachable and free: every renewal needs it.")
        ds.certs[domain] = (cert, key)
    if replaced:
        print(f"  Replacing the existing server ({replaced}). Its client links stop working.")
    return ds


def deploy_from_cli(args) -> int:
    """`--deploy` with a link, a file or --deploy-* flags: no questions. Returns the exit code."""
    ok, err = deploy_check_prerequisites()
    if not ok:
        print(f"Error: {err}")
        return 1
    print("Deploying Xray server")
    try:
        ds = _deploy_state_from_args(args)
    except ValueError as e:
        print(f"Error: {_clean(str(e))}")
        return 1
    if not deploy_run_pipeline(ds, lambda msg: print(_clean(msg), flush=True)):
        print("Deploy failed.")
        return 1
    print("\nClient links:")
    for uri in ds.client_uris:
        print(uri)
    path = deploy_save_results(ds)
    print(f"\nSaved to: {path}" if path else "\nCould not save the results file.")
    return 0


# ─── Xray Server Deploy — Server Config Management ───────────────────────────


def _read_server_config() -> Tuple[Optional[dict], str]:
    """Return (config, error). (None, "") means that there is no config file."""
    try:
        data = json.loads(_read_text(DEPLOY_XRAY_CONFIG))
    except FileNotFoundError:
        return None, ""
    except PermissionError:
        return None, f"No permission to read {DEPLOY_XRAY_CONFIG} (run with sudo)"
    except (OSError, ValueError, RecursionError) as e:
        return None, f"{DEPLOY_XRAY_CONFIG} exists but cannot be read (comments or invalid JSON?): {e}"
    if not isinstance(data, dict):
        return None, f"{DEPLOY_XRAY_CONFIG} is not a JSON object"
    return data, ""


def _backup_file(path: str) -> str:
    """Copy a server file to the backup folder (owner-only). Returns the new path."""
    os.makedirs(DEPLOY_XRAY_BACKUP_DIR, mode=0o700, exist_ok=True)
    stem, ext = os.path.splitext(os.path.basename(path))
    ts, n = time.strftime("%Y%m%d_%H%M%S"), 1
    dst = os.path.join(DEPLOY_XRAY_BACKUP_DIR, f"{stem}_{ts}{ext}")
    while os.path.exists(dst):
        dst = os.path.join(DEPLOY_XRAY_BACKUP_DIR, f"{stem}_{ts}_{n}{ext}")
        n += 1
    with open(path, "rb") as src:
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(src, out)
    return dst


def _apply_server_config(config: dict, restart=None) -> Tuple[bool, str, str]:
    """Make *config* the live server config. Returns (ok, message, backup path).

    Xray checks it first, in a temporary file, so a bad config never replaces a
    good one. If the service does not stay up, the old config is put back.
    *restart* starts the service and returns (ok, message)."""
    restart = restart or _restart_xray_service
    path = os.path.realpath(DEPLOY_XRAY_CONFIG)  # keep a symlinked config a symlink
    tmp_path = path + ".cfray-new.json"          # xray needs the .json ending
    backup = ""
    try:
        data = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        ok, msg = deploy_validate_config(tmp_path)
        if not ok:
            return False, f"{msg}. Nothing was changed.", ""
        if os.path.exists(path):
            st = os.stat(path)
            backup = _backup_file(path)
            os.chown(tmp_path, st.st_uid, st.st_gid)
            os.chmod(tmp_path, st.st_mode & 0o777)
        os.replace(tmp_path, path)
    except (OSError, TypeError, ValueError) as e:
        return False, f"Cannot write the config: {e}. Nothing was changed.", ""
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)

    ok = False
    msg = "interrupted"
    was_active = _systemctl("is-active", "xray")[0]  # maybe with a config file somewhere else
    try:
        ok, msg = restart()
    finally:
        if not ok:
            undone = "the new config was removed"
            with _signals_ignored():
                try:
                    if backup:
                        with open(backup, "rb") as src, open(path, "r+b") as dst:
                            shutil.copyfileobj(src, dst)  # same inode: owner and mode stay
                            dst.truncate()
                        back, why = _restart_xray_service()
                        undone = "the previous config is active again" if back else f"the previous config is back, but: {why}"
                    else:
                        os.remove(path)
                        if was_active and _restart_xray_service()[0]:
                            undone += " and the previous service runs again"
                        else:
                            _systemctl("stop", "xray")
                except OSError as e:
                    undone = f"could NOT restore the previous config ({e}); backup: {backup}"
            msg = f"{msg} - {undone}"
    return ok, msg, backup


@contextlib.contextmanager
def _signals_ignored():
    """A second Ctrl+C or a closed terminal must not stop a rollback half-way and leave the server down."""
    old = _signals_on(signal.SIG_IGN)
    try:
        yield
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def _systemctl(*cmd: str) -> Tuple[bool, str]:
    """Run systemctl. Returns (ok, output or error)."""
    try:
        r = subprocess.run(["systemctl", *cmd], capture_output=True, text=True,
                           errors="replace", timeout=60)
        return r.returncode == 0, (r.stdout if r.returncode == 0 else r.stderr or r.stdout).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)


def _restart_xray_service() -> Tuple[bool, str]:
    """Restart xray and check that it stays up. Returns (success, message)."""
    def state() -> Tuple[str, str]:
        ok, out = _systemctl("show", "xray", "-p", "ActiveState", "-p", "MainPID")
        d = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln) if ok else {}
        return d.get("ActiveState", "unknown"), d.get("MainPID", "0")

    if sys.platform != "linux":
        return False, "systemctl is not available on this platform"
    since = int(time.time())
    _systemctl("reset-failed", "xray")  # or systemd refuses after a few quick failures
    ok, out = _systemctl("restart", "xray")
    if not ok:
        return False, f"restart failed: {_clean(out)[:200]}"
    # systemd says "active" before xray has bound its ports, and restarts it when
    # it dies. So the same process has to survive a few seconds.
    time.sleep(1)
    _, pid = state()
    time.sleep(2.5)
    active, pid2 = state()
    if active == "active" and pid == pid2 != "0":
        return True, "Xray service running"
    try:
        log = subprocess.run(["journalctl", "-u", "xray", f"--since=@{since}", "-n", "50", "-o", "cat", "--no-pager"],
                             capture_output=True, text=True, errors="replace", timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        log = ""
    return False, f"xray did not stay up ({active}): {_xray_failure(log)}"


def _cm_dict(d: dict, *names: str) -> dict:
    """The first of these fields that holds an object. {} for null, lists, strings."""
    return next((d[n] for n in names if isinstance(d.get(n), dict)), {})


def _cm_text(value) -> str:
    """A string field, or the first text of a list; '' for anything else."""
    if isinstance(value, list):
        value = next((v for v in value if isinstance(v, str) and v), "")
    return value if isinstance(value, str) else ""


def _cm_clients(inbound: dict) -> List[dict]:
    """The users of an inbound (xray also accepts "users" for "clients")."""
    settings = _cm_dict(inbound, "settings")
    users = settings.get("clients") or settings.get("users")
    return [c for c in users if isinstance(c, dict)] if isinstance(users, list) else []


def _cm_ports(inbound: dict) -> List[Tuple[int, int]]:
    """Port ranges of an inbound: 443, "443", "1000-2000", "80,443". Skips "env:NAME"."""
    out = []
    for part in str(inbound.get("port")).split(","):
        m = re.fullmatch(r"\s*([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?\s*", part)
        if m:
            out.append((int(m.group(1)), int(m.group(2) or m.group(1))))
    return out


def _parse_inbound_summary(inbound: dict) -> dict:
    """Printable summary of a server inbound config."""
    stream = _cm_dict(inbound, "streamSettings")

    def show(value, default: str) -> str:
        return _clean(str(value)) if value not in (None, "") else default

    return {
        "tag": show(inbound.get("tag"), "?"),
        "protocol": show(inbound.get("protocol"), "?"),
        "port": show(inbound.get("port"), "?"),
        "transport": show(stream.get("network") or stream.get("method"), "tcp"),
        "security": show(stream.get("security"), "none"),
        "users": len(_cm_clients(inbound)),
    }


def _cm_cert_names(pem: str) -> List[str]:
    """Names in a PEM certificate, plain domains first. Falls back to the common name."""
    try:
        out = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-ext", "subjectAltName"],
            input=pem, capture_output=True, text=True, errors="replace", timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    names = sorted(re.findall(r"DNS:([^,\s]+)", out), key=lambda n: n.startswith("*"))
    names += re.findall(r"IP Address:([^,\s]+)", out)
    return [_clean(n) for n in names or re.findall(r"CN=([^,+\s]+)", out)]


def _cm_tls_name(tls: dict) -> str:
    """Server name for the client links: the saved one, else from the certificate."""
    name = _cm_text(tls.get("serverName"))
    certs = tls.get("certificates")
    for cert in certs if isinstance(certs, list) and not name else []:
        if not isinstance(cert, dict):
            continue
        inline = cert.get("certificate")
        pem = "\n".join(map(str, inline)) if isinstance(inline, list) else ""
        with contextlib.suppress(OSError):
            pem = pem or _read_text(_cm_text(cert.get("certificateFile")))
        name = next(iter(_cm_cert_names(pem)), "").replace("*.", "www.")
        if name:
            break
    return name


def _cm_client_encryption(decryption: str) -> str:
    """Client side of a VLESS Encryption "decryption" value. '' if it cannot be derived."""
    parts = decryption.split(".")
    if len(parts) < 4:
        return ""
    keys = []
    for part in parts[3:]:
        try:
            raw = _b64_decode(part)
        except ValueError:
            continue  # padding settings: each side has its own
        if len(raw) == 32:
            keys.append(base64.urlsafe_b64encode(_x25519_public(raw)).decode().rstrip("="))
        elif len(raw) == 64:
            try:
                out = subprocess.run([DEPLOY_XRAY_BIN, "mlkem768", "-i", part],
                                     capture_output=True, text=True, timeout=10).stdout
            except (OSError, subprocess.SubprocessError):
                return ""
            m = re.search(r"^Client:\s*(\S+)", out, re.M)
            if not m:
                return ""
            keys.append(m.group(1))
    ticket = "1rtt" if parts[2] in ("0s", "0") else "0rtt"
    return ".".join([parts[0], parts[1], ticket] + keys) if keys else ""


def _cm_share_links(inbound: dict, clients: List[dict], server_ip: str) -> Tuple[List[str], str]:
    """Client links for these users of a server inbound. Returns (links, why there is none)."""
    protocol = inbound.get("protocol")
    if protocol not in ("vless", "vmess"):
        return [], "links exist only for VLESS and VMess"
    listen = _cm_text(inbound.get("listen"))
    if listen.startswith(("/", "@", "127.")) or listen in ("::1", "localhost"):
        return [], f"it listens on {_clean(listen)}, so clients cannot reach it directly"
    ports = _cm_ports(inbound)
    if not ports:
        return [], "its port is not a number"
    port = ports[0][0]
    stream = _cm_dict(inbound, "streamSettings")
    net = (_cm_text(stream.get("network") or stream.get("method")) or "tcp").lower()
    net = _NET_ALIASES.get(net, net)
    security = (_cm_text(stream.get("security")) or "none").lower()
    if stream.get("finalmask"):
        return [], "it uses finalmask, which cfray cannot put into a link"
    parsed: dict = {
        "protocol": protocol, "address": server_ip, "port": port,
        "type": net, "security": security, "extra_params": {},
        "fp": "" if security == "none" else "chrome",
    }

    if net == "tcp":
        header = _cm_dict(_cm_dict(stream, "tcpSettings", "rawSettings"), "header")
        if header.get("type") == "http":
            request = _cm_dict(header, "request")
            parsed["headerType"] = "http"
            parsed["path"] = _cm_text(request.get("path")) or "/"
            parsed["host"] = _cm_text(_cm_dict(request, "headers").get("Host"))
    elif net in ("ws", "httpupgrade"):
        opts = _cm_dict(stream, "wsSettings" if net == "ws" else "httpupgradeSettings")
        parsed["path"] = _cm_text(opts.get("path")) or "/"
        parsed["host"] = _cm_text(opts.get("host")) or _cm_text(_cm_dict(opts, "headers").get("Host"))
    elif net == "xhttp":
        opts = _cm_dict(stream, "xhttpSettings", "splithttpSettings")
        parsed["path"] = _cm_text(opts.get("path")) or "/"
        parsed["host"] = _cm_text(opts.get("host"))
        parsed["mode"] = _cm_text(opts.get("mode")) or "auto"
        # Padding and similar settings have to be the same on both sides
        extra = {k: v for k, v in {**opts, **_cm_dict(opts, "extra")}.items()
                 if k not in ("path", "host", "mode", "extra", "headers")}
        if extra and protocol == "vmess":
            return [], "a VMess link cannot carry its extra XHTTP settings"
        if extra:
            parsed["extra_params"]["extra"] = json.dumps(extra, separators=(",", ":"))
    elif net == "grpc":
        opts = _cm_dict(stream, "grpcSettings")
        parsed["serviceName"] = _cm_text(opts.get("serviceName"))
        parsed["path"] = ""
        if opts.get("multiMode") is True:
            parsed["headerType" if protocol == "vmess" else "mode"] = "multi"
    else:
        return [], f"cfray has no link format for the transport '{_clean(net)}'"

    sni = ""
    if security == "tls":
        tls = _cm_dict(stream, "tlsSettings")
        sni = _cm_tls_name(tls)
        if not sni:
            return [], "cannot read the domain from its TLS certificate"
        alpn = tls.get("alpn")
        if net in ("ws", "httpupgrade"):
            parsed["alpn"] = "http/1.1"  # the upgrade does not work over h2
        elif isinstance(alpn, list):
            parsed["alpn"] = ",".join(a for a in alpn if isinstance(a, str))
    elif security == "reality":
        if protocol == "vmess":
            return [], "VMess links cannot carry REALITY"
        reality = _cm_dict(stream, "realitySettings")
        sni = _cm_text(reality.get("serverNames"))
        parsed["sid"] = _cm_text(reality.get("shortIds"))
        parsed["pbk"] = deploy_reality_public(_cm_text(reality.get("privateKey")))
        if not sni or not parsed["pbk"]:
            return [], "its REALITY settings have no valid server name or private key"
    elif security != "none":
        return [], f"cfray has no link format for the security '{_clean(security)}'"

    decryption = _cm_text(_cm_dict(inbound, "settings").get("decryption")) or "none"
    if protocol == "vless" and decryption != "none":
        parsed["encryption"] = _cm_client_encryption(decryption)
        if not parsed["encryption"]:
            return [], "cannot work out the client key for its VLESS Encryption"

    links = []
    for client in clients:
        if not _cm_text(client.get("id")):
            continue
        user = dict(parsed, uuid=client["id"], sni=sni)
        if protocol == "vless":
            user["flow"] = _cm_text(client.get("flow"))
        links.append(_build_uri(user, sni, f"cfray-{protocol}-{port}"))
    return links, "" if links else "it has no users"


# ─── Xray Server Deploy — TUI Functions ──────────────────────────────────────


def _deploy_ask(prompt: str, default: str = "", check=str):
    """Ask until *check* accepts the answer; its ValueError tells the user why not."""
    while True:
        _w(f"{prompt} ")
        _fl()
        try:
            return check(_ask() or default)
        except ValueError as e:
            _w(f" {A.RED}{_clean(str(e))}{A.RST}\n")


def _deploy_yes(prompt: str) -> bool:
    """[y/N] question; Enter means no."""
    def check(text: str) -> bool:
        if text.lower() not in ("y", "yes", "n", "no"):
            raise ValueError("Please answer y or n")
        return text.lower() in ("y", "yes")
    return _deploy_ask(f" {A.CYN}{prompt} [y/N]:{A.RST}", "n", check)


def _deploy_menu(title: str, options: List[Tuple[str, str]]) -> str:
    """Numbered choice, the first option is the default. Returns the chosen value."""
    _w(f"\n {A.BOLD}{title}:{A.RST}\n")
    for i, (_, label) in enumerate(options, 1):
        _w(f"  {A.CYN}{i}{A.RST}. {label}\n")

    def check(text: str) -> str:
        if text not in [str(i) for i in range(1, len(options) + 1)]:
            raise ValueError(f"Please enter a number from 1 to {len(options)}")
        return options[int(text) - 1][0]
    return _deploy_ask(" Choice [1]:", "1", check)


def _tui_deploy_cert(domain: str) -> Tuple[str, str]:
    """Get certificate and key for *domain*, by certbot or from files. Asks until it works."""
    while True:
        how = _deploy_menu("TLS Certificate", [
            ("certbot", f"Get one with certbot (Let's Encrypt; {domain} must point to this "
                        "server, port 80 must be free and reachable)"),
            ("paths", "Enter cert/key paths")])
        try:
            if how == "certbot":
                _w(f" {A.DIM}Running certbot for {domain}...{A.RST}\n")
                _fl()
                cert, key = deploy_setup_certbot(domain)
                _w(f" {A.GRN}Certificate ready.{A.RST} {A.DIM}Keep port 80 free: every renewal needs it.{A.RST}\n")
            else:
                cert, key = (os.path.abspath(os.path.expanduser(_deploy_ask(f" {A.CYN}{what} file path:{A.RST}")))
                             for what in ("Certificate", "Private key"))
                warning = _deploy_check_cert(cert, key, domain)
                if warning:
                    _w(f" {A.YEL}Warning: {warning}{A.RST}\n")
                    if not _deploy_yes("Use it anyway?"):
                        continue
            return cert, key
        except ValueError as e:
            _w(f" {A.RED}{_clean(str(e))}{A.RST}\n")


def _tui_deploy_add_config(ds: "DeployState"):
    """Ask for one config and add it to ds."""
    protocol = _deploy_menu("Protocol", [
        ("vless", f"VLESS {A.GRN}(recommended){A.RST}"), ("vmess", "VMess")])
    security = _deploy_menu("Security", [
        ("reality", f"REALITY (no certs needed) {A.GRN}(recommended){A.RST}"),
        ("tls", "TLS (needs domain + certificate)"),
        ("none", "None (no encryption)")])
    if security == "reality":
        if protocol == "vmess":
            _w(f" {A.YEL}REALITY requires VLESS. Switching to VLESS.{A.RST}\n")
            protocol = "vless"
        transports = [("tcp", f"TCP (+ XTLS Vision) {A.GRN}(recommended for REALITY){A.RST}"),
                      ("grpc", "gRPC"), ("xhttp", "XHTTP")]
    else:
        transports = [("tcp", "TCP"), ("ws", f"WebSocket {A.GRN}(CDN-compatible){A.RST}"),
                      ("grpc", f"gRPC {A.GRN}(CDN-compatible){A.RST}"),
                      ("xhttp", f"XHTTP {A.GRN}(CDN-compatible){A.RST}")]
    transport = _deploy_menu("Transport", transports)

    want = ds.parsed_configs[-1]["port"] + 1 if ds.parsed_configs else 443
    port = _deploy_next_port(want, ds)
    if port != want and want <= 65535:
        _w(f"\n {A.YEL}Port {want} is already in use.{A.RST}")
    port = _deploy_ask(f"\n {A.BOLD}Port [{port}]:{A.RST}", str(port), lambda text: _deploy_port(text, ds))

    # A second config of the same kind reuses domain and certificate
    sni = next((p["sni"] for p in ds.parsed_configs if p["security"] == security), "")
    if sni:
        _w(f"\n {A.DIM}Domain: {sni} (reusing){A.RST}\n")
    while security == "reality" and not sni:
        sni = _deploy_ask(f"\n {A.BOLD}REALITY dest domain [{DEPLOY_REALITY_DEST}]:{A.RST}",
                          DEPLOY_REALITY_DEST, _deploy_hostname)
        why = _deploy_dest_problem(sni)
        if why:
            _w(f" {A.YEL}Warning: {_clean(why)}.{A.RST}\n")
            if not _deploy_yes("Use it anyway?"):
                sni = ""
    if security == "tls" and not sni:
        sni = _deploy_ask(f"\n {A.BOLD}Domain for TLS certificate:{A.RST}", "", _deploy_hostname)
        ds.certs[sni] = _tui_deploy_cert(sni)

    parsed, notes = _deploy_prepare(deploy_fresh_config(
        protocol, transport, security, port, deploy_generate_uuid(), sni))
    ds.parsed_configs.append(parsed)
    for note in notes:
        _w(f" {A.YEL}{note}{A.RST}\n")
    _w(f"\n {A.GRN}Config #{len(ds.parsed_configs)} added: {parsed['protocol']}/{transport}/{security} "
       f"on port {port}{A.RST}\n\n")


def tui_deploy_input() -> Optional["DeployState"]:
    """Interactive wizard for server deployment.
    Returns a configured DeployState or None.
    """
    _w(A.SHOW)
    _w(f"\n {A.BOLD}{A.CYN}Deploy Xray Server{A.RST}\n")
    _w(f" {A.YEL}For:{A.RST} You have a Linux VPS and want to install xray on it (no tunnel).\n")
    _w(f" {A.DIM}Installs xray, generates config, starts the service. Run this ON your server.{A.RST}\n\n")

    ok, err = deploy_check_prerequisites()
    if not ok:
        _w(f" {A.RED}ERROR: {err}{A.RST}\n")
        if _is_tty():
            _pause()
        return None

    ds = DeployState()
    try:
        replaced, ds.own_ports = _deploy_existing()
        if replaced:
            _w(f" {A.YEL}This server already has {replaced}{A.RST}\n"
               " A new deploy replaces it: its client links stop working (a backup is kept).\n"
               " To keep it and add to it, use the Connection Manager instead.\n")
            if not _deploy_yes("Replace it?"):
                _w(f" {A.DIM}Cancelled. Nothing was changed.{A.RST}\n")
                return None
        _w(f"\n {A.DIM}Detecting server IP...{A.RST}")
        _fl()
        found = deploy_detect_server_ip()
        _w(f" {A.GRN}{found}{A.RST}\n" if found else f" {A.YEL}could not detect{A.RST}\n")
        ds.server_ip = _deploy_ask(f" {A.BOLD}Server IP or domain [{found or 'enter manually'}]:{A.RST}",
                                   found, _deploy_address)
        while True:
            _tui_deploy_add_config(ds)
            if not _deploy_yes("Add another config?"):
                return ds
            _w(f"\n {A.BOLD}{A.CYN}── Config #{len(ds.parsed_configs) + 1} ──{A.RST}\n")
    except (EOFError, KeyboardInterrupt, OSError):
        _w(f"\n {A.YEL}Cancelled. Nothing was deployed.{A.RST}\n")
        return None


async def _tui_run_deploy(args) -> bool:
    """Run the deploy flow inside TUI. Returns True if the server is running."""
    ds = tui_deploy_input()
    if ds is None:
        return False

    _w(f"\n {A.BOLD}{A.CYN}Deploying Xray Server{A.RST}\n")
    _w(f" {A.DIM}{'=' * 50}{A.RST}\n\n")

    def tui_print(msg):
        _w(f"{_clean(msg)}\n")
        _fl()

    try:
        success = deploy_run_pipeline(ds, tui_print)
    except KeyboardInterrupt:  # _apply_server_config has restored the old state
        success, ds.error = False, "cancelled"
    if not success:
        _w(f"\n {A.RED}Deploy failed: {_clean(ds.error)}{A.RST}\n")
        if _is_tty():
            _pause()
        return False

    def show_uris():
        _w(f" {A.BOLD}{A.CYN}Client URIs (paste into v2rayNG / Nekobox / Hiddify):{A.RST}\n\n")
        for uri in ds.client_uris:
            _w(f" {A.GRN}{uri}{A.RST}\n\n")
        _w(f" {A.DIM}Saved to: {save_path}{A.RST}\n" if save_path
           else f" {A.RED}Could not save deploy results.{A.RST}\n")
        _fl()

    ports = ", ".join(str(p["port"]) for p in ds.parsed_configs)
    save_path = deploy_save_results(ds)
    _w(f"\n {A.GRN}{'=' * 50}{A.RST}\n")
    _w(f" {A.BOLD}{A.GRN}Deploy successful!{A.RST}\n")
    _w(f" {A.GRN}{'=' * 50}{A.RST}\n\n")
    _w(f" {A.BOLD}Server:{A.RST} {ds.server_ip}  {A.BOLD}Port:{A.RST} {ports}\n")
    _w(f" {A.BOLD}Config:{A.RST} {DEPLOY_XRAY_CONFIG}\n")
    _w(f" {A.BOLD}Status:{A.RST} systemctl status xray\n")
    _w(f" {A.DIM}If clients cannot connect, open the port in the firewall of the server and of your provider.{A.RST}\n\n")
    show_uris()

    # Post-deploy interactive menu
    while _is_tty():
        _w(f"\n {A.CYN}[V]{A.RST} View configs/URIs  ")
        _w(f"{A.CYN}[M]{A.RST} Connection Manager  ")
        _w(f"{A.CYN}[Q]{A.RST} Back to menu\n")
        _w(" Choice: ")
        _fl()
        post_key = _read_key_blocking()
        if post_key in ("q", "esc", "ctrl-c", "b"):
            break
        if post_key == "v":
            _w("\n\n")
            show_uris()
        elif post_key == "m":
            await _tui_connection_manager(args)
            break
    return True


# ─── Uninstall ─────────────────────────────────────────────────────────────────

# sha256 of the unit file that cfray 1.1 and 1.2 wrote; they left no other mark
_OLD_UNIT_SHA256 = "eb0dddd185d42f7177cc3eb60c8e1349cdc84388eff3d2699934d20e0a3ba731"


def _uninstall_find_server() -> Tuple[List[str], List[str], List[str]]:
    """Look for an xray server on this machine.

    Returns (files that cfray created, other files there, certbot domains)."""
    import hashlib

    def read(path: str) -> str:
        try:
            return _read_text(path)
        except OSError:
            return ""

    try:
        marker = json.loads(read(DEPLOY_MARKER) or "{}")
    except ValueError:
        marker = {}
    if not isinstance(marker, dict):
        marker = {}

    def paths(name: str) -> List[str]:
        value = marker.get(name)
        return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []

    unit = read(DEPLOY_XRAY_SERVICE)
    unit_ours = (unit.startswith("# Managed by cfray")
                 or hashlib.sha256(unit.strip().encode()).hexdigest() == _OLD_UNIT_SHA256)
    if os.path.lexists(DEPLOY_XRAY_SERVICE) and not unit_ours:
        created = []  # whoever wrote this unit uses the binary and the config now
    else:
        created = [p for p in paths("created") if os.path.isabs(p) and p != DEPLOY_XRAY_SERVICE]
        if unit_ours and not created:
            created = [DEPLOY_XRAY_BIN, DEPLOY_XRAY_CONFIG, DEPLOY_XRAY_SHARE]
        if DEPLOY_XRAY_SHARE in created:
            created += [os.path.join(DEPLOY_XRAY_SHARE, f) for f in ("geoip.dat", "geosite.dat")]
        if created:
            created += [DEPLOY_XRAY_CONFIG + ".tmp", os.path.realpath(DEPLOY_XRAY_CONFIG) + ".cfray-new.json"]
        # Last: if something before them fails, the next run still knows whose it is
        created += [DEPLOY_MARKER] + ([DEPLOY_XRAY_SERVICE] if unit_ours else [])
    ours = [p for p in dict.fromkeys(created) if os.path.lexists(p) and (os.path.islink(p) or not os.path.isdir(p))]

    others = [DEPLOY_XRAY_BIN, DEPLOY_XRAY_SERVICE, DEPLOY_XRAY_SERVICE + ".d"]
    for folder in (DEPLOY_XRAY_CONFIG_DIR, DEPLOY_XRAY_SHARE):
        with contextlib.suppress(OSError):
            others += [os.path.join(folder, f) for f in sorted(os.listdir(folder))]
    others = [p for p in others if os.path.lexists(p) and p not in ours]
    return ours, others, paths("certbot_domains") if ours else []


def _uninstall_all(assume_yes: bool = False, interactive: bool = True) -> Tuple[bool, str]:
    """Remove what cfray installed on this system. Returns (success, report)."""
    ours: List[str] = []
    others: List[str] = []
    domains: List[str] = []
    if sys.platform == "linux":
        ours, others, domains = _uninstall_find_server()
    foreign = not ours and any(p in others for p in (DEPLOY_XRAY_BIN, DEPLOY_XRAY_SERVICE, DEPLOY_XRAY_CONFIG))
    need_root = bool(ours or foreign) and sys.platform == "linux" and os.geteuid() != 0
    if need_root:
        ours = []
    home = [XRAY_HOME] if os.path.lexists(XRAY_HOME) else []

    stays = []
    if need_root:
        stays.append("The Xray server on this machine (removing it needs root: sudo python3 scanner.py --uninstall)")
    elif foreign:
        stays.append("An Xray server that cfray did not install, or that something else manages now:")
    if not need_root:
        stays += [f"  {_clean(p)}" + (" (backups of older files)" if p == DEPLOY_XRAY_BACKUP_DIR else "") for p in others]
    if domains or (ours and os.path.isdir("/etc/letsencrypt/live")):
        stays.append("  certbot and the certificates in /etc/letsencrypt")
        stays += [f"    (to delete one: certbot delete --cert-name {_clean(d)})" for d in domains]
    if os.path.isdir(RESULTS_DIR):
        stays.append(f"  {os.path.abspath(RESULTS_DIR)} (results and saved links)")
    kept = "\nNot removed:\n" + "\n".join(stays) if stays else ""

    if not ours and not home:
        return not (foreign or need_root), "Nothing of cfray to remove." + kept
    if not assume_yes:
        if not interactive or not _is_tty():
            return False, "Nothing was removed. To uninstall without a question, add --yes."
        _w(f"\n {A.BOLD}This will be deleted:{A.RST}\n")
        for p in ours + home:
            _w(f"   {_clean(p)}\n")
        if ours:
            _w(f" {A.YEL}The xray service stops and its users are disconnected.{A.RST}\n")
        _w("".join(f" {ln}\n" for ln in kept.splitlines()))
        _w(f"\n {A.RED}Type 'uninstall' to confirm:{A.RST} ")
        _fl()
        try:
            answer = _ask().lower()
        except (EOFError, KeyboardInterrupt, OSError):
            answer = ""
        if answer != "uninstall":
            return False, "Cancelled. Nothing was removed."

    errors = []
    if ours:
        had_unit = os.path.lexists(DEPLOY_XRAY_SERVICE)
        _systemctl("stop", "xray")
        state = _systemctl("is-active", "xray")[1]
        if state in ("active", "activating", "deactivating", "reloading"):
            return False, f"Could not stop the xray service (it is {state}). Nothing was removed."
        disabled, out = _systemctl("disable", "xray")
    removed = []
    for p in ours + home:
        if errors and p in (DEPLOY_MARKER, DEPLOY_XRAY_SERVICE):
            continue
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
            removed.append(p)
        except OSError as e:
            errors.append(f"{_clean(p)}: {e.strerror or e}")
    if ours:
        if had_unit and not disabled:
            errors.append(f"systemctl disable xray: {_clean(out)}")
        for folder in (DEPLOY_XRAY_BACKUP_DIR, DEPLOY_XRAY_CONFIG_DIR, DEPLOY_XRAY_SHARE):
            with contextlib.suppress(OSError):
                os.rmdir(folder)  # only when it is empty
        if DEPLOY_XRAY_SERVICE in removed:
            _systemctl("daemon-reload")
            _systemctl("reset-failed", "xray")

    report = "Stopped the xray service.\n" if ours else ""
    if removed:
        report += "Removed:\n" + "\n".join(f"  {_clean(p)}" for p in removed)
    if errors:
        report += "\nCould NOT finish:\n" + "\n".join(f"  {e}" for e in errors)
    return not errors, (report + kept).strip()


# ─── Connection Manager (Direct JSON mode) ───────────────────────────────────


def _cm_change(edit) -> Tuple[bool, str]:
    """Run edit(inbounds) on the config as it is on disk now, and make the result live.

    The screen may be old by the time a key is pressed. *edit* returns why the
    change is not possible, or ''. Returns (success, message)."""
    config, error = _read_server_config()
    if error:
        return False, error
    if config is None:
        config = build_server_config(DeployState())
    if config.get("inbounds") is None:
        config["inbounds"] = []
    if not isinstance(config["inbounds"], list):
        return False, f'"inbounds" in {DEPLOY_XRAY_CONFIG} is not a list'
    error = edit(config["inbounds"])
    if error:
        return False, error
    if not config.get("outbounds"):
        config["outbounds"] = [{"tag": "direct", "protocol": "freedom"}]
    ok, msg, _ = _apply_server_config(config)
    return ok, msg


def _cm_port_problem(port: int, inbounds: list) -> str:
    """Why a new inbound cannot use this port, or ''."""
    for ib in inbounds:
        if not isinstance(ib, dict) or _cm_text(ib.get("listen")).startswith(("/", "@")):
            continue
        if any(lo <= port <= hi for lo, hi in _cm_ports(ib)):
            return f"Port {port} already belongs to another inbound."
    return ""


def _cm_tls_problem(cert: str, key: str, domain: str = "") -> str:
    """What is wrong with a certificate, or ''. With *domain*: would a client accept it?"""
    for path in (cert, key):
        if not os.path.isfile(path):
            return f"File not found: {path}"
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        server.load_cert_chain(cert, key, password=lambda: "")
    except (OSError, ValueError) as e:
        return f"These files are not a PEM certificate and its unencrypted key: {e}"
    if domain:
        # A TLS handshake in memory; the client side checks the chain, the name and the date
        to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = _ssl_context(True).wrap_bio(to_client, to_server, server_hostname=domain)
        peer = server.wrap_bio(to_server, to_client, server_side=True)
        for side in (client, peer, client):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except (OSError, ValueError) as e:
                why = str(getattr(e, "verify_message", "") or e)
                return why + (" (use the full chain file)" if "local issuer" in why else "")
    return ""


def _cm_input(label: str, default: str = "") -> str:
    """Ask for one line. Raises EOFError/KeyboardInterrupt/OSError on cancel."""
    _w(f" {label}{f' [{default}]' if default else ''}: ")
    _fl()
    return _ask() or default


def _cm_choose(title: str, options: List[Tuple[str, str]]) -> str:
    """Numbered menu of (value, label); Enter takes the first. Cancel raises, as in _cm_input."""
    _w("\n")
    for n, (_, label) in enumerate(options, 1):
        _w(f"  {A.CYN}{n}{A.RST}. {label}\n")
    while True:
        answer = _cm_input(title, "1")
        if answer in [str(n) for n in range(1, len(options) + 1)]:
            return options[int(answer) - 1][0]
        _w(f" {A.RED}Enter a number from 1 to {len(options)}.{A.RST}\n")


def _cm_ask_domain(label: str, default: str) -> str:
    while True:
        domain = _clean_worker_host(_cm_input(label, default))
        if domain:
            return domain
        _w(f" {A.RED}Enter a domain name, for example vpn.example.com{A.RST}\n")


def _cm_add_wizard(inbounds: list) -> dict:
    """Ask for a new inbound and build it. Cancel raises, as in _cm_input."""
    _w(f"\n {A.BOLD}{A.CYN}Add New Inbound{A.RST}  {A.DIM}(Ctrl+C cancels){A.RST}\n")
    protocol = _cm_choose("Protocol", [("vless", "VLESS"), ("vmess", "VMess")])
    while True:
        text = _cm_input("Port", "443")
        port = int(text) if re.fullmatch(r"[0-9]{1,5}", text) else 0
        problem = "Enter a port from 1 to 65535." if not 1 <= port <= 65535 else _cm_port_problem(port, inbounds)
        if not problem and not deploy_check_port(port):
            problem = f"Port {port} is already in use on this machine."
        if not problem:
            break
        _w(f" {A.RED}{problem}{A.RST}\n")
    transport = _cm_choose("Transport", [
        ("tcp", "TCP"), ("ws", "WebSocket (ws)"), ("xhttp", "XHTTP (xhttp)"), ("grpc", "gRPC")])
    options = [("reality", "REALITY (no domain or certificate needed)"),
               ("tls", "TLS (needs a domain and its certificate)"), ("none", "None")]
    if transport == "ws":  # Xray refuses REALITY with WebSocket
        options = options[1:]
    security = _cm_choose("Security", options)
    if protocol == "vmess" and security == "reality":
        _w(f" {A.YEL}VMess links cannot carry REALITY. Using VLESS instead.{A.RST}\n")
        protocol = "vless"
    elif protocol == "vless" and security == "none":
        _w(f" {A.YEL}Xray clients refuse VLESS without TLS on a public server. Using VMess instead.{A.RST}\n")
        protocol = "vmess"

    client = {"id": deploy_generate_uuid()}
    stream: dict = {"network": transport, "security": security}
    if transport == "ws":
        stream["wsSettings"] = {"path": "/ws"}
    elif transport == "xhttp":
        stream["xhttpSettings"] = {"path": "/xhttp"}
    elif transport == "grpc":
        stream["grpcSettings"] = {"serviceName": "grpc"}

    if security == "reality":
        private, public = deploy_generate_reality_keys()
        if not private or not public:
            raise ValueError("Could not create the REALITY keys.")
        _w(f"\n {A.DIM}REALITY imitates another website: a big one with TLS 1.3 that is not blocked.{A.RST}\n")
        site = _cm_ask_domain("Website", "www.google.com")
        stream["realitySettings"] = {
            "show": False, "dest": f"{site}:443", "xver": 0, "serverNames": [site],
            "privateKey": private, "shortIds": [deploy_generate_short_id()],
        }
        if transport == "tcp":
            client["flow"] = "xtls-rprx-vision"
    elif security == "tls":
        while True:
            cert = os.path.abspath(os.path.expanduser(
                _cm_input("Certificate file", os.path.join(DEPLOY_XRAY_CONFIG_DIR, "cert.pem"))))
            key = os.path.abspath(os.path.expanduser(
                _cm_input("Private key file", os.path.join(DEPLOY_XRAY_CONFIG_DIR, "key.pem"))))
            problem = _cm_tls_problem(cert, key)
            if not problem:
                break
            _w(f" {A.RED}{_clean(problem)}{A.RST}\n")
        name = _clean_worker_host(_cm_tls_name({"certificates": [{"certificateFile": cert}]}))
        while True:
            domain = _cm_ask_domain("Domain of this certificate", name)
            problem = _cm_tls_problem(cert, key, domain)
            if not problem:
                break
            _w(f" {A.YEL}Clients will refuse this certificate for {domain}: {_clean(problem)}{A.RST}\n")
            if _cm_input("Use it anyway? [y/N]").lower() in ("y", "yes"):
                break
        stream["tlsSettings"] = {
            "serverName": domain,
            "certificates": [{"certificateFile": cert, "keyFile": key}],
        }
        if transport == "ws":
            stream["tlsSettings"]["alpn"] = ["http/1.1"]

    settings: dict = {"clients": [client]}
    if protocol == "vless":
        settings["decryption"] = "none"
    return {
        "tag": f"inbound-{deploy_generate_uuid()[:8]}",
        "port": port, "listen": "::", "protocol": protocol,
        "settings": settings, "streamSettings": stream,
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def _cm_add_user(inbound: dict) -> Tuple[dict, str]:
    """Add a user to an inbound (in memory). Returns (user, why not)."""
    protocol = inbound.get("protocol")
    if protocol not in ("vless", "vmess"):
        return {}, "Users can be added only to VLESS and VMess inbounds."
    if inbound.get("settings") is None:
        inbound["settings"] = {}
    settings = inbound["settings"]
    if not isinstance(settings, dict):
        return {}, 'The "settings" of this inbound are not an object.'
    field = "users" if settings.get("users") and not settings.get("clients") else "clients"
    if settings.get(field) is None:
        settings[field] = []
    if not isinstance(settings[field], list):
        return {}, f'"{field}" of this inbound is not a list.'
    user = {"id": deploy_generate_uuid()}
    if protocol == "vless":
        settings.setdefault("decryption", "none")
        users = _cm_clients(inbound)
        flow = next((f for f in (_cm_text(c.get("flow")) for c in users) if f), "")
        stream = _cm_dict(inbound, "streamSettings")
        if not users and stream.get("security") == "reality" and (
                stream.get("network") or stream.get("method") or "tcp") in ("tcp", "raw"):
            flow = "xtls-rprx-vision"
        if flow:
            user["flow"] = flow
    settings[field].append(user)
    return user, ""


def _cm_ask_server_ip() -> str:
    """Public address for the links; asks when it cannot be detected. '' if unknown."""
    _w(f" {A.DIM}Detecting the server address...{A.RST}\n")
    _fl()
    address = deploy_detect_server_ip()
    while not address:
        text = _cm_input("Could not detect it. Public IP or domain of this server (Enter to skip)")
        if not text:
            break
        try:
            address = str(ipaddress.ip_address(text.strip("[]")))
        except ValueError:
            address = _clean_worker_host(text)
    return address


def _cm_print_links(inbound: dict, clients: List[dict], server_ip: str):
    links, why = _cm_share_links(inbound, clients, server_ip)
    if links and not server_ip:
        links, why = [], "the server address is not known"
    for link in links:
        _w(f" {A.GRN}{_clean(link)}{A.RST}\n")
    if why:
        _w(f" {A.YEL}(no link: {why}){A.RST}\n")
    elif inbound.get("protocol") == "vless" and "security=none" in links[0] and "encryption=" not in links[0]:
        _w(f" {A.YEL}(Xray clients refuse VLESS without TLS when the address is a public IP){A.RST}\n")


async def _tui_connection_manager(args):
    """TUI for managing the xray server on this machine."""
    why = ""
    if sys.platform != "linux":
        why = "The Connection Manager needs Linux with systemd."
    elif os.geteuid() != 0:
        why = "The Connection Manager needs root. Run with sudo: sudo python3 scanner.py"
    elif not shutil.which("systemctl"):
        why = "The Connection Manager needs systemd (systemctl was not found)."
    if why:
        _w(f"{A.SHOW}\n {A.RED}{why}{A.RST}\n")
        _pause()
        return

    server_ip = ""  # detected on first use
    top = 0         # first inbound on the screen
    while True:
        config, error = _read_server_config()
        inbounds = (config or {}).get("inbounds") or []
        if not isinstance(inbounds, list):
            inbounds, error = [], f'"inbounds" in {DEPLOY_XRAY_CONFIG} is not a list'
        inbounds = [ib for ib in inbounds if isinstance(ib, dict)]
        total = len(inbounds)
        state = _systemctl("is-active", "xray")[1]

        cols, rows = term_size()
        W = cols - 2
        out: List[str] = []

        def row(text: str):
            out.append(f"{A.CYN}|{A.RST}{_fit(text, W)}{A.CYN}|{A.RST}")

        keys = [("V", "View"), ("S", "Show URIs"), ("U", "Add user"), ("X", "Remove")] if total else []
        keys += [] if error else [("A", "Add inbound")]
        keys += [("R", "Restart xray"), ("L", "Logs"), ("D", "Uninstall"), ("B", "Back")]
        footer = [" "]
        for k, label in keys:
            item = f" {A.CYN}[{k}]{A.RST} {label} "
            if _vl(footer[-1]) + _vl(item) > W:
                footer.append(" ")
            footer[-1] += item

        room = max(1, rows - len(footer) - 13)  # 9 fixed rows, 4 for the prompts below
        top = max(0, min(top, total - room))
        out.append(A.CYN + "=" * cols + A.RST)
        row(f" {A.BOLD}{A.CYN}Connection Manager{A.RST}")
        out.append(A.CYN + "=" * cols + A.RST)
        row(f"  Xray Service: {A.GRN + '* running' if state == 'active' else A.RED + '* ' + _clean(state)}{A.RST}")
        out.append(A.CYN + "-" * cols + A.RST)
        if error:
            import textwrap
            for line in textwrap.wrap(f"{_clean(error)}. cfray does not change this file.", W - 4):
                row(f"  {A.RED}{line}{A.RST}")
        elif config is None:
            row(f"  {A.DIM}No xray server config yet. Go [B]ack and choose Deploy to set up a server.{A.RST}")
        elif not total:
            row(f"  {A.DIM}No inbounds configured.{A.RST}")
        else:
            part = f"{top + 1}-{min(top + room, total)} of {total}, Up/Down scrolls" if total > room else str(total)
            row(f"  {A.BOLD}Server Inbounds ({part}){A.RST}")
            row(f"  {A.BOLD}{'#':>3}  {'Protocol':<13} {'Port':>11} {'Transport':<11} {'Security':<8} {'Users':>5}{A.RST}")
            for i, ib in enumerate(inbounds[top:top + room], top + 1):
                s = _parse_inbound_summary(ib)
                row(f"  {i:>3}  {_fit(s['protocol'], 13)} {_clip(s['port'], 11):>11} {_fit(s['transport'], 11)} "
                    f"{_fit(s['security'], 8)} {s['users']:>5}")
        out.append(A.CYN + "-" * cols + A.RST)
        for line in footer:
            row(line)
        out.append(A.CYN + "=" * cols + A.RST)
        _draw_frame(out, clear=True)
        _w(A.SHOW)
        _fl()

        try:
            key = _read_key_blocking()
        except EOFError:
            return
        if key in ("b", "esc", "q", "ctrl-c"):
            return
        step = {"up": -1, "down": 1, "pageup": -room, "pagedown": room, "home": -total, "end": total}.get(key)
        if step:
            top += step
            continue
        try:
            if key == "r":
                _w(f"\n {A.DIM}Restarting xray...{A.RST}\n")
                _fl()
                ok, msg = _restart_xray_service()
                _w(f" {A.GRN if ok else A.RED}{msg}{A.RST}\n")
                _pause()

            elif key == "l":
                _w(f"{A.CLR}\n {A.BOLD}{A.CYN}xray Logs (last 30 lines){A.RST}\n\n")
                _fl()
                try:
                    r = subprocess.run(["journalctl", "-u", "xray", "-n", "30", "--no-pager", "--no-hostname"],
                                       capture_output=True, text=True, errors="replace", timeout=10)
                    text = r.stdout or r.stderr
                except (OSError, subprocess.SubprocessError) as e:
                    text = f"Failed to read logs: {e}"
                _w("\n".join(f" {_clean(ln)}" for ln in text.splitlines()) + "\n")
                _pause()

            elif key == "d":
                _w(A.CLR)
                ok, msg = _uninstall_all()
                _w(f"\n {A.GRN if ok else A.RED}" + "\n ".join(msg.splitlines()) + f"{A.RST}\n")
                _pause()
                if ok:
                    return

            elif key == "v" and total:
                n = _prompt_number(f"View which inbound? [1-{total}]: ", total)
                if n:
                    _w(f"{A.CLR}\n {A.BOLD}{A.CYN}Inbound #{n}{A.RST}\n\n")
                    pretty = json.dumps(inbounds[n - 1], indent=2, ensure_ascii=False)
                    pretty = re.sub(r'"(privateKey|mldsa65Seed|decryption|key)": (?:"(?!none")[^"]*"|\[[^]]*\])',
                                    r'"\1": "(hidden)"', pretty)
                    _w("\n".join(_clean(ln) for ln in pretty.splitlines()) + "\n")
                    _pause()

            elif key == "s" and total:
                _w(f"{A.CLR}\n {A.BOLD}{A.CYN}All Client URIs{A.RST}\n")
                server_ip = server_ip or _cm_ask_server_ip()
                for i, ib in enumerate(inbounds, 1):
                    s = _parse_inbound_summary(ib)
                    _w(f"\n {A.BOLD}Inbound #{i}{A.RST} ({s['protocol']}:{s['port']} {s['transport']}/{s['security']})\n")
                    _cm_print_links(ib, _cm_clients(ib), server_ip)
                _pause()

            elif key in ("u", "x") and total:
                verb = "Add a user to" if key == "u" else "Remove"
                n = _prompt_number(f"{verb} which inbound? [1-{total}]: ", total)
                if not n:
                    continue
                seen = inbounds[n - 1]
                changed: dict = {}

                def edit(live: list) -> str:
                    # Same place if possible: two inbounds can be equal
                    at = next((i for i in range(len(live)) if live[i] == seen), -1)
                    if at < 0:
                        return "The config file changed in the meantime. Look at the new list and try again."
                    if key == "x":
                        live.pop(at)
                        return ""
                    changed["user"], problem = _cm_add_user(live[at])
                    changed["inbound"] = live[at]
                    return problem

                _w(A.SHOW + "\n")
                if key == "x":
                    s = _parse_inbound_summary(seen)
                    if _cm_input(f"{A.YEL}Remove {s['protocol']}:{s['port']} with {s['users']} "
                                 f"user(s)?{A.RST} [y/N]").lower() not in ("y", "yes"):
                        continue
                _w(f"\n {A.DIM}Checking the new config and restarting xray...{A.RST}\n")
                _fl()
                ok, msg = _cm_change(edit)
                if not ok:
                    _w(f" {A.RED}{'No user was added' if key == 'u' else 'Not removed'}: {msg}{A.RST}\n")
                elif key == "x":
                    _w(f" {A.GRN}Inbound removed.{A.RST}\n")
                else:
                    _w(f" {A.GRN}User added: {changed['user']['id']}{A.RST}\n")
                    server_ip = server_ip or _cm_ask_server_ip()
                    _w(f"\n {A.BOLD}{A.CYN}Client URI:{A.RST}\n")
                    _cm_print_links(changed["inbound"], [changed["user"]], server_ip)
                _pause()

            elif key == "a" and not error:
                _w(A.CLR)
                if not os.path.isfile(DEPLOY_XRAY_BIN):
                    _w(f"\n {A.RED}Xray is not installed. Go back and choose Deploy.{A.RST}\n")
                    _pause()
                    continue
                try:
                    new = _cm_add_wizard(inbounds)
                except ValueError as e:
                    _w(f"\n {A.RED}{e} Nothing was changed.{A.RST}\n")
                    _pause()
                    continue

                def add(live: list) -> str:
                    problem = _cm_port_problem(new["port"], live)
                    if not problem:
                        live.append(new)
                    return problem

                _w(f"\n {A.DIM}Checking the new config and restarting xray...{A.RST}\n")
                _fl()
                ok, msg = _cm_change(add)
                if ok:
                    s = _parse_inbound_summary(new)
                    _w(f" {A.GRN}Inbound added: {s['protocol']}:{s['port']} ({s['transport']}/{s['security']}){A.RST}\n")
                    _w(f" {A.DIM}If this server has a firewall, allow TCP port {s['port']}.{A.RST}\n")
                    server_ip = server_ip or _cm_ask_server_ip()
                    _w(f"\n {A.BOLD}{A.CYN}Client URI:{A.RST}\n")
                    _cm_print_links(new, new["settings"]["clients"], server_ip)
                else:
                    _w(f" {A.RED}Inbound not added: {msg}{A.RST}\n")
                _pause()
        except (EOFError, KeyboardInterrupt):
            _w(f"\n {A.DIM}Cancelled.{A.RST}\n")
            _fl()
            time.sleep(0.5)
        except OSError as e:
            _w(f"\n {A.RED}{_clean(str(e))}{A.RST}\n")
            _pause()


# ─── End Xray Server Deploy ──────────────────────────────────────────────


# ─── Worker Proxy ─────────────────────────────────────────────────────────────


def _clean_worker_host(text: str) -> str:
    """Host name of a pasted address or URL, in lower case. '' if there is none."""
    text = text.strip()
    try:
        host = urllib.parse.urlsplit(text if "://" in text else "//" + text).hostname or ""
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except ValueError:  # includes UnicodeError
        return ""
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    # The last part of a name is never a number: that would be an IP address
    return host if len(host) <= 253 and re.fullmatch(rf"({label}\.)+(?![0-9]+$){label}", host) else ""


def _worker_proxy_origin(parsed: dict) -> Tuple[str, str]:
    """Origin URL that a Worker has to fetch for this config. Returns (url, why not)."""
    if parsed.get("type") != "ws":
        return "", f"Only WebSocket (ws) configs work through a Worker. Yours uses {parsed.get('type')}."
    security = parsed.get("security") or "none"
    if security not in ("tls", "none"):
        return "", f"A Worker cannot connect to a server with {security} security."
    host = ""
    for value in (parsed.get("host"), parsed.get("sni"), parsed.get("address")):
        host = _clean_worker_host(value or "")
        if host:
            break
    if not host:
        return "", ("A Worker needs a domain name for the server; it cannot fetch a bare IP address. "
                    "Point a domain to your server and use it as host in the config.")
    scheme, default = ("https", 443) if security == "tls" else ("http", 80)
    port = parsed["port"]
    return f"{scheme}://{host}" + ("" if port == default else f":{port}"), ""


def _worker_proxy_generate_script(origin: str) -> str:
    """Cloudflare Worker script that passes every request on to *origin* (scheme://host[:port])."""
    return f"""\
// CFray Worker Proxy: passes WebSocket requests on to your server
// Free plan: 100,000 requests per day

const ORIGIN = {json.dumps(origin)};

export default {{
  async fetch(request) {{
    const url = new URL(request.url);
    return fetch(ORIGIN + url.pathname + url.search, request);
  }}
}};"""


async def _tui_worker_proxy(args):
    """Worker Proxy: make a Cloudflare Worker script for a WebSocket config.

    A config only works with the SNI of its own Cloudflare zone. A Worker has its
    own name (*.workers.dev), so it gives the same server a different SNI."""
    enable_ansi()
    cols, _ = term_size()
    _w(f"{A.CLR}{A.SHOW}\n{A.CYN}{'=' * cols}{A.RST}\n")
    _w(f"{A.CYN}|{A.RST}" + _fit(f" {A.BOLD}{A.WHT}Worker Proxy - a new SNI for a WebSocket config{A.RST}", cols - 2)
       + f"{A.CYN}|{A.RST}\n{A.CYN}{'=' * cols}{A.RST}\n\n")
    _w(f" {A.DIM}If the domain (SNI) of your config is blocked, a Cloudflare Worker gives you{A.RST}\n")
    _w(f" {A.DIM}a new *.workers.dev name. The Worker passes the traffic on to your server.{A.RST}\n\n")

    def stop(message: str):
        _w(f"\n {A.RED}{_clean(message)}{A.RST}\n")
        _pause()

    _restore_console_input()
    _w(f" {A.BOLD}{A.CYN}[1/3]{A.RST} {A.BOLD}Paste your config{A.RST} {A.DIM}(vless:// or vmess:// with WebSocket){A.RST}\n ")
    _fl()
    try:
        uri = _ask()
    except (EOFError, KeyboardInterrupt, OSError):
        return
    if not uri:
        return
    try:
        parsed = _parse_uri(uri)
    except ValueError as e:
        return stop(f"This config cannot be used: {e}")
    origin, problem = _worker_proxy_origin(parsed)
    if problem:
        return stop(problem)

    _w(f"\n   {A.GRN}Protocol: {parsed['protocol'].upper()}  |  Path: {_clean(parsed.get('path') or '/')}{A.RST}\n")
    _w(f"   {A.GRN}The Worker connects to: {origin}{A.RST}\n")
    _w(f"   {A.DIM}This name has to lead to your server.{A.RST}\n\n")

    _w(f" {A.BOLD}{A.CYN}[2/3]{A.RST} {A.BOLD}Worker script:{A.RST}\n\n")
    _w(f" {A.DIM}{'-' * (cols - 2)}{A.RST}\n")
    _w(f"{A.WHT}{_worker_proxy_generate_script(origin)}{A.RST}\n")
    _w(f" {A.DIM}{'-' * (cols - 2)}{A.RST}\n\n")
    _w(f" {A.BOLD}How to deploy it:{A.RST}\n\n")
    _w(f"   {A.WHT}1.{A.RST} Open {A.CYN}dash.cloudflare.com{A.RST} -> Workers & Pages -> Create\n")
    _w(f"   {A.WHT}2.{A.RST} Create a Worker, give it any name and deploy it\n")
    _w(f"   {A.WHT}3.{A.RST} Open \"Edit code\", delete the code there and paste the script above\n")
    _w(f"   {A.WHT}4.{A.RST} Deploy again and copy the Worker address, for example\n")
    _w(f"      {A.GRN}my-proxy.username.workers.dev{A.RST}\n\n")

    _flush_stdin()  # rest of a multi-line paste
    _restore_console_input()
    while True:
        _w(f" {A.BOLD}{A.CYN}[3/3]{A.RST} {A.YEL}Worker address{A.RST} (Enter to skip): ")
        _fl()
        try:
            text = _ask()
        except (EOFError, KeyboardInterrupt, OSError):
            return
        if not text:
            return
        worker = _clean_worker_host(text)
        if worker:
            break
        _w(f" {A.RED}This is not a host name. Example: my-proxy.username.workers.dev{A.RST}\n")

    new = dict(parsed, address=worker, host=worker, sni=worker, port=443, security="tls",
               alpn="http/1.1", fp=parsed.get("fp") or "chrome", flow="", pbk="", sid="", spx="")
    new["extra_params"] = {}  # certificate pins and the like belong to the old server
    new_uri = _build_uri(new, worker, "Worker-Proxy")
    _w(f"\n {A.BOLD}New config:{A.RST}\n {A.GRN}{new_uri}{A.RST}\n\n")
    _w(f"   {A.DIM}Client -> any Cloudflare IP (SNI {worker}) -> Worker -> {origin}{A.RST}\n\n")
    _w(f" {A.YEL}Test this config with the pipeline now?{A.RST} [Y/n]: ")
    _fl()
    try:
        answer = _ask().lower()
    except (EOFError, KeyboardInterrupt, OSError):
        return
    if answer in ("", "y", "yes"):
        # Only the Worker's own name works as SNI, so there are no other SNIs to try
        return await _tui_run_pipeline(args, new_uri)


# ─── End Worker Proxy ─────────────────────────────────────────────────────────


class Dashboard:
    def __init__(self, st: State):
        self.st = st
        self.sort = "score"
        self.offset = 0
        self.vis = 1  # result rows that fit on the screen
        self.end = 0.0  # when the scan finished
        self.live = True  # the scan task still runs: no keys yet

    def _bar(self, cur: int, tot: int, w: int = 24) -> str:
        if tot == 0:
            return "░" * w
        p = min(1.0, cur / tot)
        f = int(w * p)
        return f"{A.GRN}{'█' * f}{A.DIM}{'░' * (w - f)}{A.RST}"

    def _cscore(self, v: float) -> str:
        if v >= 70:
            return f"{A.GRN}{v:5.1f}{A.RST}"
        if v >= 40:
            return f"{A.YEL}{v:5.1f}{A.RST}"
        if v > 0:
            return f"{A.RED}{v:5.1f}{A.RST}"
        return f"{A.DIM}    -{A.RST}"

    def _speed_str(self, v: float) -> str:
        if v <= 0:
            return f"{A.DIM}    -{A.RST}"
        if v >= 1:
            return f"{A.GRN}{v:5.1f}{A.RST}"
        return f"{A.YEL}{v * 1000:4.0f}K{A.RST}"

    def _progress(self, W: int) -> List[str]:
        """One row per scan step."""
        s = self.st
        bw = max(5, min(24, W - 52))

        def running(label: str) -> str:
            pct = s.done_count * 100 // max(1, s.total)
            if s.finished:
                return f" {A.YEL}! {label:<20}stopped at {pct}%{A.RST}"
            return (f" {A.GRN}▶{A.RST} {A.BOLD}{label:<20}{A.RST}[{self._bar(s.done_count, s.total, bw)}] "
                    f"{s.done_count}/{s.total}  {pct}%")

        out = []
        if s.phase == "latency" and (not s.finished or s.interrupted):
            out.append(running("Latency"))
        elif s.alive_n or s.dead_n:
            out.append(f" {A.GRN}✓{A.RST} {'Latency':<20}{A.GRN}{s.alive_n} alive{A.RST}  {A.DIM}{s.dead_n} dead{A.RST}")
        else:
            out.append(f" {A.DIM}○ {'Latency':<20}waiting...{A.RST}")
        for rn, rc in enumerate(s.rounds, 1):
            label = f"Speed R{rn} ({rc.label}x{rc.keep})"
            if s.cur_round == rn and (not s.finished or s.interrupted):
                out.append(running(label))
            elif s.cur_round >= rn:
                out.append(f" {A.GRN}✓{A.RST} {label:<20}{A.GRN}done{A.RST}")
            else:
                out.append(f" {A.DIM}○ {label:<20}{'not run' if s.finished else 'waiting...'}{A.RST}")
        return out

    def _columns(self, W: int, total: int) -> list:
        """Result columns that fit: (title, width, left aligned, cell text)."""
        s = self.st

        def ms(v: float) -> str:
            return f"{v:.0f}" if v > 0 else f"{A.DIM}-{A.RST}"

        rounds = [(f"R{i + 1}", 5, False,
                   lambda r, i=i: self._speed_str(r.speeds[i] if i < len(r.speeds) else 0))
                  for i in range(len(s.rounds))]
        cols = [
            ("#", max(3, len(str(total))), False, None),
            ("IP", max([15] + [len(ip) for ip in s.res]), True, lambda r: r.ip),
            ("Dom", 3, False, lambda r: str(len(r.domains))),
            ("Ping", 6, False, lambda r: ms(r.tcp_ms) if r.alive
             else f"{A.RED}dead{A.RST}" if r.error else "-"),  # "-" = not tested yet
            ("Conn", 6, False, lambda r: ms(r.tls_ms)),
            *rounds,
            ("Colo", 6 if s.geo_tag else 4, False,
             lambda r: f"{r.country} {r.colo}".strip() or f"{A.DIM}-{A.RST}"),
            ("Score", 5, False, lambda r: self._cscore(r.score)),
        ]

        def excess() -> int:
            return sum(c[1] + 2 for c in cols) - 1 - W

        if rounds and excess() > 0:
            at = cols.index(rounds[0])
            cols[at:at + len(rounds)] = [("Best", 5, False, lambda r: self._speed_str(r.best_mbps))]
        for name in ("Dom", "Ping", "Colo"):
            if excess() > 0:
                cols = [c for c in cols if c[0] != name]
        if excess() > 0:
            cols[1] = ("IP", max(8, cols[1][1] - excess()), True, cols[1][3])
        return cols

    def draw(self):
        cols, rows = term_size()
        W = cols - 2
        s = self.st
        if s.finished and not self.end:
            self.end = time.monotonic()
        elapsed = _fmt_elapsed((self.end or time.monotonic()) - s.start_time) if s.start_time else "0s"
        state = "^C stop" if not s.finished else "stopped" if s.interrupted else "done"

        def spread(left: str, right: str) -> str:
            return left + " " * max(1, W - _vl(left) - _vl(right) - 1) + right

        counts = f"   {A.DIM}Configs:{A.RST} {len(s.configs)}   {A.DIM}IPs:{A.RST} {len(s.ips)}"
        if s.latency_cut_n:
            counts += f"   {A.DIM}Cut:{A.RST} {s.latency_cut_n}"
        if s.unresolved:
            counts += f"   {A.YEL}Unresolved: {len(s.unresolved)}{A.RST}"
        name = _clip(_clean(os.path.basename(s.input_file)), max(8, W - 7 - _vl(counts)))

        stats = ""
        if s.alive_n:
            lats = [r.tls_ms for r in s.res.values() if r.alive and r.tls_ms > 0]
            stats = f" {A.GRN}● {s.alive_n}{A.RST} alive  {A.RED}● {s.dead_n}{A.RST} dead"
            if lats:
                stats += f"  {A.DIM}avg latency{A.RST} {statistics.mean(lats):.0f}ms"
            if s.best_speed > 0:
                stats += f"  {A.CYN}best{A.RST} {s.best_speed:.2f} MB/s"
        elif s.finished:
            stats = f" {A.RED}No IP answered.{A.RST} Check the configs, your connection or --timeout."

        # 14 rows are fixed; three separators are optional
        progress = self._progress(W)
        sep: List[Optional[str]] = [None]
        if rows - 14 - len(progress) < 5:
            sep = []
        room = max(2, rows - 14 + (0 if sep else 3))
        if len(progress) > room // 2:
            first = max(0, min(s.cur_round + 1, len(progress)) - max(1, room // 2))
            progress = progress[first:first + max(1, room // 2)]
        self.vis = vis = max(1, room - len(progress))

        results = sorted_all(s, self.sort)
        self.offset = _scroll("", self.offset, len(results), vis)
        page = results[self.offset:self.offset + vis]
        table = self._columns(W, len(results))
        lines = []
        for rank, r in enumerate(page, self.offset + 1):
            cells = []
            for title, width, left, text in table:
                cell = text(r) if text else str(rank)
                pad = " " * (width - _vl(cell))
                cells.append(_clip(cell, width) + pad if left else pad + cell)
            dim = "" if r.alive else A.DIM
            lines.append(f" {dim}{f'  {dim}'.join(cells)}{A.RST}")

        def key(k: str, text: str = "") -> str:
            return f"{A.CYN}[{k}]{A.RST}{text}"

        if s.notify and time.monotonic() < s.notify_until:
            stats = f" {A.GRN}{A.BOLD}{_clean(s.notify)}{A.RST}"
        where = f"{self.offset + 1 if page else 0}-{self.offset + len(page)}/{len(results)}"
        if self.live:
            foot = [f" {A.BOLD}{'Sending the alert' if s.finished else _clean(s.phase_label)}...{A.RST}",
                    "" if s.finished else f" {A.DIM}Press Ctrl+C to stop and keep the partial results{A.RST}"]
        elif W >= 78:
            foot = [f" {key('S')} Sort: {A.BOLD}{self.sort}{A.RST}  {key('E')} Export  {key('A')} Export all  "
                    f"{key('C')} Configs  {key('D')} Domains",
                    f" {key('J/K')} Scroll  {key('N/P')} Page {where}  {key('H')} Help  {key('B')} Back  {key('Q')} Quit"]
        else:
            foot = [f" {key('S', 'ort')} {A.BOLD}{self.sort}{A.RST} {key('E', 'xport')} {key('A', 'll')} "
                    f"{key('C', 'onfigs')} {key('D', 'omains')}",
                    f" {key('J/K/N/P')} {where} {key('H', 'elp')} {key('B', 'ack')} {key('Q', 'uit')}"]

        _draw_screen([
            spread(f" {A.BOLD}{A.WHT}CF Config Scanner{A.RST}",
                   f"{A.DIM}{elapsed}  |  {s.mode}  |  {state}{A.RST}"),
            None,
            f" {A.DIM}File:{A.RST} {name}{counts}", *sep, *progress, *sep, stats, *sep,
            f" {A.BOLD}{'  '.join(f'{t:<{w}}' if left else f'{t:>{w}}' for t, w, left, _ in table)}{A.RST}",
            f" {A.DIM}{'  '.join('─' * w for _, w, _, _ in table)}{A.RST}",
            *lines, *[""] * (vis - len(lines)), None, *foot,
        ])

    def _details(self, r: Result) -> str:
        """Everything measured for one IP."""
        parts = [f"Score {r.score:.1f}"]
        if r.tcp_ms > 0:
            parts.append(f"Ping {r.tcp_ms:.0f}ms")
        if r.tls_ms > 0:
            parts.append(f"Conn {r.tls_ms:.0f}ms")
        if r.best_mbps > 0:
            parts.append(f"Speed {r.best_mbps:.1f} MB/s")
        if self.st.measure_jitter and r.alive:
            parts.append(f"Jitter {r.jitter:.1f}ms  Loss {r.loss:.0f}%")
        if self.st.probe_h2 and r.alive:
            parts.append(f"HTTP/2 {'yes' if r.h2 else 'no'}")
        return f" {A.DIM}{'  '.join(parts)}{A.RST}"

    def draw_domain_popup(self, r: Result):
        """Show domains for the selected IP."""
        _help_show_page(f"Domains for {r.ip} ({len(r.domains)})",
                        [self._details(r), ""] + [f"  {_clean(d)}" for d in r.domains])

    def draw_config_popup(self, r: Result):
        """Show the full links of the selected IP, without a box so they can be copied."""
        start = 0
        while True:
            cols, rows = term_size()
            _w(f"{A.CLR} {A.BOLD}Configs for {r.ip} ({len(r.uris)}){A.RST}\n{_clip(self._details(r), cols)}\n")
            if not r.uris:
                _w(f"\n {A.DIM}No links for this IP: the input had only addresses.{A.RST}\n")
            room = rows - 5
            end = start
            while end < len(r.uris):
                uri = _clean(r.uris[end])
                room -= 2 + _vl(uri) // cols
                if room < 0 and end > start:
                    break
                end += 1
                _w(f"{A.CYN}{end}.{A.RST}\n{A.GRN}{uri}{A.RST}\n")
            more = end < len(r.uris)
            _w(f"\n {A.DIM}" + ("[N] Next  " if more else "") + f"[B] Back{A.RST}")
            _fl()
            key = _wait_key()
            if key in ("b", "esc", "q", "ctrl-c") or (key and not more):
                return
            if key:
                start = end

    def draw_help_popup(self):
        """Show keybinding help + column explanations."""
        def rows(items):
            return [f"  {A.CYN}{k:<9}{A.RST} {text}" for k, text in items]

        _help_show_page("Dashboard help", [
            f" {A.BOLD}Keys{A.RST}",
            *rows([
                ("S", "Change the order: score / latency / speed"),
                ("E", f"Export again (CSV and top {self.st.top or 'all'} configs)"),
                ("A", "Export all working configs, best first"),
                ("C", "Show the links of an IP (asks for its #)"),
                ("D", "Show the domains of an IP (asks for its #)"),
                ("J / K", "Scroll down / up, also the arrow keys"),
                ("N / P", "Page down / up, also PgDn / PgUp"),
                ("Home/End", "First / last result"),
                ("B", "Back to the main menu"),
                ("Q", "Quit (results are already saved)"),
            ]),
            "",
            f" {A.BOLD}Columns{A.RST}",
            *rows([
                ("#", "Rank in the current order"),
                ("IP", "Cloudflare address, with the port if not 443"),
                ("Dom", "Configs that use this IP"),
                ("Ping", "TCP connect time in ms"),
                ("Conn", "TCP connect + TLS handshake in ms"),
                ("R1, R2..", "Download speed per round (MB/s, K = KB/s)"),
                ("Best", "Best round, in a narrow window"),
                ("Colo", "Cloudflare data centre, e.g. FRA"),
                ("Score", "Higher is better"),
            ]),
            "",
            f" {A.DIM}Score = connection 35% + speed 50% + first byte 15%{A.RST}",
            f" {A.DIM}'-' = not measured (only the best IPs get a speed test){A.RST}",
            "",
            f" {A.DIM}Made by Sam, SamNet Technologies{A.RST}",
            f" {A.DIM}https://github.com/SamNet-dev/cfray{A.RST}",
        ])

    def handle(self, key: str) -> Optional[str]:
        sorts = ["score", "latency", "speed"]
        if key == "s":
            self.sort = sorts[(sorts.index(self.sort) + 1) % len(sorts)]
            self.offset = 0
        self.offset = _scroll(key, self.offset, len(self.st.res), self.vis)
        return {"e": "export", "a": "export-all", "c": "configs", "d": "domains",
                "h": "help", "b": "back", "esc": "back", "q": "quit", "ctrl-c": "quit"}.get(key)


def save_csv(st: State, path: str, sort_by: str = "score"):
    with open(path, "w", newline="", encoding="utf-8", errors="replace") as f:
        w = csv.writer(f)
        w.writerow(["Rank", "IP", "Port", "Domains", "Domain_Count", "Ping_ms", "Conn_ms", "TTFB_ms"]
                   + [f"R{i}_{rc.label}_MBps" for i, rc in enumerate(st.rounds, 1)]
                   + ["Best_MBps", "Colo", "Country", "Jitter_ms", "Loss_pct", "H2", "Score", "Error"])
        for rank, r in enumerate(sorted_alive(st, sort_by), 1):
            speeds = (r.speeds + [0.0] * len(st.rounds))[:len(st.rounds)]
            w.writerow(
                [rank, r.addr or r.ip, r.port, _clean("|".join(r.domains[:5])), len(r.domains)]
                + [f"{ms:.1f}" if ms > 0 else "" for ms in (r.tcp_ms, r.tls_ms, r.ttfb_ms)]
                + [f"{v:.3f}" if v > 0 else "" for v in speeds + [r.best_mbps]]
                + [r.colo, r.country]
                + ([f"{r.jitter:.1f}", f"{r.loss:.0f}"] if st.measure_jitter else ["", ""])
                + [("yes" if r.h2 else "no") if st.probe_h2 else "", f"{r.score:.1f}", r.error])


def _config_lines(r: Result) -> List[str]:
    """The links of a result; for inputs without links a line that describes it."""
    if r.uris:
        return r.uris
    state = f"score={r.score:.1f}" if r.alive else "DEAD" if r.error else "NOT TESTED"
    more = f" (+{len(r.domains) - 3} more)" if len(r.domains) > 3 else ""
    return [_clean(f"{r.ip}  # {state} domains={', '.join(r.domains[:3])}{more}")]


def _write_lines(path: str, lines: List[str]):
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.writelines(line + "\n" for line in lines)


def save_configs(st: State, path: str, top: int = 50, sort_by: str = "score"):
    """Save top configs. Use top=0 for ALL configs sorted best to worst."""
    lines = [line for r in sorted_alive(st, sort_by) for line in _config_lines(r)]
    _write_lines(path, lines[:top] if top > 0 else lines)


def save_all_configs_sorted(st: State, path: str, sort_by: str = "score"):
    """Save ALL configs, best to worst: alive, dead, then those without an IP."""
    lines = [line for r in sorted_all(st, sort_by) for line in _config_lines(r)]
    lines += [c.original_uri or _clean(f"{c.address}  # NO IP ADDRESS") for c in st.unresolved]
    _write_lines(path, lines)


def _results_path(filename: str) -> str:
    """Return path inside the results/ directory, creating it if needed."""
    os.makedirs(RESULTS_DIR, exist_ok=True)
    return os.path.join(RESULTS_DIR, filename)


def _export_stem(source: str) -> str:
    """First part of the result file names. *source* may be a subscription URL or
    "template|||address file": secrets in them must not end up in a file name."""
    source = source.rsplit("|||", 1)[-1]
    if "://" in source:
        return "scan"
    stem = os.path.splitext(os.path.basename(source))[0]
    return re.sub(r"[^\w.-]+", "_", stem).strip("._")[:60] or "scan"


def do_export(
    st: State, base_path: str, sort_by: str = "score", top: int = 50,
    output_csv: str = "", output_configs: str = "",
) -> Tuple[str, str, str]:
    """Write all result files. Returns the paths of the CSV, top and full lists,
    '' for a file that could not be written. Never raises: see st.export_errors.

    If nothing is alive, files of earlier scans are left as they are."""
    base = os.path.join(RESULTS_DIR, _export_stem(base_path))
    alive = sorted_alive(st, sort_by)
    st.export_errors = []
    st.export_files = []

    def save(path: str, write) -> str:
        try:
            if not alive and os.path.exists(path) and os.path.getsize(path) > 0:
                return path
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            write(path)
            st.export_files.append(path)
            return path
        except Exception as e:
            _dbg(f"Export of {path} failed: {type(e).__name__}: {e}")
            st.export_errors.append(f"{path}: {getattr(e, 'strerror', None) or e}")
            return ""

    csv_path = save(output_csv or base + "_results.csv", lambda p: save_csv(st, p, sort_by))
    cfg_path = save(output_configs or base + (f"_top{top}.txt" if top > 0 else "_all_sorted.txt"),
                    lambda p: save_configs(st, p, top, sort_by))
    full_path = save(base + "_full_sorted.txt", lambda p: save_all_configs_sorted(st, p, sort_by))
    if any(r.uris for r in alive):
        for client, suffix, build in (
            ("singbox", "_singbox.json", export_singbox_json),
            ("clash", "_clash.yaml", export_clash_meta_yaml),
        ):
            if st.export_client in ("", client):
                save(base + suffix, lambda p: _write_lines(p, [build(alive, top).rstrip("\n")]))
        if st.export_tg:
            save(base + "_telegram.txt",
                 lambda p: _write_lines(p, [export_telegram_links(alive, top).rstrip("\n")]))
    elif alive and (st.export_client or st.export_tg):
        st.export_errors.append("no client profile: the input has no VLESS/VMess links")
    st.saved = not st.export_errors
    return csv_path, cfg_path, full_path


_LOCATION_RE = re.compile(r" \[(?:[A-Z]{2} )?[A-Z]{3}\]$")


def _tag_uri(uri: str, location: str) -> str:
    """Append ' [DE FRA]' to the name of a config, replacing an earlier tag."""
    def tagged(name: str) -> str:
        return f"{_LOCATION_RE.sub('', name)} [{location}]".strip()

    if uri[:8].lower() == "vmess://":
        obj = json.loads(_b64_decode(uri[8:].partition("#")[0]).decode("utf-8", errors="replace"))
        obj["ps"] = tagged(str(obj.get("ps") or ""))
        return "vmess://" + base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()
    link, _, name = uri.partition("#")
    return f"{link}#{urllib.parse.quote(tagged(urllib.parse.unquote(name)))}"


async def _scan_phases(st: State, workers: int, speed_workers: int, timeout: float, speed_timeout: float):
    await phase1(st, workers, timeout)
    alive = [r.ip for r in sorted_alive(st, "latency")]
    if not alive:
        return
    if not st.skip_download:
        if not st.rounds:
            cut_pct = PRESETS[st.mode]["latency_cut"]
            if len(alive) > 50:
                st.latency_cut_n = max(1, len(alive) * cut_pct // 100)
                alive = alive[:-st.latency_cut_n]
                _dbg(f"=== Latency cut: removed the slowest {cut_pct}% = {st.latency_cut_n} IPs, {len(alive)} remaining ===")
            st.rounds = build_dynamic_rounds(st.mode, len(alive))
        rlim = CFRateLimiter()
        for i, rc in enumerate(st.rounds, 1):
            if i > 1:
                calc_scores(st)
                alive.sort(key=lambda ip: st.res[ip].score, reverse=True)
            alive = alive[:rc.keep]
            st.cur_round = i
            st.phase = f"speed_r{i}"
            st.phase_label = f"Speed R{i} ({rc.label} x {len(alive)})"
            _dbg(f"=== Round R{i}: {rc.size}B x {len(alive)} IPs, workers={speed_workers}, timeout={speed_timeout}s, budget={rlim.BUDGET - rlim.count} left ===")
            await phase2_round(st, rc, alive, speed_workers, speed_timeout, rlim)
    calc_scores(st)
    if st.geo_tag:
        st.phase = "geo"
        st.phase_label = "Looking up data centres"
        wanted = [r for r in sorted_alive(st)[:st.top or None] if not r.colo]
        st.total, st.done_count = len(wanted), 0

        def locate(r: Result):
            r.colo = fetch_geo_colo(r.addr)
            st.done_count += 1

        await _in_threads(locate, wanted, 20)


async def run_scan(st: State, workers: int, speed_workers: int, timeout: float, speed_timeout: float):
    """Run the scan. When its task is cancelled it stops early with partial results."""
    _dbg(f"=== Scan started {time.strftime('%Y-%m-%d')} mode={st.mode}, {len(st.ips)} IPs ===")
    st.start_time = time.monotonic()
    try:
        await _scan_phases(st, workers, speed_workers, timeout, speed_timeout)
    except asyncio.CancelledError:
        st.interrupted = True
    calc_scores(st)
    if st.geo_tag:
        for r in st.res.values():
            if r.colo:
                r.country = _COLO_COUNTRY.get(r.colo, "")
                r.uris = [_tag_uri(u, f"{r.country} {r.colo}".strip()) for u in r.uris]
    st.finished = True
    if st.notify_url:
        def alert(url: str):
            ok, msg = send_webhook_alert(url, st)
            st.notify_error = "" if ok else msg

        await _in_threads(alert, [st.notify_url], 1)


def attach_state_args(st: State, args):
    st.top = args.top
    st.skip_download = args.skip_download
    st.use_doh = args.doh
    st.export_client = args.export_client or ""
    st.export_tg = args.export_tg
    st.notify_url = args.notify or ""
    st.geo_tag = args.geo
    st.measure_jitter = args.jitter
    st.probe_h2 = args.alpn_h2


async def _tui_warp_gen(args):
    _form("WARP WireGuard Generator",
          "Registers an anonymous WARP device with Cloudflare...")
    ok, conf, msg = generate_warp_config()
    if not ok:
        _notice(f"Failed: {msg}")
        return
    _w(f"\n{conf}\n")  # first: saving can fail
    path = os.path.abspath(_results_path("warp.conf"))
    _write_private(path, conf)
    _w(f"\n {A.GRN}Saved to {path}{A.RST}\n"
       f" {A.DIM}{_clean(msg)}{A.RST}\n"
       f" {A.DIM}Import the file into a WireGuard app. Keep it private: it holds your key.{A.RST}\n")
    _pause("Press any key to go back...")


async def _tui_serve_sub(args):
    _form("Local Subscription Server",
          "Serves a list of links over HTTP, for apps that take a",
          "subscription URL.")
    path = _find_sub_source()
    if path:
        _w(f"\n File: {A.GRN}{_clean(path)}{A.RST} ({len(_read_uris(path))} links)\n")
        path = _tui_prompt_text("Enter to use it, or type another file:", path)
    else:
        _w(f"\n {A.YEL}No exported results or config files found here.{A.RST}\n")
        path = _tui_prompt_text("File with links:")
    if not path:
        return
    path = os.path.expanduser(path.strip("'\""))
    uris = _read_uris(path)
    if not uris:
        _notice(f"No VLESS/VMess links in {path}")
        return
    port = _tui_prompt_text("Port [8080]:", "8080")
    if port is None:
        return
    if not re.match(r"[0-9]{1,5}$", port) or not 1 <= int(port) <= 65535:
        _notice("The port must be a number from 1 to 65535.")
        return
    _w(f"\n Who may connect?\n   {A.CYN}1{A.RST}  Only this computer\n"
       f"   {A.CYN}2{A.RST}  My network (LAN), for example your phone\n")
    who = _tui_prompt_text("Choice [1]:", "1")
    if who is None:
        return
    if who not in ("1", "2"):
        _notice("Please answer 1 or 2.")
    elif not run_sub_server(uris, int(port), who == "2"):
        _pause("Press any key to go back...")


async def _tui_clean_subs(args):
    _form("Subscription Cleaner",
          "Removes duplicate and broken links. Takes a subscription",
          "URL or a file.")
    src = _tui_prompt_text("URL or file:")
    if not src:
        return
    if not src.lower().startswith(("http://", "https://")):
        src = os.path.expanduser(src.strip("'\""))
    _w(f"\n {A.DIM}Loading...{A.RST}\n")
    _fl()
    total, kept, path = clean_subscriptions(src, "")
    if kept:
        _notice(f"{total} links read, {kept} kept. Saved to {path}", A.GRN)
    else:
        _notice("No valid VLESS/VMess links found.")


async def _tui_inspect(args):
    _form("Config Inspector",
          "Checks a VLESS/VMess link for mistakes. For a very long link",
          "or several links give a file or a subscription URL.")
    src = _tui_prompt_text("Link, file or URL:")
    if not src:
        return
    path = os.path.expanduser(src.strip("'\""))
    if src.lower().startswith(("http://", "https://")):
        uris = [c.original_uri for c in fetch_sub(src)]
    elif os.path.isfile(path):
        uris = _read_uris(path)
    else:
        uris = [src]
    if not uris:
        _notice("No VLESS/VMess links found.")
    elif len(uris) == 1:
        _w(f"\n{inspect_uri(uris[0])[1]}\n")
        _pause("Press any key to go back...")
    else:
        reports = [inspect_uri(uri) for uri in uris]
        lines: List[str] = []
        for i, (ok, text) in enumerate(reports, 1):
            lines += [f" {A.BOLD}Link {i}{A.RST}", *text.split("\n"), ""]
        _help_show_page(f"{len(uris)} links, {sum(ok for ok, _ in reports)} usable", lines)


async def _tui_scan(args, method: str, value, ask_mode: bool) -> str:
    """Load configs, scan them, show the results. Returns "quit", "failed" or ""."""
    mode = args.mode
    if ask_mode and not (args.rounds or args.skip_download):
        mode = tui_pick_mode()
        if mode is None:
            return "quit"
        if mode == "__back__":
            return ""

    st = State()
    st.mode = mode
    attach_state_args(st, args)
    if args.rounds:
        st.rounds = parse_rounds_str(args.rounds)

    path = value[1] if method == "template" else value
    name = _url_label(path) if method == "sub" else os.path.basename(path)
    st.input_file = name
    _draw_screen([f" {A.BOLD}{A.WHT}Starting scan{A.RST}", None, f" Loading {_clean(name)}..."])
    with contextlib.redirect_stdout(io.StringIO()) as log:
        if method == "sub":
            st.configs = fetch_sub(path)
        elif method == "template":
            template, _, *found = value
            st.configs = generate_from_template(template, found[0] if found else load_addresses(path))
        else:
            st.configs = load_input(path)
    notes = [ln.strip() for ln in log.getvalue().splitlines() if ln.strip()]
    if not st.configs:
        _notice("\n".join(notes + [f"No usable configs found in {name}"]))
        return "failed"
    _w(f"\n {A.GRN}OK{A.RST} Loaded {len(st.configs)} configs\n")
    _fl()

    def _stop():
        st.interrupted = True

    await _run_live(resolve_all(st), None, _stop)
    if st.interrupted:
        return ""
    if not st.ips:
        _notice("None of the addresses could be resolved. Check your connection and DNS.")
        return "failed"

    dash = Dashboard(st)
    try:
        await _run_live(run_scan(st, args.workers, args.speed_workers, args.timeout, args.speed_timeout),
                        dash.draw, _stop)
    except Exception as e:  # keep what was measured so far
        _dbg(traceback.format_exc())
        notes.append(f"Scan error: {e}")
    if not st.finished:
        st.finished = True
        calc_scores(st)
    dash.live = False
    if st.notify_url:
        notes.append(f"alert not sent: {st.notify_error}" if st.notify_error else "alert sent")

    saved: List[str] = []

    def _export(top: int):
        do_export(st, path, dash.sort, top)
        saved.extend(p for p in st.export_files if p not in saved)
        done = [f"Error saving {e}" for e in st.export_errors]
        if st.export_files:
            done.insert(0, f"Saved to {RESULTS_DIR}/")
        st.notify = "  |  ".join(done + notes)
        st.notify_until = time.monotonic() + 6
        notes.clear()

    _export(st.top)
    while True:
        dash.draw()
        act = dash.handle(_wait_key(st.notify_until if st.notify else 0))
        if time.monotonic() >= st.notify_until:
            st.notify = ""
        if act == "quit":
            _w(A.SHOW + "\n" + (f" Results saved to {RESULTS_DIR}/\n" if saved else ""))
            return "quit"
        if act == "back":
            if saved:
                _form("Results saved", *map(_clean, saved))
                _pause("Press any key to go to the main menu...")
            return ""
        if act in ("export", "export-all"):
            _export(st.top if act == "export" else 0)
        elif act in ("configs", "domains"):
            results = sorted_all(st, dash.sort)
            n = _prompt_number(f"{A.CYN}Show the {act} of # (1-{len(results)}):{A.RST} ", len(results))
            if n is not None:
                (dash.draw_config_popup if act == "configs" else dash.draw_domain_popup)(results[n - 1])
        elif act == "help":
            dash.draw_help_popup()


async def run_tui(args, deploy_mode=False) -> int:
    """Interactive mode: main menu and the action given on the command line.

    Returns the exit status."""
    # asyncio.run() on Python 3.11+ swallows the first Ctrl+C at a prompt otherwise
    signal.signal(signal.SIGINT, signal.default_int_handler)
    enable_ansi()
    if deploy_mode:
        return 0 if await _tui_run_deploy(args) else 1

    start: Optional[Tuple[str, object]] = None
    if args.xray:
        start = "pipeline", args.xray
    elif args.find_clean:
        start = "find_clean", ""
    elif args.sub:
        start = "sub", args.sub
    elif args.template:
        start = "template", (args.template, args.input)
    elif args.input:
        start = "file", args.input

    tools = {
        "pipeline": lambda uri: _tui_run_pipeline(args, uri=uri),
        "deploy": lambda _: _tui_run_deploy(args),
        "worker_proxy": lambda _: _tui_worker_proxy(args),
        "connection_manager": lambda _: _tui_connection_manager(args),
        "warp_gen": lambda _: _tui_warp_gen(args),
        "serve_sub": lambda _: _tui_serve_sub(args),
        "clean_subs": lambda _: _tui_clean_subs(args),
        "inspect": lambda _: _tui_inspect(args),
    }
    ask_mode = not getattr(args, "_mode_set", False)
    status = 0
    while True:
        from_cli = start is not None
        try:
            pick = start or tui_pick_file()
        except (EOFError, OSError):  # the terminal is gone
            return 1
        start = None
        if not pick:
            return status
        action, value = pick
        result = ""
        try:
            if action == "find_clean":
                pick = await tui_run_clean_finder(args)
                if pick is None:
                    continue
                action, value = pick
                from_cli = False
            if action == "quit":
                return status
            if action in tools:
                result = await tools[action](value)
            else:
                result = await _tui_scan(args, action, value, ask_mode and not from_cli)
                ask_mode = True
        except KeyboardInterrupt:
            pass
        except Exception as e:
            _dbg(traceback.format_exc())
            result = "failed"
            _notice(f"{type(e).__name__}: {e}")
        if result == "quit":
            return status
        status = 1 if from_cli and result == "failed" else 0


def _signals_on(handler, names=("SIGINT", "SIGTERM", "SIGHUP")) -> dict:
    """Install *handler*; returns the old ones. Ignored signals (nohup) stay ignored."""
    old = {}
    for name in names:
        sig = getattr(signal, name, None)
        if sig is not None and signal.getsignal(sig) != signal.SIG_IGN:
            old[sig] = signal.signal(sig, handler)
    return old


async def _run_interruptible(coro, state) -> int:
    """Await a scan that Ctrl+C, SIGTERM or SIGHUP may stop early, so that its
    partial results can still be saved. Returns 0, or the exit code for the signal."""
    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(coro)
    code = 0

    def stop(signum, _frame):
        nonlocal code
        code = 130 if signum == signal.SIGINT else 143
        state.interrupted = True
        loop.call_soon_threadsafe(task.cancel)

    old = _signals_on(stop)
    try:
        await task
    except asyncio.CancelledError:
        pass
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    return code


def _print_table(st: State, limit: int = 50):
    results = sorted_alive(st)
    width = max([15] + [len(r.ip) for r in results[:limit]])
    hdr = f"{'#':>4} {'IP':<{width}} {'Dom':>4} {'Ping ms':>7} {'Conn ms':>7}"
    for i in range(len(st.rounds)):
        hdr += f" {f'R{i + 1} MB/s':>9}"
    if st.measure_jitter:
        hdr += f" {'Jitter':>7} {'Loss':>5}"
    if st.probe_h2:
        hdr += f" {'H2':>3}"
    hdr += f" {'Colo':>6} {'Score':>6}"
    print("=" * len(hdr))
    print(hdr)
    print("=" * len(hdr))
    for rank, r in enumerate(results[:limit], 1):
        row = f"{rank:>4} {r.ip:<{width}} {len(r.domains):>4} {r.tcp_ms:7.1f} {r.tls_ms:7.1f}"
        for i in range(len(st.rounds)):
            speed = r.speeds[i] if i < len(r.speeds) else 0
            row += f" {speed:>9.2f}" if speed > 0 else f" {'-':>9}"
        if st.measure_jitter:
            row += f" {r.jitter:>7.1f} {r.loss:>4.0f}%"
        if st.probe_h2:
            row += f" {'yes' if r.h2 else 'no':>3}"
        print(row + f" {f'{r.country} {r.colo}'.strip() or '-':>6} {r.score:>6.1f}")
    if len(results) > limit:
        print(f"     ...and {len(results) - limit:,} more in the CSV file")


def _alert_failure(st: State):
    """A scheduled scan that cannot even start must not stay silent."""
    if st.notify_url:
        ok, msg = send_webhook_alert(st.notify_url, st)
        if not ok:
            print(f"Warning: the alert was not sent: {msg}")


async def _headless_scan(args, st: State, base: str) -> int:
    """Resolve, scan, export and print st.configs. Returns the exit code."""
    st.mode = args.mode
    attach_state_args(st, args)
    if args.rounds:
        st.rounds = parse_rounds_str(args.rounds)
    if not st.configs:
        print("Error: no usable configs in the input")
        _alert_failure(st)
        return 1
    print(f"Loaded {len(st.configs)} configs")
    print("Resolving names...")
    await resolve_all(st)
    if not st.ips:
        print("Error: no config has a reachable address. Check the names and your DNS.")
        _alert_failure(st)
        return 1
    print("Scanning...")
    start = time.monotonic()
    code = await _run_interruptible(
        run_scan(st, args.workers, args.speed_workers, args.timeout, args.speed_timeout), st)
    # Export first: printing can fail (closed pipe), the results must not be lost
    csv_p, cfg_p, full_p = do_export(
        st, base, top=args.top, output_csv=args.output or "", output_configs=args.output_configs or "")
    print(f"\n{'Interrupted' if code else 'Done'} after {_fmt_elapsed(time.monotonic() - start)}. "
          f"{st.alive_n} of {len(st.ips)} IPs are alive.\n")
    if st.alive_n:
        _print_table(st)
        print("\nResults saved:")
        for label, path in (("CSV", csv_p), ("Configs", cfg_p), ("Full", full_p)):
            if path:
                print(f"  {label + ':':<8} {path}")
        for path in st.export_files:
            if path not in (csv_p, cfg_p, full_p):
                print(f"  {'Client:':<8} {path}")
    else:
        errors = [r.error for r in st.res.values() if r.error]
        if errors:
            print(f"Most common error: {_clean(max(set(errors), key=errors.count))}")
        print("Result files of earlier scans were not changed.")
    for err in st.export_errors:
        print(f"Error saving {err}")
    if st.notify_error:
        print(f"Warning: the alert was not sent: {st.notify_error}")
    return code or (0 if st.alive_n and not st.export_errors else 1)


async def run_headless(args) -> int:
    """Headless mode (--no-tui). Returns the exit code."""
    _signals_on(signal.default_int_handler, ("SIGINT",))  # Ctrl+C also while loading
    print(f"CF Config Scanner v{VERSION}")
    st = State()
    st.configs, st.input_file = load_configs_from_args(args)
    print(f"Input: {st.input_file}")
    return await _headless_scan(args, st, args.input or "scan")


async def run_headless_clean(args) -> int:
    """Headless clean IP finder (--find-clean --no-tui). Returns the exit code."""
    _signals_on(signal.default_int_handler, ("SIGINT",))
    print(f"CF Config Scanner v{VERSION} - Clean IP Finder")
    scan_cfg = CLEAN_MODES[args.clean_mode]
    subnets = CF_SUBNETS
    if args.subnets:
        subnets, problems = load_subnets(args.subnets)
        for problem in problems[:10]:
            print(_clean(f"  Ignored {problem}"))
        if len(problems) > 10:
            print(f"  ...and {len(problems) - 10} more")
        if not subnets:
            print("Error: --subnets has no usable IPv4 range")
            return 1

    ports = scan_cfg["ports"]
    workers = _cap_sockets(scan_cfg["workers"])
    ips = generate_cf_ips(subnets, scan_cfg["sample"])
    print(f"Ranges: {len(subnets)}  |  IPs per /24: {scan_cfg['sample'] or 'all'}  |  "
          f"Workers: {workers}  |  Ports: {', '.join(map(str, ports))}")
    print(f"Scanning {len(ips):,} IPs x {len(ports)} port(s) = {len(ips) * len(ports):,} probes...")

    cs = CleanScanState()
    start = time.monotonic()

    async def show_progress():
        shown = 0
        while True:
            await asyncio.sleep(1)
            pct = cs.done * 100 // max(1, cs.total)
            if pct >= shown + 5:
                shown = pct - pct % 5
                print(f"  {pct}%  ({cs.done:,}/{cs.total:,})  found {cs.found:,} clean")

    progress = asyncio.ensure_future(show_progress())
    code = await _run_interruptible(
        scan_clean_ips(ips, workers=workers, timeout=3.0,
                       validate=scan_cfg["validate"], cs=cs, ports=ports), cs)
    progress.cancel()
    results = sorted(cs.all_results, key=lambda x: x[1])

    path = ""
    save_error = ""
    if results:
        path = os.path.abspath(os.path.join(RESULTS_DIR, "clean_ips.txt"))
        try:
            os.makedirs(RESULTS_DIR, exist_ok=True)
            _write_lines(path, [addr for addr, _ in results])
        except OSError as e:
            save_error = f"{path}: {e.strerror or e}"

    print(f"\n{'Interrupted' if code else 'Done'} after {_fmt_elapsed(time.monotonic() - start)}. "
          f"Found {len(results):,} clean IPs.\n")
    if not results:
        print("Nothing saved.")
        return code or 1
    print(f"{'#':>4} {'Address':<22} {'Latency':>8}")
    print("=" * 36)
    for i, (ip, lat) in enumerate(results[:30], 1):
        print(f"{i:>4} {ip:<22} {lat:>6.0f}ms")
    if len(results) > 30:
        print(f"     ...and {len(results) - 30:,} more")
    if save_error:
        print(f"\nError saving {save_error}")
        code = code or 1
    else:
        print(f"\nSaved {len(results):,} IPs to {path}")
    if not args.template or code:
        return code

    print("\nTesting the template with these IPs...")
    st = State()
    st.configs = generate_from_template(args.template, [addr for addr, _ in results])
    st.input_file = f"clean ({len(results)} IPs)"
    return await _headless_scan(args, st, path)


def _watch(args) -> int:
    """Scan again and again (--watch) until a signal stops it."""
    print(f"Watchdog: scanning every {args.watch} seconds. Ctrl+C stops it.")
    while True:
        try:
            code = asyncio.run(run_headless(args))
            if code in (130, 143):
                return code
        except Exception as e:  # one bad cycle must not end the watchdog
            print(f"Error in this scan: {type(e).__name__}: {e}")
        print(f"Next scan in {args.watch} seconds.\n")
        time.sleep(args.watch)


def _serve_sub(args) -> int:
    source = args.input or args.sub or _find_sub_source()
    if not source:
        print("Error: no configs found. Give a source with -i FILE or --sub URL.")
        return 1
    configs = fetch_sub(source) if source == args.sub else load_input(source)
    uris = [c.original_uri for c in configs if c.original_uri]
    print(f"Source: {_url_label(source) if source == args.sub else source}")
    if not uris:
        print("Error: no VLESS/VMess links in this source.")
        return 1
    return 0 if run_sub_server(uris, args.serve_sub, args.serve_lan) else 1


def _generate_warp() -> int:
    print("Registering an anonymous Cloudflare WARP device...")
    ok, conf, info = generate_warp_config()
    if not ok:
        print(f"Error: {info}")
        return 1
    print(conf)
    path = os.path.join(RESULTS_DIR, "warp.conf")
    try:
        _write_private(_results_path("warp.conf"), conf)
    except OSError as e:
        print(f"Error: cannot save {path}: {e.strerror or e}")
        return 1
    print(f"Saved the WARP WireGuard config to {path} ({info})")
    return 0


def _clean_subs(args) -> int:
    try:
        total, kept, path = clean_subscriptions(args.clean_subs, args.output or "")
    except OSError as e:
        print(f"Error: cannot write the result: {e.strerror or e}")
        return 1
    if not kept:
        print("Error: no valid VLESS/VMess links in this source.")
        return 1
    print(f"Read {total} links, kept {kept} different ones. Saved to: {path}")
    return 0


def _number(kind, low, high):
    """argparse type: a number from low to high."""
    def parse(text: str):
        try:
            value = kind(text)
        except ValueError:
            value = None
        if value is None or not low <= value <= high:
            raise argparse.ArgumentTypeError(f"'{text}' is not a number from {low} to {high}")
        return value
    return parse


def _rounds_arg(text: str) -> str:
    try:
        parse_rounds_str(text)
    except (ValueError, OverflowError) as e:
        raise argparse.ArgumentTypeError(str(e)) from None
    return text


def _mode_help(name: str) -> str:
    p = PRESETS[name]
    rounds = " -> ".join(f"{RoundCfg(size, 0).label} x{most or 'all'}"
                         for size, most in zip(p["round_sizes"], p["round_max"]))
    return f"  {name:<9}  drop the slowest {p['latency_cut']}%%, then {rounds}  ({p['data']}, {p['time']})"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        usage="%(prog)s [options]     (--help lists them)",
        description="CF Config Scanner - test VLESS/VMess configs for latency and download speed",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""Run with no arguments for the interactive interface.

Scan modes (latency test first, then download rounds with fewer and fewer IPs):
{_mode_help("quick")}
{_mode_help("normal")}
{_mode_help("thorough")}
  With 50 alive IPs or fewer none is dropped before the first round.

Examples:
  %(prog)s                                          Interactive interface
  %(prog)s -i configs.txt                           Scan a file, live dashboard
  %(prog)s --sub https://example.com/sub.txt        Scan a subscription
  %(prog)s --template "vless://UUID@{{ip}}:443?..." -i addrs.txt  One config, many addresses
  %(prog)s -i configs.txt --mode quick              Quick scan
  %(prog)s -i configs.txt --top 0                   Export ALL sorted
  %(prog)s -i configs.txt --no-tui -o results.csv   Plain text output, for scripts
  %(prog)s --find-clean --no-tui                    Find clean Cloudflare IPs
  %(prog)s --find-clean --no-tui --template "vless://..."  Find, then speed test

Exit codes: 0 success, 1 error or nothing found, 2 wrong options, 130 Ctrl+C.
""",
    )
    clean = {name: c["desc"].split("(", 1)[-1].rstrip(")") for name, c in CLEAN_MODES.items()}
    port = _number(int, 1, 65535)
    seconds = _number(float, 0.1, 3600)
    p.add_argument("-i", "--input", metavar="FILE",
                   help="Input file: VLESS/VMess links, base64 subscription or JSON; with --template a list of addresses")
    p.add_argument("--sub", metavar="URL", help="Subscription URL")
    p.add_argument("--template", metavar="URI",
                   help="VLESS/VMess link whose address (or {ip}) is replaced by each address from -i or --find-clean")
    p.add_argument("-m", "--mode", choices=list(PRESETS), help="Scan mode, see below (default: normal)")
    p.add_argument("--rounds", type=_rounds_arg, metavar="LIST",
                   help='Download rounds instead of those of --mode, e.g. "1MB:200,5MB:50,20MB:20"')
    p.add_argument("-w", "--workers", type=_number(int, 1, 10000), default=LATENCY_WORKERS, metavar="N",
                   help="Latency tests at the same time (default: %(default)s)")
    p.add_argument("--speed-workers", type=_number(int, 1, 1000), default=SPEED_WORKERS, metavar="N",
                   help="Downloads at the same time (default: %(default)s)")
    p.add_argument("--timeout", type=seconds, default=LATENCY_TIMEOUT, metavar="SEC",
                   help="Latency test timeout (default: %(default)s)")
    p.add_argument("--speed-timeout", type=seconds, default=SPEED_TIMEOUT, metavar="SEC",
                   help="Longest time for one download; a slower one is measured up to there (default: %(default)s)")
    p.add_argument("--skip-download", action="store_true", help="Latency only, no download test")
    p.add_argument("--top", type=_number(int, 0, 10**9), default=50, metavar="N",
                   help="Export the best N configs, 0 = all (default: %(default)s)")
    p.add_argument("--no-tui", action="store_true", help="Plain text output, no interaction")
    p.add_argument("-o", "--output", metavar="FILE", help="CSV file (with --no-tui); output file of --clean-subs")
    p.add_argument("--output-configs", metavar="FILE", help="File for the best configs (with --no-tui)")
    p.add_argument("--find-clean", action="store_true", help="Find clean Cloudflare IPs")
    p.add_argument("--clean-mode", choices=list(CLEAN_MODES),
                   help=f"Scope of --find-clean: {'; '.join(f'{k}: {v}' for k, v in clean.items())} (default: normal)")
    p.add_argument("--subnets", metavar="LIST",
                   help="IP ranges for --find-clean or --xray: a file or comma-separated CIDRs")
    # Xray Proxy Testing
    p.add_argument("--xray", metavar="URI",
                   help="Test a VLESS/VMess link through Xray-core with many IPs and fragment settings")
    p.add_argument("--xray-frag", metavar="PRESET",
                   choices=["none", "light", "medium", "heavy", "all"], default="all",
                   help="Fragment preset: none, light, medium, heavy or all (default: all)")
    p.add_argument("--xray-bin", metavar="PATH",
                   help="Path to xray binary (auto-detect if not set)")
    p.add_argument("--xray-install", action="store_true",
                   help="Download and install xray-core to ~/.cfray/bin/")
    p.add_argument("--xray-keep", type=_number(int, 0, 10**9), default=10, metavar="N",
                   help="Export the best N xray results, 0 = all (default: %(default)s)")
    p.add_argument("--udp", action="store_true", help="With --xray: also test UDP through the proxy")
    p.add_argument("--check-censorship", action="store_true",
                   help="With --xray: also test a commonly blocked site through the proxy")
    # Deploy
    p.add_argument("--deploy", nargs="?", const="interactive", metavar="URI_OR_FILE",
                   help="Deploy an Xray server on this Linux VPS. Without a value or --deploy-* option it asks")
    p.add_argument("--deploy-port", type=port, metavar="PORT", help="Port of the server (default: 443, or that of the URI)")
    p.add_argument("--deploy-protocol", choices=["vless", "vmess"], default="vless", help="(default: %(default)s)")
    p.add_argument("--deploy-transport", choices=["tcp", "ws", "grpc", "xhttp"], default="tcp",
                   help="(default: %(default)s)")
    p.add_argument("--deploy-security", choices=["reality", "tls", "none"], default="reality",
                   help="(default: %(default)s)")
    p.add_argument("--deploy-sni", metavar="DOMAIN", help="Domain for TLS, or the site REALITY imitates")
    p.add_argument("--deploy-cert", metavar="PATH", help="TLS certificate file")
    p.add_argument("--deploy-key", metavar="PATH", help="TLS private key file")
    p.add_argument("--deploy-ip", metavar="IP", help="Public address of this server (default: detect)")
    p.add_argument("--uninstall", action="store_true",
                   help="Remove everything cfray installed")
    p.add_argument("--yes", action="store_true", help="With --uninstall: do not ask for confirmation")
    p.add_argument("--warp", action="store_true", help="Generate a WireGuard config for Cloudflare WARP")
    p.add_argument("--serve-sub", nargs="?", const=8080, type=port, metavar="PORT",
                   help="Serve the newest results, or -i/--sub, as a subscription on this computer (default port: 8080)")
    p.add_argument("--serve-lan", action="store_true",
                   help="With --serve-sub: other devices on the network can connect too")
    p.add_argument("--clean-subs", metavar="URL_OR_FILE", help="Remove invalid and duplicate links")
    p.add_argument("--inspect", metavar="URI", help="Explain a VLESS/VMess link and check it for mistakes")
    p.add_argument("--watch", type=_number(int, 1, 10**7), metavar="SECONDS",
                   help="With --no-tui: scan again after this pause, until stopped")
    p.add_argument("--notify", metavar="WEBHOOK_URL",
                   help="Send a summary to a Discord webhook or a Telegram bot after each scan")
    p.add_argument("--geo", action="store_true",
                   help="Add the Cloudflare data centre and its country to results and config names")
    p.add_argument("--doh", action="store_true", help="Resolve names with DNS over HTTPS (1.1.1.1)")
    p.add_argument("--jitter", action="store_true", help="Also measure jitter and connection loss")
    p.add_argument("--alpn-h2", action="store_true", help="Also check for HTTP/2 support (5 points in the score)")
    p.add_argument("--export-client", choices=["singbox", "clash"],
                   help="Write only this client profile (default: both)")
    p.add_argument("--export-tg", action="store_true", help="Also write a file with Telegram proxy links")
    return p


def _check_args(p: argparse.ArgumentParser, args) -> str:
    """Reject options that conflict or would have no effect. Returns the action, '' = scan."""
    given = {name for name, value in vars(args).items() if value != p.get_default(name)}
    deploy_opts = {name for name in vars(args) if name.startswith("deploy_")}
    if any(a.startswith("--deploy-") for a in sys.argv[1:]):
        given.add("deploy")

    def flags(names) -> str:
        return ", ".join("--" + name.replace("_", "-") for name in sorted(names))

    actions = given & {"xray_install", "uninstall", "warp", "serve_sub", "clean_subs",
                       "inspect", "deploy", "xray", "find_clean"}
    if len(actions) > 1:
        p.error(f"use only one of {flags(actions)}")
    action = next(iter(actions), "")

    owner = {"udp": "xray", "check_censorship": "xray", "xray_frag": "xray", "yes": "uninstall",
             "serve_lan": "serve_sub", "clean_mode": "find_clean"}
    if "subnets" in given and action not in ("find_clean", "xray"):
        p.error("--subnets needs --find-clean or --xray")
    for name in sorted(given & set(owner)):
        if owner[name] != action:
            p.error(f"{flags([name])} needs {flags([owner[name]])}")

    scan_opts = {"mode", "rounds", "workers", "speed_workers", "timeout", "speed_timeout",
                 "skip_download", "top", "output", "output_configs", "notify", "geo", "doh",
                 "jitter", "alpn_h2", "export_client", "export_tg"}
    allowed = {
        "": scan_opts | {"input", "sub", "template", "watch", "xray_bin", "xray_keep"},
        "find_clean": scan_opts | {"template", "subnets"},
        "xray": {"xray_bin", "xray_keep", "notify", "subnets", "output", "output_configs"},
        "deploy": deploy_opts,
        "serve_sub": {"input", "sub"},
        "clean_subs": {"output"},
    }.get(action, set())
    extra = given - allowed - set(owner) - {action, "no_tui"}  # no_tui is harmless
    if extra:
        p.error(f"{flags(extra)} cannot be used with {flags([action])}")

    if args.input and args.sub:
        p.error("use either --input or --sub")
    if args.rounds and args.skip_download:
        p.error("--rounds has no effect with --skip-download")
    if args.output and args.output == args.output_configs:
        p.error("--output and --output-configs need different files")
    if args.template is not None:
        if not action and not args.input:
            p.error("--template needs --input (a file with addresses) or --find-clean")
        if template_error(args.template):
            p.error(f"--template: {template_error(args.template)}")
    if not args.no_tui:
        if given & {"output", "output_configs", "watch"} and action != "clean_subs":
            p.error(f"{flags(given & {'output', 'output_configs', 'watch'})} needs --no-tui")
    elif action == "find_clean":
        if given & scan_opts and not args.template:
            p.error(f"{flags(given & scan_opts)} needs --template: without it no config is tested")
    elif not action:
        if given & {"xray_bin", "xray_keep"}:
            p.error(f"{flags(given & {'xray_bin', 'xray_keep'})} needs --xray")
        if not args.input and not args.sub:
            p.error("--no-tui needs --input, --sub, --find-clean or --xray")
    return action


def _file_problem(args) -> str:
    """Notice before a long scan that a file cannot be read or written."""
    try:
        if args.input:
            if os.path.isdir(args.input):
                return f"{args.input} is a folder"
            os.stat(args.input)
        for path in filter(None, (args.output, args.output_configs)):
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            is_new = not os.path.exists(path)
            with open(path, "a", encoding="utf-8"):
                pass
            if is_new:
                os.remove(path)
    except (OSError, ValueError) as e:
        return f"{getattr(e, 'filename', None) or 'file name'}: {getattr(e, 'strerror', None) or e}"
    return ""


def _dispatch(args, action: str) -> int:
    if action == "xray_install":
        path = xray_install()
        if path:
            print(f"Installed: {path}")
        return 0 if path else 1
    if action == "uninstall":
        ok, msg = _uninstall_all(assume_yes=args.yes, interactive=_is_tty())
        print(msg)
        return 0 if ok else 1
    if action == "warp":
        return _generate_warp()
    if action == "serve_sub":
        return _serve_sub(args)
    if action == "clean_subs":
        return _clean_subs(args)
    if action == "inspect":
        ok, report = inspect_uri(args.inspect)
        print(report if sys.stdout.isatty() else _ansi_re.sub("", report))
        return 0 if ok else 1
    if action == "deploy":
        if sys.platform != "linux":
            print("Error: --deploy is only supported on Linux.")
            return 1
        if not args._deploy_wizard:
            return deploy_from_cli(args)
    elif args.no_tui:
        if action == "xray":
            return run_headless_pipeline(args)
        if action == "find_clean":
            return asyncio.run(run_headless_clean(args))
        if args.watch:
            return _watch(args)
        return asyncio.run(run_headless(args))
    result = asyncio.run(run_tui(args, deploy_mode=action == "deploy"))
    # run_tui reports a failed deployment as False
    return int(not result) if isinstance(result, bool) else result or 0


def main() -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            # Line by line, so that a log file or pipe shows progress
            opts = {} if stream is sys.stdin else {"encoding": "utf-8", "line_buffering": True}
            stream.reconfigure(errors="replace", **opts)

    p = _build_parser()
    args = p.parse_args()
    action = _check_args(p, args)
    args._mode_set = args.mode is not None
    args.mode = args.mode or "normal"
    args._clean_mode_set = args.clean_mode is not None
    args.clean_mode = args.clean_mode or "normal"
    if action == "deploy":
        args.deploy = args.deploy or "interactive"
    args._deploy_wizard = (args.deploy == "interactive"
                           and not any(a.startswith("--deploy-") for a in sys.argv[1:]))
    if args._deploy_wizard and args.no_tui:
        p.error("--deploy with --no-tui needs a link, a file or a --deploy-* option")
    interactive = args._deploy_wizard or action in ("", "xray", "find_clean") and not args.no_tui
    if interactive and not (_is_tty() and sys.stdout.isatty()):
        p.error("this needs a terminal; use --no-tui for scripts, cron and pipes")
    problem = _file_problem(args)
    if problem:
        print(f"Error: {problem}")
        return 1

    # Windows: use SelectorEventLoop for compatibility with asyncio.open_connection
    if sys.platform == "win32":
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    def stop(*_):
        # A closed terminal can send several: only the first one may interrupt the clean-up
        _signals_on(signal.SIG_IGN, ("SIGTERM", "SIGHUP"))
        sys.exit(143)

    _signals_on(stop, ("SIGTERM", "SIGHUP"))
    try:
        return _dispatch(args, action)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except BrokenPipeError:
        # The reader (head, less) is gone; keep Python from failing again at exit
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    finally:
        if interactive:
            _w(A.SHOW + "\n")
            _fl()


if __name__ == "__main__":
    sys.exit(main())

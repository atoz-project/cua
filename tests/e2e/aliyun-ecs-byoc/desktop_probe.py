#!/usr/bin/env python3
"""Opt-in live Windows desktop readiness and input-readback probe (T2/T3).

Probes a caller-owned, isolated Windows Direct VM Sandbox via the `cua` CLI
using `--embedded` and `--no-record`:
- T2: verifies interactive Session 1 console desktop validity (rejecting
  Session 0, inactive console, wrong desktop, or blocking setup/OOBE/consent UI)
  and captures a validated non-blank screenshot (deleted immediately after check).
- T3: switches `cua do` to the isolated sandbox, launches a temporary WinForms
  TextBox in Session 1, confirms its native foreground window handle via
  `GetForegroundWindow`, types 12 unique decimal digits exclusively through the
  Cua Driver (no Enter), reads back and validates the UI TextBox contents, and
  confirms the window closed cleanly.

Uses Python 3.12+ standard library only; Pillow (`PIL`) is optional and used
for faster PNG decoding when installed.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX
    pwd = None  # type: ignore[assignment]

MAX_POWERSHELL_SCRIPT_CHARS = 2800
DEFAULT_EXPECTED_SESSION = 1
DEFAULT_EXPECTED_USER = "sandbox"
DIGIT_COUNT = 12

DESKTOP_STATE_MARKER = "CUA_DESKTOP_STATE="
T3_READY_MARKER = "CUA_T3_READY="
T3_RESULT_MARKER = "CUA_T3_RESULT="
_SAFE_TRIAL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")

BLOCKING_UI_PROCESSES = frozenset(
    {
        "wwahost",
        "cloudexperiencehost",
        "cloudexperiencehostbroker",
        "logonui",
        "lockapp",
        "useroobebroker",
        "oobehost",
        "msoobe",
        "firstlogonanim",
        "windeploy",
        "consent",
    }
)
_BLOCKING_DESKTOPS = frozenset({"winlogon", "screen-saver"})
_DISALLOWED_USERS = frozenset(
    {
        "system",
        "local service",
        "network service",
        "defaultuser0",
        "defaultuser1",
        "wdagutilityaccount",
    }
)
_SAFE_PROC_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")

_FORBIDDEN_TARGETS = frozenset(
    {
        "host",
        "url",
        "local",
        "lume",
        "lumier",
        "docker",
        "winsandbox",
        "direct",
        "sandbox",
    }
)
_SAFE_SANDBOX_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SCRUB_ENV_KEYS = (
    "CUA_DAEMON",
    "CUA_DAEMON_TOKEN",
    "CUA_HOST_ENV_URL",
    "CUA_HOST_ENV_TOKEN",
    "CUA_DEFAULT_ON",
    "CUA_DEFAULT_KIND",
    "CUA_DEFAULT_RUNTIME",
)


class ProbeConfigError(ValueError):
    """Raised when target safety or isolated environment invariants are violated."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def real_user_home() -> Path:
    """Return the OS account's real home directory, independent of HOME overrides."""
    if pwd is not None:
        try:
            return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        except KeyError:
            pass
    return Path.home().resolve()


def validate_sandbox_name(name: str) -> str:
    """Validate that the sandbox target name cannot address the host or inject CLI flags."""
    if not isinstance(name, str) or not name or name != name.strip():
        raise ProbeConfigError("invalid_target_name", "sandbox name must be a non-empty token")
    if name.startswith("-") or ".." in name or "/" in name or "\\" in name:
        raise ProbeConfigError("invalid_target_name", "sandbox name contains unsafe characters")
    if not _SAFE_SANDBOX_NAME_RE.fullmatch(name):
        raise ProbeConfigError("invalid_target_name", "sandbox name contains disallowed characters")
    lowered = name.lower()
    head = lowered.split(":", 1)[0]
    if lowered in _FORBIDDEN_TARGETS or head == "host":
        raise ProbeConfigError(
            "invalid_target_name", "sandbox target must not refer to host or bare provider"
        )
    return name


def prepare_isolated_env(
    cua_home: str | Path | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a scrubbed subprocess environment bound to an explicit isolated CUA_HOME."""
    env = dict(os.environ if base_env is None else base_env)
    raw_home = str(cua_home) if cua_home is not None else env.get("CUA_HOME", "")
    raw_home = raw_home.strip()
    if not raw_home:
        raise ProbeConfigError(
            "unsafe_cua_home", "an explicit isolated CUA_HOME is required for the live probe"
        )
    resolved_home = Path(raw_home).expanduser().resolve()
    default_cua_home = (real_user_home() / ".cua").resolve()
    if resolved_home == default_cua_home:
        raise ProbeConfigError(
            "unsafe_cua_home", "refusing to run live desktop probe against default ~/.cua"
        )
    if (resolved_home / "host_consented").exists():
        raise ProbeConfigError(
            "host_consent_present",
            "refusing to run live desktop probe in a CUA_HOME with host consent enabled",
        )
    for key in _SCRUB_ENV_KEYS:
        env.pop(key, None)
    env["CUA_HOME"] = str(resolved_home)
    env["CUA_NO_BROWSER"] = "1"
    env["CUA_TELEMETRY"] = "0"
    env["CUA_TELEMETRY_FORBID_NETWORK"] = "1"
    return env


def encode_powershell_utf16le_b64(
    script: str,
    *,
    max_chars: int = MAX_POWERSHELL_SCRIPT_CHARS,
) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`."""
    if not script:
        raise ValueError("PowerShell script must not be empty")
    if len(script) > max_chars:
        raise ValueError(
            f"PowerShell script length {len(script)} exceeds safe PS 5.1 limit ({max_chars} chars)"
        )
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def generate_probe_digits(length: int = DIGIT_COUNT) -> str:
    """Generate a unique decimal digit string for exclusive Cua Driver typing."""
    if length < 6:
        raise ValueError("probe digit length must be at least 6")
    min_unique = min(6, length)
    for _ in range(64):
        digits = "".join(str(secrets.randbelow(10)) for _ in range(length))
        if len(set(digits)) >= min_unique:
            return digits
    raise RuntimeError("failed to generate unique probe digits")


@dataclass(frozen=True)
class DesktopState:
    """Observed interactive Windows session and foreground desktop state."""

    session_id: int | None
    active_console_session_id: int | None
    username: str
    input_desktop: str
    explorer_count: int
    spacesd_count: int
    foreground_hwnd: int
    foreground_pid: int
    foreground_process: str
    visible_processes: tuple[str, ...]
    oobe_in_progress: bool = False
    system_setup_in_progress: bool = False


def sanitize_process_name(name: str) -> str:
    """Return a short, safe ASCII process name without path or extension."""
    base = name.strip().rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    cleaned = _SAFE_PROC_NAME_RE.sub("", base)
    return cleaned[:64]


def _normalize_proc(name: str) -> str:
    return sanitize_process_name(name).lower()


def validate_desktop_state(
    state: DesktopState,
    *,
    expected_session: int = DEFAULT_EXPECTED_SESSION,
    expected_user: str | None = DEFAULT_EXPECTED_USER,
) -> str | None:
    """Return None when the desktop is ready for interactive use, else a sanitized error code."""
    if state.session_id is None or state.session_id <= 0 or state.session_id != expected_session:
        return "wrong_session"
    if (
        state.active_console_session_id is None
        or state.active_console_session_id <= 0
        or state.active_console_session_id == 0xFFFFFFFF
        or state.active_console_session_id != expected_session
    ):
        return "inactive_console"

    user = state.username.strip()
    user_lower = user.lower()
    if not user or user_lower in _DISALLOWED_USERS or user.endswith("$"):
        return "wrong_user"
    if expected_user is not None and user_lower != expected_user.strip().lower():
        return "wrong_user"

    if state.explorer_count < 1:
        return "explorer_missing"
    if state.spacesd_count < 1:
        return "spacesd_missing"

    desktop_lower = state.input_desktop.strip().lower()
    if desktop_lower in _BLOCKING_DESKTOPS:
        return "desktop_blocked"
    if desktop_lower != "default":
        return "wrong_desktop"

    if state.oobe_in_progress or state.system_setup_in_progress:
        return "desktop_blocked"

    fg_norm = _normalize_proc(state.foreground_process)
    if fg_norm and fg_norm in BLOCKING_UI_PROCESSES:
        return "desktop_blocked"

    for proc in state.visible_processes:
        if _normalize_proc(proc) in BLOCKING_UI_PROCESSES:
            return "desktop_blocked"

    return None


def build_desktop_inspect_script() -> str:
    """Build a read-only Windows PowerShell 5.1 script to inspect Session 1 desktop validity."""
    return (
        "$ErrorActionPreference='Stop'\n"
        "Add-Type @'\n"
        "using System;using System.Collections.Generic;using System.Diagnostics;using System.Runtime.InteropServices;using System.Text;\n"
        "public static class D{\n"
        "delegate bool EP(IntPtr h,IntPtr l);\n"
        '[DllImport("kernel32")]public static extern uint WTSGetActiveConsoleSessionId();\n'
        '[DllImport("user32")]public static extern IntPtr GetForegroundWindow();\n'
        '[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);\n'
        '[DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);\n'
        '[DllImport("user32")]static extern bool GetWindowRect(IntPtr h,[Out]int[] r);\n'
        '[DllImport("user32")]static extern bool EnumWindows(EP cb,IntPtr l);\n'
        '[DllImport("user32")]static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);\n'
        '[DllImport("user32")]static extern bool CloseDesktop(IntPtr h);\n'
        '[DllImport("user32")]static extern bool GetUserObjectInformationW(IntPtr h,int x,[Out]byte[] b,int l,out int n);\n'
        '[DllImport("dwmapi")]static extern int DwmGetWindowAttribute(IntPtr h,int a,out int v,int c);\n'
        'public static string N(){IntPtr d=OpenInputDesktop(0,false,1);if(d==IntPtr.Zero)return "";'
        'try{byte[] b=new byte[512];int n=0;if(!GetUserObjectInformationW(d,2,b,512,out n)||n<=0)return "";'
        "return Encoding.Unicode.GetString(b,0,Math.Min(n,512)).TrimEnd('\\0');}finally{CloseDesktop(d);}}\n"
        "public static uint P(IntPtr h){uint p=0;if(h!=IntPtr.Zero)GetWindowThreadProcessId(h,out p);return p;}\n"
        'public static string PN(uint p){if(p==0)return "";try{using(var x=Process.GetProcessById((int)p))return x.ProcessName;}catch{return "";}}\n'
        "public static string[] V(){var ns=new List<string>();EnumWindows(delegate(IntPtr h,IntPtr l){"
        "if(!IsWindowVisible(h))return true;int[] r=new int[4];if(!GetWindowRect(h,r)||r[2]<=r[0]||r[3]<=r[1])return true;"
        "int c=0;try{DwmGetWindowAttribute(h,14,out c,4);}catch{}if(c!=0)return true;"
        "uint p=0;GetWindowThreadProcessId(h,out p);string nm=PN(p);if(nm.Length>0&&!ns.Contains(nm))ns.Add(nm);return true;},IntPtr.Zero);"
        "return ns.ToArray();}\n"
        "}\n"
        "'@\n"
        "$s=(gps -Id $PID).SessionId;$fg=[D]::GetForegroundWindow();$fp=[uint32][D]::P($fg)\n"
        "$st=gp 'HKLM:\\SYSTEM\\Setup' -EA 0\n"
        "$o=[ordered]@{session_id=$s;active_console_session_id=[int64]([uint32][D]::WTSGetActiveConsoleSessionId());"
        "username=$env:USERNAME;input_desktop=[D]::N();"
        "explorer_count=@(gps explorer -EA 0|?{$_.SessionId -eq $s}).Count;"
        "spacesd_count=@(gps cua-spacesd -EA 0|?{$_.SessionId -eq $s}).Count;"
        "foreground_hwnd=$fg.ToInt64();foreground_pid=[int64]$fp;foreground_process=[D]::PN($fp);"
        "visible_processes=@([D]::V());"
        "oobe_in_progress=[bool]($st -and $st.OOBEInProgress -eq 1);"
        "system_setup_in_progress=[bool]($st -and $st.SystemSetupInProgress -eq 1)}\n"
        f"Write-Output ('{DESKTOP_STATE_MARKER}'+($o|ConvertTo-Json -Compress))"
    )


def _extract_marked_json(stdout: str, marker: str) -> dict[str, object]:
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith(marker):
            payload = stripped[len(marker) :].strip()
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise ValueError(f"expected JSON object after {marker}")
            return data
    raise ValueError(f"missing {marker} line in guest output")


def _as_optional_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        return int(value.strip())
    return None


def _as_int(value: object, default: int = 0) -> int:
    parsed = _as_optional_int(value)
    return default if parsed is None else parsed


def parse_desktop_state_output(stdout: str) -> DesktopState:
    """Parse the JSON line emitted by `build_desktop_inspect_script()`."""
    data = _extract_marked_json(stdout, DESKTOP_STATE_MARKER)
    raw_vis = data.get("visible_processes")
    if isinstance(raw_vis, list):
        vis_list = tuple(sanitize_process_name(str(v)) for v in raw_vis if str(v).strip())
    elif isinstance(raw_vis, str) and raw_vis.strip():
        vis_list = (sanitize_process_name(raw_vis),)
    else:
        vis_list = ()
    return DesktopState(
        session_id=_as_optional_int(data.get("session_id")),
        active_console_session_id=_as_optional_int(data.get("active_console_session_id")),
        username=str(data.get("username") or "").strip(),
        input_desktop=str(data.get("input_desktop") or "").strip(),
        explorer_count=_as_int(data.get("explorer_count"), 0),
        spacesd_count=_as_int(data.get("spacesd_count"), 0),
        foreground_hwnd=_as_int(data.get("foreground_hwnd"), 0),
        foreground_pid=_as_int(data.get("foreground_pid"), 0),
        foreground_process=sanitize_process_name(str(data.get("foreground_process") or "")),
        visible_processes=vis_list,
        oobe_in_progress=bool(data.get("oobe_in_progress", False)),
        system_setup_in_progress=bool(data.get("system_setup_in_progress", False)),
    )


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_MAX_PNG_BYTES = 50 * 1024 * 1024
_MAX_PNG_DIM = 16384
_MAX_PNG_RAW_BYTES = 128 * 1024 * 1024
_COLOR_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7_PASSES = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


@dataclass(frozen=True)
class ScreenshotReport:
    """Sanitized validation result for a captured PNG screenshot."""

    valid: bool
    width: int = 0
    height: int = 0
    distinct_colors: int = 0
    byte_size: int = 0
    decoder: str = ""
    error_code: str | None = None


def _parse_png_chunks(
    data: bytes,
) -> tuple[int, int, int, int, int, bytes | None, bytes]:
    if len(data) < 33 or not data.startswith(_PNG_SIGNATURE):
        raise ValueError("not a PNG")
    pos = 8
    ihdr: tuple[int, int, int, int, int] | None = None
    palette: bytes | None = None
    idat_parts: list[bytes] = []
    saw_iend = False
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        chunk_type = data[pos + 4 : pos + 8]
        body_start = pos + 8
        body_end = body_start + length
        crc_end = body_end + 4
        if crc_end > len(data):
            raise ValueError("truncated PNG chunk")
        body = data[body_start:body_end]
        expected_crc = struct.unpack_from(">I", data, body_end)[0]
        actual_crc = zlib.crc32(chunk_type + body) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError("PNG chunk CRC mismatch")
        if chunk_type == b"IHDR":
            if length != 13 or ihdr is not None:
                raise ValueError("invalid IHDR")
            w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", body)
            if comp != 0 or filt != 0 or interlace not in (0, 1):
                raise ValueError("unsupported PNG header flags")
            if color_type not in _COLOR_CHANNELS:
                raise ValueError("unsupported PNG color type")
            if bit_depth not in (1, 2, 4, 8, 16):
                raise ValueError("unsupported PNG bit depth")
            if color_type == 3 and bit_depth not in (1, 2, 4, 8):
                raise ValueError("invalid indexed PNG bit depth")
            if color_type in (2, 4, 6) and bit_depth not in (8, 16):
                raise ValueError("invalid truecolor PNG bit depth")
            ihdr = (w, h, bit_depth, color_type, interlace)
        elif chunk_type == b"PLTE":
            if length == 0 or length % 3 != 0:
                raise ValueError("invalid PLTE chunk")
            palette = body
        elif chunk_type == b"IDAT":
            idat_parts.append(body)
        elif chunk_type == b"IEND":
            saw_iend = True
            break
        pos = crc_end
    if ihdr is None or not saw_iend or not idat_parts:
        raise ValueError("incomplete PNG stream")
    if ihdr[3] == 3 and palette is None:
        raise ValueError("indexed PNG missing palette")
    return (*ihdr, palette, b"".join(idat_parts))


def _unfilter_scanline(
    filter_type: int,
    raw: memoryview,
    prev: bytes | bytearray,
    bpp: int,
) -> bytearray:
    n = len(raw)
    if filter_type == 0:
        return bytearray(raw)
    if filter_type == 2 and not any(raw):
        return bytearray(prev)
    out = bytearray(n)
    if filter_type == 1:
        for i in range(n):
            left = out[i - bpp] if i >= bpp else 0
            out[i] = (raw[i] + left) & 0xFF
    elif filter_type == 2:
        for i in range(n):
            out[i] = (raw[i] + prev[i]) & 0xFF
    elif filter_type == 3:
        for i in range(n):
            left = out[i - bpp] if i >= bpp else 0
            out[i] = (raw[i] + ((left + prev[i]) >> 1)) & 0xFF
    elif filter_type == 4:
        for i in range(n):
            a = out[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            p = a + b - c
            pa = abs(p - a)
            pb = abs(p - b)
            pc = abs(p - c)
            pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
            out[i] = (raw[i] + pr) & 0xFF
    else:
        raise ValueError(f"unsupported PNG filter type {filter_type}")
    return out


def _sample_row_rgb(
    row: bytearray,
    width: int,
    bit_depth: int,
    color_type: int,
    palette: bytes | None,
    x_step: int,
) -> list[tuple[int, int, int]]:
    pixels: list[tuple[int, int, int]] = []
    if color_type == 2:
        stride = 3 if bit_depth == 8 else 6
        for x in range(0, width, x_step):
            off = x * stride
            if bit_depth == 8:
                pixels.append((row[off], row[off + 1], row[off + 2]))
            else:
                pixels.append((row[off], row[off + 2], row[off + 4]))
    elif color_type == 6:
        stride = 4 if bit_depth == 8 else 8
        for x in range(0, width, x_step):
            off = x * stride
            if bit_depth == 8:
                pixels.append((row[off], row[off + 1], row[off + 2]))
            else:
                pixels.append((row[off], row[off + 2], row[off + 4]))
    elif color_type == 0:
        if bit_depth == 8:
            for x in range(0, width, x_step):
                v = row[x]
                pixels.append((v, v, v))
        elif bit_depth == 16:
            for x in range(0, width, x_step):
                v = row[x * 2]
                pixels.append((v, v, v))
        else:
            mask = (1 << bit_depth) - 1
            scale = 255 // mask
            per_byte = 8 // bit_depth
            for x in range(0, width, x_step):
                b = row[x // per_byte]
                shift = 8 - bit_depth * ((x % per_byte) + 1)
                v = ((b >> shift) & mask) * scale
                pixels.append((v, v, v))
    elif color_type == 4:
        stride = 2 if bit_depth == 8 else 4
        for x in range(0, width, x_step):
            v = row[x * stride]
            pixels.append((v, v, v))
    elif color_type == 3:
        assert palette is not None
        max_idx = len(palette) // 3 - 1
        per_byte = 8 // bit_depth
        mask = (1 << bit_depth) - 1
        for x in range(0, width, x_step):
            if bit_depth == 8:
                idx = row[x]
            else:
                b = row[x // per_byte]
                shift = 8 - bit_depth * ((x % per_byte) + 1)
                idx = (b >> shift) & mask
            if idx > max_idx:
                raise ValueError("palette index out of range")
            off = idx * 3
            pixels.append((palette[off], palette[off + 1], palette[off + 2]))
    return pixels


def _sample_png_stdlib(
    width: int,
    height: int,
    bit_depth: int,
    color_type: int,
    interlace: int,
    palette: bytes | None,
    idat: bytes,
) -> Counter[tuple[int, int, int]]:
    channels = _COLOR_CHANNELS[color_type]
    bits_per_pixel = channels * bit_depth
    bpp = max(1, (bits_per_pixel + 7) // 8)

    passes: tuple[tuple[int, int, int, int], ...]
    if interlace == 0:
        passes = ((0, 0, 1, 1),)
    else:
        passes = _ADAM7_PASSES

    expected_len = 0
    pass_dims: list[tuple[int, int, int]] = []
    for x0, y0, x_inc, y_inc in passes:
        pw = (width - x0 + x_inc - 1) // x_inc if width > x0 else 0
        ph = (height - y0 + y_inc - 1) // y_inc if height > y0 else 0
        if pw <= 0 or ph <= 0:
            continue
        row_bytes = (pw * bits_per_pixel + 7) // 8
        expected_len += ph * (1 + row_bytes)
        pass_dims.append((pw, ph, row_bytes))
    if expected_len <= 0 or expected_len > _MAX_PNG_RAW_BYTES:
        raise ValueError("PNG uncompressed size out of bounds")

    decomp = zlib.decompressobj()
    raw = decomp.decompress(idat, expected_len + 1)
    raw += decomp.flush()
    if len(raw) < expected_len:
        raise ValueError("truncated PNG image data")

    view = memoryview(raw)
    offset = 0
    counts: Counter[tuple[int, int, int]] = Counter()
    for pw, ph, row_bytes in pass_dims:
        y_step = max(1, ph // 64)
        x_step = max(1, pw // 64)
        prev: bytes | bytearray = bytes(row_bytes)
        for y in range(ph):
            ftype = view[offset]
            offset += 1
            line = _unfilter_scanline(ftype, view[offset : offset + row_bytes], prev, bpp)
            offset += row_bytes
            if y % y_step == 0:
                counts.update(_sample_row_rgb(line, pw, bit_depth, color_type, palette, x_step))
            prev = line
    return counts


def _sample_png_pillow(path: Path) -> tuple[int, int, Counter[tuple[int, int, int]]] | None:
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError:
        return None
    with Image.open(path) as img:
        img.load()
        rgb = img.convert("RGB")
        w, h = rgb.size
        y_step = max(1, h // 64)
        x_step = max(1, w // 64)
        pix = rgb.load()
        if pix is None:
            raise ValueError("failed to access Pillow pixel buffer")
        counts: Counter[tuple[int, int, int]] = Counter()
        for y in range(0, h, y_step):
            for x in range(0, w, x_step):
                p = pix[x, y]
                if not isinstance(p, tuple) or len(p) < 3:
                    raise ValueError("unexpected Pillow RGB pixel shape")
                counts[(int(p[0]), int(p[1]), int(p[2]))] += 1
        return w, h, counts


def validate_screenshot(
    path: Path,
    *,
    min_width: int = 320,
    min_height: int = 240,
    min_distinct_colors: int = 8,
    min_non_dominant_ratio: float = 0.005,
) -> ScreenshotReport:
    """Validate that a screenshot file is a non-corrupt, non-blank desktop PNG."""
    try:
        if not path.is_file():
            return ScreenshotReport(valid=False, error_code="invalid_screenshot")
        byte_size = path.stat().st_size
        if byte_size < 64 or byte_size > _MAX_PNG_BYTES:
            return ScreenshotReport(
                valid=False, byte_size=byte_size, error_code="invalid_screenshot"
            )
        data = path.read_bytes()
        width, height, bit_depth, color_type, interlace, palette, idat = _parse_png_chunks(data)
    except (OSError, ValueError, struct.error):
        return ScreenshotReport(valid=False, error_code="invalid_screenshot")

    if width < min_width or height < min_height or width > _MAX_PNG_DIM or height > _MAX_PNG_DIM:
        return ScreenshotReport(
            valid=False,
            width=width,
            height=height,
            byte_size=byte_size,
            error_code="invalid_screenshot",
        )

    try:
        pillow_result = _sample_png_pillow(path)
        if pillow_result is not None:
            pw, ph, counts = pillow_result
            width, height = pw, ph
            decoder = "pillow"
        else:
            counts = _sample_png_stdlib(
                width, height, bit_depth, color_type, interlace, palette, idat
            )
            decoder = "stdlib"
    except Exception:
        return ScreenshotReport(
            valid=False,
            width=width,
            height=height,
            byte_size=byte_size,
            error_code="invalid_screenshot",
        )

    total_samples = sum(counts.values())
    distinct = len(counts)
    if total_samples == 0:
        return ScreenshotReport(
            valid=False,
            width=width,
            height=height,
            byte_size=byte_size,
            decoder=decoder,
            error_code="invalid_screenshot",
        )
    dominant_count = counts.most_common(1)[0][1]
    non_dominant_ratio = 1.0 - (dominant_count / total_samples)
    if distinct < min_distinct_colors or non_dominant_ratio < min_non_dominant_ratio:
        return ScreenshotReport(
            valid=False,
            width=width,
            height=height,
            distinct_colors=distinct,
            byte_size=byte_size,
            decoder=decoder,
            error_code="blank_screenshot",
        )
    return ScreenshotReport(
        valid=True,
        width=width,
        height=height,
        distinct_colors=distinct,
        byte_size=byte_size,
        decoder=decoder,
        error_code=None,
    )


@dataclass(frozen=True)
class CommandResult:
    """Result of a single `cua` CLI invocation."""

    returncode: int
    stdout: str
    stderr: str


class RunningProcess(Protocol):
    """Handle for a concurrent `cua sb exec` child process."""

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> CommandResult: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...


class CliRunner(Protocol):
    """Subprocess execution seam for `cua` CLI commands."""

    def run(
        self,
        argv: list[str],
        env: Mapping[str, str],
        timeout: float,
    ) -> CommandResult: ...

    def spawn(
        self,
        argv: list[str],
        env: Mapping[str, str],
    ) -> RunningProcess: ...


class SubprocessRunningProcess:
    """Real `subprocess.Popen`-backed concurrent `cua` command."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self._proc = proc
        self._result: CommandResult | None = None

    def poll(self) -> int | None:
        if self._result is not None:
            return self._result.returncode
        return self._proc.poll()

    def wait(self, timeout: float | None = None) -> CommandResult:
        if self._result is not None:
            return self._result
        try:
            stdout, stderr = self._proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("concurrent CLI process timed out") from exc
        rc = 0 if self._proc.returncode is None else self._proc.returncode
        self._result = CommandResult(rc, stdout, stderr)
        return self._result

    def terminate(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()

    def kill(self) -> None:
        if self._proc.poll() is None:
            self._proc.kill()


class SubprocessCliRunner:
    """Default `subprocess`-backed `cua` CLI runner."""

    def run(
        self,
        argv: list[str],
        env: Mapping[str, str],
        timeout: float,
    ) -> CommandResult:
        try:
            proc = subprocess.run(
                argv,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("CLI command timed out") from exc
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)

    def spawn(
        self,
        argv: list[str],
        env: Mapping[str, str],
    ) -> RunningProcess:
        proc = subprocess.Popen(
            argv,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return SubprocessRunningProcess(proc)


@dataclass(frozen=True)
class DesktopProbeResult:
    """Sanitized timing and verification result for T2 (screenshot) and T3 (input readback)."""

    ok: bool
    sandbox_name: str
    t2_seconds: float | None
    t3_seconds: float | None
    t2_attempts: int
    t2_failures: int
    t3_attempts: int
    t3_failures: int
    failure_counts: dict[str, int]
    error_code: str | None
    session_id: int | None = None
    active_console_session_id: int | None = None
    input_desktop: str | None = None
    foreground_process: str | None = None
    screenshot_width: int | None = None
    screenshot_height: int | None = None
    screenshot_colors: int | None = None
    foreground_confirmed: bool = False
    readback_matched: bool = False
    window_closed: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def build_textbox_form_script(
    *,
    trial_id: str,
    expected_session: int = DEFAULT_EXPECTED_SESSION,
    expected_user: str | None = DEFAULT_EXPECTED_USER,
    timeout_ms: int = 20000,
) -> str:
    """Build a PowerShell 5.1 script launching an isolated WinForms TextBox in Session 1.

    The script never embeds the expected digits or touches the clipboard; it confirms
    native foreground ownership via `GetForegroundWindow` before writing its ready marker.
    """
    if not _SAFE_TRIAL_ID_RE.fullmatch(trial_id):
        raise ValueError("invalid trial_id")
    if expected_session <= 0:
        raise ValueError("expected_session must be positive")
    clamped_timeout = max(2000, min(int(timeout_ms), 120000))
    if expected_user is not None:
        user_clean = expected_user.strip()
        if not _SAFE_USER_RE.fullmatch(user_clean):
            raise ValueError("invalid expected_user")
        user_check = f"$env:USERNAME -ine '{user_clean}'"
    else:
        user_check = (
            "$env:USERNAME -imatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|"
            "defaultuser[0-9]+|WDAGUtilityAccount)$' -or $env:USERNAME.EndsWith('$')"
        )
    return (
        "$ErrorActionPreference='Stop'\n"
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing\n"
        "Add-Type @'\n"
        "using System;using System.Runtime.InteropServices;\n"
        "public static class F{\n"
        '[DllImport("kernel32")]public static extern uint WTSGetActiveConsoleSessionId();\n'
        '[DllImport("user32")]public static extern IntPtr GetForegroundWindow();\n'
        '[DllImport("user32")]public static extern bool SetForegroundWindow(IntPtr h);\n'
        "}\n"
        "'@\n"
        "$s=(gps -Id $PID).SessionId;"
        "$ac=[int64]([uint32][F]::WTSGetActiveConsoleSessionId())\n"
        f"if($s -ne {expected_session} -or $ac -ne {expected_session} -or ({user_check})){{"
        f"Write-Output ('{T3_RESULT_MARKER}'+([ordered]@{{readback='';session=$s;hwnd=0;pid=$PID;"
        "foreground_confirmed=$false;closed=$true}|ConvertTo-Json -Compress));exit 0}\n"
        f"$ready=Join-Path $env:TEMP 'cua-t3-{trial_id}.ready';$tmp=$ready+'.tmp'\n"
        "$f=New-Object Windows.Forms.Form;$f.Text='Cua desktop input probe';"
        "$f.TopMost=$true;$f.StartPosition='CenterScreen';$f.Width=420;$f.Height=112\n"
        "$t=New-Object Windows.Forms.TextBox;$t.Dock='Fill';"
        f"$t.MaxLength={DIGIT_COUNT};$t.ImeMode=[Windows.Forms.ImeMode]::Disable;"
        "$t.Font=New-Object System.Drawing.Font('Consolas',22);$f.Controls.Add($t)\n"
        "$script:fgOk=$false;$script:got='';$script:hwnd=0\n"
        f"$tm=New-Object Windows.Forms.Timer;$tm.Interval={clamped_timeout};"
        "$tm.add_Tick({$script:got=$t.Text;$f.Close()})\n"
        "$rt=New-Object Windows.Forms.Timer;$rt.Interval=100\n"
        "$chk={if(-not $script:fgOk){"
        "$script:hwnd=$f.Handle.ToInt64();"
        "if([F]::GetForegroundWindow() -eq $f.Handle -and $t.Focused){"
        "$script:fgOk=$true;"
        "[IO.File]::WriteAllText($tmp,([ordered]@{hwnd=$script:hwnd;pid=$PID;session=$s}|ConvertTo-Json -Compress));"
        "Move-Item -LiteralPath $tmp -Destination $ready -Force;$rt.Stop()"
        "}else{$f.Activate();[void][F]::SetForegroundWindow($f.Handle);[void]$t.Focus()}}}\n"
        "$rt.add_Tick($chk)\n"
        f"$t.add_TextChanged({{if($t.Text.Length -ge {DIGIT_COUNT}){{"
        "$script:got=$t.Text;$f.BeginInvoke([Action]{$f.Close()})|Out-Null}}})\n"
        "$f.add_Shown({$f.Activate();[void][F]::SetForegroundWindow($f.Handle);"
        "[void]$t.Focus();& $chk;$tm.Start();if(-not $script:fgOk){$rt.Start()}})\n"
        "try{[void]$f.ShowDialog();if(-not $script:got){$script:got=$t.Text}}"
        "finally{$rt.Stop();$rt.Dispose();$tm.Stop();$tm.Dispose();$f.Dispose();"
        "Remove-Item -LiteralPath $ready,$tmp -Force -EA 0}\n"
        "$o=[ordered]@{readback=$script:got;session=$s;hwnd=$script:hwnd;pid=$PID;"
        "foreground_confirmed=$script:fgOk;closed=$f.IsDisposed}\n"
        f"Write-Output ('{T3_RESULT_MARKER}'+($o|ConvertTo-Json -Compress))"
    )


def build_ready_check_script(*, trial_id: str) -> str:
    """Build a PowerShell 5.1 script confirming the form's live foreground window handle."""
    if not _SAFE_TRIAL_ID_RE.fullmatch(trial_id):
        raise ValueError("invalid trial_id")
    return (
        "$ErrorActionPreference='Stop'\n"
        "Add-Type @'\n"
        "using System;using System.Diagnostics;using System.Runtime.InteropServices;using System.Text;\n"
        "public static class R{\n"
        '[DllImport("kernel32")]public static extern uint WTSGetActiveConsoleSessionId();\n'
        '[DllImport("user32")]public static extern IntPtr GetForegroundWindow();\n'
        '[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);\n'
        '[DllImport("user32")]static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);\n'
        '[DllImport("user32")]static extern bool CloseDesktop(IntPtr h);\n'
        '[DllImport("user32")]static extern bool GetUserObjectInformationW(IntPtr h,int x,[Out]byte[] b,int l,out int n);\n'
        'public static string N(){IntPtr d=OpenInputDesktop(0,false,1);if(d==IntPtr.Zero)return "";'
        'try{byte[] b=new byte[512];int n=0;if(!GetUserObjectInformationW(d,2,b,512,out n)||n<=0)return "";'
        "return Encoding.Unicode.GetString(b,0,Math.Min(n,512)).TrimEnd('\\0');}finally{CloseDesktop(d);}}\n"
        "public static uint P(IntPtr h){uint p=0;if(h!=IntPtr.Zero)GetWindowThreadProcessId(h,out p);return p;}\n"
        'public static string PN(uint p){if(p==0)return "";try{using(var x=Process.GetProcessById((int)p))return x.ProcessName;}catch{return "";}}\n'
        "}\n"
        "'@\n"
        "$s=(gps -Id $PID).SessionId;$fg=[R]::GetForegroundWindow();$fp=[uint32][R]::P($fg)\n"
        f"$rp=Join-Path $env:TEMP 'cua-t3-{trial_id}.ready';$rf=$false;$fh=0;$fpid=0\n"
        "if(Test-Path -LiteralPath $rp){try{$j=[IO.File]::ReadAllText($rp)|ConvertFrom-Json;"
        "$rf=$true;$fh=[int64]$j.hwnd;$fpid=[int64]$j.pid}catch{}}\n"
        "$o=[ordered]@{ready_file=$rf;form_hwnd=$fh;form_pid=$fpid;fg_hwnd=$fg.ToInt64();"
        "fg_pid=[int64]$fp;fg_process=[R]::PN($fp);input_desktop=[R]::N();"
        "session=$s;active_console_session=[int64]([uint32][R]::WTSGetActiveConsoleSessionId())}\n"
        f"Write-Output ('{T3_READY_MARKER}'+($o|ConvertTo-Json -Compress))"
    )


def _ps_exec_argv(binary: str, name: str, script: str) -> list[str]:
    encoded = encode_powershell_utf16le_b64(script)
    return [
        binary,
        "--embedded",
        "sb",
        "exec",
        name,
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded,
    ]


def _expected_switch_target(name: str) -> str:
    if name.lower().startswith("relay:"):
        return name.split(":", 1)[1]
    return name


def _verify_switch_result(name: str, cua_home: Path, res: CommandResult) -> str | None:
    if res.returncode != 0:
        return "switch_failed"
    stdout_lower = res.stdout.lower()
    if "switched to host" in stdout_lower or "(local pc)" in stdout_lower:
        return "switch_target_mismatch"
    expected_target = _expected_switch_target(name)
    if f"switched to {expected_target.lower()}" not in stdout_lower:
        return "switch_target_mismatch"
    target_file = cua_home / "do_target.json"
    if target_file.is_file():
        try:
            data = json.loads(target_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return "switch_target_mismatch"
        if not isinstance(data, dict):
            return "switch_target_mismatch"
        if str(data.get("provider") or "").lower() == "host":
            return "switch_target_mismatch"
        if str(data.get("name") or "") != expected_target:
            return "switch_target_mismatch"
    return None


def _cleanup_process(proc: RunningProcess) -> None:
    if proc.poll() is not None:
        try:
            proc.wait(timeout=1.0)
        except TimeoutError:
            pass
        return
    proc.terminate()
    try:
        proc.wait(timeout=2.0)
    except TimeoutError:
        proc.kill()
        try:
            proc.wait(timeout=2.0)
        except TimeoutError:
            pass


def _sleep_bounded(
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    deadline: float,
    interval: float,
) -> bool:
    remaining = deadline - clock()
    if remaining <= 0:
        return False
    sleep(min(interval, remaining))
    return clock() < deadline


def _build_probe_result(
    *,
    ok: bool,
    sandbox_name: str,
    t2_seconds: float | None,
    t3_seconds: float | None,
    t2_attempts: int,
    t2_failures: int,
    t3_attempts: int,
    t3_failures: int,
    failure_counts: Counter[str],
    error_code: str | None,
    state: DesktopState | None,
    shot: ScreenshotReport | None,
    foreground_confirmed: bool = False,
    readback_matched: bool = False,
    window_closed: bool = False,
) -> DesktopProbeResult:
    return DesktopProbeResult(
        ok=ok,
        sandbox_name=sandbox_name,
        t2_seconds=t2_seconds,
        t3_seconds=t3_seconds,
        t2_attempts=t2_attempts,
        t2_failures=t2_failures,
        t3_attempts=t3_attempts,
        t3_failures=t3_failures,
        failure_counts=dict(failure_counts),
        error_code=error_code,
        session_id=state.session_id if state else None,
        active_console_session_id=state.active_console_session_id if state else None,
        input_desktop=state.input_desktop if state else None,
        foreground_process=state.foreground_process if state else None,
        screenshot_width=shot.width if shot else None,
        screenshot_height=shot.height if shot else None,
        screenshot_colors=shot.distinct_colors if shot else None,
        foreground_confirmed=foreground_confirmed,
        readback_matched=readback_matched,
        window_closed=window_closed,
    )


def _run_t2_attempt(
    cli: CliRunner,
    bin_str: str,
    safe_name: str,
    inspect_argv: list[str],
    proc_env: Mapping[str, str],
    *,
    expected_session: int,
    expected_user: str | None,
    cmd_timeout: float,
    min_width: int,
    min_height: int,
    min_distinct_colors: int,
    clock: Callable[[], float],
) -> tuple[DesktopState | None, ScreenshotReport | None, float | None, str | None]:
    state: DesktopState | None = None
    try:
        insp = cli.run(inspect_argv, proc_env, timeout=cmd_timeout)
    except TimeoutError:
        return None, None, None, "desktop_inspect_timeout"
    if insp.returncode != 0:
        return None, None, None, "desktop_inspect_failed"
    try:
        state = parse_desktop_state_output(insp.stdout)
    except (ValueError, json.JSONDecodeError):
        return None, None, None, "desktop_inspect_malformed"
    desk_err = validate_desktop_state(
        state,
        expected_session=expected_session,
        expected_user=expected_user,
    )
    if desk_err is not None:
        return state, None, None, desk_err

    with tempfile.TemporaryDirectory(prefix="cua-desktop-probe-") as tmpdir:
        shot_path = Path(tmpdir) / "capture.png"
        shot_argv = [bin_str, "--embedded", "sb", "screenshot", safe_name, "-o", str(shot_path)]
        try:
            shot_res = cli.run(shot_argv, proc_env, timeout=cmd_timeout)
            captured_at = clock()
            if shot_res.returncode != 0:
                return state, None, None, "screenshot_command_failed"
            report = validate_screenshot(
                shot_path,
                min_width=min_width,
                min_height=min_height,
                min_distinct_colors=min_distinct_colors,
            )
            if report.valid:
                return state, report, captured_at, None
            return state, None, None, report.error_code or "invalid_screenshot"
        except TimeoutError:
            return state, None, None, "screenshot_timeout"
        finally:
            try:
                shot_path.unlink(missing_ok=True)
            except OSError:
                pass


def _wait_for_form_foreground(
    cli: CliRunner,
    proc: RunningProcess,
    ready_argv: list[str],
    proc_env: Mapping[str, str],
    *,
    expected_session: int,
    cmd_timeout: float,
    ready_deadline: float,
    retry_interval: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> tuple[bool, str | None]:
    last_err: str | None = None
    while True:
        if proc.poll() is not None:
            last_err = "form_exited_early"
            try:
                early = proc.wait(timeout=1.0)
                edata = _extract_marked_json(early.stdout, T3_RESULT_MARKER)
                if _as_optional_int(edata.get("session")) != expected_session:
                    last_err = "wrong_session"
            except (TimeoutError, ValueError, json.JSONDecodeError):
                pass
            return False, last_err
        try:
            rc_res = cli.run(ready_argv, proc_env, timeout=cmd_timeout)
            if rc_res.returncode != 0:
                last_err = "ready_check_failed"
            else:
                rdata = _extract_marked_json(rc_res.stdout, T3_READY_MARKER)
                fg_proc = _normalize_proc(str(rdata.get("fg_process") or ""))
                desk = str(rdata.get("input_desktop") or "").strip().lower()
                sess = _as_optional_int(rdata.get("session"))
                cons = _as_optional_int(rdata.get("active_console_session"))
                if fg_proc in BLOCKING_UI_PROCESSES or desk in _BLOCKING_DESKTOPS:
                    return False, "desktop_blocked"
                if sess != expected_session:
                    return False, "wrong_session"
                if cons != expected_session:
                    return False, "inactive_console"
                if (
                    bool(rdata.get("ready_file", False))
                    and _as_int(rdata.get("form_hwnd"), 0) > 0
                    and _as_int(rdata.get("fg_hwnd"), 0) == _as_int(rdata.get("form_hwnd"), 0)
                    and _as_int(rdata.get("fg_pid"), 0) == _as_int(rdata.get("form_pid"), 0)
                    and desk == "default"
                ):
                    return True, None
                last_err = "foreground_timeout"
        except TimeoutError:
            last_err = "ready_check_timeout"
        except (ValueError, json.JSONDecodeError):
            last_err = "ready_check_failed"
        if not _sleep_bounded(sleep, clock, ready_deadline, min(0.25, retry_interval)):
            return False, last_err or "foreground_timeout"


def _evaluate_form_readback(
    fres: CommandResult,
    *,
    expected_digits: str,
    expected_session: int,
) -> tuple[bool, bool, str | None]:
    if fres.returncode != 0:
        return False, False, "readback_malformed"
    try:
        fdata = _extract_marked_json(fres.stdout, T3_RESULT_MARKER)
    except (ValueError, json.JSONDecodeError):
        return False, False, "readback_malformed"
    f_session = _as_optional_int(fdata.get("session"))
    f_fg = bool(fdata.get("foreground_confirmed", False))
    f_closed = bool(fdata.get("closed", False))
    raw_readback = str(fdata.get("readback") or "")
    if f_session != expected_session:
        return False, f_closed, "wrong_session"
    if not f_fg:
        return False, f_closed, "foreground_not_confirmed"
    if not f_closed:
        return False, False, "window_not_closed"
    if not raw_readback:
        return False, True, "readback_empty"
    if raw_readback != expected_digits:
        return False, True, "readback_mismatch"
    return True, True, None


def probe(
    binary: str | Path,
    name: str,
    started_monotonic: float,
    *,
    cua_home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    expected_session: int = DEFAULT_EXPECTED_SESSION,
    expected_user: str | None = DEFAULT_EXPECTED_USER,
    t2_timeout: float = 30.0,
    t3_timeout: float = 45.0,
    ready_timeout: float = 12.0,
    form_timeout: float = 20.0,
    cmd_timeout: float = 15.0,
    retry_interval: float = 1.0,
    max_t3_attempts: int = 3,
    min_width: int = 320,
    min_height: int = 240,
    min_distinct_colors: int = 8,
    runner: CliRunner | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    digit_generator: Callable[[], str] | None = None,
) -> DesktopProbeResult:
    """Run opt-in live T2 (valid screenshot) and T3 (input readback) probes on a sandbox."""
    safe_name = validate_sandbox_name(name)
    proc_env = prepare_isolated_env(cua_home=cua_home, base_env=env)
    resolved_cua_home = Path(proc_env["CUA_HOME"])
    bin_str = str(binary)
    cli: CliRunner = runner if runner is not None else SubprocessCliRunner()
    gen_digits = digit_generator if digit_generator is not None else generate_probe_digits
    failure_counts: Counter[str] = Counter()

    def record_failure(code: str) -> str:
        failure_counts[code] += 1
        return code

    # T2: desktop validity + non-blank screenshot.
    inspect_argv = _ps_exec_argv(bin_str, safe_name, build_desktop_inspect_script())
    t2_deadline = clock() + max(0.0, t2_timeout)
    t2_attempts = 0
    t2_failures = 0
    t2_seconds: float | None = None
    last_t2_error: str | None = None
    last_state: DesktopState | None = None
    shot_report: ScreenshotReport | None = None

    while True:
        t2_attempts += 1
        state, report, captured_at, err = _run_t2_attempt(
            cli,
            bin_str,
            safe_name,
            inspect_argv,
            proc_env,
            expected_session=expected_session,
            expected_user=expected_user,
            cmd_timeout=cmd_timeout,
            min_width=min_width,
            min_height=min_height,
            min_distinct_colors=min_distinct_colors,
            clock=clock,
        )
        if state is not None:
            last_state = state
        if err is None and report is not None and captured_at is not None:
            shot_report = report
            t2_seconds = max(0.0, captured_at - started_monotonic)
            break
        t2_failures += 1
        last_t2_error = record_failure(err or "t2_timeout")
        if not _sleep_bounded(sleep, clock, t2_deadline, retry_interval):
            break

    if t2_seconds is None:
        return _build_probe_result(
            ok=False,
            sandbox_name=safe_name,
            t2_seconds=None,
            t3_seconds=None,
            t2_attempts=t2_attempts,
            t2_failures=t2_failures,
            t3_attempts=0,
            t3_failures=0,
            failure_counts=failure_counts,
            error_code=last_t2_error or "t2_timeout",
            state=last_state,
            shot=None,
        )

    # T3: switch + WinForms TextBox + GetForegroundWindow + type + readback.
    t3_deadline = clock() + max(0.0, t3_timeout)
    t3_attempts = 0
    t3_failures = 0
    last_t3_error: str | None = None
    switch_argv = [bin_str, "--embedded", "do", "--no-record", "switch", safe_name]

    switched = False
    while not switched:
        t3_attempts += 1
        try:
            sw_err = _verify_switch_result(
                safe_name, resolved_cua_home, cli.run(switch_argv, proc_env, timeout=cmd_timeout)
            )
        except TimeoutError:
            sw_err = "switch_failed"
        if sw_err is None:
            switched = True
            t3_attempts -= 1
            break
        t3_failures += 1
        last_t3_error = record_failure(sw_err)
        if sw_err == "switch_target_mismatch":
            break
        if t3_attempts >= max_t3_attempts or not _sleep_bounded(
            sleep, clock, t3_deadline, retry_interval
        ):
            break

    if not switched:
        return _build_probe_result(
            ok=False,
            sandbox_name=safe_name,
            t2_seconds=t2_seconds,
            t3_seconds=None,
            t2_attempts=t2_attempts,
            t2_failures=t2_failures,
            t3_attempts=t3_attempts,
            t3_failures=t3_failures,
            failure_counts=failure_counts,
            error_code=last_t3_error or "switch_failed",
            state=last_state,
            shot=shot_report,
        )

    foreground_confirmed = False
    readback_matched = False
    window_closed = False

    for attempt_idx in range(max(1, max_t3_attempts)):
        if clock() >= t3_deadline:
            last_t3_error = last_t3_error or record_failure("t3_timeout")
            break
        t3_attempts += 1
        digits = gen_digits()
        if len(digits) != DIGIT_COUNT or not digits.isascii() or not digits.isdigit():
            raise ValueError("digit_generator must return exactly 12 ASCII decimal digits")
        trial_id = secrets.token_hex(6)
        form_argv = _ps_exec_argv(
            bin_str,
            safe_name,
            build_textbox_form_script(
                trial_id=trial_id,
                expected_session=expected_session,
                expected_user=expected_user,
                timeout_ms=int(form_timeout * 1000),
            ),
        )
        ready_argv = _ps_exec_argv(bin_str, safe_name, build_ready_check_script(trial_id=trial_id))

        try:
            proc = cli.spawn(form_argv, proc_env)
        except OSError:
            t3_failures += 1
            last_t3_error = record_failure("form_launch_failed")
            if not _sleep_bounded(sleep, clock, t3_deadline, retry_interval):
                break
            continue

        t3_err: str | None = None
        attempt_fg = False
        attempt_match = False
        attempt_closed = False
        try:
            ready_deadline = min(t3_deadline, clock() + max(0.5, ready_timeout))
            attempt_fg, t3_err = _wait_for_form_foreground(
                cli,
                proc,
                ready_argv,
                proc_env,
                expected_session=expected_session,
                cmd_timeout=cmd_timeout,
                ready_deadline=ready_deadline,
                retry_interval=retry_interval,
                clock=clock,
                sleep=sleep,
            )
            if attempt_fg and t3_err is None:
                type_argv = [bin_str, "--embedded", "do", "--no-record", "type", digits]
                try:
                    if cli.run(type_argv, proc_env, timeout=cmd_timeout).returncode != 0:
                        t3_err = "type_command_failed"
                except TimeoutError:
                    t3_err = "type_timeout"
            if attempt_fg and t3_err is None:
                wait_budget = max(1.0, min(form_timeout + 5.0, max(1.0, t3_deadline - clock())))
                try:
                    fres = proc.wait(timeout=wait_budget)
                except TimeoutError:
                    t3_err = "readback_timeout"
                else:
                    attempt_match, attempt_closed, t3_err = _evaluate_form_readback(
                        fres, expected_digits=digits, expected_session=expected_session
                    )
                    if attempt_match and attempt_closed and t3_err is None:
                        return _build_probe_result(
                            ok=True,
                            sandbox_name=safe_name,
                            t2_seconds=t2_seconds,
                            t3_seconds=max(0.0, clock() - started_monotonic),
                            t2_attempts=t2_attempts,
                            t2_failures=t2_failures,
                            t3_attempts=t3_attempts,
                            t3_failures=t3_failures,
                            failure_counts=failure_counts,
                            error_code=None,
                            state=last_state,
                            shot=shot_report,
                            foreground_confirmed=True,
                            readback_matched=True,
                            window_closed=True,
                        )
        finally:
            _cleanup_process(proc)

        foreground_confirmed = attempt_fg
        readback_matched = attempt_match
        window_closed = attempt_closed
        t3_failures += 1
        last_t3_error = record_failure(t3_err or "t3_timeout")
        if attempt_idx + 1 >= max_t3_attempts or not _sleep_bounded(
            sleep, clock, t3_deadline, retry_interval
        ):
            break

    return _build_probe_result(
        ok=False,
        sandbox_name=safe_name,
        t2_seconds=t2_seconds,
        t3_seconds=None,
        t2_attempts=t2_attempts,
        t2_failures=t2_failures,
        t3_attempts=t3_attempts,
        t3_failures=t3_failures,
        failure_counts=failure_counts,
        error_code=last_t3_error or "t3_timeout",
        state=last_state,
        shot=shot_report,
        foreground_confirmed=foreground_confirmed,
        readback_matched=readback_matched,
        window_closed=window_closed,
    )


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Opt-in live Windows desktop readiness (T2) and input-readback (T3) probe."
    )
    ap.add_argument(
        "--live",
        action="store_true",
        help="explicit opt-in required to probe an isolated live sandbox (or CUA_E2E_DESKTOP_PROBE_LIVE=1)",
    )
    ap.add_argument(
        "--binary",
        default=os.environ.get("CUA_BIN"),
        required=False,
        help="path to the cua CLI binary (defaults to CUA_BIN)",
    )
    ap.add_argument("--sandbox", required=True, help="caller-owned isolated sandbox name")
    ap.add_argument(
        "--cua-home",
        default=None,
        help="isolated CUA_HOME directory (otherwise explicit CUA_HOME from environment)",
    )
    ap.add_argument(
        "--started-monotonic",
        type=float,
        default=None,
        help="caller time.monotonic() origin shared with T1 (defaults to probe start)",
    )
    ap.add_argument("--expected-session", type=int, default=DEFAULT_EXPECTED_SESSION)
    ap.add_argument("--expected-user", default=DEFAULT_EXPECTED_USER)
    ap.add_argument(
        "--any-user",
        action="store_true",
        help="skip exact username match (still rejects SYSTEM and defaultuser accounts)",
    )
    ap.add_argument("--t2-timeout", type=float, default=30.0)
    ap.add_argument("--t3-timeout", type=float, default=45.0)
    ap.add_argument("--ready-timeout", type=float, default=12.0)
    ap.add_argument("--form-timeout", type=float, default=20.0)
    ap.add_argument("--cmd-timeout", type=float, default=15.0)
    ap.add_argument("--retry-interval", type=float, default=1.0)
    ap.add_argument("--max-t3-attempts", type=int, default=3)
    return ap.parse_args(argv)


def main(
    argv: list[str] | None = None,
    *,
    runner: CliRunner | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    base_env: Mapping[str, str] | None = None,
) -> int:
    """CLI entry point for the opt-in live desktop probe."""
    args = _parse_cli_args(argv)
    env_map = os.environ if base_env is None else base_env
    opted_in = args.live or env_map.get("CUA_E2E_DESKTOP_PROBE_LIVE") == "1"
    if not opted_in:
        print(
            "desktop_probe is opt-in: pass --live or set CUA_E2E_DESKTOP_PROBE_LIVE=1",
            file=sys.stderr,
        )
        return 2
    binary = args.binary or env_map.get("CUA_BIN")
    if not binary:
        print("desktop_probe requires --binary or CUA_BIN", file=sys.stderr)
        return 2
    started = args.started_monotonic if args.started_monotonic is not None else clock()
    expected_user = None if args.any_user else args.expected_user
    try:
        result = probe(
            binary,
            args.sandbox,
            started,
            cua_home=args.cua_home,
            env=env_map,
            expected_session=args.expected_session,
            expected_user=expected_user,
            t2_timeout=args.t2_timeout,
            t3_timeout=args.t3_timeout,
            ready_timeout=args.ready_timeout,
            form_timeout=args.form_timeout,
            cmd_timeout=args.cmd_timeout,
            retry_interval=args.retry_interval,
            max_t3_attempts=args.max_t3_attempts,
            runner=runner,
            clock=clock,
            sleep=sleep,
        )
    except ProbeConfigError as exc:
        print(f"desktop_probe configuration rejected ({exc.error_code}): {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result.to_dict(), sort_keys=True))
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())

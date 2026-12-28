#!/usr/bin/env python3
"""Opt-in live Windows desktop readiness (T2) and input-readback (T3) probe.

Probes a caller-owned isolated Windows Direct VM Sandbox via `cua --embedded`:
- T2: validates Session 1 active console desktop (rejecting Session 0, inactive
  console, wrong user/desktop, or blocking setup/OOBE/consent UI) and captures
  a validated non-blank PNG screenshot (deleted immediately after check).
- T3: switches `cua do --no-record` to the sandbox, spawns an isolated WinForms
  TextBox in Session 1, confirms native `GetForegroundWindow` ownership before
  typing 12 unique digits exclusively via `cua do --no-record type` (no Enter),
  and verifies exact UI readback and window closure.

Pillow (`PIL`) is an isolated probe-only dependency (`uv run --with pillow ...`).
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX
    pwd = None  # type: ignore[assignment]

MAX_ENCODED_COMMAND_CHARS = 7950
DEFAULT_EXPECTED_SESSION = 1
DEFAULT_EXPECTED_USER = "sandbox"
DIGIT_COUNT = 12
# Low-priority WM_TIMER close delay (250 ms x 2) lets Win32 QS_KEY hardware input
# (final WM_KEYUP and the driver's VK 0xE8 drain sentinel) flush before ShowDialog exits.
_CLOSE_DEFER_INTERVAL_MS = 250
_CLOSE_DEFER_TICKS = 2
_TEMPLATE_TOKEN_RE = re.compile(r"@@([A-Z0-9_]+)@@")
DESKTOP_STATE_MARKER = "CUA_DESKTOP_STATE="
T3_READY_MARKER = "CUA_T3_READY="
T3_RESULT_MARKER = "CUA_T3_RESULT="
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

BLOCKING_UI_PROCESSES = frozenset(
    "wwahost cloudexperiencehost cloudexperiencehostbroker logonui lockapp "
    "useroobebroker oobehost msoobe firstlogonanim windeploy consent".split()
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
_FORBIDDEN_TARGETS = frozenset(
    "host url local lume lumier docker winsandbox direct sandbox".split()
)
_SCRUB_ENV_KEYS = (
    "CUA_DAEMON",
    "CUA_DAEMON_TOKEN",
    "CUA_HOST_ENV_URL",
    "CUA_HOST_ENV_TOKEN",
    "CUA_DEFAULT_ON",
    "CUA_DEFAULT_KIND",
    "CUA_DEFAULT_RUNTIME",
)
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SAFE_TRIAL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
_SAFE_PROC_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_TIMEOUTS = (subprocess.TimeoutExpired, TimeoutError)
_JSON_ERRS = (ValueError, json.JSONDecodeError)
_CLI_ERRS = (OSError, UnicodeDecodeError)

_DESKTOP_STATE_SCHEMA: dict[str, type[Any]] = {
    "session_id": int,
    "active_console_session_id": int,
    "username": str,
    "input_desktop": str,
    "explorer_count": int,
    "spacesd_count": int,
    "foreground_hwnd": int,
    "foreground_pid": int,
    "foreground_process": str,
    "visible_processes": list,
    "oobe_in_progress": bool,
    "system_setup_in_progress": bool,
}
_T3_READY_SCHEMA: dict[str, type[Any]] = {
    "ready_file": bool,
    "form_hwnd": int,
    "form_pid": int,
    "fg_hwnd": int,
    "fg_pid": int,
    "fg_process": str,
    "input_desktop": str,
    "session": int,
    "active_console_session": int,
}
_T3_RESULT_SCHEMA: dict[str, type[Any]] = {
    "readback": str,
    "session": int,
    "hwnd": int,
    "pid": int,
    "foreground_confirmed": bool,
    "closed": bool,
}


class ProbeConfigError(ValueError):
    """Raised on unsafe target/environment config or missing probe dependency."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


class MissingDependencyError(ProbeConfigError):
    """Raised when the isolated probe-only Pillow dependency is unavailable."""

    def __init__(self) -> None:
        super().__init__(
            "missing_pillow",
            "desktop_probe requires Pillow for PNG validation; run with "
            "`uv run --with pillow ...` or install `pillow` in an isolated environment",
        )


@dataclass(frozen=True)
class ScreenshotReport:
    valid: bool
    width: int = 0
    height: int = 0
    distinct_colors: int = 0
    byte_size: int = 0
    error_code: str | None = None


@dataclass(frozen=True)
class DesktopProbeResult:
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


def real_user_home() -> Path:
    if pwd is not None:
        try:
            return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        except KeyError:
            pass
    return Path.home().resolve()


def validate_sandbox_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or name.startswith("-")
        or ".." in name
        or not _SAFE_NAME_RE.fullmatch(name)
    ):
        raise ProbeConfigError("invalid_target_name", "sandbox name must be a safe token")
    low = name.lower()
    if low in _FORBIDDEN_TARGETS or low.split(":", 1)[0] == "host":
        raise ProbeConfigError("invalid_target_name", "sandbox target must not refer to host")
    return name


def prepare_isolated_env(
    cua_home: str | Path | None = None, base_env: Mapping[str, str] | None = None
) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    raw = (str(cua_home) if cua_home is not None else env.get("CUA_HOME", "")).strip()
    if not raw:
        raise ProbeConfigError("unsafe_cua_home", "explicit isolated CUA_HOME is required")
    resolved = Path(raw).expanduser().resolve()
    if resolved == (real_user_home() / ".cua").resolve():
        raise ProbeConfigError("unsafe_cua_home", "refusing default ~/.cua")
    if (resolved / "host_consented").exists():
        raise ProbeConfigError("host_consent_present", "refusing CUA_HOME with host_consented")
    for key in _SCRUB_ENV_KEYS:
        env.pop(key, None)
    env.update(
        CUA_HOME=str(resolved),
        CUA_NO_BROWSER="1",
        CUA_TELEMETRY="0",
        CUA_TELEMETRY_FORBID_NETWORK="1",
    )
    return env


def encode_powershell_utf16le_b64(
    script: str, *, max_encoded_chars: int = MAX_ENCODED_COMMAND_CHARS
) -> str:
    if not script:
        raise ValueError("PowerShell script must not be empty")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    if len(encoded) > max_encoded_chars:
        raise ValueError(
            f"EncodedCommand length {len(encoded)} exceeds PS 5.1 limit ({max_encoded_chars})"
        )
    return encoded


def generate_probe_digits(length: int = DIGIT_COUNT) -> str:
    if length < 6:
        raise ValueError("probe digit length must be at least 6")
    for _ in range(64):
        digits = "".join(str(secrets.randbelow(10)) for _ in range(length))
        if len(set(digits)) >= min(6, length):
            return digits
    raise RuntimeError("failed to generate unique probe digits")


def _clean_proc(name: str) -> str:
    base = name.strip().rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return _SAFE_PROC_RE.sub("", base[:-4] if base.lower().endswith(".exe") else base)[:64]


def _opt_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    return int(value.strip()) if isinstance(value, str) and value.strip() else None


def validate_desktop_state(
    state: Mapping[str, object],
    *,
    expected_session: int = DEFAULT_EXPECTED_SESSION,
    expected_user: str | None = DEFAULT_EXPECTED_USER,
) -> str | None:
    sess = _opt_int(state.get("session_id"))
    cons = _opt_int(state.get("active_console_session_id"))
    if sess != expected_session or sess is None or sess <= 0:
        return "wrong_session"
    if cons != expected_session or cons is None or cons <= 0 or cons == 0xFFFFFFFF:
        return "inactive_console"
    user = str(state.get("username") or "").strip()
    if (
        not user
        or user.lower() in _DISALLOWED_USERS
        or user.endswith("$")
        or (expected_user is not None and user.lower() != expected_user.strip().lower())
    ):
        return "wrong_user"
    if (_opt_int(state.get("explorer_count")) or 0) < 1:
        return "explorer_missing"
    if (_opt_int(state.get("spacesd_count")) or 0) < 1:
        return "spacesd_missing"
    desk = str(state.get("input_desktop") or "").strip().lower()
    if desk in _BLOCKING_DESKTOPS:
        return "desktop_blocked"
    if desk != "default":
        return "wrong_desktop"
    if bool(state.get("oobe_in_progress")) or bool(state.get("system_setup_in_progress")):
        return "desktop_blocked"
    raw_vis = state.get("visible_processes")
    vis = (
        raw_vis
        if isinstance(raw_vis, (list, tuple))
        else ([raw_vis] if isinstance(raw_vis, str) else [])
    )
    procs = [str(state.get("foreground_process") or ""), *(str(v) for v in vis)]
    if any(_clean_proc(p).lower() in BLOCKING_UI_PROCESSES for p in procs):
        return "desktop_blocked"
    return None


_WIN32_BASE_CS = (
    "using System;using System.Collections.Generic;using System.Diagnostics;"
    "using System.Runtime.InteropServices;using System.Text;\npublic static class {cls}{{\n"
    '[DllImport("kernel32")]public static extern uint WTSGetActiveConsoleSessionId();\n'
    '[DllImport("user32")]public static extern IntPtr GetForegroundWindow();\n'
    '[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);\n'
    '[DllImport("user32")]static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);\n'
    '[DllImport("user32")]static extern bool CloseDesktop(IntPtr h);\n'
    '[DllImport("user32")]static extern bool GetUserObjectInformationW(IntPtr h,int x,[Out]byte[] b,int l,out int n);\n'
    'public static string N(){{IntPtr d=OpenInputDesktop(0,false,1);if(d==IntPtr.Zero)return "";'
    'try{{byte[] b=new byte[512];int n=0;if(!GetUserObjectInformationW(d,2,b,512,out n)||n<=0)return "";'
    "return Encoding.Unicode.GetString(b,0,Math.Min(n,512)).TrimEnd('\\0');}}finally{{CloseDesktop(d);}}}}\n"
    "public static uint P(IntPtr h){{uint p=0;if(h!=IntPtr.Zero)GetWindowThreadProcessId(h,out p);return p;}}\n"
    'public static string PN(uint p){{if(p==0)return "";try{{using(var x=Process.GetProcessById((int)p))return x.ProcessName;}}catch{{return "";}}}}\n'
    "{extra}}}\n"
)
_WIN32_ENUM_CS = (
    'delegate bool EP(IntPtr h,IntPtr l);\n[DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);\n'
    '[DllImport("user32")]static extern bool GetWindowRect(IntPtr h,[Out]int[] r);\n'
    '[DllImport("user32")]static extern bool EnumWindows(EP cb,IntPtr l);\n'
    '[DllImport("dwmapi")]static extern int DwmGetWindowAttribute(IntPtr h,int a,out int v,int c);\n'
    "public static string[] V(){var ns=new List<string>();EnumWindows(delegate(IntPtr h,IntPtr l){"
    "if(!IsWindowVisible(h))return true;int[] r=new int[4];if(!GetWindowRect(h,r)||r[2]<=r[0]||r[3]<=r[1])return true;"
    "int c=0;try{DwmGetWindowAttribute(h,14,out c,4);}catch{}if(c!=0)return true;"
    "uint p=0;GetWindowThreadProcessId(h,out p);string nm=PN(p);if(nm.Length>0&&!ns.Contains(nm))ns.Add(nm);return true;},IntPtr.Zero);"
    "return ns.ToArray();}\n"
)


def build_desktop_inspect_script(*, ready_trial_id: str | None = None) -> str:
    """Build a PowerShell 5.1 script for T2 desktop inspection or T3 foreground readiness."""
    ps_head = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'\n"
    if ready_trial_id is not None:
        if not _SAFE_TRIAL_ID_RE.fullmatch(ready_trial_id):
            raise ValueError("invalid trial_id")
        cs = _WIN32_BASE_CS.format(cls="R", extra="")
        return (
            f"{ps_head}Add-Type @'\n{cs}'@\n"
            "$s=(gps -Id $PID).SessionId;$fg=[R]::GetForegroundWindow();$fp=[uint32][R]::P($fg)\n"
            f"$rp=Join-Path $env:TEMP 'cua-t3-{ready_trial_id}.ready';$rf=$false;$fh=0;$fpid=0\n"
            "if(Test-Path -LiteralPath $rp){try{$j=[IO.File]::ReadAllText($rp)|ConvertFrom-Json;"
            "$rf=$true;$fh=[int64]$j.hwnd;$fpid=[int64]$j.pid}catch{}}\n"
            "$o=[ordered]@{ready_file=$rf;form_hwnd=$fh;form_pid=$fpid;fg_hwnd=$fg.ToInt64();"
            "fg_pid=[int64]$fp;fg_process=[R]::PN($fp);input_desktop=[R]::N();"
            "session=$s;active_console_session=[int64]([uint32][R]::WTSGetActiveConsoleSessionId())}\n"
            f"Write-Output ('{T3_READY_MARKER}'+($o|ConvertTo-Json -Compress))"
        )
    cs = _WIN32_BASE_CS.format(cls="D", extra=_WIN32_ENUM_CS)
    return (
        f"{ps_head}Add-Type @'\n{cs}'@\n"
        "$s=(gps -Id $PID).SessionId;$fg=[D]::GetForegroundWindow();$fp=[uint32][D]::P($fg)\n"
        "$st=gp 'HKLM:\\SYSTEM\\Setup' -EA 0\n"
        "$o=[ordered]@{session_id=$s;active_console_session_id=[int64]([uint32][D]::WTSGetActiveConsoleSessionId());"
        "username=[string]$env:USERNAME;input_desktop=[D]::N();"
        "explorer_count=@(gps explorer -EA 0|?{$_.SessionId -eq $s}).Count;"
        "spacesd_count=@(gps cua-spacesd -EA 0|?{$_.SessionId -eq $s}).Count;"
        "foreground_hwnd=$fg.ToInt64();foreground_pid=[int64]$fp;foreground_process=[D]::PN($fp);"
        "visible_processes=@([D]::V());oobe_in_progress=[bool]($st -and $st.OOBEInProgress -eq 1);"
        "system_setup_in_progress=[bool]($st -and $st.SystemSetupInProgress -eq 1)}\n"
        f"Write-Output ('{DESKTOP_STATE_MARKER}'+($o|ConvertTo-Json -Compress))"
    )


def build_textbox_form_script(
    *,
    trial_id: str,
    expected_session: int = DEFAULT_EXPECTED_SESSION,
    expected_user: str | None = DEFAULT_EXPECTED_USER,
    timeout_ms: int = 20000,
) -> str:
    if not _SAFE_TRIAL_ID_RE.fullmatch(trial_id) or expected_session <= 0:
        raise ValueError("invalid trial_id or expected_session")
    clamped_ms = max(2000, min(int(timeout_ms), 120000))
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
    template = (
        "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'\n"
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing\n"
        "Add-Type @'\nusing System;using System.Runtime.InteropServices;\npublic static class F{\n"
        '[DllImport("kernel32")]public static extern uint WTSGetActiveConsoleSessionId();\n'
        '[DllImport("user32")]public static extern IntPtr GetForegroundWindow();\n'
        '[DllImport("user32")]public static extern bool SetForegroundWindow(IntPtr h);\n}\n\'@\n'
        "$s=(gps -Id $PID).SessionId;$ac=[int64]([uint32][F]::WTSGetActiveConsoleSessionId())\n"
        "if($s -ne @@EXPECTED_SESSION@@ -or $ac -ne @@EXPECTED_SESSION@@ -or (@@USER_CHECK@@)){"
        "Write-Output ('@@T3_RESULT_MARKER@@'+([ordered]@{readback='';session=$s;hwnd=0;pid=$PID;"
        "foreground_confirmed=$false;closed=$true}|ConvertTo-Json -Compress));exit 0}\n"
        "$ready=Join-Path $env:TEMP 'cua-t3-@@TRIAL_ID@@.ready';$tmp=$ready+'.tmp'\n"
        "$f=New-Object Windows.Forms.Form;$f.Text='Cua desktop input probe';"
        "$f.TopMost=$true;$f.StartPosition='CenterScreen';$f.Width=420;$f.Height=112\n"
        "$t=New-Object Windows.Forms.TextBox;$t.Dock='Fill';"
        "$t.MaxLength=@@DIGIT_COUNT@@;$t.ImeMode=[Windows.Forms.ImeMode]::Disable;"
        "$t.Font=New-Object System.Drawing.Font('Consolas',22);$f.Controls.Add($t)\n"
        "$script:fgOk=$false;$script:got='';$script:hwnd=0;$script:ctN=0\n"
        "$tm=New-Object Windows.Forms.Timer;$tm.Interval=@@TIMEOUT_MS@@;"
        "$tm.add_Tick({$ct.Stop();$script:got='';$f.Close()})\n"
        "$ct=New-Object Windows.Forms.Timer;$ct.Interval=@@CLOSE_INTERVAL_MS@@;"
        "$ct.add_Tick({$script:ctN+=1;if($script:ctN -ge @@CLOSE_TICKS@@){"
        "$ct.Stop();$script:ctN=0;if($script:fgOk -and $t.Text.Length -ge @@DIGIT_COUNT@@){"
        "$script:got=$t.Text;$f.Close()}}})\n"
        "$rt=New-Object Windows.Forms.Timer;$rt.Interval=100\n"
        "$chk={if(-not $script:fgOk){$script:hwnd=$f.Handle.ToInt64();"
        "if([F]::GetForegroundWindow() -eq $f.Handle -and $t.Focused){$script:fgOk=$true;"
        "[IO.File]::WriteAllText($tmp,([ordered]@{hwnd=$script:hwnd;pid=$PID;session=$s}|ConvertTo-Json -Compress));"
        "Move-Item -LiteralPath $tmp -Destination $ready -Force;$rt.Stop()}"
        "else{$f.Activate();[void][F]::SetForegroundWindow($f.Handle);[void]$t.Focus()}}}\n"
        "$rt.add_Tick($chk)\n"
        "$t.add_TextChanged({$ct.Stop();$script:ctN=0;$script:got='';"
        "if($script:fgOk -and $t.Text.Length -ge @@DIGIT_COUNT@@){$ct.Start()}})\n"
        "$f.add_Shown({$f.Activate();[void][F]::SetForegroundWindow($f.Handle);"
        "[void]$t.Focus();& $chk;$tm.Start();if(-not $script:fgOk){$rt.Start()}})\n"
        "try{[void]$f.ShowDialog();"
        "if(-not $t -or $t.IsDisposed -or $script:got.Length -lt @@DIGIT_COUNT@@ -or $t.Text -cne $script:got){"
        "$script:got=''}}"
        "finally{$ct.Stop();$ct.Dispose();$rt.Stop();$rt.Dispose();$tm.Stop();$tm.Dispose();"
        "$f.Dispose();Remove-Item -LiteralPath $ready,$tmp -Force -EA 0}\n"
        "$o=[ordered]@{readback=[string]$script:got;session=$s;hwnd=$script:hwnd;pid=$PID;"
        "foreground_confirmed=$script:fgOk;closed=$f.IsDisposed}\n"
        "Write-Output ('@@T3_RESULT_MARKER@@'+($o|ConvertTo-Json -Compress))"
    )
    subs = {
        "EXPECTED_SESSION": str(expected_session),
        "USER_CHECK": user_check,
        "T3_RESULT_MARKER": T3_RESULT_MARKER,
        "TRIAL_ID": trial_id,
        "DIGIT_COUNT": str(DIGIT_COUNT),
        "TIMEOUT_MS": str(clamped_ms),
        "CLOSE_INTERVAL_MS": str(_CLOSE_DEFER_INTERVAL_MS),
        "CLOSE_TICKS": str(_CLOSE_DEFER_TICKS),
    }
    return _TEMPLATE_TOKEN_RE.sub(lambda m: subs[m.group(1)], template)


def _require_pillow() -> Any:
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError as exc:
        raise MissingDependencyError() from exc
    return Image


def validate_screenshot(
    path: Path,
    *,
    min_width: int = 320,
    min_height: int = 240,
    min_distinct_colors: int = 8,
    min_non_dominant_ratio: float = 0.005,
) -> ScreenshotReport:
    """Validate a PNG screenshot using the isolated Pillow dependency."""
    image_mod = _require_pillow()
    try:
        size = path.stat().st_size if path.is_file() else 0
        if size < 64 or size > 50 * 1024 * 1024 or path.read_bytes()[:8] != _PNG_MAGIC:
            return ScreenshotReport(False, byte_size=size, error_code="invalid_screenshot")
        with image_mod.open(path) as img:
            w, h = int(img.width), int(img.height)
            if img.format != "PNG" or not (min_width <= w <= 16384 and min_height <= h <= 16384):
                return ScreenshotReport(
                    False, w, h, byte_size=size, error_code="invalid_screenshot"
                )
            img.load()
            pix = img.convert("RGB").load()
            if pix is None:
                return ScreenshotReport(
                    False, w, h, byte_size=size, error_code="invalid_screenshot"
                )
            counts: Counter[tuple[int, int, int]] = Counter(
                (int(p[0]), int(p[1]), int(p[2]))
                for y in range(0, h, max(1, h // 64))
                for x in range(0, w, max(1, w // 64))
                for p in (pix[x, y],)
            )
    except Exception:
        return ScreenshotReport(False, error_code="invalid_screenshot")

    total = sum(counts.values())
    distinct = len(counts)
    non_dom = 1.0 - (counts.most_common(1)[0][1] / total) if total else 0.0
    if distinct < min_distinct_colors or non_dom < min_non_dominant_ratio:
        return ScreenshotReport(False, w, h, distinct, size, "blank_screenshot")
    return ScreenshotReport(True, w, h, distinct, size)


def _as_text(data: object) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray)):
        return data.decode("utf-8", errors="replace")
    return ""


def _extract_json(
    stdout: object, marker: str, schema: Mapping[str, type[Any]]
) -> dict[str, object]:
    for line in reversed(_as_text(stdout).splitlines()):
        stripped = line.strip()
        if stripped.startswith(marker):
            data = json.loads(stripped[len(marker) :].strip())
            if not isinstance(data, dict) or set(data.keys()) != set(schema.keys()):
                raise ValueError(f"unexpected JSON fields after {marker}")
            for key, expected_type in schema.items():
                val = data[key]
                if expected_type is int:
                    if type(val) is not int:
                        raise ValueError(f"invalid int field {key}")
                elif expected_type is bool:
                    if type(val) is not bool:
                        raise ValueError(f"invalid bool field {key}")
                elif expected_type is list:
                    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                        raise ValueError(f"invalid list[str] field {key}")
                elif not isinstance(val, expected_type):
                    raise ValueError(f"invalid field {key}")
            return data
    raise ValueError(f"missing {marker}")


@dataclass
class _StageCounters:
    t2_attempts: int = 0
    t2_failures: int = 0
    t3_attempts: int = 0
    t3_failures: int = 0


def _verify_do_target_file(name: str, cua_home: Path) -> str | None:
    if (cua_home / "host_consented").exists():
        return "switch_target_mismatch"
    expected = name.split(":", 1)[1] if name.lower().startswith("relay:") else name
    target_file = cua_home / "do_target.json"
    if not target_file.is_file() or target_file.is_symlink():
        return "switch_target_mismatch"
    try:
        data = json.loads(target_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "switch_target_mismatch"
    if (
        not isinstance(data, dict)
        or str(data.get("provider") or "").lower() == "host"
        or str(data.get("name") or "") != expected
    ):
        return "switch_target_mismatch"
    return None


def _verify_switch(name: str, cua_home: Path, res: subprocess.CompletedProcess[str]) -> str | None:
    if res.returncode != 0:
        return "switch_failed"
    out = _as_text(res.stdout).lower()
    expected = name.split(":", 1)[1] if name.lower().startswith("relay:") else name
    if (
        "switched to host" in out
        or "(local pc)" in out
        or f"switched to {expected.lower()}" not in out
    ):
        return "switch_target_mismatch"
    return _verify_do_target_file(name, cua_home)


def _cleanup_proc(proc: Any) -> None:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.communicate(timeout=2.0)
    except _TIMEOUTS:
        proc.kill()
        try:
            proc.communicate(timeout=2.0)
        except (*_TIMEOUTS, *_CLI_ERRS):
            pass
    except _CLI_ERRS:
        pass


def _read_t3_result(
    proc: Any,
    digits: str,
    expected_session: int,
    expected_hwnd: int,
    expected_pid: int,
    wait_s: float,
) -> tuple[bool, bool, str | None]:
    if wait_s <= 0:
        return False, False, "readback_timeout"
    try:
        out, _ = proc.communicate(timeout=wait_s)
    except _TIMEOUTS:
        return False, False, "readback_timeout"
    except _CLI_ERRS:
        return False, False, "readback_malformed"
    if proc.returncode != 0:
        return False, False, "readback_malformed"
    try:
        fd = _extract_json(out, T3_RESULT_MARKER, _T3_RESULT_SCHEMA)
    except _JSON_ERRS:
        return False, False, "readback_malformed"
    closed = bool(fd["closed"])
    raw_rb = str(fd["readback"])
    if _opt_int(fd["session"]) != expected_session:
        return False, closed, "wrong_session"
    res_hwnd = _opt_int(fd["hwnd"]) or 0
    res_pid = _opt_int(fd["pid"]) or 0
    if res_hwnd <= 0 or res_pid <= 0 or res_hwnd != expected_hwnd or res_pid != expected_pid:
        return False, closed, "window_identity_mismatch"
    if not bool(fd["foreground_confirmed"]):
        return False, closed, "foreground_not_confirmed"
    if not closed:
        return False, False, "window_not_closed"
    if not raw_rb:
        return False, True, "readback_empty"
    if raw_rb != digits:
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
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    spawner: Callable[..., Any] = subprocess.Popen,
    screenshot_validator: Callable[[Path], ScreenshotReport] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    digit_generator: Callable[[], str] | None = None,
) -> DesktopProbeResult:
    """Run opt-in live T2 (valid screenshot) and T3 (input readback) probes."""
    safe_name = validate_sandbox_name(name)
    proc_env = prepare_isolated_env(cua_home=cua_home, base_env=env)
    if screenshot_validator is None:
        _require_pillow()
        check_shot: Callable[[Path], ScreenshotReport] = lambda p: validate_screenshot(
            p, min_width=min_width, min_height=min_height, min_distinct_colors=min_distinct_colors
        )
    else:
        check_shot = screenshot_validator

    now_at_entry = clock()
    if (
        isinstance(started_monotonic, bool)
        or not isinstance(started_monotonic, (int, float))
        or not math.isfinite(started_monotonic)
        or started_monotonic < 0.0
        or started_monotonic > now_at_entry
    ):
        raise ProbeConfigError(
            "invalid_started_monotonic",
            "started_monotonic must be a finite non-negative monotonic timestamp <= now",
        )

    home_dir, bin_str = Path(proc_env["CUA_HOME"]), str(binary)
    gen_digits = digit_generator or generate_probe_digits
    failures: Counter[str] = Counter()
    meta: dict[str, Any] = {}
    counters = _StageCounters()
    t2_seconds: float | None = None

    def run_cli(argv: list[str], *, deadline: float) -> subprocess.CompletedProcess[str]:
        rem = deadline - clock()
        if rem <= 0:
            raise TimeoutError("stage_budget_exceeded")
        call_timeout = min(cmd_timeout, rem)
        return runner(
            argv,
            env=dict(proc_env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=call_timeout,
            check=False,
        )

    def ps_argv(script: str) -> list[str]:
        return [
            bin_str,
            "--embedded",
            "sb",
            "exec",
            safe_name,
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encode_powershell_utf16le_b64(script),
        ]

    def exec_json(
        argv: list[str],
        marker: str,
        schema: Mapping[str, type[Any]],
        prefix: str,
        *,
        deadline: float,
    ) -> tuple[dict[str, object] | None, str | None]:
        try:
            res = run_cli(argv, deadline=deadline)
        except _TIMEOUTS:
            return None, f"{prefix}_timeout"
        except _CLI_ERRS:
            return None, f"{prefix}_failed"
        if res.returncode != 0:
            return None, f"{prefix}_failed"
        try:
            return _extract_json(res.stdout, marker, schema), None
        except _JSON_ERRS:
            return None, (
                f"{prefix}_malformed" if prefix == "desktop_inspect" else f"{prefix}_failed"
            )

    def sleep_until(deadline: float, step: float) -> bool:
        rem = deadline - clock()
        if rem <= 0:
            return False
        sleep(min(step, rem))
        return clock() < deadline

    def finish(
        ok: bool,
        code: str | None,
        t3_s: float | None = None,
        fg_ok: bool = False,
        matched: bool = False,
        closed: bool = False,
    ) -> DesktopProbeResult:
        return DesktopProbeResult(
            ok=ok,
            sandbox_name=safe_name,
            t2_seconds=t2_seconds,
            t3_seconds=t3_s,
            t2_attempts=counters.t2_attempts,
            t2_failures=counters.t2_failures,
            t3_attempts=counters.t3_attempts,
            t3_failures=counters.t3_failures,
            failure_counts=dict(failures),
            error_code=code,
            foreground_confirmed=fg_ok,
            readback_matched=matched,
            window_closed=closed,
            **meta,
        )

    def _classify_early_form_exit(proc: Any) -> str:
        try:
            out, _ = proc.communicate(timeout=1.0)
            edata = _extract_json(out, T3_RESULT_MARKER, _T3_RESULT_SCHEMA)
            if _opt_int(edata["session"]) != expected_session:
                return "wrong_session"
        except (*_TIMEOUTS, *_JSON_ERRS, *_CLI_ERRS):
            pass
        return "form_exited_early"

    def wait_ready(
        proc: Any, ready_argv: list[str], ready_deadline: float, stage_deadline: float
    ) -> tuple[tuple[int, int] | None, str | None]:
        err = "foreground_timeout"
        while True:
            if clock() >= stage_deadline:
                return None, "t3_timeout"
            if proc.poll() is not None:
                return None, _classify_early_form_exit(proc)
            rd, rerr = exec_json(
                ready_argv,
                T3_READY_MARKER,
                _T3_READY_SCHEMA,
                "ready_check",
                deadline=min(ready_deadline, stage_deadline),
            )
            if proc.poll() is not None:
                return None, _classify_early_form_exit(proc)
            if rerr is not None or rd is None:
                err = "t3_timeout" if clock() >= stage_deadline else (rerr or "ready_check_failed")
            else:
                fg_proc = _clean_proc(str(rd["fg_process"])).lower()
                desk = str(rd["input_desktop"]).strip().lower()
                if fg_proc in BLOCKING_UI_PROCESSES or desk in _BLOCKING_DESKTOPS:
                    return None, "desktop_blocked"
                if _opt_int(rd["session"]) != expected_session:
                    return None, "wrong_session"
                if _opt_int(rd["active_console_session"]) != expected_session:
                    return None, "inactive_console"
                fh, fp = _opt_int(rd["form_hwnd"]) or 0, _opt_int(rd["form_pid"]) or 0
                if (
                    bool(rd["ready_file"])
                    and fh > 0
                    and fp > 0
                    and (_opt_int(rd["fg_hwnd"]) or 0) == fh
                    and (_opt_int(rd["fg_pid"]) or 0) == fp
                    and desk == "default"
                ):
                    if clock() > stage_deadline:
                        return None, "t3_timeout"
                    return (fh, fp), None
                err = "foreground_timeout"
            if clock() >= stage_deadline:
                return None, "t3_timeout"
            if not sleep_until(min(ready_deadline, stage_deadline), min(0.25, retry_interval)):
                return None, ("t3_timeout" if clock() >= stage_deadline else err)

    # T2: Session 1 active console desktop validity + non-blank PNG screenshot.
    inspect_argv = ps_argv(build_desktop_inspect_script())
    t2_deadline = clock() + max(0.0, t2_timeout)
    while True:
        counters.t2_attempts += 1
        data, err = exec_json(
            inspect_argv,
            DESKTOP_STATE_MARKER,
            _DESKTOP_STATE_SCHEMA,
            "desktop_inspect",
            deadline=t2_deadline,
        )
        if err is None and data is not None:
            meta.update(
                session_id=_opt_int(data["session_id"]),
                active_console_session_id=_opt_int(data["active_console_session_id"]),
                input_desktop=str(data["input_desktop"]).strip() or None,
                foreground_process=_clean_proc(str(data["foreground_process"])) or None,
            )
            err = validate_desktop_state(
                data, expected_session=expected_session, expected_user=expected_user
            )
        if err is None and clock() >= t2_deadline:
            err = "t2_timeout"
        if err is None:
            with tempfile.TemporaryDirectory(prefix="cua-desktop-probe-") as tmpdir:
                shot_path = Path(tmpdir) / "capture.png"
                try:
                    sres = run_cli(
                        [
                            bin_str,
                            "--embedded",
                            "sb",
                            "screenshot",
                            safe_name,
                            "-o",
                            str(shot_path),
                        ],
                        deadline=t2_deadline,
                    )
                    captured_at = clock()
                    if sres.returncode != 0:
                        err = "screenshot_command_failed"
                    elif captured_at > t2_deadline:
                        err = "t2_timeout"
                    else:
                        rep = check_shot(shot_path)
                        if rep.valid:
                            if clock() > t2_deadline:
                                err = "t2_timeout"
                            else:
                                meta.update(
                                    screenshot_width=rep.width,
                                    screenshot_height=rep.height,
                                    screenshot_colors=rep.distinct_colors,
                                )
                                t2_seconds = max(0.0, captured_at - started_monotonic)
                                break
                        else:
                            err = rep.error_code or "invalid_screenshot"
                except _TIMEOUTS:
                    err = "t2_timeout" if clock() >= t2_deadline else "screenshot_timeout"
                except _CLI_ERRS:
                    err = "screenshot_command_failed"
                finally:
                    shot_path.unlink(missing_ok=True)
        counters.t2_failures += 1
        last_err = err or "t2_timeout"
        failures[last_err] += 1
        if not sleep_until(t2_deadline, retry_interval):
            return finish(False, last_err)

    # T3: switch target -> WinForms TextBox -> GetForegroundWindow -> driver type -> readback.
    t3_deadline = clock() + max(0.0, t3_timeout)
    switch_argv = [bin_str, "--embedded", "do", "--no-record", "switch", safe_name]
    switch_failures = 0
    while True:
        try:
            sw_res = run_cli(switch_argv, deadline=t3_deadline)
            sw_err = _verify_switch(safe_name, home_dir, sw_res)
        except _TIMEOUTS:
            sw_err = "t3_timeout" if clock() >= t3_deadline else "switch_failed"
        except _CLI_ERRS:
            sw_err = "switch_failed"
        if sw_err is None:
            if clock() >= t3_deadline:
                counters.t3_attempts += 1
                counters.t3_failures += 1
                failures["t3_timeout"] += 1
                return finish(False, "t3_timeout")
            break
        switch_failures += 1
        counters.t3_attempts += 1
        counters.t3_failures += 1
        failures[sw_err] += 1
        if (
            sw_err in ("switch_target_mismatch", "t3_timeout")
            or switch_failures >= max(1, max_t3_attempts)
            or not sleep_until(t3_deadline, retry_interval)
        ):
            return finish(False, sw_err)

    fg_ok = matched = closed = False
    last_err = "t3_timeout"
    for attempt in range(max(1, max_t3_attempts)):
        if clock() >= t3_deadline:
            counters.t3_attempts += 1
            counters.t3_failures += 1
            last_err = "t3_timeout"
            failures[last_err] += 1
            break
        counters.t3_attempts += 1
        digits = gen_digits()
        if len(digits) != DIGIT_COUNT or not digits.isascii() or not digits.isdigit():
            raise ValueError("digit_generator must return 12 ASCII decimal digits")
        trial_id = secrets.token_hex(6)
        form_argv = ps_argv(
            build_textbox_form_script(
                trial_id=trial_id,
                expected_session=expected_session,
                expected_user=expected_user,
                timeout_ms=int(form_timeout * 1000),
            )
        )
        ready_argv = ps_argv(build_desktop_inspect_script(ready_trial_id=trial_id))
        try:
            proc = spawner(
                form_argv,
                env=dict(proc_env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            counters.t3_failures += 1
            last_err = "form_launch_failed"
            failures[last_err] += 1
            if not sleep_until(t3_deadline, retry_interval):
                break
            continue

        fg_ok = matched = closed = False
        abort_target_mismatch = False
        try:
            ready_deadline = min(t3_deadline, clock() + max(0.5, ready_timeout))
            ready_id, err = wait_ready(proc, ready_argv, ready_deadline, t3_deadline)
            fg_ok = ready_id is not None and err is None
            if ready_id is not None and err is None:
                # Re-verify isolated target, form liveness, and remaining T3 budget right before typing!
                target_err = _verify_do_target_file(safe_name, home_dir)
                if target_err is not None:
                    err = target_err
                    abort_target_mismatch = True
                elif proc.poll() is not None:
                    err = _classify_early_form_exit(proc)
                elif clock() >= t3_deadline:
                    err = "t3_timeout"
                else:
                    try:
                        type_argv = [bin_str, "--embedded", "do", "--no-record", "type", digits]
                        if run_cli(type_argv, deadline=t3_deadline).returncode != 0:
                            err = "type_command_failed"
                    except _TIMEOUTS:
                        err = "t3_timeout" if clock() >= t3_deadline else "type_timeout"
                    except _CLI_ERRS:
                        err = "type_command_failed"
            if ready_id is not None and err is None:
                rem = t3_deadline - clock()
                if rem <= 0:
                    err = "t3_timeout"
                else:
                    wait_s = min(form_timeout + 5.0, rem)
                    matched, closed, err = _read_t3_result(
                        proc, digits, expected_session, ready_id[0], ready_id[1], wait_s
                    )
                    if matched and closed and err is None:
                        done_at = clock()
                        if done_at > t3_deadline:
                            err = "t3_timeout"
                        else:
                            return finish(
                                True, None, max(0.0, done_at - started_monotonic), True, True, True
                            )
        finally:
            _cleanup_proc(proc)

        counters.t3_failures += 1
        last_err = err or "t3_timeout"
        failures[last_err] += 1
        if (
            abort_target_mismatch
            or last_err == "t3_timeout"
            or attempt + 1 >= max_t3_attempts
            or not sleep_until(t3_deadline, retry_interval)
        ):
            break
    return finish(False, last_err, None, fg_ok, matched, closed)


def main(
    argv: list[str] | None = None,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    spawner: Callable[..., Any] = subprocess.Popen,
    screenshot_validator: Callable[[Path], ScreenshotReport] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    base_env: Mapping[str, str] | None = None,
) -> int:
    ap = argparse.ArgumentParser(description="Opt-in live Windows desktop probe (T2/T3).")
    ap.add_argument("--live", action="store_true", help="opt-in live sandbox probe")
    ap.add_argument("--binary", default=None, help="path to cua CLI binary (default: CUA_BIN)")
    ap.add_argument("--sandbox", required=True, help="caller-owned isolated sandbox name")
    ap.add_argument("--cua-home", default=None, help="explicit isolated CUA_HOME directory")
    ap.add_argument("--started-monotonic", type=float, default=None)
    ap.add_argument("--expected-session", type=int, default=DEFAULT_EXPECTED_SESSION)
    ap.add_argument("--expected-user", default=DEFAULT_EXPECTED_USER)
    ap.add_argument("--any-user", action="store_true")
    ap.add_argument("--t2-timeout", type=float, default=30.0)
    ap.add_argument("--t3-timeout", type=float, default=45.0)
    args = ap.parse_args(argv)

    env_map = os.environ if base_env is None else base_env
    if not (args.live or env_map.get("CUA_E2E_DESKTOP_PROBE_LIVE") == "1"):
        print(
            "desktop_probe is opt-in: pass --live or set CUA_E2E_DESKTOP_PROBE_LIVE=1",
            file=sys.stderr,
        )
        return 2
    binary = args.binary or env_map.get("CUA_BIN")
    if not binary:
        print("desktop_probe requires --binary or CUA_BIN", file=sys.stderr)
        return 2
    if args.started_monotonic is None:
        print(
            "desktop_probe rejected (missing_started_monotonic): --started-monotonic is required",
            file=sys.stderr,
        )
        return 2
    try:
        res = probe(
            binary,
            args.sandbox,
            args.started_monotonic,
            cua_home=args.cua_home,
            env=env_map,
            expected_session=args.expected_session,
            expected_user=None if args.any_user else args.expected_user,
            t2_timeout=args.t2_timeout,
            t3_timeout=args.t3_timeout,
            runner=runner,
            spawner=spawner,
            screenshot_validator=screenshot_validator,
            clock=clock,
            sleep=sleep,
        )
    except ProbeConfigError as exc:
        print(f"desktop_probe rejected ({exc.error_code}): {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res.to_dict(), sort_keys=True))
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())

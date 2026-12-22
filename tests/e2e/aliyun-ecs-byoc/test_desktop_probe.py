#!/usr/bin/env python3
"""Hermetic unit tests for the opt-in live Windows desktop probe (T2/T3)."""

from __future__ import annotations

import base64
import builtins
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, TypeVar
from unittest import mock

SUITE = Path(__file__).resolve().parent
sys.path.insert(0, str(SUITE))

import desktop_probe  # noqa: E402

_HAS_PILLOW = importlib.util.find_spec("PIL") is not None
_PS_AST_KEEP_ENV_UPPER = frozenset(
    {
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "OS",
        "SYSTEMROOT",
        "WINDIR",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
    }
)
_PS_AST_CHECK_SCRIPT = (
    "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'\n"
    "$src=[System.Text.Encoding]::Unicode.GetString("
    "[System.Convert]::FromBase64String($env:CUA_PS_AST_B64))\n"
    "$tokens=$null;$errors=$null\n"
    "[void][System.Management.Automation.Language.Parser]::ParseInput("
    "$src,[ref]$tokens,[ref]$errors)\n"
    "if($errors -and $errors.Count -gt 0){\n"
    "foreach($e in $errors){\n"
    "[Console]::Error.WriteLine(('{0}:{1}:{2}:{3}' -f "
    "$e.ErrorId,$e.Extent.StartLineNumber,$e.Extent.StartColumnNumber,$e.Message))\n"
    "}\nexit 1\n}\n"
)
_BROKEN_TEXTCHANGED_REGRESSION = (
    "$t.add_TextChanged({if($t.Text.Length -ge 12){"
    "$script:got=$t.Text;$f.BeginInvoke([Action]{$f.Close()})|Out-Null}}})\n"
)
_OPEN_TO_CLOSE = {"(": ")", "{": "}", "[": "]"}
_CLOSE_TO_OPEN = {v: k for k, v in _OPEN_TO_CLOSE.items()}
_T = TypeVar("_T")


def _select_powershell_bin(which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Prefer Windows PowerShell 5.1 before pwsh (PS 7+) to match the guest runtime."""
    for candidate in ("powershell.exe", "powershell", "pwsh"):
        found = which(candidate)
        if found:
            return found
    return None


_POWERSHELL_BIN = _select_powershell_bin()


def _build_powershell_ast_env(
    script: str,
    scratch_dir: Path,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    source_env = os.environ if base_env is None else base_env
    env = {k: v for k, v in source_env.items() if k.upper() in _PS_AST_KEEP_ENV_UPPER}
    dirs = {name: scratch_dir / name for name in ("home", "config", "cache", "data", "tmp")}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    env.update(
        HOME=str(dirs["home"]),
        USERPROFILE=str(dirs["home"]),
        APPDATA=str(dirs["config"]),
        LOCALAPPDATA=str(dirs["cache"]),
        XDG_CONFIG_HOME=str(dirs["config"]),
        XDG_CACHE_HOME=str(dirs["cache"]),
        XDG_DATA_HOME=str(dirs["data"]),
        TEMP=str(dirs["tmp"]),
        TMP=str(dirs["tmp"]),
        POWERSHELL_TELEMETRY_OPTOUT="1",
        POWERSHELL_UPDATECHECK="Off",
        CUA_PS_AST_B64=desktop_probe.encode_powershell_utf16le_b64(script),
    )
    return env


def _run_powershell_ast_check(
    script: str,
    *,
    ps_bin: str | None = None,
    base_env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    binary = _POWERSHELL_BIN if ps_bin is None else ps_bin
    assert binary is not None
    with tempfile.TemporaryDirectory(prefix="cua-ps-ast-") as tmpdir:
        return subprocess.run(
            [
                binary,
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                desktop_probe.encode_powershell_utf16le_b64(_PS_AST_CHECK_SCRIPT),
            ],
            env=_build_powershell_ast_env(script, Path(tmpdir), base_env=base_env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
        )


def _line_col(text: str, pos: int) -> tuple[int, int]:
    return text.count("\n", 0, pos) + 1, pos - text.rfind("\n", 0, pos)


def _require(cond: object, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _assert_powershell_delimiters_balanced(
    script: str, *, _csharp: bool = False, _line_offset: int = 0
) -> None:
    """Portably check delimiter, literal, here-string, and embedded C# balance.

    Scoped to the PowerShell/C# subset emitted by desktop_probe; use native
    Parser::ParseInput when PowerShell is available.
    """
    i, n = 0, len(script)
    prefix = "C# " if _csharp else ""
    stack: list[tuple[str, int]] = []
    while i < n:
        ch = script[i]
        if _csharp and ch in ('"', "'"):
            j, closed = i + 1, False
            while j < n and script[j] not in "\r\n":
                if script[j] == "\\":
                    if j + 1 >= n or script[j + 1] in "\r\n":
                        break
                    j += 2
                    continue
                if script[j] == ch:
                    j, closed = j + 1, True
                    break
                j += 1
            line, col = _line_col(script, i)
            _require(
                closed, f"unterminated C# literal {ch} at line {line + _line_offset} col {col}"
            )
            i = j
            continue
        if not _csharp and ch == "@" and i + 1 < n and script[i + 1] in ("'", '"'):
            quote = script[i + 1]
            open_line, open_col = _line_col(script, i)
            hdr = re.match(r"[ \t]*\r?\n", script[i + 2 :])
            _require(
                hdr,
                f"invalid PowerShell here-string header @{quote} missing newline at "
                f"line {open_line} col {open_col}",
            )
            assert hdr is not None
            body_start = i + 2 + hdr.end()
            close_m = re.search(rf"(?m)^{re.escape(quote)}@", script[body_start:])
            _require(
                close_m,
                f"unterminated PowerShell here-string @{quote} at line {open_line} col {open_col}",
            )
            assert close_m is not None
            body = script[body_start : body_start + close_m.start()]
            if quote == "'" and ("public static class" in body or "using System;" in body):
                _assert_powershell_delimiters_balanced(body, _csharp=True, _line_offset=open_line)
            i = body_start + close_m.end()
            continue
        if not _csharp and ch == "'":
            j, closed = i + 1, False
            while j < n:
                if script[j] == "'":
                    if j + 1 < n and script[j + 1] == "'":
                        j += 2
                        continue
                    j, closed = j + 1, True
                    break
                j += 1
            line, col = _line_col(script, i)
            _require(
                closed, f"unterminated PowerShell single-quoted string at line {line} col {col}"
            )
            i = j
            continue
        if ch in _OPEN_TO_CLOSE:
            stack.append((ch, i))
        elif ch in _CLOSE_TO_OPEN:
            line, col = _line_col(script, i)
            _require(stack, f"unexpected {prefix}{ch!r} at line {line + _line_offset} col {col}")
            top_ch, top_pos = stack.pop()
            if _OPEN_TO_CLOSE[top_ch] != ch:
                top_line, top_col = _line_col(script, top_pos)
                raise AssertionError(
                    f"mismatched {prefix}{ch!r} at line {line + _line_offset} col {col}: expected "
                    f"{_OPEN_TO_CLOSE[top_ch]!r} for {top_ch!r} opened at "
                    f"line {top_line + _line_offset} col {top_col}"
                )
        i += 1
    if stack:
        top_ch, top_pos = stack[-1]
        top_line, top_col = _line_col(script, top_pos)
        raise AssertionError(
            f"unclosed {prefix}{top_ch!r} opened at line {top_line + _line_offset} col {top_col}"
        )


def _extract_brace_block(script: str, open_idx: int) -> str:
    """Return the substring inside balanced `{ ... }` starting at `open_idx`."""
    assert script[open_idx] == "{"
    depth, i, n = 0, open_idx, len(script)
    while i < n:
        ch = script[i]
        if ch == "'":
            i += 1
            while i < n:
                if script[i] == "'":
                    if i + 1 < n and script[i + 1] == "'":
                        i += 2
                        continue
                    break
                i += 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return script[open_idx + 1 : i]
        i += 1
    raise AssertionError(f"unclosed '{{' at offset {open_idx}")


def _extract_handler_body(script: str, prefix: str) -> str:
    idx = script.find(prefix)
    _require(idx != -1, f"missing handler prefix {prefix!r}")
    return _extract_brace_block(script, idx + len(prefix) - 1)


def _match_one(pattern: str, text: str, msg: str) -> re.Match[str]:
    m = re.search(pattern, text)
    _require(m, msg)
    assert m is not None
    return m


def _assert_winforms_close_and_readback_contract(
    script: str, *, expected_timeout_ms: int = 20000
) -> None:
    """Verify deferred-close, stale/early-close readback, focus, and cleanup by API role."""
    form_var = _match_one(
        r"(\$\w+)=New-Object Windows\.Forms\.Form\b", script, "missing Form"
    ).group(1)
    tb_var = _match_one(
        r"(\$\w+)=New-Object Windows\.Forms\.TextBox\b", script, "missing TextBox"
    ).group(1)
    fg_var = _match_one(r"foreground_confirmed=(\$script:\w+)\b", script, "missing fg flag").group(
        1
    )
    rb_var = _match_one(
        r"readback=(?:\[string\])?(\$script:\w+)\b", script, "missing readback"
    ).group(1)

    timers: dict[str, tuple[int, str]] = {}
    for tm in re.finditer(
        r"(\$\w+)\s*=\s*New-Object Windows\.Forms\.Timer\s*[;\n]\s*\1\.Interval\s*=\s*(\d+)\b",
        script,
    ):
        tvar, interval_ms = tm.group(1), int(tm.group(2))
        if f"{tvar}.add_Tick({{" in script:
            tick_body = _extract_handler_body(script, f"{tvar}.add_Tick({{")
        else:
            ref = _match_one(
                rf"{re.escape(tvar)}\.add_Tick\((\$\w+)\)", script, f"missing {tvar} Tick"
            ).group(1)
            tick_body = _extract_handler_body(script, f"{ref}={{")
        timers[tvar] = (interval_ms, tick_body)

    text_changed = _extract_handler_body(script, f"{tb_var}.add_TextChanged({{")
    try_body = _extract_handler_body(script, "try{")
    finally_body = _extract_handler_body(script, "finally{")
    show_call = f"{form_var}.ShowDialog()"
    _require(show_call in try_body, f"missing {show_call} in try block")
    pre_dialog = script[: script.index("try{")]
    top_level_init = "\n".join(line for line in pre_dialog.splitlines() if ".add_" not in line)
    post_dialog = try_body.split(show_call, 1)[1]

    # Closing inside TextChanged (synchronously or via BeginInvoke/PostMessage) preempts
    # Win32 QS_KEY input (final WM_KEYUP + VK 0xE8 drain sentinel).
    _require(
        "BeginInvoke" not in text_changed and f"{form_var}.Close()" not in text_changed,
        "TextChanged must not close synchronously or via BeginInvoke",
    )
    started_in_tc = [v for v in timers if f"{v}.Start()" in text_changed]
    _require(len(started_in_tc) == 1, f"expected 1 deferred-close timer, got {started_in_tc}")
    close_timer = started_in_tc[0]
    close_interval_ms, close_tick = timers[close_timer]
    _require(close_interval_ms == 250, f"unexpected close-defer interval: {close_interval_ms} ms")

    counter_var = _match_one(
        r"(\$script:\w+)\+=1\b", close_tick, "close-defer tick must increment counter"
    ).group(1)
    _require(
        re.findall(rf"{re.escape(counter_var)}=(\d+)\b", top_level_init) == ["0"],
        f"counter {counter_var} must initialize once to 0",
    )
    _require(f"{counter_var}=0" in text_changed, f"TextChanged must reset {counter_var}=0")

    ge_m = _match_one(
        rf"if\s*\(\s*{re.escape(counter_var)}\s+-ge\s+(\d+)\s*\)\s*\{{",
        close_tick,
        f"close-defer tick must guard close with if({counter_var} -ge <ticks>)",
    )
    close_ticks = int(ge_m.group(1))
    _require(close_ticks == 2 and close_interval_ms * close_ticks < 2000, "invalid drain window")
    gated_close = _extract_brace_block(close_tick, ge_m.end() - 1)
    outside_guard = close_tick[: ge_m.start()] + close_tick[ge_m.end() + len(gated_close) + 1 :]
    _require(f"{form_var}.Close()" not in outside_guard, "must not close outside tick threshold")

    # TextChanged stops pending drain, clears stale readback, and re-arms only on focus + 12 digits.
    _require(f"{close_timer}.Stop()" in text_changed, "TextChanged must stop close-defer timer")
    _require(
        not re.search(
            rf"{re.escape(rb_var)}\s*=\s*(?:\[string\])?{re.escape(tb_var)}\.Text", text_changed
        ),
        "TextChanged must not cache stale readback",
    )
    _require(f"{rb_var}=''" in text_changed, "TextChanged must clear readback on edit")
    tc_guard_m = _match_one(
        rf"if\s*\(\s*{re.escape(fg_var)}\s+-and\s+{re.escape(tb_var)}\.Text\.Length\s+-ge\s+12\s*\)\s*\{{",
        text_changed,
        "TextChanged must gate deferred close on focus and 12 digits",
    )
    _require(
        f"{close_timer}.Start()" in _extract_brace_block(text_changed, tc_guard_m.end() - 1),
        "TextChanged must start close-defer timer inside focus/length guard",
    )

    for req in (
        f"{close_timer}.Stop()",
        fg_var,
        f"{tb_var}.Text.Length -ge 12",
        f"{form_var}.Close()",
    ):
        _require(req in gated_close, f"close-defer tick missing {req!r}")
    _require(
        re.search(
            rf"{re.escape(rb_var)}\s*=\s*(?:\[string\])?{re.escape(tb_var)}\.Text\b", gated_close
        ),
        "close-defer tick must snapshot live TextBox.Text",
    )

    timeout_timers = [v for v, (iv, _) in timers.items() if iv == expected_timeout_ms]
    _require(len(timeout_timers) == 1, f"expected 1 timeout timer ({expected_timeout_ms} ms)")
    timeout_tick = timers[timeout_timers[0]][1]
    for req in (f"{close_timer}.Stop()", f"{rb_var}=''", f"{form_var}.Close()"):
        _require(req in timeout_tick, f"timeout tick missing {req!r}")

    # Post-ShowDialog fails closed on early/external close, disposed textbox, or changed final text.
    _require(f"{rb_var}=''" in top_level_init, f"readback {rb_var} must initialize empty")
    _require(f"if(-not {rb_var})" not in post_dialog, "post-ShowDialog must not use stale fallback")
    for req in (
        f"-not {tb_var}",
        f"{tb_var}.IsDisposed",
        f"{rb_var}.Length -lt 12",
        f"{rb_var}=''",
    ):
        _require(req in post_dialog, f"post-ShowDialog fail-closed check missing {req!r}")
    _require(
        re.search(
            rf"(?:\[string\])?{re.escape(tb_var)}\.Text\s+-c?ne\s+{re.escape(rb_var)}\b",
            post_dialog,
        ),
        "post-ShowDialog must fail closed when final TextBox.Text changed",
    )

    for tvar in timers:
        _require(
            f"{tvar}.Stop()" in finally_body and f"{tvar}.Dispose()" in finally_body,
            f"finally must stop and dispose timer {tvar}",
        )
    _require(
        f"{form_var}.Dispose()" in finally_body and "Remove-Item" in finally_body,
        "finally must dispose form and remove temp files",
    )
    for req in (
        f"{tb_var}.MaxLength=12",
        f"{tb_var}.ImeMode=[Windows.Forms.ImeMode]::Disable",
        f"[F]::GetForegroundWindow() -eq {form_var}.Handle -and {tb_var}.Focused",
        f"closed={form_var}.IsDisposed",
        "CUA_T3_RESULT=",
    ):
        _require(req in script, f"form script missing T3 contract element {req!r}")


class FakeClock:
    def __init__(self, start: float = 160.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakePopen:
    def __init__(
        self,
        result_fn: Callable[[], subprocess.CompletedProcess[str]],
        *,
        exit_early: bool = False,
        wait_timeout: bool = False,
    ) -> None:
        self._result_fn = result_fn
        self._wait_timeout = wait_timeout
        self.returncode: int | None = 0 if exit_early else None
        self.terminated = False

    def poll(self) -> int | None:
        return -15 if self.terminated else self.returncode

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        if self._wait_timeout and not self.terminated:
            raise subprocess.TimeoutExpired(["cua"], timeout or 1.0)
        res = self._result_fn()
        self.returncode = res.returncode
        return res.stdout, res.stderr

    def terminate(self) -> None:
        self.terminated, self.returncode = True, -15

    def kill(self) -> None:
        self.terminated, self.returncode = True, -9


def _healthy_desktop(**overrides: object) -> dict[str, object]:
    return {
        "session_id": 1,
        "active_console_session_id": 1,
        "username": "sandbox",
        "input_desktop": "Default",
        "explorer_count": 1,
        "spacesd_count": 1,
        "foreground_hwnd": 1001,
        "foreground_pid": 2002,
        "foreground_process": "explorer",
        "visible_processes": ["explorer", "RuntimeBroker"],
        "oobe_in_progress": False,
        "system_setup_in_progress": False,
        **overrides,
    }


def _ready_confirmed(**overrides: object) -> dict[str, object]:
    return {
        "ready_file": True,
        "form_hwnd": 77777,
        "form_pid": 8888,
        "fg_hwnd": 77777,
        "fg_pid": 8888,
        "fg_process": "powershell",
        "input_desktop": "Default",
        "session": 1,
        "active_console_session": 1,
        **overrides,
    }


class FakeCli:
    """Drop-in `subprocess.run` + `subprocess.Popen` seam matching Cua CLI contracts."""

    def __init__(self, clock: FakeClock, **cfg: Any) -> None:
        self.clock = clock
        self.cfg = cfg
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []
        self.scripts: list[str] = []
        self.shot_paths: list[Path] = []
        self.typed: list[str] = []
        self.procs: list[FakePopen] = []
        self._idx = {"desk": 0, "shot": 0, "ready": 0, "type": 0, "readback": 0}
        self._last_typed = ""

    def _next(self, key: str, items: Sequence[_T]) -> _T:
        i = self._idx[key]
        self._idx[key] = i + 1
        return items[min(i, len(items) - 1)]

    def validate_shot(self, path: Path) -> desktop_probe.ScreenshotReport:
        assert path.is_file()
        reports: Sequence[desktop_probe.ScreenshotReport] = self.cfg.get("shot_reports") or [
            desktop_probe.ScreenshotReport(True, 640, 480, 32, 4096)
        ]
        return self._next("shot", reports)

    def run(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        self.timeouts.append(kwargs.get("timeout"))
        self.clock.now += float(self.cfg.get("step_seconds", 0.5))
        if argv[1:4] == ["--embedded", "sb", "screenshot"]:
            out = Path(argv[argv.index("-o") + 1])
            self.shot_paths.append(out)
            rc = int(self.cfg.get("shot_rc", 0))
            if rc == 0:
                out.write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 128)
            return subprocess.CompletedProcess(argv, rc, f"wrote {out}\n", "")
        if argv[1:5] == ["--embedded", "do", "--no-record", "switch"]:
            target = argv[5]
            exp = target.split(":", 1)[1] if target.startswith("relay:") else target
            home = Path(kwargs["env"]["CUA_HOME"])
            home.mkdir(parents=True, exist_ok=True)
            target_json = self.cfg.get("switch_target_json", {"provider": "sandbox", "name": exp})
            (home / "do_target.json").write_text(json.dumps(target_json), encoding="utf-8")
            stdout = self.cfg.get("switch_stdout", f"✅ Switched to {exp}\n")
            return subprocess.CompletedProcess(argv, int(self.cfg.get("switch_rc", 0)), stdout, "")
        if argv[1:5] == ["--embedded", "do", "--no-record", "type"]:
            rc = self._next("type", self.cfg.get("type_rcs", (0,)))
            if isinstance(rc, Exception):
                raise rc
            if rc == 0:
                self.typed.append(argv[5])
                self._last_typed = argv[5]
            return subprocess.CompletedProcess(argv, rc, "✅ typed\n" if rc == 0 else "", "")
        if argv[1:4] == ["--embedded", "sb", "exec"]:
            script = base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")
            self.scripts.append(script)
            if "CUA_DESKTOP_STATE=" in script:
                item = self._next("desk", self.cfg.get("desktop_states") or [_healthy_desktop()])
                if isinstance(item, Exception):
                    raise item
                return subprocess.CompletedProcess(
                    argv, 0, f"CUA_DESKTOP_STATE={json.dumps(item)}\n", ""
                )
            if "CUA_T3_READY=" in script:
                on_ready = self.cfg.get("on_ready_check")
                if callable(on_ready):
                    on_ready(Path(kwargs["env"]["CUA_HOME"]), self.procs)
                ready = self._next("ready", self.cfg.get("ready_checks") or [_ready_confirmed()])
                if isinstance(ready, Exception):
                    raise ready
                return subprocess.CompletedProcess(
                    argv, 0, f"CUA_T3_READY={json.dumps(ready)}\n", ""
                )
        raise AssertionError(f"unexpected CLI argv: {argv}")

    def spawn(self, argv: list[str], **_kwargs: Any) -> FakePopen:
        self.calls.append(list(argv))
        self.clock.now += 0.5
        self.scripts.append(
            base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")
        )
        self._last_typed = ""

        def make_res() -> subprocess.CompletedProcess[str]:
            self.clock.now += 0.5
            overrides = self.cfg.get("readback_overrides")
            if overrides is not None:
                rb = self._next("readback", overrides)
            else:
                rb = self.cfg.get("readback_override")
            payload = {
                "readback": self._last_typed if rb is None else rb,
                "session": self.cfg.get("form_session", 1),
                "hwnd": self.cfg.get("result_hwnd", 77777),
                "pid": self.cfg.get("result_pid", 8888),
                "foreground_confirmed": self.cfg.get("form_fg_confirmed", True),
                "closed": self.cfg.get("window_closed", True),
            }
            return subprocess.CompletedProcess(
                argv, 0, f"CUA_T3_RESULT={json.dumps(payload)}\n", ""
            )

        proc = FakePopen(
            make_res,
            exit_early=bool(self.cfg.get("form_exit_early", False)),
            wait_timeout=bool(self.cfg.get("form_wait_timeout", False)),
        )
        self.procs.append(proc)
        return proc


class SafetyDesktopAndScreenshotTests(unittest.TestCase):
    def test_sandbox_name_and_isolated_env_guards(self) -> None:
        self.assertEqual(desktop_probe.validate_sandbox_name("win-trial-01"), "win-trial-01")
        self.assertEqual(desktop_probe.validate_sandbox_name("relay:0123abcd"), "relay:0123abcd")
        for bad in ("", "host", "HOST", "host:x", "url", "local", "--help", "a b", "../x"):
            with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                desktop_probe.validate_sandbox_name(bad)
            self.assertEqual(ctx.exception.error_code, "invalid_target_name")

        for bad_home in (None, desktop_probe.real_user_home() / ".cua"):
            with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                desktop_probe.prepare_isolated_env(cua_home=bad_home, base_env={"PATH": "/usr/bin"})
            self.assertEqual(ctx.exception.error_code, "unsafe_cua_home")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cua-home"
            home.mkdir()
            env = desktop_probe.prepare_isolated_env(
                cua_home=home,
                base_env={
                    "PATH": "/usr/bin",
                    "CUA_DAEMON": "http://127.0.0.1:9",
                    "CUA_HOST_ENV_URL": "x",
                },
            )
            self.assertEqual(env["CUA_HOME"], str(home.resolve()))
            self.assertNotIn("CUA_DAEMON", env)
            self.assertNotIn("CUA_HOST_ENV_URL", env)

            (home / "host_consented").write_text("consented", encoding="utf-8")
            with self.assertRaises(desktop_probe.ProbeConfigError) as consent_ctx:
                desktop_probe.prepare_isolated_env(cua_home=home, base_env={"PATH": "/usr/bin"})
            self.assertEqual(consent_ctx.exception.error_code, "host_consent_present")

    def _generated_scripts(self) -> dict[str, str]:
        return {
            "desktop_inspect": desktop_probe.build_desktop_inspect_script(),
            "ready_inspect": desktop_probe.build_desktop_inspect_script(
                ready_trial_id="abc123def456"
            ),
            "form_default_user": desktop_probe.build_textbox_form_script(trial_id="abc123def456"),
            "form_spaced_user": desktop_probe.build_textbox_form_script(
                trial_id="trial_01-max_length_id_123456789",
                expected_user="sandbox user 01",
                timeout_ms=2000,
            ),
            "form_any_user": desktop_probe.build_textbox_form_script(
                trial_id="trial_01-max_length_id_123456789",
                expected_user=None,
                timeout_ms=120000,
            ),
        }

    def test_ps51_encoded_commands_fit_7950_limit_and_check_actual_foreground(self) -> None:
        self.assertEqual(desktop_probe.encode_powershell_utf16le_b64("hi"), "aABpAA==")
        with self.assertRaises(ValueError):
            desktop_probe.encode_powershell_utf16le_b64("x" * 3000)

        for label, script in self._generated_scripts().items():
            with self.subTest(script=label):
                encoded = desktop_probe.encode_powershell_utf16le_b64(script)
                self.assertLessEqual(len(encoded), desktop_probe.MAX_ENCODED_COMMAND_CHARS)
                self.assertIn("$ProgressPreference='SilentlyContinue'", script)
                self.assertIn("GetForegroundWindow", script)
                self.assertIn("WTSGetActiveConsoleSessionId", script)
                for forbidden in ("Clipboard", "SendKeys", "Set-ItemProperty"):
                    self.assertNotIn(forbidden, script)

        seen = {desktop_probe.generate_probe_digits() for _ in range(15)}
        self.assertEqual(len(seen), 15)
        self.assertTrue(
            all(len(v) == 12 and v.isascii() and v.isdigit() and len(set(v)) >= 6 for v in seen)
        )

    def test_generated_powershell_scripts_pass_portable_delimiter_balance(self) -> None:
        _assert_powershell_delimiters_balanced("$x='it''s ok'")
        _assert_powershell_delimiters_balanced(_PS_AST_CHECK_SCRIPT)
        for bad_label, bad_src, err_pat in (
            ("extra_brace", _BROKEN_TEXTCHANGED_REGRESSION, r"mismatched '\}' at line 1 col 114"),
            (
                "inline_here_string",
                "Add-Type @'using System;\npublic static class X{}\n'@",
                r"missing newline",
            ),
            ("unterminated_here_string", "Add-Type @'\nusing System;\n", r"unterminated"),
            ("unterminated_ps_string", "$x='oops", r"unterminated"),
            (
                "csharp_backslash_newline",
                "Add-Type @'\nusing System;\npublic static class X { string s = \"a\\\nb\"; }\n'@",
                r"unterminated C# literal",
            ),
            (
                "csharp_mismatched_brace",
                "Add-Type @'\nusing System;\npublic static class X { void M() { ] }\n'@",
                r"mismatched C# '\]'",
            ),
            ("unexpected_close", "$x=1}", r"unexpected '\}'"),
            ("unclosed_brace", "if($true){1", r"unclosed '\{'"),
        ):
            with self.subTest(negative=bad_label):
                with self.assertRaisesRegex(AssertionError, err_pat):
                    _assert_powershell_delimiters_balanced(bad_src)

        for label, script in self._generated_scripts().items():
            with self.subTest(script=label):
                _assert_powershell_delimiters_balanced(script)

    def test_powershell_ast_runner_prefers_ps51_and_isolates_subprocess_env(self) -> None:
        self.assertEqual(
            _select_powershell_bin(
                {
                    "powershell.exe": "/win/powershell.exe",
                    "powershell": "/win/powershell",
                    "pwsh": "/usr/bin/pwsh",
                }.get
            ),
            "/win/powershell.exe",
        )
        self.assertEqual(
            _select_powershell_bin({"powershell": "/win/powershell", "pwsh": "/usr/bin/pwsh"}.get),
            "/win/powershell",
        )
        self.assertEqual(_select_powershell_bin({"pwsh": "/usr/bin/pwsh"}.get), "/usr/bin/pwsh")
        self.assertIsNone(_select_powershell_bin(lambda _: None))

        with tempfile.TemporaryDirectory() as tmp:
            fake_ps = Path(tmp) / "fake-ps"
            fake_ps.write_text(
                f"#!{sys.executable}\n"
                "import base64, json, os, sys\n"
                "argv = sys.argv[1:]\n"
                "assert argv[:3] == ['-NoProfile', '-NonInteractive', '-EncodedCommand']\n"
                "harness = base64.b64decode(argv[3]).decode('utf-16-le')\n"
                "assert 'Parser]::ParseInput' in harness\n"
                "src = base64.b64decode(os.environ['CUA_PS_AST_B64']).decode('utf-16-le')\n"
                "for leaked in ('AWS_SECRET_ACCESS_KEY', 'CUA_DAEMON', 'PSModulePath'):\n"
                "    assert leaked not in os.environ, f'leaked {leaked}'\n"
                "assert os.environ['POWERSHELL_TELEMETRY_OPTOUT'] == '1'\n"
                "assert os.environ['POWERSHELL_UPDATECHECK'] == 'Off'\n"
                "assert os.environ['HOME'] != '/real/host/home'\n"
                "assert os.environ['XDG_CACHE_HOME'] != '/real/host/cache'\n"
                "if src == " + repr(_BROKEN_TEXTCHANGED_REGRESSION) + ":\n"
                "    sys.stderr.write('MissingEndParenthesisInMethodCall:1:114:broken\\n')\n"
                "    sys.exit(1)\n"
                "print(json.dumps({'chars': len(src)}))\n",
                encoding="utf-8",
            )
            fake_ps.chmod(fake_ps.stat().st_mode | stat.S_IXUSR)
            dirty_env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": "/real/host/home",
                "XDG_CACHE_HOME": "/real/host/cache",
                "AWS_SECRET_ACCESS_KEY": "secret",
                "CUA_DAEMON": "http://127.0.0.1:9",
                "PSModulePath": "/real/user/modules",
            }
            ok = _run_powershell_ast_check(
                desktop_probe.build_textbox_form_script(trial_id="abc123def456"),
                ps_bin=str(fake_ps),
                base_env=dirty_env,
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            bad = _run_powershell_ast_check(
                _BROKEN_TEXTCHANGED_REGRESSION, ps_bin=str(fake_ps), base_env=dirty_env
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("MissingEndParenthesisInMethodCall", bad.stderr)

    @unittest.skipUnless(
        _POWERSHELL_BIN, "PowerShell (powershell.exe/powershell/pwsh) not installed"
    )
    def test_generated_powershell_scripts_pass_powershell_ast_parser(self) -> None:
        """Validate generated scripts with native Parser::ParseInput (PS 5.1 preferred; pwsh validates PS 7 AST)."""
        bad = _run_powershell_ast_check(_BROKEN_TEXTCHANGED_REGRESSION)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("MissingEndParenthesisInMethodCall", bad.stderr)

        for label, script in self._generated_scripts().items():
            with self.subTest(script=label):
                res = _run_powershell_ast_check(script)
                self.assertEqual(res.returncode, 0, msg=f"{label}: {res.stderr or res.stdout}")

    def test_textbox_form_defers_close_past_textchanged_for_driver_input_drain(self) -> None:
        script = desktop_probe.build_textbox_form_script(trial_id="abc123def456", timeout_ms=20000)
        _assert_winforms_close_and_readback_contract(script, expected_timeout_ms=20000)

        # Behavior check must survive refactoring internal PowerShell variable names.
        renamed = script
        for old_sym, new_sym in (
            ("$script:fgOk", "$script:focusReady"),
            ("$script:got", "$script:finalReadback"),
            ("$script:ctN", "$script:drainTicks"),
            ("$ct", "$closeTimer"),
            ("$tm", "$deadlineTimer"),
            ("$rt", "$focusTimer"),
            ("$f", "$dialog"),
            ("$t", "$inputBox"),
        ):
            renamed = re.sub(rf"{re.escape(old_sym)}\b", new_sym, renamed)
        _assert_winforms_close_and_readback_contract(renamed, expected_timeout_ms=20000)

        # Mutation checks: every core timer, stale-readback, early-close, or disposal regression
        # must fail the behavioral contract check.
        for label, mutated in (
            ("drop_counter_increment", script.replace("$script:ctN+=1;", "")),
            ("interval_too_short", script.replace("$ct.Interval=250;", "$ct.Interval=1;")),
            ("interval_too_long", script.replace("$ct.Interval=250;", "$ct.Interval=60000;")),
            ("drop_counter_reset", script.replace("$ct.Stop();$script:ctN=0;", "$ct.Stop();")),
            ("bad_counter_init", script.replace("$script:ctN=0\n", "$script:ctN=2\n")),
            (
                "stale_textchanged_cache",
                script.replace(
                    "$script:got='';if($script:fgOk", "$script:got=$t.Text;if($script:fgOk"
                ),
            ),
            (
                "drop_stop_on_textchanged",
                script.replace("$t.add_TextChanged({$ct.Stop();", "$t.add_TextChanged({"),
            ),
            (
                "early_close_fallback",
                re.sub(
                    r"try\{\[void\]\$f\.ShowDialog\(\);[^}]*\}",
                    "try{[void]$f.ShowDialog();if(-not $script:got){$script:got=$t.Text}}",
                    script,
                    count=1,
                ),
            ),
            (
                "drop_final_text_mismatch_check",
                script.replace(" -or $t.Text -cne $script:got", ""),
            ),
            (
                "close_outside_tick_guard",
                script.replace("$script:ctN+=1;", "$script:ctN+=1;$f.Close();"),
            ),
            (
                "drop_focus_guard_in_textchanged",
                script.replace(
                    "if($script:fgOk -and $t.Text.Length -ge 12){$ct.Start()}",
                    "if($t.Text.Length -ge 12){$ct.Start()}",
                ),
            ),
            (
                "timeout_keeps_stale_readback",
                script.replace(
                    "$tm.add_Tick({$ct.Stop();$script:got='';$f.Close()})",
                    "$tm.add_Tick({$ct.Stop();$script:got=$t.Text;$f.Close()})",
                ),
            ),
            ("drop_close_timer_dispose", script.replace("$ct.Dispose();", "")),
        ):
            with self.subTest(mutation=label):
                self.assertNotEqual(mutated, script, f"mutation {label} did not alter script")
                with self.assertRaises(AssertionError):
                    _assert_winforms_close_and_readback_contract(mutated, expected_timeout_ms=20000)

    def test_desktop_state_accepts_session1_console_and_rejects_wrong_or_blocked_ui(self) -> None:
        self.assertIsNone(desktop_probe.validate_desktop_state(_healthy_desktop()))
        self.assertIsNone(
            desktop_probe.validate_desktop_state(
                _healthy_desktop(username="alice"), expected_user=None
            )
        )
        for overrides, expected in (
            ({"session_id": 0}, "wrong_session"),
            ({"active_console_session_id": 0xFFFFFFFF}, "inactive_console"),
            ({"username": "defaultuser0"}, "wrong_user"),
            ({"username": "SYSTEM"}, "wrong_user"),
            ({"explorer_count": 0}, "explorer_missing"),
            ({"spacesd_count": 0}, "spacesd_missing"),
            ({"input_desktop": "OtherDesk"}, "wrong_desktop"),
            ({"input_desktop": "Winlogon"}, "desktop_blocked"),
            ({"oobe_in_progress": True}, "desktop_blocked"),
            ({"foreground_process": "WWAHost"}, "desktop_blocked"),
            ({"visible_processes": ["explorer", "CloudExperienceHost"]}, "desktop_blocked"),
            ({"visible_processes": ["explorer", "LogonUI"]}, "desktop_blocked"),
        ):
            self.assertEqual(
                desktop_probe.validate_desktop_state(_healthy_desktop(**overrides)), expected
            )

    def test_missing_pillow_fails_clearly_before_cli_calls(self) -> None:
        real_import = builtins.__import__

        def block_pil(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "PIL" or name.startswith("PIL."):
                raise ImportError("No module named 'PIL'")
            return real_import(name, *args, **kwargs)

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch("builtins.__import__", side_effect=block_pil),
        ):
            home = Path(tmp) / "home"
            home.mkdir()
            with self.assertRaises(desktop_probe.MissingDependencyError) as ctx:
                desktop_probe.validate_screenshot(Path(tmp) / "x.png")
            self.assertEqual(ctx.exception.error_code, "missing_pillow")
            self.assertIn("uv run --with pillow", str(ctx.exception))

            called: list[list[str]] = []
            with self.assertRaises(desktop_probe.MissingDependencyError):
                desktop_probe.probe(
                    "/bin/cua",
                    "win-1",
                    0.0,
                    cua_home=home,
                    runner=lambda argv, **_: called.append(argv),  # type: ignore[arg-type,return-value]
                )
            self.assertEqual(called, [])

    @unittest.skipUnless(_HAS_PILLOW, "Pillow not installed (run with `uv run --with pillow`)")
    def test_pillow_screenshot_validation_positive_blank_and_invalid(self) -> None:
        from PIL import Image  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            desk = Image.new("RGB", (360, 260))
            px = desk.load()
            assert px is not None
            for y in range(260):
                color = (24, 28, 36) if y >= 220 else (20 + (y // 15) * 10, 60 + (y // 15) * 8, 140)
                for x in range(360):
                    px[x, y] = color
            good = p / "good.png"
            desk.save(good, format="PNG")
            rep = desktop_probe.validate_screenshot(good)
            self.assertTrue(
                rep.valid and (rep.width, rep.height) == (360, 260) and rep.distinct_colors >= 8
            )

            black = Image.new("RGB", (360, 260), (0, 0, 0))
            black_p = p / "black.png"
            black.save(black_p, format="PNG")
            self.assertEqual(
                desktop_probe.validate_screenshot(black_p).error_code, "blank_screenshot"
            )

            bpx = black.load()
            assert bpx is not None
            bpx[10, 10] = (255, 255, 255)
            cursor_p = p / "cursor.png"
            black.save(cursor_p, format="PNG")
            self.assertEqual(
                desktop_probe.validate_screenshot(cursor_p).error_code, "blank_screenshot"
            )

            tiny_p = p / "tiny.png"
            desk.resize((64, 48)).save(tiny_p, format="PNG")
            self.assertEqual(
                desktop_probe.validate_screenshot(tiny_p).error_code, "invalid_screenshot"
            )

            trunc_p = p / "trunc.png"
            raw = good.read_bytes()
            trunc_p.write_bytes(raw[: len(raw) // 2])
            self.assertEqual(
                desktop_probe.validate_screenshot(trunc_p).error_code, "invalid_screenshot"
            )

            bad_p = p / "bad.png"
            bad_p.write_bytes(b"not-a-png" * 20)
            self.assertEqual(
                desktop_probe.validate_screenshot(bad_p).error_code, "invalid_screenshot"
            )


class ProbeOrchestrationTests(unittest.TestCase):
    def _run(
        self, home: Path, cli: FakeCli, clock: FakeClock, **kw: Any
    ) -> desktop_probe.DesktopProbeResult:
        return desktop_probe.probe(
            "/usr/local/bin/cua",
            kw.pop("name", "win-trial-01"),
            100.0,
            cua_home=home,
            runner=cli.run,
            spawner=cli.spawn,
            screenshot_validator=cli.validate_shot,
            clock=clock,
            sleep=clock.sleep,
            **kw,
        )

    def test_positive_probe_with_retries_monotonic_timing_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            clock = FakeClock(160.0)
            cli = FakeCli(
                clock,
                shot_reports=[
                    desktop_probe.ScreenshotReport(False, 640, 480, 1, 1000, "blank_screenshot"),
                    desktop_probe.ScreenshotReport(True, 640, 480, 24, 5000, None),
                ],
                ready_checks=[
                    _ready_confirmed(ready_file=False, fg_hwnd=1001, fg_pid=2002),
                    _ready_confirmed(),
                ],
                type_rcs=[1, 0],
            )
            digits = "482910375621"
            res = self._run(home, cli, clock, digit_generator=lambda: digits)
            self.assertTrue(
                res.ok and res.foreground_confirmed and res.readback_matched and res.window_closed
            )
            self.assertAlmostEqual(res.t2_seconds or 0.0, 63.0, places=3)
            self.assertGreater(res.t3_seconds or 0.0, res.t2_seconds or 0.0)
            self.assertEqual(res.failure_counts, {"blank_screenshot": 1, "type_command_failed": 1})
            self.assertEqual(cli.typed, [digits])
            self.assertFalse(any(digits in s for s in cli.scripts))
            self.assertFalse(any(p.exists() for p in cli.shot_paths))
            self.assertNotIn(digits, json.dumps(res.to_dict()))

    def test_blocked_wrong_desktop_and_t3_wwahost_have_no_typing_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            for state, code in (
                (_healthy_desktop(session_id=0), "wrong_session"),
                (
                    _healthy_desktop(
                        foreground_process="WWAHost", visible_processes=["explorer", "WWAHost"]
                    ),
                    "desktop_blocked",
                ),
            ):
                c = FakeClock()
                cli = FakeCli(c, desktop_states=[state])
                r = self._run(home, cli, c, t2_timeout=1.5)
                self.assertEqual((r.ok, r.error_code, r.t2_seconds), (False, code, None))
                self.assertEqual((cli.shot_paths, cli.typed, cli.procs), ([], [], []))

            c_t3 = FakeClock()
            cli_t3 = FakeCli(
                c_t3,
                ready_checks=[
                    _ready_confirmed(ready_file=False, fg_hwnd=9, fg_pid=9, fg_process="WWAHost")
                ],
            )
            r_t3 = self._run(home, cli_t3, c_t3, max_t3_attempts=1, ready_timeout=1.5)
            self.assertEqual((r_t3.ok, r_t3.error_code), (False, "desktop_blocked"))
            self.assertEqual(cli_t3.typed, [])
            self.assertTrue(cli_t3.procs[0].terminated)

    def test_invalid_shot_timeouts_mismatch_unclosed_early_exit_and_host_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
                (
                    {
                        "shot_reports": [
                            desktop_probe.ScreenshotReport(False, error_code="invalid_screenshot")
                        ]
                    },
                    {"t2_timeout": 1.0},
                    "invalid_screenshot",
                ),
                (
                    {"desktop_states": [subprocess.TimeoutExpired(["cua"], 1.0)]},
                    {"t2_timeout": 1.0},
                    "desktop_inspect_timeout",
                ),
                (
                    {"ready_checks": [_ready_confirmed(fg_hwnd=1001, fg_pid=2002)]},
                    {"ready_timeout": 1.0, "max_t3_attempts": 1},
                    "foreground_timeout",
                ),
                ({"form_wait_timeout": True}, {"max_t3_attempts": 1}, "readback_timeout"),
                (
                    {"readback_override": "SENSITIVE_GUEST_TEXT"},
                    {"max_t3_attempts": 2},
                    "readback_mismatch",
                ),
                ({"window_closed": False}, {"max_t3_attempts": 1}, "window_not_closed"),
                (
                    {"form_exit_early": True, "form_session": 0},
                    {"max_t3_attempts": 1},
                    "wrong_session",
                ),
                (
                    {
                        "switch_stdout": "✅ Switched to host (local PC)\n",
                        "switch_target_json": {"provider": "host", "name": "host"},
                    },
                    {},
                    "switch_target_mismatch",
                ),
            ]
            for cli_cfg, probe_kw, expected_code in cases:
                with self.subTest(expected_code=expected_code):
                    c = FakeClock()
                    cli = FakeCli(c, **cli_cfg)
                    res = self._run(home, cli, c, **probe_kw)
                    self.assertFalse(res.ok)
                    self.assertEqual(res.error_code, expected_code)
                    self.assertNotIn("SENSITIVE_GUEST_TEXT", json.dumps(res.to_dict()))
                    if expected_code in (
                        "foreground_timeout",
                        "switch_target_mismatch",
                        "invalid_screenshot",
                    ):
                        self.assertEqual(cli.typed, [])
                    if expected_code in ("foreground_timeout", "readback_timeout"):
                        self.assertTrue(cli.procs[0].terminated)

    def test_cli_opt_in_and_real_subprocess_pipes_without_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state = root / "home", root / "guest"
            home.mkdir()
            state.mkdir()
            c = FakeClock()
            cli = FakeCli(c)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = desktop_probe.main(
                    ["--binary", "/bin/cua", "--sandbox", "win-cli", "--cua-home", str(home)],
                    runner=cli.run,
                    spawner=cli.spawn,
                    screenshot_validator=cli.validate_shot,
                    clock=c,
                    sleep=c.sleep,
                    base_env={"PATH": "/usr/bin"},
                )
            self.assertEqual((rc, cli.calls), (2, []))
            self.assertIn("--live", err_buf.getvalue())

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_ok = desktop_probe.main(
                    [
                        "--live",
                        "--binary",
                        "/bin/cua",
                        "--sandbox",
                        "win-cli",
                        "--cua-home",
                        str(home),
                        "--started-monotonic",
                        "100.0",
                    ],
                    runner=cli.run,
                    spawner=cli.spawn,
                    screenshot_validator=cli.validate_shot,
                    clock=c,
                    sleep=c.sleep,
                    base_env={"PATH": "/usr/bin"},
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_buf.getvalue())["ok"])

            # Real subprocess.run / subprocess.Popen seam against an ephemeral local fake CLI.
            fake_cua = root / "fake-cua"
            fake_cua.write_text(
                f"#!{sys.executable}\n"
                "import base64, json, os, sys, time\nfrom pathlib import Path\n"
                f"S, A = Path({str(state)!r}), sys.argv[1:]\n"
                "assert A[0] == '--embedded' and 'CUA_DAEMON' not in os.environ\n"
                "if A[1:3] == ['sb', 'screenshot']:\n"
                "    Path(A[A.index('-o')+1]).write_bytes(b'\\x89PNG\\r\\n\\x1a\\n' + b'x'*80); sys.exit(0)\n"
                "if A[1:4] == ['do', '--no-record', 'switch']:\n"
                "    (Path(os.environ['CUA_HOME'])/'do_target.json').write_text(json.dumps({'provider':'sandbox','name':A[4]}))\n"
                "    print(f'✅ Switched to {A[4]}'); sys.exit(0)\n"
                "if A[1:4] == ['do', '--no-record', 'type']:\n"
                "    (S/'typed').write_text(A[4]); sys.exit(0)\n"
                "src = base64.b64decode(A[A.index('-EncodedCommand')+1]).decode('utf-16-le')\n"
                "if 'CUA_DESKTOP_STATE=' in src:\n"
                "    print('CUA_DESKTOP_STATE=' + json.dumps({'session_id':1,'active_console_session_id':1,'username':'sandbox','input_desktop':'Default','explorer_count':1,'spacesd_count':1,'foreground_hwnd':11,'foreground_pid':22,'foreground_process':'explorer','visible_processes':['explorer'],'oobe_in_progress':False,'system_setup_in_progress':False}))\n"
                "elif 'CUA_T3_RESULT=' in src:\n"
                "    (S/'ready').write_text('1'); end = time.monotonic() + 5.0\n"
                "    while time.monotonic() < end and not (S/'typed').exists(): time.sleep(0.02)\n"
                "    got = (S/'typed').read_text() if (S/'typed').exists() else ''\n"
                "    print('CUA_T3_RESULT=' + json.dumps({'readback':got,'session':1,'hwnd':55,'pid':66,'foreground_confirmed':True,'closed':True}))\n"
                "elif 'CUA_T3_READY=' in src:\n"
                "    r = (S/'ready').exists()\n"
                "    print('CUA_T3_READY=' + json.dumps({'ready_file':r,'form_hwnd':55 if r else 0,'form_pid':66 if r else 0,'fg_hwnd':55 if r else 11,'fg_pid':66 if r else 22,'fg_process':'powershell' if r else 'explorer','input_desktop':'Default','session':1,'active_console_session':1}))\n",
                encoding="utf-8",
            )
            fake_cua.chmod(fake_cua.stat().st_mode | stat.S_IXUSR)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                res = desktop_probe.probe(
                    fake_cua,
                    "win-subproc",
                    time.monotonic() - 10.0,
                    cua_home=home,
                    env={"PATH": os.environ.get("PATH", ""), "CUA_DAEMON": "http://127.0.0.1:9"},
                    screenshot_validator=lambda p: desktop_probe.ScreenshotReport(
                        True, 640, 480, 20, p.stat().st_size
                    ),
                    retry_interval=0.05,
                    t2_timeout=5.0,
                    t3_timeout=10.0,
                    ready_timeout=5.0,
                )
            self.assertTrue(
                res.ok and res.foreground_confirmed and res.readback_matched and res.window_closed
            )
            self.assertGreaterEqual(res.t2_seconds or 0.0, 10.0)
            self.assertEqual(caught, [])

    def test_cp936_stderr_on_real_subprocess_run_and_popen_and_timeouts_without_leaking_stderr(
        self,
    ) -> None:
        cp936_sentinel = "CLIXML_SECRET_SENTINEL"
        # CP936/GBK bytes from localized Windows PowerShell 5.1 CLIXML progress output (invalid UTF-8).
        cp936_bytes = (
            f"#< CLIXML\n<Objs>{cp936_sentinel}: ".encode("ascii")
            + b"\xd5\xfd\xd4\xda\xd7\xbc\xb1\xb8\xca\xd7\xb4\xce\xca\xb9\xd3\xc3\xc4\xa3\xbf\xe9"
            + b"</Objs>\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state = root / "home", root / "guest"
            home.mkdir()
            state.mkdir()
            fake_cua = root / "fake-cua-cp936"
            fake_cua.write_text(
                f"#!{sys.executable}\n"
                "import base64, json, os, sys, time\nfrom pathlib import Path\n"
                f"S, A = Path({str(state)!r}), sys.argv[1:]\n"
                f"MODE = os.environ.get('FAKE_MODE', 'wwahost')\n"
                f"CP936 = {cp936_bytes!r}\n"
                "sys.stderr.buffer.write(CP936); sys.stderr.buffer.flush()\n"
                "if MODE == 'timeout_inspect':\n"
                "    time.sleep(5.0); sys.exit(0)\n"
                "if MODE == 'bad_stdout':\n"
                "    sys.stdout.buffer.write(b'\\xff\\xfe not-json\\n'); sys.exit(0)\n"
                "if A[1:3] == ['sb', 'screenshot']:\n"
                "    Path(A[A.index('-o')+1]).write_bytes(b'\\x89PNG\\r\\n\\x1a\\n' + b'x'*80); sys.exit(0)\n"
                "if A[1:4] == ['do', '--no-record', 'switch']:\n"
                "    (Path(os.environ['CUA_HOME'])/'do_target.json').write_text(json.dumps({'provider':'sandbox','name':A[4]}))\n"
                "    print(f'✅ Switched to {A[4]}'); sys.exit(0)\n"
                "if A[1:4] == ['do', '--no-record', 'type']:\n"
                "    (S/'typed').write_text(A[4]); sys.exit(0)\n"
                "src = base64.b64decode(A[A.index('-EncodedCommand')+1]).decode('utf-16-le')\n"
                "if 'CUA_DESKTOP_STATE=' in src:\n"
                "    fg = 'WWAHost' if MODE == 'wwahost' else 'explorer'\n"
                "    print('CUA_DESKTOP_STATE=' + json.dumps({'session_id':1,'active_console_session_id':1,'username':'sandbox','input_desktop':'Default','explorer_count':1,'spacesd_count':1,'foreground_hwnd':11,'foreground_pid':22,'foreground_process':fg,'visible_processes':[fg],'oobe_in_progress':False,'system_setup_in_progress':False}))\n"
                "elif 'CUA_T3_RESULT=' in src:\n"
                "    (S/'ready').write_text('1')\n"
                "    if MODE == 'timeout_form':\n"
                "        time.sleep(5.0); sys.exit(0)\n"
                "    end = time.monotonic() + 5.0\n"
                "    while time.monotonic() < end and not (S/'typed').exists(): time.sleep(0.02)\n"
                "    got = (S/'typed').read_text() if (S/'typed').exists() else ''\n"
                "    print('CUA_T3_RESULT=' + json.dumps({'readback':got,'session':1,'hwnd':55,'pid':66,'foreground_confirmed':True,'closed':True}))\n"
                "elif 'CUA_T3_READY=' in src:\n"
                "    r = (S/'ready').exists()\n"
                "    print('CUA_T3_READY=' + json.dumps({'ready_file':r,'form_hwnd':55 if r else 0,'form_pid':66 if r else 0,'fg_hwnd':55 if r else 11,'fg_pid':66 if r else 22,'fg_process':'powershell' if r else 'explorer','input_desktop':'Default','session':1,'active_console_session':1}))\n",
                encoding="utf-8",
            )
            fake_cua.chmod(fake_cua.stat().st_mode | stat.S_IXUSR)

            base_env = {"PATH": os.environ.get("PATH", "")}
            ok_shot = lambda p: desktop_probe.ScreenshotReport(True, 640, 480, 20, p.stat().st_size)

            # 1. Exact live repro: rc=0 ASCII JSON with WWAHost + CP936 zh CLIXML on stderr.
            res_wwa = desktop_probe.probe(
                fake_cua,
                "win-cp936",
                time.monotonic() - 5.0,
                cua_home=home,
                env={**base_env, "FAKE_MODE": "wwahost"},
                screenshot_validator=ok_shot,
                t2_timeout=0.5,
                retry_interval=0.6,
            )
            self.assertFalse(res_wwa.ok)
            self.assertEqual(res_wwa.error_code, "desktop_blocked")
            self.assertEqual(res_wwa.foreground_process, "WWAHost")
            self.assertNotIn(cp936_sentinel, json.dumps(res_wwa.to_dict()))

            # 2. Full T2 + T3 success across real subprocess.run + subprocess.Popen with CP936 stderr.
            res_ok = desktop_probe.probe(
                fake_cua,
                "win-cp936-ok",
                time.monotonic() - 5.0,
                cua_home=home,
                env={**base_env, "FAKE_MODE": "ok"},
                screenshot_validator=ok_shot,
                t2_timeout=5.0,
                t3_timeout=5.0,
                ready_timeout=3.0,
                retry_interval=0.05,
            )
            self.assertTrue(res_ok.ok, res_ok)
            self.assertNotIn(cp936_sentinel, json.dumps(res_ok.to_dict()))

            # 3. Non-UTF-8 garbage stdout returns sanitized malformed code without leaking stderr.
            res_bad = desktop_probe.probe(
                fake_cua,
                "win-cp936-bad",
                time.monotonic() - 5.0,
                cua_home=home,
                env={**base_env, "FAKE_MODE": "bad_stdout"},
                screenshot_validator=ok_shot,
                t2_timeout=0.5,
                retry_interval=0.6,
            )
            self.assertEqual(res_bad.error_code, "desktop_inspect_malformed")
            self.assertNotIn(cp936_sentinel, json.dumps(res_bad.to_dict()))

            # 4. Real subprocess.run timeout with CP936 stderr.
            res_to = desktop_probe.probe(
                fake_cua,
                "win-cp936-timeout",
                time.monotonic() - 5.0,
                cua_home=home,
                env={**base_env, "FAKE_MODE": "timeout_inspect"},
                screenshot_validator=ok_shot,
                cmd_timeout=0.15,
                t2_timeout=0.1,
                retry_interval=0.02,
            )
            self.assertEqual(res_to.error_code, "desktop_inspect_timeout")
            self.assertNotIn(cp936_sentinel, json.dumps(res_to.to_dict()))

            # 5. Real subprocess.Popen readback timeout + kill/cleanup with CP936 stderr.
            for f in ("ready", "typed"):
                (state / f).unlink(missing_ok=True)
            res_fto = desktop_probe.probe(
                fake_cua,
                "win-cp936-form-timeout",
                time.monotonic() - 5.0,
                cua_home=home,
                env={**base_env, "FAKE_MODE": "timeout_form"},
                screenshot_validator=ok_shot,
                t2_timeout=3.0,
                t3_timeout=1.2,
                ready_timeout=2.0,
                form_timeout=0.2,
                max_t3_attempts=1,
                retry_interval=0.05,
            )
            self.assertEqual(res_fto.error_code, "readback_timeout")
            self.assertNotIn(cp936_sentinel, json.dumps(res_fto.to_dict()))

    def test_exact_json_schema_required_for_inspect_ready_and_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            # Missing required field in CUA_DESKTOP_STATE fails closed as malformed.
            missing_oobe = _healthy_desktop()
            missing_oobe.pop("oobe_in_progress")
            c1 = FakeClock()
            r1 = self._run(home, FakeCli(c1, desktop_states=[missing_oobe]), c1, t2_timeout=1.0)
            self.assertEqual(r1.error_code, "desktop_inspect_malformed")

            # Extra unexpected field or wrong field type in CUA_DESKTOP_STATE fails closed.
            extra_field = _healthy_desktop(unexpected_key=1)
            c2 = FakeClock()
            r2 = self._run(home, FakeCli(c2, desktop_states=[extra_field]), c2, t2_timeout=1.0)
            self.assertEqual(r2.error_code, "desktop_inspect_malformed")

            wrong_type = _healthy_desktop(session_id="1")
            c3 = FakeClock()
            r3 = self._run(home, FakeCli(c3, desktop_states=[wrong_type]), c3, t2_timeout=1.0)
            self.assertEqual(r3.error_code, "desktop_inspect_malformed")

            # Missing required field in CUA_T3_READY fails closed without typing.
            bad_ready = _ready_confirmed()
            bad_ready.pop("fg_hwnd")
            c4 = FakeClock()
            cli4 = FakeCli(c4, ready_checks=[bad_ready])
            r4 = self._run(home, cli4, c4, ready_timeout=1.0, max_t3_attempts=1)
            self.assertEqual(r4.error_code, "ready_check_failed")
            self.assertEqual(cli4.typed, [])

            # Missing required field in CUA_T3_RESULT fails closed as readback_malformed.
            c5 = FakeClock()
            cli5 = FakeCli(c5)
            orig_spawn = cli5.spawn

            def spawn_bad_result(argv: list[str], **kw: Any) -> FakePopen:
                proc = orig_spawn(argv, **kw)
                proc._result_fn = lambda: subprocess.CompletedProcess(
                    argv, 0, 'CUA_T3_RESULT={"readback":"123456789012","session":1}\n', ""
                )
                return proc

            r5 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-bad-schema",
                100.0,
                cua_home=home,
                runner=cli5.run,
                spawner=spawn_bad_result,
                screenshot_validator=cli5.validate_shot,
                clock=c5,
                sleep=c5.sleep,
                max_t3_attempts=1,
            )
            self.assertEqual(r5.error_code, "readback_malformed")

    def test_pre_type_target_and_form_liveness_and_readback_window_identity_are_enforced(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            # 1. Target file mutated to host during ready_check -> must refuse BEFORE typing!
            def hijack_target(cua_home: Path, _procs: list[FakePopen]) -> None:
                (cua_home / "do_target.json").write_text(
                    json.dumps({"provider": "host", "name": "host"}), encoding="utf-8"
                )

            c1 = FakeClock()
            cli1 = FakeCli(c1, on_ready_check=hijack_target)
            r1 = self._run(home, cli1, c1, max_t3_attempts=1)
            self.assertFalse(r1.ok)
            self.assertEqual(r1.error_code, "switch_target_mismatch")
            self.assertEqual(cli1.typed, [])

            # 2. Form process exits during ready_check -> must refuse BEFORE typing!
            def kill_form(_cua_home: Path, procs: list[FakePopen]) -> None:
                procs[-1].returncode = 0

            c2 = FakeClock()
            cli2 = FakeCli(c2, on_ready_check=kill_form)
            r2 = self._run(home, cli2, c2, max_t3_attempts=1)
            self.assertFalse(r2.ok)
            self.assertEqual(r2.error_code, "form_exited_early")
            self.assertEqual(cli2.typed, [])

            # 3. Ready check reports form_pid == 0 -> invalid foreground identity, must NOT type!
            c3 = FakeClock()
            cli3 = FakeCli(c3, ready_checks=[_ready_confirmed(form_pid=0, fg_pid=0)])
            r3 = self._run(home, cli3, c3, ready_timeout=1.0, max_t3_attempts=1)
            self.assertFalse(r3.ok)
            self.assertEqual(r3.error_code, "foreground_timeout")
            self.assertEqual(cli3.typed, [])

            # 4. Readback PID/HWND disagrees with confirmed ready window -> must reject!
            for overrides in ({"result_hwnd": 99999}, {"result_pid": 9999}):
                with self.subTest(overrides=overrides):
                    c4 = FakeClock()
                    cli4 = FakeCli(c4, **overrides)
                    r4 = self._run(home, cli4, c4, max_t3_attempts=1)
                    self.assertFalse(r4.ok)
                    self.assertEqual(r4.error_code, "window_identity_mismatch")

    def test_cli_requires_started_monotonic_and_probe_enforces_stage_budgets_and_call_timeouts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            # 1. CLI acceptance mode without --started-monotonic fails closed (exit 2).
            c_cli = FakeClock(160.0)
            cli_cli = FakeCli(c_cli)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = desktop_probe.main(
                    [
                        "--live",
                        "--binary",
                        "/bin/cua",
                        "--sandbox",
                        "win-no-start",
                        "--cua-home",
                        str(home),
                    ],
                    runner=cli_cli.run,
                    spawner=cli_cli.spawn,
                    screenshot_validator=cli_cli.validate_shot,
                    clock=c_cli,
                    sleep=c_cli.sleep,
                    base_env={"PATH": "/usr/bin"},
                )
            self.assertEqual((rc, cli_cli.calls), (2, []))
            self.assertIn("started_monotonic", err_buf.getvalue())

            # 2. Invalid/future started_monotonic rejected in probe().
            for bad_start in (float("nan"), -1.0, 200.0):
                c_bad = FakeClock(160.0)
                with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                    desktop_probe.probe(
                        "/usr/local/bin/cua",
                        "win-bad-start",
                        bad_start,
                        cua_home=home,
                        runner=FakeCli(c_bad).run,
                        spawner=FakeCli(c_bad).spawn,
                        screenshot_validator=FakeCli(c_bad).validate_shot,
                        clock=c_bad,
                        sleep=c_bad.sleep,
                    )
                self.assertEqual(ctx.exception.error_code, "invalid_started_monotonic")

            # 3. T2 budget 0.20s with 0.5s per CLI call (1.0s total) MUST fail with t2_timeout
            #    and pass call timeout <= remaining T2 budget!
            c_t2 = FakeClock(160.0)
            cli_t2 = FakeCli(c_t2, step_seconds=0.5)
            r_t2 = self._run(home, cli_t2, c_t2, t2_timeout=0.20, cmd_timeout=15.0)
            self.assertFalse(r_t2.ok)
            self.assertEqual(r_t2.error_code, "t2_timeout")
            self.assertIsNone(r_t2.t2_seconds)
            self.assertTrue(all(t is not None and t <= 0.20 + 1e-6 for t in cli_t2.timeouts))

            # 4. T3 budget 0.55s with 0.5s per CLI call (would take 2.5s) MUST fail with t3_timeout
            #    and pass call timeout <= remaining T3 budget!
            c_t3 = FakeClock(160.0)
            cli_t3 = FakeCli(c_t3, step_seconds=0.5)
            r_t3 = self._run(home, cli_t3, c_t3, t2_timeout=5.0, t3_timeout=0.55, cmd_timeout=15.0)
            self.assertFalse(r_t3.ok)
            self.assertEqual(r_t3.error_code, "t3_timeout")
            self.assertIsNone(r_t3.t3_seconds)
            self.assertGreater(r_t3.failure_counts.get("t3_timeout", 0), 0)

    def test_early_external_close_delivery_timeout_and_unconfirmed_focus_fail_closed_with_retries(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            # 1. Early/external close during drain returns empty readback -> fails closed on
            #    attempt 1, retries, and succeeds only when attempt 2 completes cleanly.
            c1 = FakeClock()
            cli1 = FakeCli(c1, readback_overrides=["", None])
            r1 = self._run(home, cli1, c1, max_t3_attempts=2)
            self.assertTrue(r1.ok and r1.readback_matched and r1.window_closed)
            self.assertEqual((r1.t3_attempts, r1.t3_failures), (2, 1))
            self.assertEqual(r1.failure_counts, {"readback_empty": 1})

            # 2. Persistent early/external close returning empty readback never reports success.
            c2 = FakeClock()
            cli2 = FakeCli(c2, readback_override="")
            r2 = self._run(home, cli2, c2, max_t3_attempts=2)
            self.assertFalse(r2.ok)
            self.assertEqual(r2.error_code, "readback_empty")
            self.assertIsNone(r2.t3_seconds)
            self.assertFalse(r2.readback_matched)
            self.assertEqual(r2.failure_counts, {"readback_empty": 2})

            # 3. Early/external close before ready in Session 1 classifies as form_exited_early
            #    and never types.
            c3 = FakeClock()
            cli3 = FakeCli(c3, form_exit_early=True, form_session=1)
            r3 = self._run(home, cli3, c3, max_t3_attempts=1)
            self.assertFalse(r3.ok)
            self.assertEqual(r3.error_code, "form_exited_early")
            self.assertEqual(cli3.typed, [])

            # 4. Driver delivery stall (type_timeout) terminates the form process and retries.
            c4 = FakeClock()
            cli4 = FakeCli(c4, type_rcs=[subprocess.TimeoutExpired(["cua"], 15.0), 0])
            r4 = self._run(home, cli4, c4, max_t3_attempts=2)
            self.assertTrue(r4.ok and r4.readback_matched and r4.window_closed)
            self.assertEqual(r4.failure_counts, {"type_timeout": 1})
            self.assertTrue(cli4.procs[0].terminated)
            self.assertEqual(len(cli4.procs), 2)

            # 5. Unconfirmed focus in readback result fails closed even when digits match.
            c5 = FakeClock()
            cli5 = FakeCli(c5, form_fg_confirmed=False)
            r5 = self._run(home, cli5, c5, max_t3_attempts=1)
            self.assertFalse(r5.ok)
            self.assertEqual(r5.error_code, "foreground_not_confirmed")
            self.assertIsNone(r5.t3_seconds)


if __name__ == "__main__":
    unittest.main()

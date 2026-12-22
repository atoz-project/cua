#!/usr/bin/env python3
"""Unit tests for the opt-in live Windows desktop probe (T2/T3)."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import struct
import sys
import tempfile
import time
import unittest
import warnings
import zlib
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import TypeVar

_T = TypeVar("_T")

SUITE = Path(__file__).resolve().parent
sys.path.insert(0, str(SUITE))

import desktop_probe  # noqa: E402


class TargetAndEnvSafetyTests(unittest.TestCase):
    def test_validate_sandbox_name_accepts_isolated_sandbox_and_rejects_host_or_flags(
        self,
    ) -> None:
        self.assertEqual(desktop_probe.validate_sandbox_name("win-trial-01"), "win-trial-01")
        self.assertEqual(
            desktop_probe.validate_sandbox_name("relay:0123abcd4567ef89"),
            "relay:0123abcd4567ef89",
        )
        for bad in (
            "",
            "   ",
            "host",
            "HOST",
            "host:local",
            "url",
            "local",
            "direct",
            "sandbox",
            "docker",
            "lume",
            "lumier",
            "winsandbox",
            "--help",
            "-o",
            "win trial",
            "win\ntrial",
            "../other",
        ):
            with self.subTest(name=bad):
                with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                    desktop_probe.validate_sandbox_name(bad)
                self.assertEqual(ctx.exception.error_code, "invalid_target_name")

    def test_prepare_isolated_env_requires_explicit_isolated_cua_home_and_scrubs_host_vars(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            isolated_home = Path(tmp) / "cua-home"
            isolated_home.mkdir()
            env = desktop_probe.prepare_isolated_env(
                cua_home=isolated_home,
                base_env={
                    "PATH": "/usr/bin",
                    "CUA_DAEMON": "http://127.0.0.1:9999",
                    "CUA_DAEMON_TOKEN": "secret-daemon-token",
                    "CUA_HOST_ENV_URL": "http://127.0.0.1:3211",
                    "CUA_HOST_ENV_TOKEN": "secret-host-token",
                    "CUA_DEFAULT_ON": "host",
                },
            )
            self.assertEqual(env["CUA_HOME"], str(isolated_home.resolve()))
            self.assertNotIn("CUA_DAEMON", env)
            self.assertNotIn("CUA_DAEMON_TOKEN", env)
            self.assertNotIn("CUA_HOST_ENV_URL", env)
            self.assertNotIn("CUA_HOST_ENV_TOKEN", env)
            self.assertNotIn("CUA_DEFAULT_ON", env)
            self.assertEqual(env["CUA_TELEMETRY"], "0")
            self.assertEqual(env["CUA_TELEMETRY_FORBID_NETWORK"], "1")
            self.assertEqual(env["CUA_NO_BROWSER"], "1")

    def test_prepare_isolated_env_rejects_missing_default_or_host_consented_cua_home(
        self,
    ) -> None:
        with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
            desktop_probe.prepare_isolated_env(cua_home=None, base_env={"PATH": "/usr/bin"})
        self.assertEqual(ctx.exception.error_code, "unsafe_cua_home")

        default_cua = desktop_probe.real_user_home() / ".cua"
        with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
            desktop_probe.prepare_isolated_env(cua_home=default_cua, base_env={"PATH": "/usr/bin"})
        self.assertEqual(ctx.exception.error_code, "unsafe_cua_home")

        with tempfile.TemporaryDirectory() as tmp:
            consented_home = Path(tmp) / "consented"
            consented_home.mkdir()
            (consented_home / "host_consented").write_text("consented", encoding="utf-8")
            with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                desktop_probe.prepare_isolated_env(
                    cua_home=consented_home, base_env={"PATH": "/usr/bin"}
                )
            self.assertEqual(ctx.exception.error_code, "host_consent_present")


class PowerShellAndDigitsTests(unittest.TestCase):
    def test_encode_powershell_utf16le_b64_matches_known_literal_and_enforces_ps51_limit(
        self,
    ) -> None:
        self.assertEqual(desktop_probe.encode_powershell_utf16le_b64("hi"), "aABpAA==")

        script = "$s = (Get-Process -Id $PID).SessionId; Write-Output $s"
        encoded = desktop_probe.encode_powershell_utf16le_b64(script)
        decoded = base64.b64decode(encoded).decode("utf-16-le")
        self.assertEqual(decoded, script)

        with self.assertRaises(ValueError):
            desktop_probe.encode_powershell_utf16le_b64(
                "x" * (desktop_probe.MAX_POWERSHELL_SCRIPT_CHARS + 1)
            )

    def test_generate_probe_digits_produces_12_unique_safe_decimal_digits(self) -> None:
        seen: set[str] = set()
        for _ in range(20):
            digits = desktop_probe.generate_probe_digits()
            self.assertEqual(len(digits), 12)
            self.assertTrue(digits.isascii() and digits.isdigit())
            self.assertGreaterEqual(len(set(digits)), 6)
            seen.add(digits)
        self.assertEqual(len(seen), 20)


class DesktopValidityTests(unittest.TestCase):
    def _healthy_state(self, **overrides: object) -> desktop_probe.DesktopState:
        data: dict[str, object] = {
            "session_id": 1,
            "active_console_session_id": 1,
            "username": "sandbox",
            "input_desktop": "Default",
            "explorer_count": 1,
            "spacesd_count": 1,
            "foreground_hwnd": 1001,
            "foreground_pid": 4242,
            "foreground_process": "explorer",
            "visible_processes": ("explorer", "RuntimeBroker", "StartMenuExperienceHost"),
            "oobe_in_progress": False,
            "system_setup_in_progress": False,
        }
        data.update(overrides)
        return desktop_probe.DesktopState(**data)  # type: ignore[arg-type]

    def test_valid_console_session_1_desktop_passes_without_runtimebroker_false_positive(
        self,
    ) -> None:
        self.assertIsNone(desktop_probe.validate_desktop_state(self._healthy_state()))
        self.assertIsNone(
            desktop_probe.validate_desktop_state(
                self._healthy_state(foreground_hwnd=0, foreground_pid=0, foreground_process="")
            )
        )

    def test_wrong_session_console_user_or_missing_processes_rejected(self) -> None:
        cases: list[tuple[dict[str, object], str]] = [
            ({"session_id": 0}, "wrong_session"),
            ({"session_id": 2}, "wrong_session"),
            ({"active_console_session_id": 0}, "inactive_console"),
            ({"active_console_session_id": 0xFFFFFFFF}, "inactive_console"),
            ({"active_console_session_id": 2}, "inactive_console"),
            ({"username": "Administrator"}, "wrong_user"),
            ({"username": "SYSTEM"}, "wrong_user"),
            ({"username": "defaultuser0"}, "wrong_user"),
            ({"username": "WIN-TEST$"}, "wrong_user"),
            ({"explorer_count": 0}, "explorer_missing"),
            ({"spacesd_count": 0}, "spacesd_missing"),
            ({"input_desktop": ""}, "wrong_desktop"),
            ({"input_desktop": "CustomDesk"}, "wrong_desktop"),
        ]
        for overrides, expected_code in cases:
            with self.subTest(overrides=overrides):
                self.assertEqual(
                    desktop_probe.validate_desktop_state(self._healthy_state(**overrides)),
                    expected_code,
                )

    def test_expected_user_none_allows_normal_account_but_still_rejects_system_and_defaultuser0(
        self,
    ) -> None:
        self.assertIsNone(
            desktop_probe.validate_desktop_state(
                self._healthy_state(username="desktopuser"), expected_user=None
            )
        )
        for disallowed in ("SYSTEM", "defaultuser0", "defaultuser1", "LOCAL SERVICE", "HOST$"):
            with self.subTest(username=disallowed):
                self.assertEqual(
                    desktop_probe.validate_desktop_state(
                        self._healthy_state(username=disallowed), expected_user=None
                    ),
                    "wrong_user",
                )

    def test_blocking_wwahost_oobe_lock_or_winlogon_desktop_rejected(self) -> None:
        # Mirrors real Windows preflight where Explorer exists and OOBEInProgress=0,
        # yet WWAHost holds the Default desktop foreground with a setup privacy notice.
        self.assertEqual(
            desktop_probe.validate_desktop_state(
                self._healthy_state(
                    foreground_process="WWAHost",
                    visible_processes=("explorer", "WWAHost"),
                )
            ),
            "desktop_blocked",
        )
        for blocker in (
            "WWAHost",
            "WWAHost.exe",
            "CloudExperienceHost",
            "LogonUI",
            "LockApp",
            "UserOOBEBroker",
            "OOBEHost",
            "FirstLogonAnim",
            "consent",
        ):
            with self.subTest(foreground=blocker):
                self.assertEqual(
                    desktop_probe.validate_desktop_state(
                        self._healthy_state(foreground_process=blocker)
                    ),
                    "desktop_blocked",
                )
            with self.subTest(visible=blocker):
                self.assertEqual(
                    desktop_probe.validate_desktop_state(
                        self._healthy_state(
                            foreground_process="explorer",
                            visible_processes=("explorer", blocker),
                        )
                    ),
                    "desktop_blocked",
                )

        self.assertEqual(
            desktop_probe.validate_desktop_state(self._healthy_state(input_desktop="Winlogon")),
            "desktop_blocked",
        )
        self.assertEqual(
            desktop_probe.validate_desktop_state(self._healthy_state(input_desktop="Screen-saver")),
            "desktop_blocked",
        )
        self.assertEqual(
            desktop_probe.validate_desktop_state(self._healthy_state(oobe_in_progress=True)),
            "desktop_blocked",
        )
        self.assertEqual(
            desktop_probe.validate_desktop_state(
                self._healthy_state(system_setup_in_progress=True)
            ),
            "desktop_blocked",
        )

    def test_desktop_inspect_script_fits_ps51_limit_and_parser_reads_prefixed_json(self) -> None:
        script = desktop_probe.build_desktop_inspect_script()
        self.assertLessEqual(len(script), desktop_probe.MAX_POWERSHELL_SCRIPT_CHARS)
        encoded = desktop_probe.encode_powershell_utf16le_b64(script)
        self.assertTrue(encoded)
        for token in (
            "WTSGetActiveConsoleSessionId",
            "GetForegroundWindow",
            "GetWindowThreadProcessId",
            "OpenInputDesktop",
            "DwmGetWindowAttribute",
        ):
            self.assertIn(token, script)
        # Never writes registry/consent state or sends input.
        self.assertNotIn("Set-ItemProperty", script)
        self.assertNotIn("SendKeys", script)
        self.assertNotIn("mouse_event", script)

        stdout = (
            "WARNING: unrelated banner\r\n"
            'CUA_DESKTOP_STATE={"session_id":1,"active_console_session_id":1,'
            '"username":"sandbox","input_desktop":"Default","explorer_count":1,'
            '"spacesd_count":1,"foreground_hwnd":65536,"foreground_pid":1234,'
            '"foreground_process":"explorer","visible_processes":["explorer"],'
            '"oobe_in_progress":false,"system_setup_in_progress":false}\r\n'
        )
        state = desktop_probe.parse_desktop_state_output(stdout)
        self.assertEqual(state.session_id, 1)
        self.assertEqual(state.active_console_session_id, 1)
        self.assertEqual(state.username, "sandbox")
        self.assertEqual(state.input_desktop, "Default")
        self.assertEqual(state.foreground_process, "explorer")
        self.assertEqual(state.visible_processes, ("explorer",))

        with self.assertRaises(ValueError):
            desktop_probe.parse_desktop_state_output("no marker line here")


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _encode_png(
    width: int,
    height: int,
    rows: list[bytes],
    *,
    color_type: int = 2,
    bit_depth: int = 8,
    filter_type: int = 0,
    palette: bytes | None = None,
) -> bytes:
    """Build a valid PNG byte stream using only stdlib for test fixtures."""
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    raw = bytearray()
    prev = bytes(len(rows[0]))
    for row in rows:
        raw.append(filter_type)
        if filter_type == 0:
            raw.extend(row)
        elif filter_type == 1:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                raw.append((val - left) & 0xFF)
        elif filter_type == 2:
            for i, val in enumerate(row):
                raw.append((val - prev[i]) & 0xFF)
        elif filter_type == 3:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                raw.append((val - ((left + prev[i]) // 2)) & 0xFF)
        elif filter_type == 4:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                raw.append((val - _paeth(left, up, up_left)) & 0xFF)
        else:
            raise ValueError(f"unsupported test filter {filter_type}")
        prev = row
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, 0)
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    if palette is not None:
        parts.append(_png_chunk(b"PLTE", palette))
    parts.append(_png_chunk(b"IDAT", zlib.compress(bytes(raw), level=1)))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def _make_desktop_png(
    width: int = 640,
    height: int = 480,
    *,
    color_type: int = 2,
    filter_type: int = 0,
) -> bytes:
    """Create a synthetic desktop-like PNG with wallpaper bands and a taskbar."""
    rows: list[bytes] = []
    if color_type == 2:
        for y in range(height):
            if y >= height - 40:
                row = bytes((24, 28, 36)) * width
            else:
                band = (y * 16) // max(1, height - 40)
                r = (20 + band * 12) & 0xFF
                g = (60 + band * 9) & 0xFF
                b = (120 + band * 7) & 0xFF
                row = bytes((r, g, b)) * width
            rows.append(row)
        return _encode_png(width, height, rows, color_type=2, filter_type=filter_type)
    if color_type == 6:
        for y in range(height):
            band = (y * 16) // height
            row = bytes((10 + band * 10, 50 + band * 8, 100 + band * 6, 255)) * width
            rows.append(row)
        return _encode_png(width, height, rows, color_type=6, filter_type=filter_type)
    if color_type == 0:
        for y in range(height):
            val = (y * 240) // height
            rows.append(bytes((val,)) * width)
        return _encode_png(width, height, rows, color_type=0, filter_type=filter_type)
    if color_type == 4:
        for y in range(height):
            val = (y * 240) // height
            rows.append(bytes((val, 255)) * width)
        return _encode_png(width, height, rows, color_type=4, filter_type=filter_type)
    if color_type == 3:
        palette = bytes(
            c for idx in range(16) for c in (idx * 15, (idx * 11) % 256, 255 - idx * 12)
        )
        for y in range(height):
            idx = (y * 16) // height
            rows.append(bytes((idx,)) * width)
        return _encode_png(
            width, height, rows, color_type=3, filter_type=filter_type, palette=palette
        )
    raise ValueError(color_type)


class ScreenshotValidationTests(unittest.TestCase):
    def test_valid_desktop_png_passes_across_color_types_and_all_png_filters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for filter_type in (0, 1, 2, 3, 4):
                with self.subTest(filter_type=filter_type):
                    path = Path(tmp) / f"desk_f{filter_type}.png"
                    path.write_bytes(
                        _make_desktop_png(360, 260, color_type=2, filter_type=filter_type)
                    )
                    report = desktop_probe.validate_screenshot(path)
                    self.assertTrue(report.valid, report)
                    self.assertEqual(report.width, 360)
                    self.assertEqual(report.height, 260)
                    self.assertGreaterEqual(report.distinct_colors, 8)
                    self.assertIsNone(report.error_code)

            for color_type in (0, 2, 3, 4, 6):
                with self.subTest(color_type=color_type):
                    path = Path(tmp) / f"desk_ct{color_type}.png"
                    path.write_bytes(
                        _make_desktop_png(360, 260, color_type=color_type, filter_type=0)
                    )
                    report = desktop_probe.validate_screenshot(path)
                    self.assertTrue(report.valid, report)
                    self.assertEqual(report.width, 360)
                    self.assertEqual(report.height, 260)
                    self.assertGreaterEqual(report.distinct_colors, 8)

    def test_solid_black_white_and_cursor_only_screenshots_rejected_as_blank(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            black_rows = [bytes((0, 0, 0)) * 360 for _ in range(260)]
            black = Path(tmp) / "black.png"
            black.write_bytes(_encode_png(360, 260, black_rows, color_type=2, filter_type=2))
            rep_black = desktop_probe.validate_screenshot(black)
            self.assertFalse(rep_black.valid)
            self.assertEqual(rep_black.error_code, "blank_screenshot")
            self.assertEqual(rep_black.distinct_colors, 1)

            white_rows = [bytes((255, 255, 255)) * 360 for _ in range(260)]
            white = Path(tmp) / "white.png"
            white.write_bytes(_encode_png(360, 260, white_rows, color_type=2, filter_type=1))
            rep_white = desktop_probe.validate_screenshot(white)
            self.assertFalse(rep_white.valid)
            self.assertEqual(rep_white.error_code, "blank_screenshot")

            # Black screen with a tiny 2x2 white cursor dot: still blank.
            cursor_rows = [bytearray(bytes((0, 0, 0)) * 360) for _ in range(260)]
            cursor_rows[10][0:6] = bytes((255, 255, 255, 255, 255, 255))
            cursor_rows[11][0:6] = bytes((255, 255, 255, 255, 255, 255))
            cursor = Path(tmp) / "cursor.png"
            cursor.write_bytes(
                _encode_png(360, 260, [bytes(r) for r in cursor_rows], color_type=2, filter_type=0)
            )
            rep_cursor = desktop_probe.validate_screenshot(cursor)
            self.assertFalse(rep_cursor.valid)
            self.assertEqual(rep_cursor.error_code, "blank_screenshot")

    def test_missing_empty_corrupt_bad_crc_and_tiny_screenshots_rejected_as_invalid(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.png"
            self.assertEqual(
                desktop_probe.validate_screenshot(missing).error_code, "invalid_screenshot"
            )

            empty = Path(tmp) / "empty.png"
            empty.write_bytes(b"")
            self.assertEqual(
                desktop_probe.validate_screenshot(empty).error_code, "invalid_screenshot"
            )

            garbage = Path(tmp) / "garbage.png"
            garbage.write_bytes(b"not a png at all" * 20)
            self.assertEqual(
                desktop_probe.validate_screenshot(garbage).error_code, "invalid_screenshot"
            )

            valid_bytes = _make_desktop_png(360, 260)
            truncated = Path(tmp) / "truncated.png"
            truncated.write_bytes(valid_bytes[: len(valid_bytes) // 2])
            self.assertEqual(
                desktop_probe.validate_screenshot(truncated).error_code, "invalid_screenshot"
            )

            # Corrupt a byte inside the IHDR chunk to trigger CRC mismatch.
            corrupt_crc = bytearray(valid_bytes)
            corrupt_crc[28] ^= 0xFF
            bad_crc = Path(tmp) / "bad_crc.png"
            bad_crc.write_bytes(bytes(corrupt_crc))
            self.assertEqual(
                desktop_probe.validate_screenshot(bad_crc).error_code, "invalid_screenshot"
            )

            tiny = Path(tmp) / "tiny.png"
            tiny.write_bytes(_make_desktop_png(64, 48))
            rep_tiny = desktop_probe.validate_screenshot(tiny)
            self.assertFalse(rep_tiny.valid)
            self.assertEqual(rep_tiny.error_code, "invalid_screenshot")


class FakeClock:
    def __init__(self, start: float = 160.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeRunningProcess:
    def __init__(
        self,
        *,
        result_provider: Callable[[], desktop_probe.CommandResult],
        exit_immediately: bool = False,
        wait_timeout: bool = False,
    ) -> None:
        self._result_provider = result_provider
        self._exit_immediately = exit_immediately
        self._wait_timeout = wait_timeout
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self) -> int | None:
        if self._exit_immediately:
            return 0
        if self.terminated or self.killed:
            return -15
        return None

    def wait(self, timeout: float | None = None) -> desktop_probe.CommandResult:
        self.waited = True
        if self._wait_timeout and not (self.terminated or self.killed):
            raise TimeoutError("simulated form wait timeout")
        return self._result_provider()

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True


class FakeCliRunner:
    """Fake Cua CLI boundary runner exercising real argv contracts without host side effects."""

    def __init__(
        self,
        clock: FakeClock,
        *,
        desktop_states: list[dict[str, object] | Exception] | None = None,
        screenshots: list[bytes | Exception] | None = None,
        switch_stdout: str | None = None,
        switch_rc: int = 0,
        switch_target_json: dict[str, object] | None = None,
        ready_checks: list[dict[str, object] | Exception] | None = None,
        type_rc: int = 0,
        type_timeout: bool = False,
        readback_override: str | None = None,
        window_closed: bool = True,
        form_fg_confirmed: bool = True,
        form_session: int = 1,
        form_wait_timeout: bool = False,
        form_exit_early: bool = False,
    ) -> None:
        self.clock = clock
        self.desktop_states = list(desktop_states or [self.healthy_desktop_dict()])
        self.screenshots = list(screenshots or [_make_desktop_png(360, 260)])
        self.switch_stdout = switch_stdout
        self.switch_rc = switch_rc
        self.switch_target_json = switch_target_json
        self.ready_checks = list(ready_checks or [self.ready_confirmed_dict()])
        self.type_rc = type_rc
        self.type_timeout = type_timeout
        self.readback_override = readback_override
        self.window_closed = window_closed
        self.form_fg_confirmed = form_fg_confirmed
        self.form_session = form_session
        self.form_wait_timeout = form_wait_timeout
        self.form_exit_early = form_exit_early

        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.decoded_scripts: list[str] = []
        self.screenshot_paths: list[Path] = []
        self.typed_values: list[str] = []
        self.spawned_procs: list[FakeRunningProcess] = []
        self._desktop_idx = 0
        self._shot_idx = 0
        self._ready_idx = 0
        self._last_typed = ""

    @staticmethod
    def healthy_desktop_dict(**overrides: object) -> dict[str, object]:
        base: dict[str, object] = {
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
        }
        base.update(overrides)
        return base

    @staticmethod
    def ready_confirmed_dict(**overrides: object) -> dict[str, object]:
        base: dict[str, object] = {
            "ready_file": True,
            "form_hwnd": 77777,
            "form_pid": 8888,
            "fg_hwnd": 77777,
            "fg_pid": 8888,
            "fg_process": "powershell",
            "input_desktop": "Default",
            "session": 1,
            "active_console_session": 1,
        }
        base.update(overrides)
        return base

    def _next(self, items: Sequence[_T], idx_attr: str) -> _T:
        idx = int(getattr(self, idx_attr))
        val: _T = items[min(idx, len(items) - 1)]
        setattr(self, idx_attr, idx + 1)
        return val

    def run(
        self,
        argv: list[str],
        env: Mapping[str, str],
        timeout: float,
    ) -> desktop_probe.CommandResult:
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        self.clock.advance(0.5)

        if argv[1:4] == ["--embedded", "sb", "screenshot"]:
            out_path = Path(argv[argv.index("-o") + 1])
            self.screenshot_paths.append(out_path)
            item = self._next(self.screenshots, "_shot_idx")
            if isinstance(item, Exception):
                raise item
            assert isinstance(item, bytes)
            out_path.write_bytes(item)
            return desktop_probe.CommandResult(0, f"wrote {out_path} (360x260)\n", "")

        if argv[1:5] == ["--embedded", "do", "--no-record", "switch"]:
            target = argv[5]
            cua_home = Path(env["CUA_HOME"])
            if self.switch_target_json is not None:
                cua_home.mkdir(parents=True, exist_ok=True)
                (cua_home / "do_target.json").write_text(
                    json.dumps(self.switch_target_json), encoding="utf-8"
                )
            elif self.switch_rc == 0:
                cua_home.mkdir(parents=True, exist_ok=True)
                target_name = target.split(":", 1)[1] if target.startswith("relay:") else target
                provider = "relay" if target.startswith("relay:") else "sandbox"
                (cua_home / "do_target.json").write_text(
                    json.dumps({"provider": provider, "name": target_name}), encoding="utf-8"
                )
            out = (
                self.switch_stdout
                if self.switch_stdout is not None
                else f"✅ Switched to {target.split(':', 1)[1] if target.startswith('relay:') else target}\n"
            )
            return desktop_probe.CommandResult(self.switch_rc, out, "")

        if argv[1:5] == ["--embedded", "do", "--no-record", "type"]:
            if self.type_timeout:
                raise TimeoutError("simulated type timeout")
            text = argv[5]
            self.typed_values.append(text)
            self._last_typed = text
            return desktop_probe.CommandResult(self.type_rc, f"✅ typed: {text!r}\n", "")

        if argv[1:4] == ["--embedded", "sb", "exec"]:
            b64 = argv[argv.index("-EncodedCommand") + 1]
            script = base64.b64decode(b64).decode("utf-16-le")
            self.decoded_scripts.append(script)
            if "CUA_DESKTOP_STATE=" in script:
                state_item = self._next(self.desktop_states, "_desktop_idx")
                if isinstance(state_item, Exception):
                    raise state_item
                return desktop_probe.CommandResult(
                    0, f"CUA_DESKTOP_STATE={json.dumps(state_item)}\n", ""
                )
            if "CUA_T3_READY=" in script:
                ready_item = self._next(self.ready_checks, "_ready_idx")
                if isinstance(ready_item, Exception):
                    raise ready_item
                return desktop_probe.CommandResult(
                    0, f"CUA_T3_READY={json.dumps(ready_item)}\n", ""
                )

        raise AssertionError(f"unexpected CLI invocation: {argv}")

    def spawn(
        self,
        argv: list[str],
        env: Mapping[str, str],
    ) -> desktop_probe.RunningProcess:
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        self.clock.advance(0.5)
        b64 = argv[argv.index("-EncodedCommand") + 1]
        script = base64.b64decode(b64).decode("utf-16-le")
        self.decoded_scripts.append(script)
        self._last_typed = ""

        def make_result() -> desktop_probe.CommandResult:
            self.clock.advance(0.5)
            readback = (
                self.readback_override if self.readback_override is not None else self._last_typed
            )
            payload = {
                "readback": readback,
                "session": self.form_session,
                "hwnd": 77777,
                "pid": 8888,
                "foreground_confirmed": self.form_fg_confirmed,
                "closed": self.window_closed,
            }
            return desktop_probe.CommandResult(0, f"CUA_T3_RESULT={json.dumps(payload)}\n", "")

        proc = FakeRunningProcess(
            result_provider=make_result,
            exit_immediately=self.form_exit_early,
            wait_timeout=self.form_wait_timeout,
        )
        self.spawned_procs.append(proc)
        return proc


class DesktopProbeEndToEndTests(unittest.TestCase):
    def test_t3_scripts_stay_under_ps51_limit_and_exclude_clipboard_or_clicks(self) -> None:
        form_script = desktop_probe.build_textbox_form_script(
            trial_id="abc123def456",
            expected_session=1,
            expected_user="sandbox",
            timeout_ms=20000,
        )
        form_script_any_user = desktop_probe.build_textbox_form_script(
            trial_id="abc123def456",
            expected_session=1,
            expected_user=None,
            timeout_ms=20000,
        )
        ready_script = desktop_probe.build_ready_check_script(trial_id="abc123def456")

        for script in (form_script, form_script_any_user, ready_script):
            self.assertLessEqual(len(script), desktop_probe.MAX_POWERSHELL_SCRIPT_CHARS)
            self.assertTrue(desktop_probe.encode_powershell_utf16le_b64(script))
            self.assertIn("GetForegroundWindow", script)
            self.assertIn("WTSGetActiveConsoleSessionId", script)
            self.assertNotIn("Clipboard", script)
            self.assertNotIn("SendKeys", script)
            self.assertNotIn("Set-ItemProperty", script)

    def test_positive_probe_with_t2_retry_measures_monotonic_t2_t3_and_leaves_no_artifacts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=160.0)
            blank_png = _encode_png(360, 260, [bytes((0, 0, 0)) * 360 for _ in range(260)])
            good_png = _make_desktop_png(360, 260)
            runner = FakeCliRunner(
                clock,
                screenshots=[blank_png, good_png],
                ready_checks=[
                    FakeCliRunner.ready_confirmed_dict(ready_file=False, fg_hwnd=1001, fg_pid=2002),
                    FakeCliRunner.ready_confirmed_dict(),
                ],
            )
            expected_digits = "482910375621"
            result = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-trial-01",
                100.0,
                cua_home=cua_home,
                retry_interval=1.0,
                runner=runner,
                clock=clock,
                sleep=clock.sleep,
                digit_generator=lambda: expected_digits,
            )
            self.assertTrue(result.ok, result)
            self.assertIsNone(result.error_code)
            self.assertEqual(result.sandbox_name, "win-trial-01")
            # Attempt 1: inspect (+0.5) + shot blank (+0.5) + sleep (+1.0) = 162.0
            # Attempt 2: inspect (+0.5) + shot good (+0.5) = 163.0 -> T2 = 63.0
            self.assertAlmostEqual(result.t2_seconds or 0.0, 63.0, places=3)
            self.assertEqual(result.t2_attempts, 2)
            self.assertEqual(result.t2_failures, 1)
            self.assertEqual(result.failure_counts, {"blank_screenshot": 1})
            # T3: switch (+0.5) + spawn (+0.5) + ready1 (+0.5) + sleep (+0.25)
            # + ready2 (+0.5) + type (+0.5) + wait (+0.5) -> T3 > T2
            self.assertIsNotNone(result.t3_seconds)
            assert result.t3_seconds is not None and result.t2_seconds is not None
            self.assertGreater(result.t3_seconds, result.t2_seconds)
            self.assertEqual(result.t3_attempts, 1)
            self.assertEqual(result.t3_failures, 0)
            self.assertTrue(result.foreground_confirmed)
            self.assertTrue(result.readback_matched)
            self.assertTrue(result.window_closed)
            self.assertEqual(result.session_id, 1)
            self.assertEqual(result.active_console_session_id, 1)
            self.assertEqual(result.input_desktop, "Default")
            self.assertEqual(result.screenshot_width, 360)
            self.assertEqual(result.screenshot_height, 260)

            # Digits injected exclusively via `do --no-record type`, never in PS scripts, no Enter.
            self.assertEqual(runner.typed_values, [expected_digits])
            for script in runner.decoded_scripts:
                self.assertNotIn(expected_digits, script)
                self.assertNotIn("Clipboard", script)
            self.assertFalse(
                any(
                    call[1:5] == ["--embedded", "do", "--no-record", "key"] for call in runner.calls
                )
            )
            self.assertFalse(
                any(
                    call[1:5] == ["--embedded", "do", "--no-record", "click"]
                    for call in runner.calls
                )
            )
            # Raw screenshot temp files were cleaned up immediately.
            self.assertEqual(len(runner.screenshot_paths), 2)
            for shot_path in runner.screenshot_paths:
                self.assertFalse(shot_path.exists())

            # JSON serialization is clean and sanitized.
            serialized = json.dumps(result.to_dict())
            self.assertNotIn(expected_digits, serialized)

    def test_wrong_desktop_and_wwahost_block_reject_with_no_t3_or_click_side_effects(
        self,
    ) -> None:
        scenarios = [
            (
                "session_0",
                FakeCliRunner.healthy_desktop_dict(session_id=0),
                "wrong_session",
            ),
            (
                "inactive_console",
                FakeCliRunner.healthy_desktop_dict(active_console_session_id=0xFFFFFFFF),
                "inactive_console",
            ),
            (
                "wwahost_privacy_consent_block",
                FakeCliRunner.healthy_desktop_dict(
                    foreground_process="WWAHost",
                    visible_processes=["explorer", "WWAHost"],
                ),
                "desktop_blocked",
            ),
        ]
        for label, state_dict, expected_code in scenarios:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                cua_home = Path(tmp) / "isolated-home"
                cua_home.mkdir()
                clock = FakeClock(start=150.0)
                runner = FakeCliRunner(clock, desktop_states=[state_dict])
                res = desktop_probe.probe(
                    "/usr/local/bin/cua",
                    "win-blocked",
                    100.0,
                    cua_home=cua_home,
                    t2_timeout=3.0,
                    retry_interval=1.0,
                    runner=runner,
                    clock=clock,
                    sleep=clock.sleep,
                )
                self.assertFalse(res.ok)
                self.assertIsNone(res.t2_seconds)
                self.assertIsNone(res.t3_seconds)
                self.assertEqual(res.error_code, expected_code)
                self.assertGreaterEqual(res.t2_failures, 1)
                self.assertEqual(res.failure_counts.get(expected_code), res.t2_failures)
                # No screenshot, no do switch, no do type, no do click, no WinForms spawn.
                self.assertEqual(runner.screenshot_paths, [])
                self.assertEqual(runner.typed_values, [])
                self.assertEqual(runner.spawned_procs, [])
                self.assertFalse(any("do" in call for call in runner.calls))

    def test_wwahost_blocking_during_t3_never_types_and_cleans_up_form_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(
                clock,
                ready_checks=[
                    FakeCliRunner.ready_confirmed_dict(
                        ready_file=False,
                        fg_hwnd=99999,
                        fg_pid=5555,
                        fg_process="WWAHost",
                    )
                ],
            )
            res = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-t3-blocked",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=1,
                ready_timeout=3.0,
                runner=runner,
                clock=clock,
                sleep=clock.sleep,
            )
            self.assertFalse(res.ok)
            self.assertIsNotNone(res.t2_seconds)
            self.assertIsNone(res.t3_seconds)
            self.assertEqual(res.error_code, "desktop_blocked")
            self.assertEqual(res.t3_failures, 1)
            self.assertEqual(runner.typed_values, [])
            self.assertEqual(len(runner.spawned_procs), 1)
            self.assertTrue(runner.spawned_procs[0].terminated)

    def test_invalid_screenshot_fails_t2_and_skips_t3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(clock, screenshots=[b"corrupt-not-png"])
            res = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-bad-shot",
                100.0,
                cua_home=cua_home,
                t2_timeout=2.0,
                retry_interval=1.0,
                runner=runner,
                clock=clock,
                sleep=clock.sleep,
            )
            self.assertFalse(res.ok)
            self.assertIsNone(res.t2_seconds)
            self.assertIsNone(res.t3_seconds)
            self.assertEqual(res.error_code, "invalid_screenshot")
            self.assertEqual(runner.typed_values, [])
            for p in runner.screenshot_paths:
                self.assertFalse(p.exists())

    def test_timeouts_in_t2_ready_and_readback_record_sanitized_codes_and_clean_up(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()

            # T2 desktop inspect timeout.
            clock1 = FakeClock(start=150.0)
            runner1 = FakeCliRunner(clock1, desktop_states=[TimeoutError("rpc timeout")])
            r1 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-t2-timeout",
                100.0,
                cua_home=cua_home,
                t2_timeout=2.0,
                retry_interval=1.0,
                runner=runner1,
                clock=clock1,
                sleep=clock1.sleep,
            )
            self.assertFalse(r1.ok)
            self.assertEqual(r1.error_code, "desktop_inspect_timeout")
            self.assertIsNone(r1.t2_seconds)
            self.assertIsNone(r1.t3_seconds)

            # T3 foreground confirmation timeout (never types!).
            clock2 = FakeClock(start=150.0)
            runner2 = FakeCliRunner(
                clock2,
                ready_checks=[
                    FakeCliRunner.ready_confirmed_dict(
                        ready_file=True,
                        fg_hwnd=1001,  # wrong foreground handle!
                        fg_pid=2002,
                        fg_process="explorer",
                    )
                ],
            )
            r2 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-fg-timeout",
                100.0,
                cua_home=cua_home,
                ready_timeout=1.5,
                max_t3_attempts=1,
                runner=runner2,
                clock=clock2,
                sleep=clock2.sleep,
            )
            self.assertFalse(r2.ok)
            self.assertIsNotNone(r2.t2_seconds)
            self.assertIsNone(r2.t3_seconds)
            self.assertEqual(r2.error_code, "foreground_timeout")
            self.assertEqual(runner2.typed_values, [])
            self.assertTrue(runner2.spawned_procs[0].terminated)

            # T3 form readback wait timeout after typing.
            clock3 = FakeClock(start=150.0)
            runner3 = FakeCliRunner(clock3, form_wait_timeout=True)
            r3 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-readback-timeout",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=1,
                runner=runner3,
                clock=clock3,
                sleep=clock3.sleep,
            )
            self.assertFalse(r3.ok)
            self.assertIsNotNone(r3.t2_seconds)
            self.assertIsNone(r3.t3_seconds)
            self.assertEqual(r3.error_code, "readback_timeout")
            self.assertTrue(runner3.spawned_procs[0].terminated)

    def test_readback_mismatch_and_unclosed_window_fail_without_leaking_raw_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()

            clock1 = FakeClock(start=150.0)
            runner1 = FakeCliRunner(clock1, readback_override="SENSITIVE_UNEXPECTED_TEXT")
            r1 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-mismatch",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=2,
                retry_interval=0.5,
                runner=runner1,
                clock=clock1,
                sleep=clock1.sleep,
            )
            self.assertFalse(r1.ok)
            self.assertIsNotNone(r1.t2_seconds)
            self.assertIsNone(r1.t3_seconds)
            self.assertEqual(r1.error_code, "readback_mismatch")
            self.assertEqual(r1.t3_failures, 2)
            self.assertFalse(r1.readback_matched)
            self.assertEqual(len(runner1.typed_values), 2)
            # Each retry generates a fresh unique digit string.
            self.assertNotEqual(runner1.typed_values[0], runner1.typed_values[1])
            self.assertNotIn("SENSITIVE_UNEXPECTED_TEXT", json.dumps(r1.to_dict()))

            clock2 = FakeClock(start=150.0)
            runner2 = FakeCliRunner(clock2, window_closed=False)
            r2 = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-not-closed",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=1,
                runner=runner2,
                clock=clock2,
                sleep=clock2.sleep,
            )
            self.assertFalse(r2.ok)
            self.assertEqual(r2.error_code, "window_not_closed")
            self.assertFalse(r2.window_closed)

    def test_unsafe_target_or_host_switch_refuses_with_zero_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(clock)

            with self.assertRaises(desktop_probe.ProbeConfigError) as ctx:
                desktop_probe.probe(
                    "/usr/local/bin/cua",
                    "host",
                    100.0,
                    cua_home=cua_home,
                    runner=runner,
                    clock=clock,
                    sleep=clock.sleep,
                )
            self.assertEqual(ctx.exception.error_code, "invalid_target_name")
            self.assertEqual(runner.calls, [])

            # Even if a buggy CLI switched to host, probe aborts before launching form or typing.
            runner_host_switch = FakeCliRunner(
                clock,
                switch_stdout="✅ Switched to host (local PC)\n",
                switch_target_json={"provider": "host", "name": "host"},
            )
            res = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-safe-name",
                100.0,
                cua_home=cua_home,
                runner=runner_host_switch,
                clock=clock,
                sleep=clock.sleep,
            )
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "switch_target_mismatch")
            self.assertEqual(runner_host_switch.spawned_procs, [])
            self.assertEqual(runner_host_switch.typed_values, [])

    def test_cli_requires_explicit_live_opt_in_and_prints_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(clock)

            # Without --live or CUA_E2E_DESKTOP_PROBE_LIVE=1, exits 2 with zero CLI calls.
            buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = desktop_probe.main(
                    [
                        "--binary",
                        "/usr/local/bin/cua",
                        "--sandbox",
                        "win-cli",
                        "--cua-home",
                        str(cua_home),
                    ],
                    runner=runner,
                    clock=clock,
                    sleep=clock.sleep,
                    base_env={"PATH": "/usr/bin"},
                )
            self.assertEqual(rc, 2)
            self.assertIn("--live", err_buf.getvalue())
            self.assertEqual(runner.calls, [])

            # With --live, runs probe and prints sanitized JSON.
            with redirect_stdout(buf):
                rc_ok = desktop_probe.main(
                    [
                        "--live",
                        "--binary",
                        "/usr/local/bin/cua",
                        "--sandbox",
                        "win-cli",
                        "--cua-home",
                        str(cua_home),
                        "--started-monotonic",
                        "100.0",
                    ],
                    runner=runner,
                    clock=clock,
                    sleep=clock.sleep,
                    base_env={"PATH": "/usr/bin"},
                )
            self.assertEqual(rc_ok, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["sandbox_name"], "win-cli")
            self.assertTrue(payload["readback_matched"])

    def test_t3_recovers_after_transient_type_failure_and_counts_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(clock)
            original_run = runner.run
            type_calls = 0

            def flaky_run(
                argv: list[str], env: Mapping[str, str], timeout: float
            ) -> desktop_probe.CommandResult:
                nonlocal type_calls
                if argv[1:5] == ["--embedded", "do", "--no-record", "type"]:
                    type_calls += 1
                    if type_calls == 1:
                        runner.calls.append(list(argv))
                        clock.advance(0.5)
                        return desktop_probe.CommandResult(1, "", "transient relay error")
                return original_run(argv, env, timeout)

            runner.run = flaky_run  # type: ignore[method-assign]
            res = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-retry-t3",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=3,
                retry_interval=1.0,
                runner=runner,
                clock=clock,
                sleep=clock.sleep,
            )
            self.assertTrue(res.ok, res)
            self.assertEqual(res.t3_attempts, 2)
            self.assertEqual(res.t3_failures, 1)
            self.assertEqual(res.failure_counts, {"type_command_failed": 1})
            self.assertIsNotNone(res.t3_seconds)
            self.assertTrue(res.readback_matched)

    def test_early_exiting_form_reporting_wrong_session_surfaces_wrong_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cua_home = Path(tmp) / "isolated-home"
            cua_home.mkdir()
            clock = FakeClock(start=150.0)
            runner = FakeCliRunner(clock, form_exit_early=True, form_session=0)
            res = desktop_probe.probe(
                "/usr/local/bin/cua",
                "win-early-exit",
                100.0,
                cua_home=cua_home,
                max_t3_attempts=1,
                runner=runner,
                clock=clock,
                sleep=clock.sleep,
            )
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "wrong_session")
            self.assertEqual(runner.typed_values, [])
            self.assertTrue(runner.spawned_procs[0].waited)

    def test_real_subprocess_runner_seam_with_local_fake_cua_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cua_home = tmp_path / "isolated-cua-home"
            cua_home.mkdir()
            png_fixture = tmp_path / "fixture.png"
            png_fixture.write_bytes(_make_desktop_png(360, 260))
            state_dir = tmp_path / "fake-guest"
            state_dir.mkdir()
            fake_cua = tmp_path / "fake-cua"
            fake_cua.write_text(
                f"#!{sys.executable}\n"
                "import base64, json, os, shutil, sys, time\n"
                "from pathlib import Path\n"
                f"STATE = Path({str(state_dir)!r})\n"
                f"PNG = Path({str(png_fixture)!r})\n"
                "argv = sys.argv[1:]\n"
                "assert argv[0] == '--embedded', argv\n"
                "assert os.environ.get('CUA_HOME'), 'missing CUA_HOME'\n"
                "assert 'CUA_DAEMON' not in os.environ\n"
                "if argv[1:3] == ['sb', 'screenshot']:\n"
                "    out = Path(argv[argv.index('-o') + 1])\n"
                "    shutil.copyfile(PNG, out)\n"
                "    print(f'wrote {out} (360x260)')\n"
                "    sys.exit(0)\n"
                "if argv[1:4] == ['do', '--no-record', 'switch']:\n"
                "    name = argv[4]\n"
                "    (Path(os.environ['CUA_HOME']) / 'do_target.json').write_text(\n"
                "        json.dumps({'provider': 'sandbox', 'name': name}), encoding='utf-8'\n"
                "    )\n"
                "    print(f'✅ Switched to {name}')\n"
                "    sys.exit(0)\n"
                "if argv[1:4] == ['do', '--no-record', 'type']:\n"
                "    (STATE / 'typed.txt').write_text(argv[4], encoding='utf-8')\n"
                "    print('✅ typed')\n"
                "    sys.exit(0)\n"
                "if argv[1:3] == ['sb', 'exec']:\n"
                "    b64 = argv[argv.index('-EncodedCommand') + 1]\n"
                "    script = base64.b64decode(b64).decode('utf-16-le')\n"
                "    if 'CUA_DESKTOP_STATE=' in script:\n"
                "        print('CUA_DESKTOP_STATE=' + json.dumps({\n"
                "            'session_id': 1, 'active_console_session_id': 1,\n"
                "            'username': 'sandbox', 'input_desktop': 'Default',\n"
                "            'explorer_count': 1, 'spacesd_count': 1,\n"
                "            'foreground_hwnd': 11, 'foreground_pid': 22,\n"
                "            'foreground_process': 'explorer',\n"
                "            'visible_processes': ['explorer'],\n"
                "            'oobe_in_progress': False, 'system_setup_in_progress': False,\n"
                "        }))\n"
                "        sys.exit(0)\n"
                "    if 'CUA_T3_RESULT=' in script:\n"
                "        (STATE / 'form.ready').write_text('1', encoding='utf-8')\n"
                "        deadline = time.monotonic() + 5.0\n"
                "        while time.monotonic() < deadline and not (STATE / 'typed.txt').exists():\n"
                "            time.sleep(0.02)\n"
                "        got = (STATE / 'typed.txt').read_text(encoding='utf-8') if (STATE / 'typed.txt').exists() else ''\n"
                "        print('CUA_T3_RESULT=' + json.dumps({\n"
                "            'readback': got, 'session': 1, 'hwnd': 555, 'pid': 666,\n"
                "            'foreground_confirmed': True, 'closed': True,\n"
                "        }))\n"
                "        sys.exit(0)\n"
                "    if 'CUA_T3_READY=' in script:\n"
                "        ready = (STATE / 'form.ready').exists()\n"
                "        print('CUA_T3_READY=' + json.dumps({\n"
                "            'ready_file': ready, 'form_hwnd': 555 if ready else 0,\n"
                "            'form_pid': 666 if ready else 0,\n"
                "            'fg_hwnd': 555 if ready else 11,\n"
                "            'fg_pid': 666 if ready else 22,\n"
                "            'fg_process': 'powershell' if ready else 'explorer',\n"
                "            'input_desktop': 'Default', 'session': 1, 'active_console_session': 1,\n"
                "        }))\n"
                "        sys.exit(0)\n"
                "sys.exit(99)\n",
                encoding="utf-8",
            )
            fake_cua.chmod(fake_cua.stat().st_mode | stat.S_IXUSR)

            started = time.monotonic() - 10.0
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                res = desktop_probe.probe(
                    fake_cua,
                    "win-subproc-01",
                    started,
                    cua_home=cua_home,
                    env={"PATH": os.environ.get("PATH", ""), "CUA_DAEMON": "http://127.0.0.1:9"},
                    retry_interval=0.05,
                    t2_timeout=5.0,
                    t3_timeout=10.0,
                    ready_timeout=5.0,
                )
            self.assertTrue(res.ok, res)
            self.assertTrue(res.foreground_confirmed)
            self.assertTrue(res.readback_matched)
            self.assertTrue(res.window_closed)
            self.assertIsNotNone(res.t2_seconds)
            self.assertIsNotNone(res.t3_seconds)
            assert res.t2_seconds is not None and res.t3_seconds is not None
            self.assertGreaterEqual(res.t2_seconds, 10.0)
            self.assertGreaterEqual(res.t3_seconds, res.t2_seconds)
            self.assertEqual(caught, [])


if __name__ == "__main__":
    unittest.main()

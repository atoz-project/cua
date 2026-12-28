"""In-process and subprocess CLI fixtures for desktop readiness tests."""

from __future__ import annotations

import base64
import json
import stat
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TypeVar

import desktop_probe

_T = TypeVar("_T")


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
        self._idx = {"switch": 0, "desk": 0, "shot": 0, "ready": 0, "type": 0, "readback": 0}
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
            codes = self.cfg.get("switch_rcs", (self.cfg.get("switch_rc", 0),))
            return subprocess.CompletedProcess(argv, self._next("switch", codes), stdout, "")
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


def subprocess_cli(root: Path, state: Path, cp936_bytes: bytes = b"") -> Path:
    fake_cua = root / "fake-cua"
    fake_cua.write_text(
        f"#!{sys.executable}\n"
        "import base64, json, os, sys, time\nfrom pathlib import Path\n"
        f"S, A = Path({str(state)!r}), sys.argv[1:]\n"
        "assert A[0] == '--embedded' and 'CUA_DAEMON' not in os.environ\n"
        "MODE = os.environ.get('FAKE_MODE', 'healthy')\n"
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
    return fake_cua

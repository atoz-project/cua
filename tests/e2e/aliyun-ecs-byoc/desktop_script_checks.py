"""Native PowerShell parser and portable delimiter checks for probe scripts."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

import desktop_probe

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


def _check_balanced_delimiters(text: str, *, csharp: bool = False) -> None:
    """Concise balance check for (), {}, [] outside quoted literals."""
    pattern = (
        r'"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[()\[\]{}]'
        if csharp
        else r"'(?:''|[^'])*'|[()\[\]{}]"
    )
    stack: list[str] = []
    for m in re.finditer(pattern, text):
        tok = m.group(0)
        if tok in _OPEN_TO_CLOSE:
            stack.append(tok)
        elif tok in _CLOSE_TO_OPEN:
            if not stack or _OPEN_TO_CLOSE[stack.pop()] != tok:
                raise AssertionError(f"unmatched {tok!r} at offset {m.start()}")
    if stack:
        raise AssertionError(f"unclosed {stack[-1]!r}")


def _assert_ps_delimiters_balanced(script: str) -> None:
    """Concise portable check for the unmatched-brace regression and here-string structure."""
    outer: list[str] = []
    pos = 0
    for m in re.finditer(r"@(['\"])", script):
        if m.start() < pos:
            continue
        quote = m.group(1)
        hdr = re.match(r"[ \t]*\r?\n", script[m.end() :])
        if hdr is None:
            raise AssertionError(f"here-string @{quote} missing newline at offset {m.start()}")
        body_start = m.end() + hdr.end()
        close_m = re.search(rf"(?m)^{re.escape(quote)}@", script[body_start:])
        if close_m is None:
            raise AssertionError(f"unterminated here-string @{quote} at offset {m.start()}")
        outer.append(script[pos : m.start()])
        _check_balanced_delimiters(script[body_start : body_start + close_m.start()], csharp=True)
        pos = body_start + close_m.end()
    outer.append(script[pos:])
    _check_balanced_delimiters("".join(outer))

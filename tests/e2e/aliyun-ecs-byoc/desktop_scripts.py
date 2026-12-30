"""PowerShell command builders for the Windows desktop probe."""

from __future__ import annotations

import base64
import re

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
_SAFE_TRIAL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")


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
            f"$rp=Join-Path $env:TEMP 'cua-t3-{ready_trial_id}.ready';$rf=$false;$fh=0;$fpid=0\n"
            # Let the form finish creating its marker before sampling the foreground.
            "for($i=0;$i -lt 20 -and -not [IO.File]::Exists($rp);$i++){Start-Sleep -Milliseconds 100}\n"
            "if(Test-Path -LiteralPath $rp){try{$j=[IO.File]::ReadAllText($rp)|ConvertFrom-Json;"
            "$rf=$true;$fh=[int64]$j.hwnd;$fpid=[int64]$j.pid}catch{}}\n"
            "$s=(gps -Id $PID).SessionId;$fg=[R]::GetForegroundWindow();$fp=[uint32][R]::P($fg)\n"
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

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Native Windows OS implementation using `windows-sys` (zero PowerShell, zero
//! CIM/WMI, zero C# `Add-Type` on the hot path).
//!
//! Covers:
//! - WTS session enumeration (`WTSEnumerateSessionsW`, `WTSQuerySessionInformationW`)
//! - Explorer process enumeration + token owner SID + `S-1-5-32-544` admin check
//! - Blocking setup/OOBE/WWAHost UI detection via AppX `GetPackageFullName`,
//!   `NtQueryInformationProcess(ProcessCommandLineInformation)`, and (from
//!   Session >= 1) `OpenInputDesktop` + `GetForegroundWindow` + `GetWindowThreadProcessId`
//! - Full durable process identity (`GetProcessTimes`, `QueryFullProcessImageNameW`,
//!   `TokenUser`, `ProcessCommandLineInformation`) for `cua-spacesd.exe`
//! - Junction-proof, TOCTOU-free directory/file security (`CreateDirectoryW` with
//!   `SECURITY_ATTRIBUTES`, `FILE_FLAG_OPEN_REPARSE_POINT`, owner verification,
//!   and handle-based `SetSecurityInfo`)
//! - Detached `cua-spacesd.exe` spawn (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`,
//!   null stdio) so `launch-spacesd` exits immediately after handoff
//! - Desktop policy registry writes (never privacy/consent or Winlogon) + `powercfg.exe`
//! - Task Scheduler 2.0 XML registration & execution via native `schtasks.exe`
//! - Native `tscon.exe`, `shutdown.exe`, and narrowed local `InitiateShutdownW`
//!   (`SHUTDOWN_GRACE_OVERRIDE` + 0s grace) execution

mod filesystem;
mod process;
mod shutdown;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, STILL_ACTIVE};
use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE, SidTypeUser, TOKEN_QUERY};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSDomainName, WTSEnumerateSessionsW,
    WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;

use crate::engine::SystemOps;
use crate::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use crate::platform::{
    ShutdownError, TtlScheduleStatus, WIN_TTL_SHUTDOWN_MESSAGE, WinSessionLookup,
    classify_win_schedule_ttl_exit, classify_win_session_lookup, classify_win_shutdown_now_exit,
    execute_win_grace_override_shutdown,
};
use crate::session::{
    EXPECTED_SESSION_ACCOUNT, ForegroundDesktopInfo, LocalSessionContract, SessionProbe,
    SessionProbeOutcome, SetupState, VerifiedSession, WinlogonHint, WtsSessionInfo,
    WtsSessionState, is_valid_local_sandbox_sid, select_interactive_session,
};
use crate::state::write_bytes_atomic;
use crate::tasks::{
    TASK_EXPIRE, TASK_SPACESD, TASK_TSCON_RECOVER, encode_utf16le_bom, expire_task_xml,
    format_utc_iso8601, spacesd_task_xml, tscon_recover_task_xml,
};

use filesystem::{ensure_dir_secure_no_reparse, lock_existing_path_by_handle};
use process::{
    enumerate_processes, enumerate_session_processes_and_explorers, inspect_live_spacesd_process,
    process_session_id, query_foreground_window_process, query_full_image_name,
    query_input_desktop_name, query_process_creation_time, query_token_user_sid_only,
    sid_to_string,
};
use shutdown::{RealWinLocalShutdownApi, query_current_boot_id};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Protected SDDL granting Full Access ONLY to `SYSTEM` (`SY`) and `Administrators` (`BA`).
const SDDL_SYSTEM_ADMIN_ONLY: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WTSGetActiveConsoleSessionId() -> u32;
}

/// Native Windows implementation of [`SessionProbe`] and [`SystemOps`].
pub struct WindowsPlatform;

impl SessionProbe for WindowsPlatform {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        let setup = read_setup_state();
        let winlogon = read_winlogon_hint();
        let contract = resolve_local_session_contract();
        let sessions = enumerate_wts_sessions();
        let Ok((explorers, session_procs)) = enumerate_session_processes_and_explorers() else {
            return SessionProbeOutcome::NotReady("process_snapshot_unavailable".into());
        };
        // Session 0 cannot observe interactive Session 1 foreground windows; only
        // call `probe_foreground_desktop` when already running in Session >= 1.
        let fg = if current_session_id().unwrap_or(0) >= 1 {
            self.probe_foreground_desktop()
        } else {
            None
        };
        select_interactive_session(
            &setup,
            &winlogon,
            contract.as_ref(),
            &sessions,
            &explorers,
            &session_procs,
            fg.as_ref(),
        )
    }

    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        enumerate_wts_sessions()
            .into_iter()
            .filter(|s| s.session_id >= 1 && s.state == WtsSessionState::Disconnected)
            .collect()
    }

    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        let my_sid = current_session_id().ok()?;
        if my_sid < 1 {
            return None;
        }
        let input_desktop_name = query_input_desktop_name();
        let foreground_process = query_foreground_window_process(my_sid);
        Some(ForegroundDesktopInfo {
            input_desktop_name,
            foreground_process,
        })
    }

    fn local_computer_name(&self) -> Option<String> {
        query_local_computer_name()
    }
}

impl SystemOps for WindowsPlatform {
    fn current_pid(&self) -> u32 {
        // SAFETY: `GetCurrentProcessId` takes no pointers and never fails.
        unsafe { GetCurrentProcessId() }
    }

    fn current_user_sid(&self) -> Result<String, String> {
        // SAFETY: pseudo-handle does not need closing; token handle is closed below.
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return Err("open_current_process_token_failed".into());
            }
            let sid = query_token_user_sid_only(token);
            CloseHandle(token);
            sid.ok_or_else(|| "query_current_user_sid_failed".into())
        }
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: handle is checked for null and closed unconditionally.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }

    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
        let mut found = Vec::new();
        let mut seen_pids = BTreeSet::new();
        for proc in enumerate_processes()? {
            if !proc.exe_name.eq_ignore_ascii_case("cua-spacesd.exe") {
                continue;
            }
            if !seen_pids.insert(proc.pid) {
                continue;
            }
            let session_id = process_session_id(proc.pid);
            let err = if session_id.is_none() {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
            } else {
                0
            };
            let sid = match classify_win_session_lookup(proc.pid, session_id, err) {
                WinSessionLookup::Inspect(sid) => sid,
                WinSessionLookup::Placeholder(placeholder) => {
                    found.push(placeholder);
                    continue;
                }
                WinSessionLookup::Exited => continue,
            };
            let snapshot_parent_pid = (proc.parent_pid != 0).then_some(proc.parent_pid);
            if let Some(info) = inspect_live_spacesd_process(proc.pid, snapshot_parent_pid, sid) {
                found.push(info);
            }
        }
        found.sort_by_key(|p| p.identity.pid);
        Ok(found)
    }

    fn ensure_secure_dir_system_only(&self, path: &Path) -> Result<(), String> {
        // Only creates/locks `path` itself (never mutates a shared OS parent like C:\ProgramData).
        ensure_dir_secure_no_reparse(path, SDDL_SYSTEM_ADMIN_ONLY)
    }

    fn ensure_secure_spacesd_dirs(
        &self,
        spacesd_dir: &Path,
        data_dir: &Path,
        log_dir: &Path,
        user_sid: &str,
    ) -> Result<(), String> {
        if !is_valid_local_sandbox_sid(user_sid) {
            return Err("invalid_user_sid_for_acl".into());
        }
        // Root `C:\ProgramData\cua`: SYSTEM+Admins Full (inherited by bootstrap/expires),
        // verified Session Account non-inheriting traverse/read only (`(A;;FRFX;;;<sid>)` - no OICI!)
        // so unprivileged `BUILTIN\Users` has ZERO access and cannot stage junctions.
        let root_sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FRFX;;;{user_sid})");
        let ro_sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;{user_sid})");
        let rw_sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{user_sid})");

        if let Some(cua_root) = spacesd_dir.parent() {
            ensure_dir_secure_no_reparse(cua_root, &root_sddl)?;
        }
        ensure_dir_secure_no_reparse(spacesd_dir, &ro_sddl)?;
        if let Ok(entries) = fs::read_dir(spacesd_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p == data_dir {
                    continue;
                }
                lock_existing_path_by_handle(&p, &ro_sddl)?;
            }
        }
        ensure_dir_secure_no_reparse(data_dir, &rw_sddl)?;
        ensure_dir_secure_no_reparse(log_dir, &rw_sddl)?;
        Ok(())
    }

    fn lock_system_only_file(&self, path: &Path) -> Result<(), String> {
        lock_existing_path_by_handle(path, SDDL_SYSTEM_ADMIN_ONLY)
    }

    fn apply_desktop_policy(&self) -> Result<(), String> {
        // Never writes privacy/consent or Winlogon AutoLogon keys.
        write_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableLockWorkstation",
            1,
        )?;
        write_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\Personalization",
            "NoLockScreen",
            1,
        )?;
        let _ = write_reg_sz(
            HKEY_USERS,
            r".DEFAULT\Control Panel\Desktop",
            "ScreenSaveActive",
            "0",
        );
        let powercfg = system32_exe("powercfg.exe");
        for setting in [
            "standby-timeout-ac",
            "monitor-timeout-ac",
            "hibernate-timeout-ac",
        ] {
            let _ = run_hidden(&powercfg, &["/change", setting, "0"]);
        }
        Ok(())
    }

    fn register_tasks(
        &self,
        paths: &BootstrapPaths,
        session: &VerifiedSession,
        now_unix: u64,
    ) -> Result<(), String> {
        let exe = paths.bootstrap_exe.to_string_lossy().into_owned();
        let start_utc = format_utc_iso8601(now_unix);

        let tasks = [
            (TASK_SPACESD, spacesd_task_xml(&exe, session)),
            (TASK_TSCON_RECOVER, tscon_recover_task_xml(&exe)),
            (TASK_EXPIRE, expire_task_xml(&exe, &start_utc)),
        ];

        for (name, xml) in tasks {
            register_task_xml(&paths.state_dir, name, &xml)?;
        }
        Ok(())
    }

    fn start_spacesd_task(&self) -> Result<(), String> {
        let schtasks = system32_exe("schtasks.exe");
        let code = run_hidden_with_retry(&schtasks, &["/Run", "/TN", TASK_SPACESD], 3)?;
        if code != 0 {
            return Err(format!("schtasks_run_exit_{code}"));
        }
        Ok(())
    }

    fn spawn_spacesd_detached(
        &self,
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        let mut cmd = Command::new(&inv.program);
        cmd.args(&inv.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        for var in &inv.remove_env {
            cmd.env_remove(var);
        }
        // Also strip any inherited case-variant spelling of reserved join/token env vars.
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && crate::ops::is_reserved_join_env_var(s)
            {
                cmd.env_remove(&key);
            }
        }
        for (k, v) in &inv.set_env {
            cmd.env(k, v);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn_spacesd:{}", e.kind()))?;
        let pid = child.id();
        let raw_handle = child.as_raw_handle() as HANDLE;
        // SAFETY: `raw_handle` is a valid process handle owned by `child` for this scope.
        let creation_time_100ns = unsafe { query_process_creation_time(raw_handle) }
            .ok_or_else(|| "query_spawned_spacesd_creation_time_failed".to_string())?;
        let exe_path = unsafe { query_full_image_name(raw_handle) }
            .unwrap_or_else(|| inv.program.to_string_lossy().into_owned());
        // Intentionally drop `child` WITHOUT `.wait()`: child runs detached and
        // `cua-bootstrap.exe launch-spacesd` exits immediately after recording identity.
        drop(child);

        Ok(ProcessIdentity {
            pid,
            creation_time_100ns,
            exe_path,
            session_id,
            owner_sid: owner_sid.to_string(),
        })
    }

    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<TtlScheduleStatus, String> {
        let shutdown = system32_exe("shutdown.exe");
        let delay_str = delay_secs.to_string();
        let code = run_hidden(
            &shutdown,
            &["/s", "/t", &delay_str, "/f", "/c", WIN_TTL_SHUTDOWN_MESSAGE],
        )?;
        classify_win_schedule_ttl_exit(code)
    }

    fn run_tscon(&self, session_id: u32) -> Result<(), String> {
        let tscon = system32_exe("tscon.exe");
        let sid_str = session_id.to_string();
        let code = run_hidden(&tscon, &[&sid_str, "/dest:console"])?;
        if code == 0 {
            Ok(())
        } else {
            Err(format!("tscon_exit_{code}"))
        }
    }

    fn shutdown_now(&self) -> Result<(), ShutdownError> {
        let shutdown = system32_exe("shutdown.exe");
        let code = run_hidden(
            &shutdown,
            &["/s", "/t", "0", "/f", "/c", WIN_TTL_SHUTDOWN_MESSAGE],
        )
        .map_err(ShutdownError::Failed)?;
        classify_win_shutdown_now_exit(code)
    }

    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        execute_win_grace_override_shutdown(&RealWinLocalShutdownApi)
    }

    fn current_boot_id(&self) -> Option<String> {
        query_current_boot_id()
    }
}

/// Returns the current process's Windows Terminal Services session ID.
pub fn current_session_id() -> Result<u32, String> {
    let pid = unsafe { GetCurrentProcessId() };
    process_session_id(pid).ok_or_else(|| "ProcessIdToSessionId failed".into())
}

// ---------------------------------------------------------------------------
// Internal Win32 helpers
// ---------------------------------------------------------------------------

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn from_wide_slice(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }
}

fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
    PathBuf::from(root).join("System32").join(name)
}

fn run_hidden(exe: &Path, args: &[&str]) -> Result<i32, String> {
    let status = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("exec_{}:{}", exe.display(), e.kind()))?;
    Ok(status.code().unwrap_or(1))
}

fn run_hidden_with_retry(exe: &Path, args: &[&str], attempts: u32) -> Result<i32, String> {
    let mut last_code = 1;
    for attempt in 1..=attempts {
        match run_hidden(exe, args) {
            Ok(0) => return Ok(0),
            Ok(code) => last_code = code,
            Err(e) if attempt == attempts => return Err(e),
            Err(_) => {}
        }
        if attempt < attempts {
            std::thread::sleep(Duration::from_millis(250 * u64::from(attempt)));
        }
    }
    Ok(last_code)
}

fn register_task_xml(state_dir: &Path, task_name: &str, xml: &str) -> Result<(), String> {
    let xml_path = state_dir.join(format!(".{task_name}.{}.xml", std::process::id()));
    let bytes = encode_utf16le_bom(xml);
    write_bytes_atomic(&xml_path, &bytes)
        .map_err(|e| format!("write_task_xml_{task_name}:{}", e.kind()))?;

    let schtasks = system32_exe("schtasks.exe");
    let xml_str = xml_path.to_string_lossy().into_owned();
    let res = run_hidden_with_retry(
        &schtasks,
        &["/Create", "/TN", task_name, "/XML", &xml_str, "/F"],
        3,
    );
    let _ = fs::remove_file(&xml_path);

    match res {
        Ok(0) => Ok(()),
        Ok(code) => Err(format!("schtasks_create_{task_name}_exit_{code}")),
        Err(e) => Err(e),
    }
}

fn read_setup_state() -> SetupState {
    let oobe = read_reg_dword(HKEY_LOCAL_MACHINE, r"SYSTEM\Setup", "OOBEInProgress").unwrap_or(0);
    let sys_setup =
        read_reg_dword(HKEY_LOCAL_MACHINE, r"SYSTEM\Setup", "SystemSetupInProgress").unwrap_or(0);
    SetupState {
        oobe_in_progress: oobe != 0,
        system_setup_in_progress: sys_setup != 0,
    }
}

fn read_winlogon_hint() -> WinlogonHint {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let auto = read_reg_string(HKEY_LOCAL_MACHINE, key, "AutoAdminLogon")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let user = read_reg_string(HKEY_LOCAL_MACHINE, key, "DefaultUserName")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let domain = read_reg_string(HKEY_LOCAL_MACHINE, key, "DefaultDomainName")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    WinlogonHint {
        auto_admin_logon: auto,
        default_user_name: user,
        default_domain_name: domain,
    }
}

fn query_local_computer_name() -> Option<String> {
    let mut buf = vec![0u16; 256];
    let mut len: u32 = buf.len() as u32;
    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    let name = from_wide_slice(&buf[..len as usize]);
    (!name.trim().is_empty()).then_some(name)
}

fn lookup_local_sandbox_sid(computer_name: &str) -> Option<String> {
    // Qualify with the local computer name so LookupAccountNameW resolves ONLY
    // the local SAM `sandbox` account and never a domain account.
    let qualified = format!("{computer_name}\\{EXPECTED_SESSION_ACCOUNT}");
    let account_w = to_wide(&qualified);
    let mut sid_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_kind: SID_NAME_USE = 0;
    unsafe {
        LookupAccountNameW(
            null(),
            account_w.as_ptr(),
            null_mut(),
            &mut sid_len,
            null_mut(),
            &mut dom_len,
            &mut use_kind,
        );
    }
    if sid_len == 0 {
        return None;
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            account_w.as_ptr(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if ok == 0 || use_kind != SidTypeUser {
        return None;
    }
    let ref_domain = from_wide_slice(&dom_buf);
    if !ref_domain.eq_ignore_ascii_case(computer_name) {
        return None;
    }
    let sid_str = unsafe { sid_to_string(sid_buf.as_mut_ptr().cast()) }?;
    is_valid_local_sandbox_sid(&sid_str).then_some(sid_str)
}

fn resolve_local_session_contract() -> Option<LocalSessionContract> {
    let computer_name = query_local_computer_name()?;
    let sandbox_sid = lookup_local_sandbox_sid(&computer_name)?;
    let raw_console = unsafe { WTSGetActiveConsoleSessionId() };
    let active_console_session_id =
        (raw_console >= 1 && raw_console != u32::MAX).then_some(raw_console);
    Some(LocalSessionContract {
        computer_name,
        sandbox_sid,
        active_console_session_id,
    })
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut len: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut len,
        );
        RegCloseKey(hkey);
        (rc == ERROR_SUCCESS && reg_type == REG_DWORD).then_some(data)
    }
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        );
        if rc != ERROR_SUCCESS || byte_len == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let rc2 = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        );
        RegCloseKey(hkey);
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        Some(from_wide_slice(&buf))
    }
}

fn write_reg_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = null_mut();
    unsafe {
        let rc = RegCreateKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("reg_create_failed_{rc}"));
        }
        let rc2 = RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);
        if rc2 != ERROR_SUCCESS {
            return Err(format!("reg_set_dword_failed_{rc2}"));
        }
        Ok(())
    }
}

fn write_reg_sz(root: HKEY, subkey: &str, value_name: &str, value: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let data_w = to_wide(value);
    let mut hkey: HKEY = null_mut();
    unsafe {
        let rc = RegCreateKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("reg_create_failed_{rc}"));
        }
        let rc2 = RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr().cast::<u8>(),
            (data_w.len() * std::mem::size_of::<u16>()) as u32,
        );
        RegCloseKey(hkey);
        if rc2 != ERROR_SUCCESS {
            return Err(format!("reg_set_sz_failed_{rc2}"));
        }
        Ok(())
    }
}

fn enumerate_wts_sessions() -> Vec<WtsSessionInfo> {
    let mut out = Vec::new();
    let mut ptr: *mut WTS_SESSION_INFOW = null_mut();
    let mut count: u32 = 0;
    unsafe {
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut ptr, &mut count) == 0
            || ptr.is_null()
        {
            return out;
        }
        let slice = std::slice::from_raw_parts(ptr, count as usize);
        for item in slice {
            let sid = item.SessionId;
            let state = WtsSessionState::from_raw(item.State);
            let username = query_wts_string(sid, WTSUserName);
            let domain = query_wts_string(sid, WTSDomainName);
            out.push(WtsSessionInfo {
                session_id: sid,
                state,
                username,
                domain,
            });
        }
        WTSFreeMemory(ptr.cast());
    }
    out
}

fn query_wts_string(session_id: u32, info_class: i32) -> String {
    let mut ptr: *mut u16 = null_mut();
    let mut bytes: u32 = 0;
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            info_class,
            &mut ptr,
            &mut bytes,
        ) == 0
            || ptr.is_null()
        {
            return String::new();
        }
        let text = from_wide_ptr(ptr);
        WTSFreeMemory(ptr.cast());
        text
    }
}

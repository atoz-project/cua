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

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NOT_ALL_ASSIGNED, ERROR_PRIVILEGE_NOT_HELD, ERROR_SHUTDOWN_IN_PROGRESS,
    ERROR_SHUTDOWN_IS_SCHEDULED, ERROR_SUCCESS, FILETIME, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LUID, LocalFree, STILL_ACTIVE, SetLastError,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
    GetTokenInformation, IsTokenRestricted, LUID_AND_ATTRIBUTES, LookupAccountNameW,
    LookupAccountSidW, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
    SE_SHUTDOWN_NAME, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SID_NAME_USE, SidTypeUser,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION_TYPE, TOKEN_GROUPS, TOKEN_LINKED_TOKEN,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevationType, TokenElevationTypeLimited,
    TokenGroups, TokenLinkedToken, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetPackageFullName;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSDomainName,
    WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
};
use windows_sys::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
    SHTDN_REASON_MINOR_OTHER, SHUTDOWN_FORCE_OTHERS, SHUTDOWN_FORCE_SELF, SHUTDOWN_GRACE_OVERRIDE,
    SHUTDOWN_HYBRID, SHUTDOWN_POWEROFF, SHUTDOWN_RESTART, SHUTDOWN_RESTART_BOOTOPTIONS,
    SHUTDOWN_RESTARTAPPS, SHUTDOWN_SOFT_REBOOT,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_READOBJECTS, GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use crate::engine::SystemOps;
use crate::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use crate::platform::{
    TtlScheduleStatus, WIN_ERROR_ACCESS_DENIED, WIN_ERROR_NOT_ALL_ASSIGNED,
    WIN_ERROR_PRIVILEGE_NOT_HELD, WIN_ERROR_SHUTDOWN_IN_PROGRESS, WIN_ERROR_SHUTDOWN_IS_SCHEDULED,
    WIN_SHTDN_REASON_FLAG_PLANNED, WIN_SHTDN_REASON_MAJOR_APPLICATION,
    WIN_SHTDN_REASON_MINOR_OTHER, WIN_SHUTDOWN_FORCE_OTHERS, WIN_SHUTDOWN_FORCE_SELF,
    WIN_SHUTDOWN_GRACE_OVERRIDE, WIN_SHUTDOWN_HYBRID, WIN_SHUTDOWN_POWEROFF, WIN_SHUTDOWN_RESTART,
    WIN_SHUTDOWN_RESTART_BOOTOPTIONS, WIN_SHUTDOWN_RESTARTAPPS, WIN_SHUTDOWN_SOFT_REBOOT,
    WIN_STATUS_BUFFER_TOO_SMALL, WIN_STATUS_INFO_LENGTH_MISMATCH, WIN_TTL_SHUTDOWN_MESSAGE,
    WinCmdlineQuery, WinLocalShutdownApi, WinPrivilegeEnableError, WinSessionLookup,
    WinSpacesdProbe, classify_win_cmdline_error_status, classify_win_pid_query_failure,
    classify_win_schedule_ttl_exit, classify_win_session_lookup, classify_win_shutdown_now_exit,
    classify_win_spacesd_probe, execute_win_grace_override_shutdown, format_win_boot_identifier,
};
use crate::session::{
    EXPECTED_SESSION_ACCOUNT, ExplorerCandidate, ForegroundDesktopInfo, LOCAL_ADMIN_SID,
    LocalSessionContract, SessionProbe, SessionProbeOutcome, SessionProcessInfo, SetupState,
    VerifiedSession, WinlogonHint, WtsSessionInfo, WtsSessionState, is_setup_check_exe,
    is_valid_local_sandbox_sid, select_interactive_session,
};
use crate::state::write_bytes_atomic;
use crate::tasks::{
    TASK_EXPIRE, TASK_SPACESD, TASK_TSCON_RECOVER, encode_utf16le_bom, expire_task_xml,
    format_utc_iso8601, spacesd_task_xml, tscon_recover_task_xml,
};

// Compile-time cross-check ensuring every Win32 constant mirrored in
// `platform/mod.rs` matches the exact Windows SDK (`windows-sys`) definition.
const _: () = {
    assert!(WIN_ERROR_SHUTDOWN_IS_SCHEDULED as u32 == ERROR_SHUTDOWN_IS_SCHEDULED);
    assert!(WIN_ERROR_SHUTDOWN_IN_PROGRESS == ERROR_SHUTDOWN_IN_PROGRESS);
    assert!(WIN_ERROR_ACCESS_DENIED == ERROR_ACCESS_DENIED);
    assert!(WIN_ERROR_PRIVILEGE_NOT_HELD == ERROR_PRIVILEGE_NOT_HELD);
    assert!(WIN_ERROR_NOT_ALL_ASSIGNED == ERROR_NOT_ALL_ASSIGNED);
    assert!(WIN_SHUTDOWN_FORCE_OTHERS == SHUTDOWN_FORCE_OTHERS);
    assert!(WIN_SHUTDOWN_FORCE_SELF == SHUTDOWN_FORCE_SELF);
    assert!(WIN_SHUTDOWN_RESTART == SHUTDOWN_RESTART);
    assert!(WIN_SHUTDOWN_POWEROFF == SHUTDOWN_POWEROFF);
    assert!(WIN_SHUTDOWN_GRACE_OVERRIDE == SHUTDOWN_GRACE_OVERRIDE);
    assert!(WIN_SHUTDOWN_RESTARTAPPS == SHUTDOWN_RESTARTAPPS);
    assert!(WIN_SHUTDOWN_HYBRID == SHUTDOWN_HYBRID);
    assert!(WIN_SHUTDOWN_RESTART_BOOTOPTIONS == SHUTDOWN_RESTART_BOOTOPTIONS);
    assert!(WIN_SHUTDOWN_SOFT_REBOOT == SHUTDOWN_SOFT_REBOOT);
    assert!(WIN_SHTDN_REASON_MAJOR_APPLICATION == SHTDN_REASON_MAJOR_APPLICATION);
    assert!(WIN_SHTDN_REASON_MINOR_OTHER == SHTDN_REASON_MINOR_OTHER);
    assert!(WIN_SHTDN_REASON_FLAG_PLANNED == SHTDN_REASON_FLAG_PLANNED);
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS: u32 = 90;

/// Protected SDDL granting Full Access ONLY to `SYSTEM` (`SY`) and `Administrators` (`BA`).
const SDDL_SYSTEM_ADMIN_ONLY: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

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
        let (explorers, session_procs) = enumerate_session_processes_and_explorers();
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

    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        let mut found = Vec::new();
        let mut seen_pids = BTreeSet::new();
        for proc in enumerate_processes() {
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
        found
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

    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<(), String> {
        self.schedule_ttl_shutdown_checked(delay_secs).map(|_| ())
    }

    fn schedule_ttl_shutdown_checked(&self, delay_secs: u64) -> Result<TtlScheduleStatus, String> {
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

    fn shutdown_now(&self) -> Result<(), String> {
        let shutdown = system32_exe("shutdown.exe");
        let code = run_hidden(
            &shutdown,
            &["/s", "/t", "0", "/f", "/c", WIN_TTL_SHUTDOWN_MESSAGE],
        )?;
        classify_win_shutdown_now_exit(code)
    }

    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        execute_win_grace_override_shutdown(&RealWinLocalShutdownApi)
    }

    fn current_boot_id(&self) -> Option<String> {
        query_current_boot_id()
    }
}

fn query_current_boot_id() -> Option<String> {
    // `SYSTEM_BOOT_ENVIRONMENT_INFORMATION` begins with the 16-byte kernel
    // `BootIdentifier` GUID (fresh per boot, immune to NTP wall-clock jumps),
    // followed by `FIRMWARE_TYPE` and `BootFlags` (32 bytes on x64).
    let mut buf = vec![0u8; 32];
    let mut needed: u32 = 0;
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut needed,
        )
    };
    if status == 0 {
        return format_win_boot_identifier(&buf);
    }
    if (status == WIN_STATUS_INFO_LENGTH_MISMATCH || status == WIN_STATUS_BUFFER_TOO_SMALL)
        && (16..=4096).contains(&needed)
    {
        buf.resize(needed as usize, 0);
        let status2 = unsafe {
            NtQuerySystemInformation(
                SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status2 == 0 {
            return format_win_boot_identifier(&buf);
        }
    }
    None
}

struct RealWinLocalShutdownApi;

impl WinLocalShutdownApi for RealWinLocalShutdownApi {
    type Token = HANDLE;
    type Luid = LUID;
    type PrevState = TOKEN_PRIVILEGES;

    fn open_current_process_token(&self) -> Result<Self::Token, u32> {
        let mut token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is closed
        // unconditionally by `close_token`.
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        };
        if ok == 0 || token.is_null() {
            Err(unsafe { GetLastError() })
        } else {
            Ok(token)
        }
    }

    fn lookup_local_shutdown_luid(&self) -> Result<Self::Luid, u32> {
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: `null()` scopes privilege lookup to the local computer only;
        // `SE_SHUTDOWN_NAME` is a static NUL-terminated UTF-16 string.
        let ok = unsafe { LookupPrivilegeValueW(null(), SE_SHUTDOWN_NAME, &mut luid) };
        if ok == 0 {
            Err(unsafe { GetLastError() })
        } else {
            Ok(luid)
        }
    }

    fn enable_privilege(
        &self,
        token: &Self::Token,
        luid: Self::Luid,
    ) -> Result<Option<Self::PrevState>, WinPrivilegeEnableError> {
        let new_state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut prev_state: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
        let mut prev_len: u32 = 0;
        // SAFETY: `token` has `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`; both
        // `new_state` and `prev_state` hold 1 `LUID_AND_ATTRIBUTES` entry.
        let (ok, err) = unsafe {
            SetLastError(ERROR_SUCCESS);
            let ok = AdjustTokenPrivileges(
                *token,
                0,
                &new_state,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut prev_state,
                &mut prev_len,
            );
            let err = GetLastError();
            (ok, err)
        };
        if ok == 0 {
            return Err(WinPrivilegeEnableError::Win32(err));
        }
        if err == ERROR_NOT_ALL_ASSIGNED {
            return Err(WinPrivilegeEnableError::NotAllAssigned);
        }
        if err != ERROR_SUCCESS {
            return Err(WinPrivilegeEnableError::Win32(err));
        }
        match prev_state.PrivilegeCount {
            0 => Ok(None),
            1 => Ok(Some(prev_state)),
            _ => Err(WinPrivilegeEnableError::Win32(ERROR_INSUFFICIENT_BUFFER)),
        }
    }

    fn initiate_local_shutdown(
        &self,
        message: &str,
        grace_period_secs: u32,
        flags: u32,
        reason: u32,
    ) -> u32 {
        let msg_w = to_wide(message);
        // SAFETY: `null()` restricts shutdown strictly to the local computer
        // (never an external device); `msg_w` is NUL-terminated UTF-16.
        // `InitiateShutdownW` returns a Win32 error code directly (`0 == ERROR_SUCCESS`).
        unsafe { InitiateShutdownW(null(), msg_w.as_ptr(), grace_period_secs, flags, reason) }
    }

    fn restore_privilege(&self, token: &Self::Token, prev: &Self::PrevState) -> Result<(), u32> {
        // SAFETY: `prev` holds the single-entry `PreviousState` captured by
        // `enable_privilege` on this same token handle.
        let (ok, err) = unsafe {
            SetLastError(ERROR_SUCCESS);
            let ok = AdjustTokenPrivileges(*token, 0, prev, 0, null_mut(), null_mut());
            let err = GetLastError();
            (ok, err)
        };
        if ok == 0 || err != ERROR_SUCCESS {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn close_token(&self, token: Self::Token) {
        // SAFETY: `token` was opened by `OpenProcessToken` and is closed once.
        unsafe {
            CloseHandle(token);
        }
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

struct EnumeratedProcess {
    pid: u32,
    parent_pid: u32,
    exe_name: String,
}

fn enumerate_processes() -> Vec<EnumeratedProcess> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                out.push(EnumeratedProcess {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    exe_name: from_wide_slice(&entry.szExeFile),
                });
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn process_session_id(pid: u32) -> Option<u32> {
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    (ok != 0).then_some(sid)
}

fn enumerate_session_processes_and_explorers() -> (Vec<ExplorerCandidate>, Vec<SessionProcessInfo>)
{
    let win_dir = std::env::var_os("SystemRoot")
        .map(|s| PathBuf::from(s).join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
    let expected_explorer = win_dir.to_string_lossy().to_ascii_lowercase();

    let mut explorers = Vec::new();
    let mut procs = Vec::new();
    for proc in enumerate_processes() {
        let Some(sid) = process_session_id(proc.pid) else {
            continue;
        };
        if sid < 1 {
            continue;
        }
        if proc.exe_name.eq_ignore_ascii_case("explorer.exe")
            && let Some(cand) = inspect_explorer_process(proc.pid, sid, &expected_explorer)
        {
            explorers.push(cand);
        }
        if is_setup_check_exe(&proc.exe_name) {
            procs.push(inspect_session_process_info(proc.pid, sid, proc.exe_name));
        }
    }
    (explorers, procs)
}

fn inspect_session_process_info(pid: u32, session_id: u32, exe_name: String) -> SessionProcessInfo {
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            return SessionProcessInfo {
                pid,
                session_id,
                exe_name,
                image_path: None,
                package_full_name: None,
                command_line: None,
            };
        }
        let image_path = query_full_image_name(proc);
        let package_full_name = query_process_package_full_name(proc);
        let command_line = query_process_command_line(proc).into_option();
        CloseHandle(proc);
        SessionProcessInfo {
            pid,
            session_id,
            exe_name,
            image_path,
            package_full_name,
            command_line,
        }
    }
}

fn query_input_desktop_name() -> Option<String> {
    unsafe {
        let hdesk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if hdesk.is_null() {
            return None;
        }
        let mut needed: u32 = 0;
        GetUserObjectInformationW(hdesk.cast(), UOI_NAME, null_mut(), 0, &mut needed);
        let name = if needed > 0 {
            let mut buf = vec![0u16; (needed as usize).div_ceil(2)];
            if GetUserObjectInformationW(
                hdesk.cast(),
                UOI_NAME,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ) != 0
            {
                Some(from_wide_slice(&buf))
            } else {
                None
            }
        } else {
            None
        };
        CloseDesktop(hdesk);
        name
    }
}

fn query_foreground_window_process(session_id: u32) -> Option<SessionProcessInfo> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return None;
        }
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            return None;
        }
        let image_path = query_full_image_name(proc);
        let package_full_name = query_process_package_full_name(proc);
        let command_line = query_process_command_line(proc).into_option();
        CloseHandle(proc);
        let exe_name = image_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Some(SessionProcessInfo {
            pid,
            session_id,
            exe_name,
            image_path,
            package_full_name,
            command_line,
        })
    }
}

fn inspect_explorer_process(
    pid: u32,
    session_id: u32,
    expected_explorer_lower: &str,
) -> Option<ExplorerCandidate> {
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            return None;
        }

        let Some(path) = query_full_image_name(proc) else {
            CloseHandle(proc);
            return None;
        };
        if crate::ops::normalize_exe_path(&path)
            != crate::ops::normalize_exe_path(expected_explorer_lower)
        {
            CloseHandle(proc);
            return None;
        }

        let mut token: HANDLE = null_mut();
        if OpenProcessToken(proc, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            CloseHandle(proc);
            return None;
        }

        let owner = query_token_user(token);
        let is_local_admin = token_is_local_admin(token);

        CloseHandle(token);
        CloseHandle(proc);

        let (owner_username, owner_domain, owner_sid) = owner?;
        Some(ExplorerCandidate {
            pid,
            session_id,
            owner_username,
            owner_domain,
            owner_sid,
            is_local_admin,
        })
    }
}

unsafe fn process_confirmed_exited(proc: HANDLE) -> bool {
    let mut exit_code: u32 = 0;
    unsafe { GetExitCodeProcess(proc, &mut exit_code) != 0 && exit_code != STILL_ACTIVE as u32 }
}

unsafe fn query_process_parent_pid(proc: HANDLE, expected_pid: u32) -> Option<u32> {
    let mut info: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            proc,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut info as *mut ProcessBasicInformation).cast(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut returned,
        )
    };
    if status != 0 || info.unique_process_id != expected_pid as usize {
        return None;
    }
    let ppid = u32::try_from(info.inherited_from_unique_process_id).ok()?;
    (ppid != 0).then_some(ppid)
}

fn inspect_live_spacesd_process(
    pid: u32,
    snapshot_parent_pid: Option<u32>,
    session_id: u32,
) -> Option<LiveSpacesdProcess> {
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            return classify_win_pid_query_failure(pid, session_id, err);
        }
        // Skip already-terminated processes whose handle is still open in a parent
        // (e.g., an exited encoder-probe child before try_wait() reaps it).
        if process_confirmed_exited(proc) {
            CloseHandle(proc);
            return None;
        }
        // Cross-check parent PID directly from the opened process handle against
        // the ToolHelp32 snapshot so PID recycling between snapshot and OpenProcess
        // cannot spoof parent provenance.
        let handle_parent_pid = query_process_parent_pid(proc, pid);
        let exe_path = query_full_image_name(proc);
        let creation_time_100ns = query_process_creation_time(proc);
        let cmdline = query_process_command_line(proc);
        let mut token: HANDLE = null_mut();
        let owner_sid = if OpenProcessToken(proc, TOKEN_QUERY, &mut token) != 0 && !token.is_null()
        {
            let sid = query_token_user_sid_only(token);
            CloseHandle(token);
            sid
        } else {
            None
        };
        // Re-check after reading PEB/cmdline so a process torn down mid-inspection
        // is not reported as a live process with missing command-line metadata.
        let confirmed_exited = process_confirmed_exited(proc);
        CloseHandle(proc);

        classify_win_spacesd_probe(WinSpacesdProbe {
            pid,
            session_id,
            snapshot_parent_pid,
            handle_parent_pid,
            confirmed_exited,
            exe_path,
            creation_time_100ns,
            owner_sid,
            cmdline,
        })
    }
}

unsafe fn query_process_creation_time(proc: HANDLE) -> Option<u64> {
    let mut create: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetProcessTimes(proc, &mut create, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some((u64::from(create.dwHighDateTime) << 32) | u64::from(create.dwLowDateTime))
}

unsafe fn query_process_package_full_name(proc: HANDLE) -> Option<String> {
    let mut len: u32 = 0;
    let rc = unsafe { GetPackageFullName(proc, &mut len, null_mut()) };
    if rc != ERROR_INSUFFICIENT_BUFFER || len == 0 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    let rc2 = unsafe { GetPackageFullName(proc, &mut len, buf.as_mut_ptr()) };
    if rc2 != ERROR_SUCCESS {
        return None;
    }
    Some(from_wide_slice(&buf))
}

unsafe fn query_process_command_line(proc: HANDLE) -> WinCmdlineQuery {
    let mut needed: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            proc,
            PROCESS_COMMAND_LINE_INFORMATION,
            null_mut(),
            0,
            &mut needed,
        )
    };
    if status != WIN_STATUS_BUFFER_TOO_SMALL && status != WIN_STATUS_INFO_LENGTH_MISMATCH {
        return classify_win_cmdline_error_status(status);
    }
    if needed < std::mem::size_of::<UnicodeString>() as u32 || needed > 128 * 1024 {
        return WinCmdlineQuery::Unavailable;
    }
    let mut buf = vec![0u8; needed as usize];
    let status2 = unsafe {
        NtQueryInformationProcess(
            proc,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if status2 != 0 {
        return classify_win_cmdline_error_status(status2);
    }
    let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || us.length == 0 {
        return WinCmdlineQuery::Unavailable;
    }
    let unit_count = (us.length as usize) / 2;
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, unit_count) };
    WinCmdlineQuery::Available(OsString::from_wide(slice).to_string_lossy().into_owned())
}

unsafe fn query_full_image_name(proc: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok =
        unsafe { QueryFullProcessImageNameW(proc, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0 && len > 0).then(|| {
        OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned()
    })
}

unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut str_ptr: *mut u16 = null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut str_ptr) };
    if ok == 0 || str_ptr.is_null() {
        return None;
    }
    let s = unsafe { from_wide_ptr(str_ptr) };
    unsafe { LocalFree(str_ptr.cast()) };
    Some(s)
}

unsafe fn lookup_account_sid(sid: PSID) -> Option<(String, String)> {
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_kind: SID_NAME_USE = 0;
    unsafe {
        LookupAccountSidW(
            null(),
            sid,
            null_mut(),
            &mut name_len,
            null_mut(),
            &mut dom_len,
            &mut use_kind,
        );
    }
    if name_len == 0 {
        return None;
    }
    let mut name_buf = vec![0u16; name_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if ok == 0 {
        return None;
    }
    Some((from_wide_slice(&name_buf), from_wide_slice(&dom_buf)))
}

unsafe fn query_token_user_sid_only(token: HANDLE) -> Option<String> {
    let mut needed: u32 = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    unsafe { sid_to_string(user.User.Sid) }
}

unsafe fn query_token_user(token: HANDLE) -> Option<(String, String, String)> {
    let mut needed: u32 = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid_str = unsafe { sid_to_string(user.User.Sid) }?;
    let (name, domain) = unsafe { lookup_account_sid(user.User.Sid) }?;
    Some((name, domain, sid_str))
}

unsafe fn token_is_local_admin(token: HANDLE) -> bool {
    if unsafe { IsTokenRestricted(token) } != 0 {
        return false;
    }
    // 1. Direct enabled BUILTIN\Administrators membership (elevated or UAC-disabled token).
    if unsafe { token_has_group_sid_with_mask(token, LOCAL_ADMIN_SID, SE_GROUP_ENABLED) } {
        return true;
    }
    // 2. UAC split token (e.g., standard medium-integrity explorer.exe): verify
    // TokenElevationTypeLimited and inspect TokenLinkedToken for enabled admin SID.
    let mut elev_type: TOKEN_ELEVATION_TYPE = 0;
    let mut needed: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevationType,
            (&mut elev_type as *mut TOKEN_ELEVATION_TYPE).cast(),
            std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut needed,
        )
    };
    if ok == 0 || elev_type != TokenElevationTypeLimited {
        return false;
    }
    let mut linked: TOKEN_LINKED_TOKEN = unsafe { std::mem::zeroed() };
    let mut linked_needed: u32 = 0;
    let linked_ok = unsafe {
        GetTokenInformation(
            token,
            TokenLinkedToken,
            (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut linked_needed,
        )
    };
    if linked_ok != 0 && !linked.LinkedToken.is_null() {
        let is_admin = unsafe {
            IsTokenRestricted(linked.LinkedToken) == 0
                && token_has_group_sid_with_mask(
                    linked.LinkedToken,
                    LOCAL_ADMIN_SID,
                    SE_GROUP_ENABLED,
                )
        };
        unsafe { CloseHandle(linked.LinkedToken) };
        return is_admin;
    }
    // Without SeTcbPrivilege (e.g. non-SYSTEM probe), a non-restricted Limited
    // UAC split token carries S-1-5-32-544 with SE_GROUP_USE_FOR_DENY_ONLY.
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    if err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD {
        return unsafe {
            token_has_group_sid_with_mask(token, LOCAL_ADMIN_SID, SE_GROUP_USE_FOR_DENY_ONLY)
        };
    }
    false
}

unsafe fn token_has_group_sid_with_mask(token: HANDLE, target_sid: &str, attr_mask: u32) -> bool {
    let mut needed: u32 = 0;
    unsafe { GetTokenInformation(token, TokenGroups, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return false;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    let groups = unsafe { &*(buf.as_ptr().cast::<TOKEN_GROUPS>()) };
    let count = groups.GroupCount as usize;
    let first: *const SID_AND_ATTRIBUTES = groups.Groups.as_ptr();
    for i in 0..count {
        let entry = unsafe { &*first.add(i) };
        if (entry.Attributes & attr_mask) == 0 {
            continue;
        }
        if let Some(sid) = unsafe { sid_to_string(entry.Sid) }
            && sid.eq_ignore_ascii_case(target_sid)
        {
            return true;
        }
    }
    false
}

/// Atomically creates `dir` with a protected SDDL `SECURITY_ATTRIBUTES` (zero
/// world-readable window!), or when it already exists opens it with
/// `FILE_FLAG_OPEN_REPARSE_POINT`, rejects NTFS junctions/symlinks, verifies
/// ownership is `SYSTEM` (`S-1-5-18`) or `Administrators` (`S-1-5-32-544`),
/// and sets the protected DACL directly by handle (`SetSecurityInfo`).
fn ensure_dir_secure_no_reparse(dir: &Path, sddl: &str) -> Result<(), String> {
    let sddl_w = to_wide(sddl);
    let path_w: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err("convert_sddl_failed".into());
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let created = CreateDirectoryW(path_w.as_ptr(), &sa);
        let create_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        LocalFree(sd.cast());

        if created == 0 && create_err != ERROR_ALREADY_EXISTS {
            return Err(format!("create_secure_dir_failed_{create_err}"));
        }
    }
    // Always open handle with OPEN_REPARSE_POINT, verify not a junction, verify
    // trusted owner, and apply protected DACL by handle!
    lock_existing_path_by_handle(dir, sddl)
}

fn lock_existing_path_by_handle(path: &Path, sddl: &str) -> Result<(), String> {
    let sddl_w = to_wide(sddl);
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let handle = CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err("open_handle_for_acl_failed".into());
        }

        // Refuse junctions / symlinks / reparse points!
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(handle, &mut info) == 0 {
            CloseHandle(handle);
            return Err("get_file_info_failed".into());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            CloseHandle(handle);
            return Err("reparse_point_refused".into());
        }

        // Verify owner is SYSTEM (`S-1-5-18`) or BUILTIN\Administrators (`S-1-5-32-544`),
        // preventing unprivileged pre-creation attacks under C:\ProgramData.
        let mut owner_sid: PSID = null_mut();
        let mut owner_sd: PSECURITY_DESCRIPTOR = null_mut();
        let owner_rc = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut owner_sd,
        );
        if owner_rc != ERROR_SUCCESS || owner_sid.is_null() {
            if !owner_sd.is_null() {
                LocalFree(owner_sd.cast());
            }
            CloseHandle(handle);
            return Err(format!("get_owner_failed_{owner_rc}"));
        }
        let owner_str = sid_to_string(owner_sid);
        if !owner_sd.is_null() {
            LocalFree(owner_sd.cast());
        }
        let trusted_owner = owner_str.as_deref().is_some_and(|s| {
            s == "S-1-5-18"
                || s == LOCAL_ADMIN_SID
                || (s.starts_with("S-1-5-21-") && s.ends_with("-500"))
        });
        if !trusted_owner {
            CloseHandle(handle);
            return Err("untrusted_path_owner_refused".into());
        }

        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
            || sd.is_null()
        {
            CloseHandle(handle);
            return Err("convert_sddl_failed".into());
        }

        let mut dacl_present: i32 = 0;
        let mut p_dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: i32 = 0;
        if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted) == 0
            || dacl_present == 0
            || p_dacl.is_null()
        {
            LocalFree(sd.cast());
            CloseHandle(handle);
            return Err("extract_dacl_failed".into());
        }

        let set_rc = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            p_dacl,
            null_mut(),
        );
        LocalFree(sd.cast());
        CloseHandle(handle);

        if set_rc != ERROR_SUCCESS {
            return Err(format!("set_security_info_failed_{set_rc}"));
        }

        Ok(())
    }
}

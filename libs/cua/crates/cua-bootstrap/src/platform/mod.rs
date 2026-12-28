// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Platform-native OS adapters (Windows native APIs; non-Windows fallback stubs
//! for library compilation and Linux tests) plus pure cross-platform Windows
//! process-probe classification helpers.

#[cfg(windows)]
pub mod win;

#[cfg(not(windows))]
pub mod stub;

use crate::ops::{
    LiveSpacesdProcess, ProcessIdentity, extract_spacesd_join_args, is_bare_exe_cmdline,
};

/// Win32 `ERROR_INVALID_PARAMETER` (87): returned by `OpenProcess` /
/// `ProcessIdToSessionId` when `PsLookupProcessByProcessId` reports
/// `STATUS_INVALID_CID` because the PID no longer exists.
pub const WIN_ERROR_INVALID_PARAMETER: u32 = 87;

/// NTSTATUS `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
pub const WIN_STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;

/// NTSTATUS `STATUS_INFO_LENGTH_MISMATCH` (`0xC0000004`).
pub const WIN_STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

/// NTSTATUS `STATUS_PROCESS_IS_TERMINATING` (`0xC000010A`): returned by
/// `NtQueryInformationProcess(ProcessCommandLineInformation)` while NT
/// `PspExitProcess` is tearing down an irreversibly exiting process before
/// `GetExitCodeProcess` flips away from `STILL_ACTIVE`.
pub const WIN_STATUS_PROCESS_IS_TERMINATING: i32 = 0xC000_010A_u32 as i32;

/// Win32 `ERROR_SHUTDOWN_IS_SCHEDULED` (1190): a timed shutdown is already
/// pending, so `shutdown.exe /s /t 0 /f` was rejected without initiating an
/// immediate shutdown.
pub const WIN_ERROR_SHUTDOWN_IS_SCHEDULED: i32 = 1190;

/// Win32 `ERROR_SHUTDOWN_IN_PROGRESS` (1115): a system shutdown is already
/// actively in progress.
pub const WIN_ERROR_SHUTDOWN_IN_PROGRESS: u32 = 1115;

/// Win32 `ERROR_ACCESS_DENIED` (5).
pub const WIN_ERROR_ACCESS_DENIED: u32 = 5;

/// Win32 `ERROR_PRIVILEGE_NOT_HELD` (1314).
pub const WIN_ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;

/// Win32 `ERROR_NOT_ALL_ASSIGNED` (1300): returned via `GetLastError` after
/// `AdjustTokenPrivileges` when a requested privilege is not present on the token.
pub const WIN_ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

/// Stable error code returned by `shutdown_now()` when `shutdown.exe /s /t 0 /f`
/// fails with `ERROR_SHUTDOWN_IS_SCHEDULED` (`1190`).
pub const WIN_SHUTDOWN_BLOCKED_1190_ERR: &str = "shutdown_now_blocked_by_scheduled_shutdown_1190";

/// Shutdown reason comment attached to Cua TTL poweroff requests.
pub const WIN_TTL_SHUTDOWN_MESSAGE: &str = "cua: sandbox TTL reached";

/// `dwGracePeriod` passed to `InitiateShutdownW` with `SHUTDOWN_GRACE_OVERRIDE`
/// (Microsoft's API contract requires `0` whenever `SHUTDOWN_GRACE_OVERRIDE` is set).
pub const WIN_INITIATE_SHUTDOWN_GRACE_PERIOD_SECS: u32 = 0;

/// Win32 `SHUTDOWN_FORCE_OTHERS` (`0x0000_0001`): forcefully log off other sessions.
pub const WIN_SHUTDOWN_FORCE_OTHERS: u32 = 0x0000_0001;

/// Win32 `SHUTDOWN_FORCE_SELF` (`0x0000_0002`): forcefully log off originating session.
pub const WIN_SHUTDOWN_FORCE_SELF: u32 = 0x0000_0002;

/// Win32 `SHUTDOWN_RESTART` (`0x0000_0004`): forbidden for TTL expiry (never reboot).
pub const WIN_SHUTDOWN_RESTART: u32 = 0x0000_0004;

/// Win32 `SHUTDOWN_POWEROFF` (`0x0000_0008`): shut down and power off.
pub const WIN_SHUTDOWN_POWEROFF: u32 = 0x0000_0008;

/// Win32 `SHUTDOWN_GRACE_OVERRIDE` (`0x0000_0020`): override a pending scheduled
/// shutdown's grace period so the local computer shuts down immediately.
pub const WIN_SHUTDOWN_GRACE_OVERRIDE: u32 = 0x0000_0020;

/// Win32 `SHUTDOWN_RESTARTAPPS` (`0x0000_0080`): forbidden for TTL expiry.
pub const WIN_SHUTDOWN_RESTARTAPPS: u32 = 0x0000_0080;

/// Win32 `SHUTDOWN_HYBRID` (`0x0000_0200`): forbidden for TTL expiry.
pub const WIN_SHUTDOWN_HYBRID: u32 = 0x0000_0200;

/// Win32 `SHUTDOWN_RESTART_BOOTOPTIONS` (`0x0000_0400`): forbidden for TTL expiry.
pub const WIN_SHUTDOWN_RESTART_BOOTOPTIONS: u32 = 0x0000_0400;

/// Win32 `SHUTDOWN_SOFT_REBOOT` (`0x0000_0800`): forbidden for TTL expiry.
pub const WIN_SHUTDOWN_SOFT_REBOOT: u32 = 0x0000_0800;

/// Narrowed `InitiateShutdownW` flags for verified expired project-owned TTL
/// countdown override: immediate forced poweroff, overriding pending grace
/// period, with ZERO reboot or hybrid-shutdown bits.
pub const WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS: u32 = WIN_SHUTDOWN_POWEROFF
    | WIN_SHUTDOWN_FORCE_OTHERS
    | WIN_SHUTDOWN_FORCE_SELF
    | WIN_SHUTDOWN_GRACE_OVERRIDE;

/// Win32 `SHTDN_REASON_MAJOR_APPLICATION` (`0x0004_0000`).
pub const WIN_SHTDN_REASON_MAJOR_APPLICATION: u32 = 0x0004_0000;

/// Win32 `SHTDN_REASON_MINOR_OTHER` (`0x0000_0000`).
pub const WIN_SHTDN_REASON_MINOR_OTHER: u32 = 0x0000_0000;

/// Win32 `SHTDN_REASON_FLAG_PLANNED` (`0x8000_0000`).
pub const WIN_SHTDN_REASON_FLAG_PLANNED: u32 = 0x8000_0000;

/// Planned application shutdown reason passed to `InitiateShutdownW`.
pub const WIN_INITIATE_SHUTDOWN_REASON: u32 = WIN_SHTDN_REASON_MAJOR_APPLICATION
    | WIN_SHTDN_REASON_MINOR_OTHER
    | WIN_SHTDN_REASON_FLAG_PLANNED;

/// Outcome of arming the monotonic OS TTL countdown (`shutdown.exe /s /t <delay> /f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlScheduleStatus {
    /// This invocation created the pending OS shutdown countdown (`exit 0`).
    Scheduled,
    /// A shutdown countdown was already pending (`ERROR_SHUTDOWN_IS_SCHEDULED`,
    /// `1190`). Tolerated for crash-recovery idempotency, but NOT treated as a
    /// proven project-owned countdown for grace-period override.
    AlreadyScheduled,
}

/// Failure enabling `SeShutdownPrivilege` on the current process token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinPrivilegeEnableError {
    /// `AdjustTokenPrivileges` returned `TRUE` with `GetLastError() == ERROR_NOT_ALL_ASSIGNED` (1300).
    NotAllAssigned,
    /// `AdjustTokenPrivileges` failed with another Win32 error code.
    Win32(u32),
}

/// Thin Win32 syscall boundary for narrowed local `InitiateShutdownW` grace
/// override (`platform/win.rs` supplies the native implementation).
pub trait WinLocalShutdownApi {
    type Token;
    type Luid: Copy;
    type PrevState;

    /// Opens the current process token with `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`.
    fn open_current_process_token(&self) -> Result<Self::Token, u32>;

    /// Resolves the local `SeShutdownPrivilege` LUID (`lpSystemName = NULL`).
    fn lookup_local_shutdown_luid(&self) -> Result<Self::Luid, u32>;

    /// Enables `SeShutdownPrivilege` and captures its `PreviousState`.
    /// Returns `Ok(Some(prev))` when the privilege changed and must be restored,
    /// or `Ok(None)` when it was already enabled (`PreviousState.PrivilegeCount == 0`).
    fn enable_privilege(
        &self,
        token: &Self::Token,
        luid: Self::Luid,
    ) -> Result<Option<Self::PrevState>, WinPrivilegeEnableError>;

    /// Invokes `InitiateShutdownW(NULL, message, grace_period_secs, flags, reason)`
    /// strictly against the local machine and returns the raw Win32 status code.
    fn initiate_local_shutdown(
        &self,
        message: &str,
        grace_period_secs: u32,
        flags: u32,
        reason: u32,
    ) -> u32;

    /// Restores the exact `PreviousState` captured by `enable_privilege`.
    fn restore_privilege(&self, token: &Self::Token, prev: &Self::PrevState) -> Result<(), u32>;

    /// Closes the process token handle.
    fn close_token(&self, token: Self::Token);
}

/// Result of querying a live Windows process's command line via
/// `NtQueryInformationProcess(ProcessCommandLineInformation)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinCmdlineQuery {
    /// Command line read cleanly from the live process.
    Available(String),
    /// NT kernel explicitly reported `STATUS_PROCESS_IS_TERMINATING`.
    Terminating,
    /// Command line could not be read due to access denial, partial copy, or
    /// any other non-terminating error (caller must fail closed).
    Unavailable,
}

impl WinCmdlineQuery {
    pub fn into_option(self) -> Option<String> {
        match self {
            Self::Available(s) => Some(s),
            Self::Terminating | Self::Unavailable => None,
        }
    }
}

/// Raw metadata sampled from one opened Windows `cua-spacesd.exe` handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinSpacesdProbe {
    pub pid: u32,
    pub session_id: u32,
    pub snapshot_parent_pid: Option<u32>,
    pub handle_parent_pid: Option<u32>,
    pub confirmed_exited: bool,
    pub exe_path: Option<String>,
    pub creation_time_100ns: Option<u64>,
    pub owner_sid: Option<String>,
    pub cmdline: WinCmdlineQuery,
}

/// Fail-closed placeholder emitted whenever a `cua-spacesd.exe` process exists
/// in the process table but cannot be opened or queried cleanly.
pub fn inaccessible_spacesd_placeholder(pid: u32, session_id: u32) -> LiveSpacesdProcess {
    LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid,
            creation_time_100ns: 0,
            exe_path: String::new(),
            session_id,
            owner_sid: String::new(),
        },
        parent_pid: None,
        bare_exe_cmdline: false,
        join_machine_id: None,
        join_data_dir: None,
    }
}

/// Result of resolving a Windows `cua-spacesd.exe` process's WTS session ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinSessionLookup {
    /// Session ID resolved (including Session 0, which must still be inspected
    /// so `validate_live_spacesd` fails closed with `session_0_process`).
    Inspect(u32),
    /// `ProcessIdToSessionId` failed with a non-gone OS error; emit a
    /// fail-closed placeholder so inaccessible processes are never skipped.
    Placeholder(LiveSpacesdProcess),
    /// Process already exited (`ERROR_INVALID_PARAMETER`).
    Exited,
}

/// Classifies the outcome of `ProcessIdToSessionId(pid)` for a `cua-spacesd.exe`
/// candidate. Session 0 is never skipped.
pub fn classify_win_session_lookup(
    pid: u32,
    session_id: Option<u32>,
    os_error: u32,
) -> WinSessionLookup {
    match session_id {
        Some(sid) => WinSessionLookup::Inspect(sid),
        None => match classify_win_pid_query_failure(pid, 0, os_error) {
            Some(placeholder) => WinSessionLookup::Placeholder(placeholder),
            None => WinSessionLookup::Exited,
        },
    }
}

/// Classifies a Win32 error from `OpenProcess` or `ProcessIdToSessionId`.
///
/// Only `ERROR_INVALID_PARAMETER` (PID gone) is skipped (`None`); `ERROR_ACCESS_DENIED`,
/// `ERROR_PRIVILEGE_NOT_HELD`, and any ambiguous or unknown OS error emit a fail-closed
/// placeholder so inaccessible or foreign processes are never ignored.
pub fn classify_win_pid_query_failure(
    pid: u32,
    session_id: u32,
    os_error: u32,
) -> Option<LiveSpacesdProcess> {
    if os_error == WIN_ERROR_INVALID_PARAMETER {
        None
    } else {
        Some(inaccessible_spacesd_placeholder(pid, session_id))
    }
}

/// Maps a non-success `NtQueryInformationProcess(ProcessCommandLineInformation)`
/// status into `Terminating` (only on `STATUS_PROCESS_IS_TERMINATING`) or
/// `Unavailable` (fail closed on all other errors).
pub fn classify_win_cmdline_error_status(status: i32) -> WinCmdlineQuery {
    if status == WIN_STATUS_PROCESS_IS_TERMINATING {
        WinCmdlineQuery::Terminating
    } else {
        WinCmdlineQuery::Unavailable
    }
}

/// Formats the leading 16-byte `BootIdentifier` GUID from a raw
/// `SYSTEM_BOOT_ENVIRONMENT_INFORMATION` buffer into a stable lowercase hex
/// boot-session ID. Returns `None` if the buffer is too short or the GUID is
/// all zeros (fail-closed).
pub fn format_win_boot_identifier(raw_info: &[u8]) -> Option<String> {
    let guid = raw_info.get(..16)?;
    if guid.iter().all(|&b| b == 0) {
        return None;
    }
    Some(hex::encode(guid))
}

/// Classifies the exit code of `shutdown.exe /s /t <delay> /f` when arming the
/// monotonic OS TTL countdown backstop.
///
/// Only exit code `0` proves this invocation created the pending shutdown
/// (`TtlScheduleStatus::Scheduled`). Exit code `1190` (`ERROR_SHUTDOWN_IS_SCHEDULED`)
/// stays non-fatal for crash-recovery idempotency, but returns
/// `TtlScheduleStatus::AlreadyScheduled` so a pre-existing external shutdown is
/// never mistaken for a project-owned countdown.
pub fn classify_win_schedule_ttl_exit(exit_code: i32) -> Result<TtlScheduleStatus, String> {
    match exit_code {
        0 => Ok(TtlScheduleStatus::Scheduled),
        WIN_ERROR_SHUTDOWN_IS_SCHEDULED => Ok(TtlScheduleStatus::AlreadyScheduled),
        code => Err(format!("shutdown_schedule_exit_{code}")),
    }
}

/// Only the explicit Win32 scheduled-shutdown result permits ownership checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShutdownError {
    #[error("{WIN_SHUTDOWN_BLOCKED_1190_ERR}")]
    AlreadyScheduled,
    #[error("{0}")]
    Failed(String),
}

/// Classifies the exit code of `shutdown.exe /s /t 0 /f` for immediate TTL expiry.
///
/// Only exit code `0` confirms an immediate shutdown was accepted.
/// `ERROR_SHUTDOWN_IS_SCHEDULED` (`1190`) means a prior scheduled shutdown blocked
/// immediate execution and must NOT be reported as `Ok(())`. We never invoke
/// `shutdown.exe /a` (which cancels pending shutdowns without ownership checks).
pub fn classify_win_shutdown_now_exit(exit_code: i32) -> Result<(), ShutdownError> {
    match exit_code {
        0 => Ok(()),
        WIN_ERROR_SHUTDOWN_IS_SCHEDULED => Err(ShutdownError::AlreadyScheduled),
        code => Err(ShutdownError::Failed(format!("shutdown_now_exit_{code}"))),
    }
}

/// Classifies the raw Win32 status code returned directly by `InitiateShutdownW`
/// for the narrowed `SHUTDOWN_GRACE_OVERRIDE` path. Only `ERROR_SUCCESS` (`0`)
/// is treated as success.
pub fn classify_win_initiate_shutdown_override_result(win32_error: u32) -> Result<(), String> {
    match win32_error {
        0 => Ok(()),
        code if code == WIN_ERROR_SHUTDOWN_IS_SCHEDULED as u32 => {
            Err("shutdown_override_blocked_by_scheduled_shutdown_1190".into())
        }
        WIN_ERROR_SHUTDOWN_IN_PROGRESS => Err("shutdown_override_in_progress_1115".into()),
        WIN_ERROR_PRIVILEGE_NOT_HELD => Err("shutdown_override_privilege_not_held_1314".into()),
        WIN_ERROR_ACCESS_DENIED => Err("shutdown_override_access_denied_5".into()),
        code => Err(format!("shutdown_override_win32_{code}")),
    }
}

struct PrivilegeGuard<'a, A: WinLocalShutdownApi> {
    api: &'a A,
    token: Option<A::Token>,
    prev_state: Option<A::PrevState>,
}

impl<A: WinLocalShutdownApi> Drop for PrivilegeGuard<'_, A> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            if let Some(prev) = self.prev_state.take() {
                let _ = self.api.restore_privilege(&token, &prev);
            }
            self.api.close_token(token);
        }
    }
}

/// Executes the narrowed local `InitiateShutdownW` grace-period override:
/// 1. Opens the current process token (`TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`).
/// 2. Looks up and enables local `SeShutdownPrivilege`, failing closed on
///    `ERROR_NOT_ALL_ASSIGNED` (`1300`) or any Win32 error before invoking shutdown.
/// 3. Calls `InitiateShutdownW` strictly against the local machine (`NULL`) with
///    `dwGracePeriod = 0` and `SHUTDOWN_POWEROFF | SHUTDOWN_FORCE_OTHERS |
///    SHUTDOWN_FORCE_SELF | SHUTDOWN_GRACE_OVERRIDE` (never `shutdown /a`, never reboot).
/// 4. Unconditionally restores `SeShutdownPrivilege` to its exact previous state
///    (when modified) and closes the token handle before returning.
pub fn execute_win_grace_override_shutdown<A: WinLocalShutdownApi>(api: &A) -> Result<(), String> {
    let token = api
        .open_current_process_token()
        .map_err(|code| format!("shutdown_override_open_token_failed_{code}"))?;
    let mut guard = PrivilegeGuard {
        api,
        token: Some(token),
        prev_state: None,
    };

    let luid = api
        .lookup_local_shutdown_luid()
        .map_err(|code| format!("shutdown_override_lookup_privilege_failed_{code}"))?;

    let prev_state = {
        let tok = guard.token.as_ref().expect("token handle active");
        api.enable_privilege(tok, luid).map_err(|err| match err {
            WinPrivilegeEnableError::NotAllAssigned => {
                format!("shutdown_override_privilege_not_assigned_{WIN_ERROR_NOT_ALL_ASSIGNED}")
            }
            WinPrivilegeEnableError::Win32(code) => {
                format!("shutdown_override_adjust_privilege_failed_{code}")
            }
        })?
    };
    guard.prev_state = prev_state;

    let rc = api.initiate_local_shutdown(
        WIN_TTL_SHUTDOWN_MESSAGE,
        WIN_INITIATE_SHUTDOWN_GRACE_PERIOD_SECS,
        WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
        WIN_INITIATE_SHUTDOWN_REASON,
    );

    // Explicitly restore privilege and close handle before classifying errors;
    // `PrivilegeGuard::drop` remains as an unwind safety net.
    let restore_err = if let Some(token) = guard.token.take() {
        let err = match guard.prev_state.take() {
            Some(prev) => api.restore_privilege(&token, &prev).err(),
            None => None,
        };
        api.close_token(token);
        err
    } else {
        None
    };

    classify_win_initiate_shutdown_override_result(rc)?;
    if let Some(code) = restore_err {
        return Err(format!("shutdown_override_restore_privilege_failed_{code}"));
    }
    Ok(())
}

/// Converts a Windows handle probe into a [`LiveSpacesdProcess`] candidate.
///
/// Returns `None` only when the process is confirmed exited (`GetExitCodeProcess
/// != STILL_ACTIVE`) or explicitly terminating (`STATUS_PROCESS_IS_TERMINATING`).
/// Any unreadable metadata (`Unavailable` command line, missing exe/SID, or
/// snapshot-vs-handle parent PID mismatch) is preserved fail-closed.
pub fn classify_win_spacesd_probe(probe: WinSpacesdProbe) -> Option<LiveSpacesdProcess> {
    if probe.confirmed_exited || matches!(probe.cmdline, WinCmdlineQuery::Terminating) {
        return None;
    }
    let verified_parent_pid = probe
        .handle_parent_pid
        .filter(|&hp| probe.snapshot_parent_pid == Some(hp));
    let exe_path_str = probe.exe_path.unwrap_or_default();
    let cmdline = probe.cmdline.into_option();
    let bare_exe_cmdline = cmdline
        .as_deref()
        .is_some_and(|cmd| is_bare_exe_cmdline(cmd, &exe_path_str));
    let (join_machine_id, join_data_dir) = cmdline
        .as_deref()
        .and_then(extract_spacesd_join_args)
        .map(|(m, d)| (Some(m), d))
        .unwrap_or((None, None));

    Some(LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: probe.pid,
            creation_time_100ns: probe.creation_time_100ns.unwrap_or(0),
            exe_path: exe_path_str,
            session_id: probe.session_id,
            owner_sid: probe.owner_sid.unwrap_or_default(),
        },
        parent_pid: verified_parent_pid,
        bare_exe_cmdline,
        join_machine_id,
        join_data_dir,
    })
}

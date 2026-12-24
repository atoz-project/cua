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

/// Classifies the exit code of `shutdown.exe /s /t 0 /f` for immediate TTL expiry.
///
/// Only exit code `0` confirms an immediate shutdown was accepted.
/// `ERROR_SHUTDOWN_IS_SCHEDULED` (`1190`) means a prior scheduled shutdown blocked
/// immediate execution and must NOT be reported as `Ok(())`. We intentionally do
/// NOT invoke `shutdown.exe /a` unconditionally because Windows provides no
/// ownership-checked abort primitive and cancelling a system-wide pending shutdown
/// could abort another task's shutdown.
pub fn classify_win_shutdown_now_exit(exit_code: i32) -> Result<(), String> {
    match exit_code {
        0 => Ok(()),
        WIN_ERROR_SHUTDOWN_IS_SCHEDULED => {
            Err("shutdown_now_blocked_by_scheduled_shutdown_1190".into())
        }
        code => Err(format!("shutdown_now_exit_{code}")),
    }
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

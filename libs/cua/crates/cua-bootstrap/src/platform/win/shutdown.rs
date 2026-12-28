// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Boot identity and local shutdown API bindings, including privilege restoration.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SHUTDOWN_IN_PROGRESS, ERROR_SHUTDOWN_IS_SCHEDULED,
    ERROR_SUCCESS, GetLastError, HANDLE, LUID, SetLastError,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    SE_SHUTDOWN_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
    SHTDN_REASON_MINOR_OTHER, SHUTDOWN_FORCE_OTHERS, SHUTDOWN_FORCE_SELF, SHUTDOWN_GRACE_OVERRIDE,
    SHUTDOWN_HYBRID, SHUTDOWN_POWEROFF, SHUTDOWN_RESTART, SHUTDOWN_RESTART_BOOTOPTIONS,
    SHUTDOWN_RESTARTAPPS, SHUTDOWN_SOFT_REBOOT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::platform::{
    WIN_ERROR_ACCESS_DENIED, WIN_ERROR_NOT_ALL_ASSIGNED, WIN_ERROR_PRIVILEGE_NOT_HELD,
    WIN_ERROR_SHUTDOWN_IN_PROGRESS, WIN_ERROR_SHUTDOWN_IS_SCHEDULED, WIN_SHTDN_REASON_FLAG_PLANNED,
    WIN_SHTDN_REASON_MAJOR_APPLICATION, WIN_SHTDN_REASON_MINOR_OTHER, WIN_SHUTDOWN_FORCE_OTHERS,
    WIN_SHUTDOWN_FORCE_SELF, WIN_SHUTDOWN_GRACE_OVERRIDE, WIN_SHUTDOWN_HYBRID,
    WIN_SHUTDOWN_POWEROFF, WIN_SHUTDOWN_RESTART, WIN_SHUTDOWN_RESTART_BOOTOPTIONS,
    WIN_SHUTDOWN_RESTARTAPPS, WIN_SHUTDOWN_SOFT_REBOOT, WIN_STATUS_BUFFER_TOO_SMALL,
    WIN_STATUS_INFO_LENGTH_MISMATCH, WinLocalShutdownApi, WinPrivilegeEnableError,
    format_win_boot_identifier,
};

use super::to_wide;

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

const SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS: u32 = 90;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

pub(super) fn query_current_boot_id() -> Option<String> {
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

pub(super) struct RealWinLocalShutdownApi;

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

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Win32 process snapshots, foreground desktop inspection and identity checks.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_SUCCESS, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, IsTokenRestricted, LookupAccountSidW, PSID, SID_AND_ATTRIBUTES,
    SID_NAME_USE, TOKEN_ELEVATION_TYPE, TOKEN_GROUPS, TOKEN_LINKED_TOKEN, TOKEN_QUERY, TOKEN_USER,
    TokenElevationType, TokenElevationTypeLimited, TokenGroups, TokenLinkedToken, TokenUser,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetPackageFullName;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_READOBJECTS, GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use crate::ops::LiveSpacesdProcess;
use crate::platform::{
    WIN_STATUS_BUFFER_TOO_SMALL, WIN_STATUS_INFO_LENGTH_MISMATCH, WinCmdlineQuery, WinSpacesdProbe,
    classify_win_cmdline_error_status, classify_win_pid_query_failure, classify_win_spacesd_probe,
};
use crate::session::{ExplorerCandidate, LOCAL_ADMIN_SID, SessionProcessInfo, is_setup_check_exe};

use super::{from_wide_ptr, from_wide_slice};

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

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
}

pub(super) struct EnumeratedProcess {
    pub(super) pid: u32,
    pub(super) parent_pid: u32,
    pub(super) exe_name: String,
}

pub(super) fn enumerate_processes() -> std::io::Result<Vec<EnumeratedProcess>> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err(std::io::Error::last_os_error());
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
        // First/Next both report normal exhaustion as ERROR_NO_MORE_FILES.
        // Capture the error before closing the snapshot and discard partial rows.
        let status = GetLastError();
        CloseHandle(snap);
        if status != windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(out)
}

pub(super) fn process_session_id(pid: u32) -> Option<u32> {
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    (ok != 0).then_some(sid)
}

pub(super) fn enumerate_session_processes_and_explorers()
-> std::io::Result<(Vec<ExplorerCandidate>, Vec<SessionProcessInfo>)> {
    let win_dir = std::env::var_os("SystemRoot")
        .map(|s| PathBuf::from(s).join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
    let expected_explorer = win_dir.to_string_lossy().to_ascii_lowercase();

    let mut explorers = Vec::new();
    let mut procs = Vec::new();
    for proc in enumerate_processes()? {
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
    Ok((explorers, procs))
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

pub(super) fn query_input_desktop_name() -> Option<String> {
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

pub(super) fn query_foreground_window_process(session_id: u32) -> Option<SessionProcessInfo> {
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

pub(super) fn inspect_live_spacesd_process(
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

pub(super) unsafe fn query_process_creation_time(proc: HANDLE) -> Option<u64> {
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

pub(super) unsafe fn query_full_image_name(proc: HANDLE) -> Option<String> {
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

pub(super) unsafe fn sid_to_string(sid: PSID) -> Option<String> {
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

pub(super) unsafe fn query_token_user_sid_only(token: HANDLE) -> Option<String> {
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

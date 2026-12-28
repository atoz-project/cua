// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Apply protected ACLs to bootstrap directories and files by handle.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};

use crate::session::LOCAL_ADMIN_SID;

use super::{process::sid_to_string, to_wide};

/// Atomically creates `dir` with a protected SDDL `SECURITY_ATTRIBUTES` (zero
/// world-readable window!), or when it already exists opens it with
/// `FILE_FLAG_OPEN_REPARSE_POINT`, rejects NTFS junctions/symlinks, verifies
/// ownership is `SYSTEM` (`S-1-5-18`) or `Administrators` (`S-1-5-32-544`),
/// and sets the protected DACL directly by handle (`SetSecurityInfo`).
pub(super) fn ensure_dir_secure_no_reparse(dir: &Path, sddl: &str) -> Result<(), String> {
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

pub(super) fn lock_existing_path_by_handle(path: &Path, sddl: &str) -> Result<(), String> {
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

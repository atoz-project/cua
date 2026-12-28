// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Durable non-secret bootstrap state, symlink/reparse-point refusal, and
//! crash-safe OS file locking.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::engine::Entrypoint;
use crate::ops::{LaunchedSpacesdRecord, ProcessIdentity};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Lifecycle phase recorded in `C:\ProgramData\cua\bootstrap\state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapPhase {
    Claimed,
    Staged,
    HandedOff,
    Rejected,
}

/// Durable non-secret state persisted under `C:\ProgramData\cua\bootstrap\state.json`.
///
/// Stores `machine_id`, immutable `config_sha256`, `expires`, session identity,
/// and durable `cua-spacesd` process identity (`pid`, `creation_time_100ns`,
/// `exe_path`, `session_id`, `owner_sid`) — never any raw token, JWKS, policy,
/// or env secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapState {
    pub machine_id: String,
    pub config_sha256: String,
    pub expires: u64,
    pub provider: String,
    pub phase: BootstrapPhase,
    pub owner_entrypoint: Entrypoint,
    pub owner_pid: u32,
    pub session_id: Option<u32>,
    pub session_user: Option<String>,
    pub session_sid: Option<String>,
    pub spacesd_pid: Option<u32>,
    #[serde(default)]
    pub spacesd_identity: Option<ProcessIdentity>,
    pub ttl_scheduled: bool,
    /// `true` only when `cua-bootstrap` itself created the pending OS TTL
    /// shutdown countdown (`shutdown.exe /s /t <delay>` exited `0`, not `1190`)
    /// and recorded a valid current-boot identifier.
    ///
    /// Note: Even combined with `ttl_shutdown_boot_id`, Windows provides no API
    /// to inspect the creator of an active `wininit` shutdown timer within the
    /// same boot (e.g., if a privileged external actor ran `shutdown /a` and
    /// scheduled another shutdown during the same boot).
    #[serde(default)]
    pub ttl_shutdown_owned: bool,
    /// Current-boot identifier (`NtQuerySystemInformation(SystemBootEnvironmentInformation)`
    /// `BootIdentifier` GUID on Windows) recorded when `cua-bootstrap` created
    /// the pending OS TTL countdown (`exit 0`). Automatically invalidates stale
    /// on-disk countdown proof after a reboot while remaining immune to NTP
    /// wall-clock adjustments.
    #[serde(default)]
    pub ttl_shutdown_boot_id: Option<String>,
    pub takeover_reason: Option<String>,
    pub rejection_reason: Option<String>,
    pub updated_at: u64,
}

/// Errors reading or writing durable bootstrap state.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("state I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("corrupt bootstrap state file")]
    Corrupt,
}

/// Refuses symlinks / NTFS junctions / reparse points on `path` if it exists.
pub fn reject_if_reparse_or_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing symlink/reparse point",
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing NTFS reparse point/junction",
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// OS-kernel-managed exclusive file lock (`flock` on Unix, `LockFileEx` on Windows).
///
/// Dropping the guard — or crashing/killing the process — releases the lock
/// immediately so another entrypoint can recover cleanly without stale lockfiles.
pub struct ExclusiveFileLock {
    _file: File,
}

impl ExclusiveFileLock {
    /// Attempts a non-blocking exclusive lock on `path`.
    /// Returns `Ok(None)` when another live handle currently owns the lock.
    pub fn try_acquire(path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            reject_if_reparse_or_symlink(parent)?;
            ensure_private_dir(parent)?;
        }
        reject_if_reparse_or_symlink(path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }
}

/// Reads `state.json` if present; fails closed on corrupt JSON or symlink.
pub fn read_state(path: &Path) -> Result<Option<BootstrapState>, StateError> {
    reject_if_reparse_or_symlink(path)?;
    match fs::read(path) {
        Ok(bytes) => {
            let state = serde_json::from_slice(&bytes).map_err(|_| StateError::Corrupt)?;
            Ok(Some(state))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StateError::Io(e)),
    }
}

/// Reads the launcher's durable `spacesd-proc.json` record if present.
pub fn read_launcher_record(path: &Path) -> Result<Option<LaunchedSpacesdRecord>, StateError> {
    reject_if_reparse_or_symlink(path)?;
    match fs::read(path) {
        Ok(bytes) => {
            let rec = serde_json::from_slice(&bytes).map_err(|_| StateError::Corrupt)?;
            Ok(Some(rec))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StateError::Io(e)),
    }
}

/// Atomically replaces `path` via write-temp + fsync + rename.
pub fn write_state_atomic(path: &Path, state: &BootstrapState) -> Result<(), StateError> {
    let json = serde_json::to_vec_pretty(state).map_err(|_| StateError::Corrupt)?;
    write_bytes_atomic(path, &json)?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temp file, fsync, and rename,
/// rejecting symlinks/junctions on both parent and target.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
    })?;
    reject_if_reparse_or_symlink(parent)?;
    reject_if_reparse_or_symlink(path)?;
    ensure_private_dir(parent)?;

    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

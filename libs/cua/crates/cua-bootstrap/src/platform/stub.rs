// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Non-Windows platform stubs so the crate and CLI compile cleanly on Linux/macOS
//! (where `cua-byoc` imports the library contract and tests run against injected seams).

use std::path::Path;

use crate::engine::SystemOps;
use crate::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use crate::platform::{ShutdownError, TtlScheduleStatus};
use crate::session::{SessionProbe, SessionProbeOutcome, VerifiedSession, WtsSessionInfo};

pub struct UnsupportedPlatform;

impl SessionProbe for UnsupportedPlatform {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        SessionProbeOutcome::NotReady("unsupported_os".into())
    }

    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        Vec::new()
    }
}

impl SystemOps for UnsupportedPlatform {
    fn current_pid(&self) -> u32 {
        std::process::id()
    }

    fn current_user_sid(&self) -> Result<String, String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn is_pid_alive(&self, _pid: u32) -> bool {
        false
    }

    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
        Ok(Vec::new())
    }

    fn ensure_secure_dir_system_only(&self, _path: &Path) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn ensure_secure_spacesd_dirs(
        &self,
        _spacesd_dir: &Path,
        _data_dir: &Path,
        _log_dir: &Path,
        _user_sid: &str,
    ) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn lock_system_only_file(&self, _path: &Path) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn apply_desktop_policy(&self) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn register_tasks(
        &self,
        _paths: &BootstrapPaths,
        _session: &VerifiedSession,
        _now_unix: u64,
    ) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn start_spacesd_task(&self) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn spawn_spacesd_detached(
        &self,
        _inv: &SpacesdInvocation,
        _session_id: u32,
        _owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<TtlScheduleStatus, String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn shutdown_now(&self) -> Result<(), ShutdownError> {
        Err(ShutdownError::Failed(
            "cua-bootstrap runtime requires Windows".into(),
        ))
    }

    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        Err("cua-bootstrap runtime requires Windows".into())
    }

    fn current_boot_id(&self) -> Option<String> {
        None
    }
}

pub fn current_session_id() -> Result<u32, String> {
    Err("cua-bootstrap runtime requires Windows".into())
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Integration tests for `tscon-recover`, `expire-check`, detached
//! `launch-spacesd` (zero resident wrapper, Session 1 foreground setup UI gate,
//! durable process identity adoption), and CLI fail-closed adapter guardrails.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use cua_bootstrap::engine::{
    Clock, Entrypoint, LaunchBudgets, SystemOps, run_expire_check, run_launch_spacesd_with_budgets,
    run_tscon_recover,
};
use cua_bootstrap::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LiveSpacesdProcess, ProcessIdentity,
    SpacesdInvocation,
};
use cua_bootstrap::platform::{ShutdownError, TtlScheduleStatus};
use cua_bootstrap::session::{
    ForegroundDesktopInfo, SessionProbe, SessionProbeOutcome, SessionProcessInfo, VerifiedSession,
    WtsSessionInfo, WtsSessionState,
};
use cua_bootstrap::state::{
    BootstrapPhase, BootstrapState, read_launcher_record, write_state_atomic,
};

const NOW: u64 = 1_800_000_000;
const TEST_BOOT_ID: &str = "0123456789abcdef0123456789abcdef";
const USER_SID: &str = "S-1-5-21-1-2-3-1001";

#[path = "../support/clock.rs"]
mod clock;
use clock::TestClock;

struct MockProbe {
    computer_name: Option<String>,
    disconnected: Vec<WtsSessionInfo>,
    foregrounds: Mutex<VecDeque<Option<ForegroundDesktopInfo>>>,
}

impl MockProbe {
    fn new(disconnected: Vec<WtsSessionInfo>, foreground: Option<ForegroundDesktopInfo>) -> Self {
        Self {
            computer_name: Some("WIN".into()),
            disconnected,
            foregrounds: Mutex::new(VecDeque::from([foreground])),
        }
    }

    fn sequence(foregrounds: Vec<Option<ForegroundDesktopInfo>>) -> Self {
        Self {
            computer_name: Some("WIN".into()),
            disconnected: Vec::new(),
            foregrounds: Mutex::new(foregrounds.into()),
        }
    }
}

impl SessionProbe for MockProbe {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        SessionProbeOutcome::NotReady("unused".into())
    }
    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        self.disconnected.clone()
    }
    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        let mut q = self.foregrounds.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q.front().cloned().flatten()
        }
    }
    fn local_computer_name(&self) -> Option<String> {
        self.computer_name.clone()
    }
}

fn fast_launch_budgets() -> LaunchBudgets {
    LaunchBudgets {
        lock_wait_budget: Duration::from_millis(500),
        desktop_wait_budget: Duration::from_millis(120),
        desktop_poll_interval: Duration::from_millis(10),
    }
}

struct RecordingSys {
    tscon_sids: Mutex<Vec<u32>>,
    shutdown_called: AtomicBool,
    shutdown_now_calls: AtomicU32,
    shutdown_now_result: Mutex<Result<(), ShutdownError>>,
    shutdown_override_calls: AtomicU32,
    shutdown_override_result: Mutex<Result<(), String>>,
    boot_id: Mutex<Option<String>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    scan_unavailable: AtomicBool,
    spawn_calls: AtomicU32,
    last_inv: Mutex<Option<SpacesdInvocation>>,
    pid: AtomicU32,
}

impl RecordingSys {
    fn new() -> Self {
        Self {
            tscon_sids: Mutex::new(Vec::new()),
            shutdown_called: AtomicBool::new(false),
            shutdown_now_calls: AtomicU32::new(0),
            shutdown_now_result: Mutex::new(Ok(())),
            shutdown_override_calls: AtomicU32::new(0),
            shutdown_override_result: Mutex::new(Ok(())),
            boot_id: Mutex::new(Some(TEST_BOOT_ID.into())),
            live_spacesd: Mutex::new(Vec::new()),
            scan_unavailable: AtomicBool::new(false),
            spawn_calls: AtomicU32::new(0),
            last_inv: Mutex::new(None),
            pid: AtomicU32::new(std::process::id()),
        }
    }
}

impl SystemOps for RecordingSys {
    fn current_pid(&self) -> u32 {
        self.pid.load(Ordering::Relaxed)
    }
    fn current_user_sid(&self) -> Result<String, String> {
        Ok(USER_SID.into())
    }
    fn is_pid_alive(&self, _pid: u32) -> bool {
        false
    }
    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
        if self.scan_unavailable.load(Ordering::Relaxed) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        Ok(self.live_spacesd.lock().unwrap().clone())
    }
    fn ensure_secure_dir_system_only(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }
    fn ensure_secure_spacesd_dirs(
        &self,
        _: &Path,
        _: &Path,
        _: &Path,
        _: &str,
    ) -> Result<(), String> {
        Ok(())
    }
    fn lock_system_only_file(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }
    fn apply_desktop_policy(&self) -> Result<(), String> {
        Ok(())
    }
    fn register_tasks(
        &self,
        _: &BootstrapPaths,
        _: &VerifiedSession,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn start_spacesd_task(&self) -> Result<(), String> {
        Ok(())
    }
    fn spawn_spacesd_detached(
        &self,
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        self.spawn_calls.fetch_add(1, Ordering::Relaxed);
        *self.last_inv.lock().unwrap() = Some(inv.clone());
        let id = ProcessIdentity {
            pid: 5555,
            creation_time_100ns: 133_900_000_000_000_000,
            exe_path: inv.program.to_string_lossy().into_owned(),
            session_id,
            owner_sid: owner_sid.to_string(),
        };
        let machine_id = inv
            .args
            .windows(2)
            .find(|w| w[0] == "--machine-id")
            .map(|w| w[1].clone());
        let data_dir = inv
            .args
            .windows(2)
            .find(|w| w[0] == "--data-dir")
            .map(|w| w[1].clone());
        self.live_spacesd.lock().unwrap().push(LiveSpacesdProcess {
            identity: id.clone(),
            parent_pid: Some(self.pid.load(Ordering::Relaxed)),
            bare_exe_cmdline: false,
            join_machine_id: machine_id,
            join_data_dir: data_dir,
        });
        Ok(id)
    }
    fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<TtlScheduleStatus, String> {
        Ok(TtlScheduleStatus::Scheduled)
    }
    fn run_tscon(&self, session_id: u32) -> Result<(), String> {
        self.tscon_sids.lock().unwrap().push(session_id);
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), ShutdownError> {
        self.shutdown_called.store(true, Ordering::Relaxed);
        self.shutdown_now_calls.fetch_add(1, Ordering::Relaxed);
        self.shutdown_now_result.lock().unwrap().clone()
    }
    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        self.shutdown_override_calls.fetch_add(1, Ordering::Relaxed);
        self.shutdown_override_result.lock().unwrap().clone()
    }
    fn current_boot_id(&self) -> Option<String> {
        self.boot_id.lock().unwrap().clone()
    }
}

#[test]
fn tscon_recover_uses_recorded_sandbox_session_and_skips_unrelated_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: "cloud-0123456789abcdef".into(),
            config_sha256: "a".repeat(64),
            expires: NOW + 3600,
            provider: "aliyun-ecs".into(),
            phase: BootstrapPhase::HandedOff,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 1,
            session_id: Some(2),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: Some(9000),
            spacesd_identity: None,
            ttl_scheduled: true,
            ttl_shutdown_owned: true,
            ttl_shutdown_boot_id: None,
            takeover_reason: None,
            rejection_reason: None,
            updated_at: NOW,
        },
    )
    .unwrap();

    // Only Administrator disconnected while recorded session is sandbox(2) -> must SKIP!
    let admin_only = MockProbe::new(
        vec![WtsSessionInfo {
            session_id: 1,
            state: WtsSessionState::Disconnected,
            username: "Administrator".into(),
            domain: "WIN".into(),
        }],
        None,
    );
    let sys = RecordingSys::new();
    let clock = TestClock::new(NOW);
    assert_eq!(
        run_tscon_recover(&paths, &admin_only, &sys, &clock).unwrap(),
        None
    );
    assert!(sys.tscon_sids.lock().unwrap().is_empty());

    let probe = MockProbe::new(
        vec![
            WtsSessionInfo {
                session_id: 0,
                state: WtsSessionState::Disconnected,
                username: "SYSTEM".into(),
                domain: "NT AUTHORITY".into(),
            },
            WtsSessionInfo {
                session_id: 1,
                state: WtsSessionState::Disconnected,
                username: "Administrator".into(),
                domain: "WIN".into(),
            },
            WtsSessionInfo {
                session_id: 2,
                state: WtsSessionState::Disconnected,
                username: "sandbox".into(),
                domain: "WIN".into(),
            },
        ],
        None,
    );

    let recovered = run_tscon_recover(&paths, &probe, &sys, &clock).unwrap();
    assert_eq!(recovered, Some(2));
    assert_eq!(*sys.tscon_sids.lock().unwrap(), vec![2]);
}

mod expiry;
mod launch;

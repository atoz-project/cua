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
use std::time::{Duration, Instant};

use cua_bootstrap::engine::{
    Clock, Entrypoint, LaunchBudgets, SystemOps, run_expire_check, run_launch_spacesd_with_budgets,
    run_tscon_recover,
};
use cua_bootstrap::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LiveSpacesdProcess, ProcessIdentity,
    SpacesdInvocation,
};
use cua_bootstrap::session::{
    ForegroundDesktopInfo, SessionProbe, SessionProbeOutcome, SessionProcessInfo, VerifiedSession,
    WtsSessionInfo, WtsSessionState,
};
use cua_bootstrap::state::{
    BootstrapPhase, BootstrapState, read_launcher_record, write_state_atomic,
};

const NOW: u64 = 1_800_000_000;
const USER_SID: &str = "S-1-5-21-1-2-3-1001";

struct FixedClock(AtomicU64, Instant);
impl FixedClock {
    fn new(now: u64) -> Self {
        Self(AtomicU64::new(now), Instant::now())
    }
}
impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
    fn monotonic_elapsed(&self) -> Duration {
        self.1.elapsed()
    }
}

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
    shutdown_now_result: Mutex<Result<(), String>>,
    shutdown_override_calls: AtomicU32,
    shutdown_override_result: Mutex<Result<(), String>>,
    boot_id: Mutex<Option<String>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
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
    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        self.live_spacesd.lock().unwrap().clone()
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
    fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<(), String> {
        Ok(())
    }
    fn run_tscon(&self, session_id: u32) -> Result<(), String> {
        self.tscon_sids.lock().unwrap().push(session_id);
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), String> {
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
    let clock = FixedClock::new(NOW);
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

#[test]
fn expire_check_triggers_shutdown_only_at_or_past_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", NOW + 60)).unwrap();

    let sys = RecordingSys::new();
    let before = FixedClock::new(NOW);
    assert!(matches!(
        run_expire_check(&paths, &sys, &before).unwrap(),
        ExpireDecision::NotDue { .. }
    ));
    assert!(!sys.shutdown_called.load(Ordering::Relaxed));

    let at_deadline = FixedClock::new(NOW + 60);
    assert_eq!(
        run_expire_check(&paths, &sys, &at_deadline).unwrap(),
        ExpireDecision::Expired { expires: NOW + 60 }
    );
    assert!(sys.shutdown_called.load(Ordering::Relaxed));
}

#[test]
fn expire_check_propagates_scheduled_shutdown_error_and_refuses_symlinked_expires() {
    struct FailingShutdownSys {
        calls: AtomicU32,
        err: String,
    }
    impl SystemOps for FailingShutdownSys {
        fn current_pid(&self) -> u32 {
            std::process::id()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            Ok(USER_SID.into())
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            false
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            Vec::new()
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
            _: &SpacesdInvocation,
            _: u32,
            _: &str,
        ) -> Result<ProcessIdentity, String> {
            Err("unused".into())
        }
        fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<(), String> {
            Ok(())
        }
        fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
            Ok(())
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(self.err.clone())
        }
    }

    // 1. When shutdown_now fails (e.g. ERROR_SHUTDOWN_IS_SCHEDULED 1190), expire-check
    //    must log the failure and return Err rather than falsely succeeding.
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", NOW + 60)).unwrap();

    let sys = FailingShutdownSys {
        calls: AtomicU32::new(0),
        err: "shutdown_now_blocked_by_scheduled_shutdown_1190".into(),
    };
    let at_deadline = FixedClock::new(NOW + 60);
    let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
    assert_eq!(err, "shutdown_now_blocked_by_scheduled_shutdown_1190");
    assert_eq!(sys.calls.load(Ordering::Relaxed), 1);
    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert!(log.contains("event=ttl_expired"), "{log}");
    assert!(log.contains("event=ttl_shutdown_now_failed"), "{log}");

    // 2. Symlinked expires file is refused before reading or calling shutdown_now.
    #[cfg(unix)]
    {
        let dir2 = tempfile::tempdir().unwrap();
        let paths2 = BootstrapPaths::under_root(dir2.path());
        std::fs::create_dir_all(paths2.expires_file.parent().unwrap()).unwrap();
        let decoy = dir2.path().join("decoy-expires");
        std::fs::write(&decoy, format!("{}\n", NOW - 10)).unwrap();
        std::os::unix::fs::symlink(&decoy, &paths2.expires_file).unwrap();

        let sys2 = FailingShutdownSys {
            calls: AtomicU32::new(0),
            err: "must_not_be_called".into(),
        };
        let err2 = run_expire_check(&paths2, &sys2, &at_deadline).unwrap_err();
        assert!(err2.starts_with("expires_reparse:"), "{err2}");
        assert_eq!(sys2.calls.load(Ordering::Relaxed), 0);
    }
}

const TEST_BOOT_ID: &str = "0123456789abcdef0123456789abcdef";

fn seed_expire_state(
    paths: &BootstrapPaths,
    phase: BootstrapPhase,
    expires: u64,
    ttl_scheduled: bool,
    ttl_shutdown_owned: bool,
    ttl_shutdown_boot_id: Option<&str>,
) {
    seed_expire_state_with_takeover(
        paths,
        phase,
        expires,
        ttl_scheduled,
        ttl_shutdown_owned,
        ttl_shutdown_boot_id,
        None,
    );
}

fn seed_expire_state_with_takeover(
    paths: &BootstrapPaths,
    phase: BootstrapPhase,
    expires: u64,
    ttl_scheduled: bool,
    ttl_shutdown_owned: bool,
    ttl_shutdown_boot_id: Option<&str>,
    takeover_reason: Option<&str>,
) {
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: "cloud-0123456789abcdef".into(),
            config_sha256: "a".repeat(64),
            expires,
            provider: "aliyun-ecs".into(),
            phase,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 100,
            session_id: Some(1),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: (phase == BootstrapPhase::HandedOff).then_some(5000),
            spacesd_identity: None,
            ttl_scheduled,
            ttl_shutdown_owned,
            ttl_shutdown_boot_id: ttl_shutdown_boot_id.map(str::to_string),
            takeover_reason: takeover_reason.map(str::to_string),
            rejection_reason: (phase == BootstrapPhase::Rejected).then(|| "prior_err".into()),
            updated_at: NOW,
        },
    )
    .unwrap();
}

#[test]
fn expire_check_overrides_1190_for_verified_expired_project_owned_countdown() {
    use cua_bootstrap::platform::WIN_SHUTDOWN_BLOCKED_1190_ERR;

    let deadline = NOW + 60;
    let at_deadline = FixedClock::new(deadline);

    // 1. HandedOff, Staged, post-arm Rejected, and valid takeover-chain Claimed states with
    //    ttl_scheduled + ttl_shutdown_owned + matching current boot_id and expires all invoke
    //    the narrowed grace override after 1190.
    for (phase, takeover_reason) in [
        (BootstrapPhase::HandedOff, None),
        (BootstrapPhase::Staged, None),
        (BootstrapPhase::Rejected, None),
        (BootstrapPhase::Claimed, Some("takeover_after_staged")),
        (BootstrapPhase::Claimed, Some("takeover_after_claimed")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state_with_takeover(
            &paths,
            phase,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
            takeover_reason,
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        *sys.shutdown_override_result.lock().unwrap() = Ok(());

        let decision = run_expire_check(&paths, &sys, &at_deadline)
            .unwrap_or_else(|e| panic!("phase {phase:?} should override owned 1190: {e}"));
        assert_eq!(decision, ExpireDecision::Expired { expires: deadline });
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 1);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=ttl_expired"), "{log}");
        assert!(
            log.contains("event=ttl_shutdown_grace_override_attempt"),
            "{log}"
        );
        assert!(
            log.contains("event=ttl_shutdown_grace_override_ok"),
            "{log}"
        );
    }

    // 2. When grace override itself fails, expire-check MUST return that error and never succeed.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        *sys.shutdown_override_result.lock().unwrap() =
            Err("shutdown_override_privilege_not_held_1314".into());

        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, "shutdown_override_privilege_not_held_1314");
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 1);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=ttl_shutdown_now_failed"), "{log}");
        assert!(
            !log.contains("event=ttl_shutdown_grace_override_ok"),
            "{log}"
        );
    }

    // 3. Before deadline, neither shutdown_now nor override is invoked.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        let before = FixedClock::new(deadline - 1);
        assert_eq!(
            run_expire_check(&paths, &sys, &before).unwrap(),
            ExpireDecision::NotDue {
                expires: deadline,
                remaining_secs: 1,
            }
        );
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn expire_check_refuses_1190_override_when_countdown_ownership_is_unproven() {
    use cua_bootstrap::platform::WIN_SHUTDOWN_BLOCKED_1190_ERR;

    let deadline = NOW + 60;
    let at_deadline = FixedClock::new(deadline);

    enum DenyCase {
        MissingState,
        CorruptState,
        ExpiresMismatch,
        TtlNotScheduled,
        TtlNotOwned,
        BootIdMissing,
        CurrentBootIdUnavailable,
        RebootedBootIdMismatch,
        PhaseClaimed,
        PhaseClaimedBogusTakeoverReason,
        PhaseClaimedNonTakeoverReason,
        IncompleteIdentity,
    }

    for (case, expected_reason) in [
        (DenyCase::MissingState, "state_missing"),
        (DenyCase::CorruptState, "state_corrupt"),
        (DenyCase::ExpiresMismatch, "state_expires_mismatch"),
        (DenyCase::TtlNotScheduled, "ttl_not_scheduled"),
        (DenyCase::TtlNotOwned, "ttl_countdown_not_owned"),
        (DenyCase::BootIdMissing, "ttl_boot_id_missing"),
        (
            DenyCase::CurrentBootIdUnavailable,
            "current_boot_id_unavailable",
        ),
        (DenyCase::RebootedBootIdMismatch, "ttl_boot_id_mismatch"),
        (DenyCase::PhaseClaimed, "phase_not_eligible"),
        (
            DenyCase::PhaseClaimedBogusTakeoverReason,
            "phase_not_eligible",
        ),
        (
            DenyCase::PhaseClaimedNonTakeoverReason,
            "phase_not_eligible",
        ),
        (DenyCase::IncompleteIdentity, "state_identity_incomplete"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();

        let sys = RecordingSys::new();
        match case {
            DenyCase::MissingState => {}
            DenyCase::CorruptState => {
                std::fs::create_dir_all(&paths.state_dir).unwrap();
                std::fs::write(paths.state_file(), b"{not-json").unwrap();
            }
            DenyCase::ExpiresMismatch => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline + 10,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::TtlNotScheduled => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    false,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::TtlNotOwned => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    false,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::BootIdMissing => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    None,
                );
            }
            DenyCase::CurrentBootIdUnavailable => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
                *sys.boot_id.lock().unwrap() = None;
            }
            DenyCase::RebootedBootIdMismatch => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
                *sys.boot_id.lock().unwrap() = Some("fedcba9876543210fedcba9876543210".into());
            }
            DenyCase::PhaseClaimed => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::PhaseClaimedBogusTakeoverReason => {
                seed_expire_state_with_takeover(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                    Some("bogus_reason"),
                );
            }
            DenyCase::PhaseClaimedNonTakeoverReason => {
                seed_expire_state_with_takeover(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                    Some("crash_after_spacesd_start"),
                );
            }
            DenyCase::IncompleteIdentity => {
                std::fs::create_dir_all(&paths.state_dir).unwrap();
                write_state_atomic(
                    &paths.state_file(),
                    &BootstrapState {
                        machine_id: String::new(),
                        config_sha256: String::new(),
                        expires: deadline,
                        provider: "aliyun-ecs".into(),
                        phase: BootstrapPhase::Rejected,
                        owner_entrypoint: Entrypoint::Early,
                        owner_pid: 100,
                        session_id: None,
                        session_user: None,
                        session_sid: None,
                        spacesd_pid: None,
                        spacesd_identity: None,
                        ttl_scheduled: true,
                        ttl_shutdown_owned: true,
                        ttl_shutdown_boot_id: Some(TEST_BOOT_ID.into()),
                        takeover_reason: None,
                        rejection_reason: Some("bad_input".into()),
                        updated_at: NOW,
                    },
                )
                .unwrap();
            }
        }

        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            sys.shutdown_override_calls.load(Ordering::Relaxed),
            0,
            "override must NOT run for deny case {expected_reason}"
        );
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains(&format!("reason={expected_reason}")),
            "expected override refusal reason {expected_reason} in log: {log}"
        );
    }

    // Non-1190 error from shutdown_now must NEVER trigger grace override even with owned state.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err("shutdown_now_exit_5".into());
        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, "shutdown_now_exit_5");
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
    }

    // Symlinked state.json refuses grace override fail-closed.
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        let decoy = dir.path().join("decoy-state.json");
        write_state_atomic(
            &decoy,
            &BootstrapState {
                machine_id: "cloud-0123456789abcdef".into(),
                config_sha256: "a".repeat(64),
                expires: deadline,
                provider: "aliyun-ecs".into(),
                phase: BootstrapPhase::HandedOff,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 100,
                session_id: Some(1),
                session_user: Some("sandbox".into()),
                session_sid: Some(USER_SID.into()),
                spacesd_pid: Some(5000),
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(TEST_BOOT_ID.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();
        std::os::unix::fs::symlink(&decoy, paths.state_file()).unwrap();

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=state_file_reparse"),
            "{log}"
        );
    }

    // Wall clock stepping backward before override check refuses override.
    {
        struct SteppingBackClock {
            reads: AtomicU32,
            deadline: u64,
        }
        impl Clock for SteppingBackClock {
            fn now_unix(&self) -> u64 {
                if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                    self.deadline
                } else {
                    self.deadline - 5
                }
            }
            fn sleep(&self, _: Duration) {}
            fn monotonic_elapsed(&self) -> Duration {
                Duration::from_millis(1)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into());
        let clock = SteppingBackClock {
            reads: AtomicU32::new(0),
            deadline,
        };
        let err = run_expire_check(&paths, &sys, &clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=not_expired"),
            "{log}"
        );
    }
}

fn stage_launch_gate(
    paths: &BootstrapPaths,
    phase: BootstrapPhase,
    expires: u64,
    machine_id: &str,
    config_sha256: &str,
) {
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
    std::fs::write(&paths.expires_file, format!("{expires}\n")).unwrap();
    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: machine_id.into(),
            config_sha256: config_sha256.into(),
            expires,
            provider: "aliyun-ecs".into(),
            phase,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 100,
            session_id: Some(1),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: None,
            spacesd_identity: None,
            ttl_scheduled: true,
            ttl_shutdown_owned: true,
            ttl_shutdown_boot_id: None,
            takeover_reason: None,
            rejection_reason: (phase == BootstrapPhase::Rejected).then(|| "prior_err".into()),
            updated_at: NOW,
        },
    )
    .unwrap();
    let spec = LaunchSpec {
        relay_url: "https://relay.example.com".into(),
        machine_id: machine_id.into(),
        config_sha256: config_sha256.into(),
        expires,
        spacesd_exe: paths.spacesd_exe.to_string_lossy().into_owned(),
        expected_session_id: 1,
        owner_sid: USER_SID.into(),
        has_jwks: true,
        has_env_token: true,
        has_extra_env: true,
    };
    std::fs::write(paths.launch_spec_file(), serde_json::to_vec(&spec).unwrap()).unwrap();
    let extra = BTreeMap::from([
        ("APP_MODE", "verified"),
        ("CUA_DRIVER_POLICY_FILE", "blocked"),
        ("CUA_SPACESD_TOKEN", "blocked_alias"),
    ]);
    std::fs::write(paths.extra_env_file(), serde_json::to_vec(&extra).unwrap()).unwrap();
}

#[test]
fn launch_spacesd_enforces_state_expiry_consumed_handoff_and_retries_transient_desktop_blockers() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    let sys = RecordingSys::new();
    let clock = FixedClock::new(NOW);
    let mid = "cloud-0123456789abcdef";
    let sha = "b".repeat(64);
    stage_launch_gate(&paths, BootstrapPhase::Staged, NOW + 3600, mid, &sha);

    let clean_fg_info = ForegroundDesktopInfo {
        input_desktop_name: Some("Default".into()),
        foreground_process: Some(SessionProcessInfo {
            pid: 1000,
            session_id: 1,
            exe_name: "explorer.exe".into(),
            image_path: Some(r"C:\Windows\explorer.exe".into()),
            package_full_name: None,
            command_line: None,
        }),
    };
    let clean_fg = MockProbe::new(Vec::new(), Some(clean_fg_info.clone()));

    // 1. Session 0 strictly refused.
    let err =
        run_launch_spacesd_with_budgets(&paths, 0, &clean_fg, &sys, &clock, &fast_launch_budgets())
            .unwrap_err();
    assert!(err.contains("Session >= 1"), "{err}");

    // 2. Persistent blocking WWAHost foreground in Session 1 postpones and fails after budget without spawning.
    let blocked_fg = MockProbe::new(
        Vec::new(),
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: Some(SessionProcessInfo {
                pid: 4500,
                session_id: 1,
                exe_name: "WWAHost.exe".into(),
                image_path: Some(r"C:\Windows\System32\WWAHost.exe".into()),
                package_full_name: Some("Microsoft.Windows.CloudExperienceHost_10.0".into()),
                command_line: None,
            }),
        }),
    );
    let err = run_launch_spacesd_with_budgets(
        &paths,
        1,
        &blocked_fg,
        &sys,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap_err();
    assert!(err.contains("blocking_setup_ui"), "{err}");
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);

    // 3. Transient unknown desktop -> WWAHost -> clean Default clears within budget and spawns ONCE!
    let transient_fg = MockProbe::sequence(vec![
        Some(ForegroundDesktopInfo {
            input_desktop_name: None,
            foreground_process: None,
        }),
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: Some(SessionProcessInfo {
                pid: 4500,
                session_id: 1,
                exe_name: "WWAHost.exe".into(),
                image_path: None,
                package_full_name: Some("Microsoft.Windows.CloudExperienceHost_10.0".into()),
                command_line: None,
            }),
        }),
        Some(clean_fg_info.clone()),
    ]);
    let id = run_launch_spacesd_with_budgets(
        &paths,
        1,
        &transient_fg,
        &sys,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap();
    assert_eq!(id.pid, 5555);
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);
    let rec = read_launcher_record(&paths.launcher_record_file())
        .unwrap()
        .expect("durable spacesd-proc.json written");
    assert_eq!(rec.identity, id);
    assert_eq!(rec.machine_id, mid);

    let inv = sys.last_inv.lock().unwrap().clone().unwrap();
    assert_eq!(inv.args[0], "join");
    assert_eq!(
        inv.set_env.get("APP_MODE").map(String::as_str),
        Some("verified")
    );
    assert!(!inv.set_env.contains_key("CUA_DRIVER_POLICY_FILE"));
    assert!(!inv.set_env.contains_key("CUA_SPACESD_TOKEN"));

    // 4. Second invocation sees exact validated live process -> adopts and exits WITHOUT second spawn!
    let id2 =
        run_launch_spacesd_with_budgets(&paths, 1, &clean_fg, &sys, &clock, &fast_launch_budgets())
            .unwrap();
    assert_eq!(id2, id);
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);

    // 5. After handed-off process EXITS, direct launcher trigger MUST refuse (never re-join!).
    sys.live_spacesd.lock().unwrap().clear();
    let err_exited =
        run_launch_spacesd_with_budgets(&paths, 1, &clean_fg, &sys, &clock, &fast_launch_budgets())
            .unwrap_err();
    assert!(
        err_exited.contains("already_consumed") || err_exited.contains("handed_off"),
        "{err_exited}"
    );
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);

    // 6. Rejected state refuses direct launcher trigger even with no launcher record.
    let dir_rej = tempfile::tempdir().unwrap();
    let paths_rej = BootstrapPaths::under_root(dir_rej.path());
    stage_launch_gate(&paths_rej, BootstrapPhase::Rejected, NOW + 3600, mid, &sha);
    let sys_rej = RecordingSys::new();
    let err_rej = run_launch_spacesd_with_budgets(
        &paths_rej,
        1,
        &clean_fg,
        &sys_rej,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap_err();
    assert!(
        err_rej.contains("rejected") || err_rej.contains("rejection"),
        "{err_rej}"
    );
    assert_eq!(sys_rej.spawn_calls.load(Ordering::Relaxed), 0);

    // 7. Expired Staged state (42s past expires) refuses direct launcher trigger.
    let dir_exp = tempfile::tempdir().unwrap();
    let paths_exp = BootstrapPaths::under_root(dir_exp.path());
    stage_launch_gate(&paths_exp, BootstrapPhase::Staged, NOW - 42, mid, &sha);
    let sys_exp = RecordingSys::new();
    let err_exp = run_launch_spacesd_with_budgets(
        &paths_exp,
        1,
        &clean_fg,
        &sys_exp,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap_err();
    assert!(err_exp.contains("expired"), "{err_exp}");
    assert_eq!(sys_exp.spawn_calls.load(Ordering::Relaxed), 0);

    // 8. HandedOff state with exited process (even without spacesd-proc.json) refuses re-spawn.
    let dir_ho = tempfile::tempdir().unwrap();
    let paths_ho = BootstrapPaths::under_root(dir_ho.path());
    stage_launch_gate(&paths_ho, BootstrapPhase::HandedOff, NOW + 3600, mid, &sha);
    let sys_ho = RecordingSys::new();
    let err_ho = run_launch_spacesd_with_budgets(
        &paths_ho,
        1,
        &clean_fg,
        &sys_ho,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap_err();
    assert!(
        err_ho.contains("handed_off") || err_ho.contains("consumed"),
        "{err_ho}"
    );
    assert_eq!(sys_ho.spawn_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn cli_binary_enforces_explicit_adapter_and_reports_version() {
    let bin = env!("CARGO_BIN_EXE_cua-bootstrap");

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let expected_ver = format!("cua-bootstrap {}", env!("CARGO_PKG_VERSION"));
    assert!(
        String::from_utf8_lossy(&ver.stdout).starts_with(&expected_ver),
        "{}",
        String::from_utf8_lossy(&ver.stdout)
    );

    let missing = Command::new(bin).arg("early").output().unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let qemu = Command::new(bin)
        .args(["early", "--adapter", "qemu"])
        .output()
        .unwrap();
    assert_eq!(qemu.status.code(), Some(2));
    // Error output must NOT echo raw external adapter string either.
    assert!(!String::from_utf8_lossy(&qemu.stderr).contains("qemu"));

    let bad_vminit = Command::new(bin).arg("vminit").output().unwrap();
    assert_eq!(bad_vminit.status.code(), Some(2));
}

type PollFn = Box<dyn FnMut(u32) -> Vec<LiveSpacesdProcess> + Send>;

struct ScriptedLiveSys {
    polls: AtomicU32,
    spawn_calls: AtomicU32,
    on_poll: Mutex<PollFn>,
}

impl ScriptedLiveSys {
    fn from_snapshots(snapshots: Vec<Vec<LiveSpacesdProcess>>) -> Self {
        let mut q: VecDeque<Vec<LiveSpacesdProcess>> = snapshots.into();
        Self::from_hook(move |_| {
            if q.len() > 1 {
                q.pop_front().unwrap()
            } else {
                q.front().cloned().unwrap_or_default()
            }
        })
    }

    fn from_hook<F>(f: F) -> Self
    where
        F: FnMut(u32) -> Vec<LiveSpacesdProcess> + Send + 'static,
    {
        Self {
            polls: AtomicU32::new(0),
            spawn_calls: AtomicU32::new(0),
            on_poll: Mutex::new(Box::new(f)),
        }
    }
}

impl SystemOps for ScriptedLiveSys {
    fn current_pid(&self) -> u32 {
        std::process::id()
    }
    fn current_user_sid(&self) -> Result<String, String> {
        Ok(USER_SID.into())
    }
    fn is_pid_alive(&self, _pid: u32) -> bool {
        false
    }
    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        let n = self.polls.fetch_add(1, Ordering::Relaxed);
        (self.on_poll.lock().unwrap())(n)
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
        _: &SpacesdInvocation,
        _: u32,
        _: &str,
    ) -> Result<ProcessIdentity, String> {
        self.spawn_calls.fetch_add(1, Ordering::Relaxed);
        Err("unexpected spawn".into())
    }
    fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<(), String> {
        Ok(())
    }
    fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), String> {
        Ok(())
    }
}

fn make_spacesd_pair(
    paths: &BootstrapPaths,
    mid: &str,
) -> (LiveSpacesdProcess, LiveSpacesdProcess) {
    let parent = LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 5555,
            creation_time_100ns: 133_900_000_000_000_000,
            exe_path: paths.spacesd_exe.to_string_lossy().into_owned(),
            session_id: 1,
            owner_sid: USER_SID.into(),
        },
        parent_pid: Some(1200),
        bare_exe_cmdline: false,
        join_machine_id: Some(mid.into()),
        join_data_dir: Some(paths.spacesd_data_dir.to_string_lossy().into_owned()),
    };
    let helper = LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 5556,
            creation_time_100ns: parent.identity.creation_time_100ns + 20,
            exe_path: parent.identity.exe_path.clone(),
            session_id: 1,
            owner_sid: USER_SID.into(),
        },
        parent_pid: Some(5555),
        bare_exe_cmdline: true,
        join_machine_id: None,
        join_data_dir: None,
    };
    (parent, helper)
}

#[test]
fn launch_spacesd_waits_for_transient_helper_overlap_and_blocks_persistent_duplicate_or_exit() {
    let mid = "cloud-0123456789abcdef";
    let sha = "c".repeat(64);
    let clock = FixedClock::new(NOW);
    let clean_fg = MockProbe::new(
        Vec::new(),
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: None,
        }),
    );

    // 1. Transient helper overlap settles to single target -> adopts existing without spawning.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = BootstrapPaths::under_root(dir1.path());
    stage_launch_gate(&paths1, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
    let (parent1, helper1) = make_spacesd_pair(&paths1, mid);
    let sys1 = ScriptedLiveSys::from_snapshots(vec![
        vec![parent1.clone(), helper1.clone()],
        vec![parent1.clone()],
    ]);
    let got = run_launch_spacesd_with_budgets(
        &paths1,
        1,
        &clean_fg,
        &sys1,
        &clock,
        &fast_launch_budgets(),
    )
    .expect("transient helper overlap settles to existing target");
    assert_eq!(got, parent1.identity);
    assert_eq!(sys1.spawn_calls.load(Ordering::Relaxed), 0);

    // 2. Persistent helper overlap fails closed with multiple_spacesd_instances and zero spawn.
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = BootstrapPaths::under_root(dir2.path());
    stage_launch_gate(&paths2, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
    let (parent2, helper2) = make_spacesd_pair(&paths2, mid);
    let sys2 = ScriptedLiveSys::from_snapshots(vec![vec![parent2, helper2]]);
    let err2 = run_launch_spacesd_with_budgets(
        &paths2,
        1,
        &clean_fg,
        &sys2,
        &clock,
        &LaunchBudgets {
            lock_wait_budget: Duration::from_millis(500),
            desktop_wait_budget: Duration::from_millis(50),
            desktop_poll_interval: Duration::from_millis(10),
        },
    )
    .unwrap_err();
    assert_eq!(err2, "multiple_spacesd_instances");
    assert_eq!(sys2.spawn_calls.load(Ordering::Relaxed), 0);

    // 3. Target exits during helper-overlap wait -> refuses relaunch (never returns ReadyToLaunch).
    let dir3 = tempfile::tempdir().unwrap();
    let paths3 = BootstrapPaths::under_root(dir3.path());
    stage_launch_gate(&paths3, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
    let (parent3, helper3) = make_spacesd_pair(&paths3, mid);
    let sys3 = ScriptedLiveSys::from_snapshots(vec![vec![parent3, helper3], vec![]]);
    let err3 = run_launch_spacesd_with_budgets(
        &paths3,
        1,
        &clean_fg,
        &sys3,
        &clock,
        &fast_launch_budgets(),
    )
    .unwrap_err();
    assert_eq!(err3, "launch_already_consumed_exited");
    assert_eq!(sys3.spawn_calls.load(Ordering::Relaxed), 0);

    // 4. Live observation: 6 simultaneous direct bare-exe helper children settle cleanly to adoption.
    let dir4 = tempfile::tempdir().unwrap();
    let paths4 = BootstrapPaths::under_root(dir4.path());
    stage_launch_gate(&paths4, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
    let (parent4, helper4) = make_spacesd_pair(&paths4, mid);
    let mut six_snap = vec![parent4.clone()];
    for offset in 1..=6u32 {
        let mut h = helper4.clone();
        h.identity.pid = parent4.identity.pid + offset;
        h.identity.creation_time_100ns =
            parent4.identity.creation_time_100ns + u64::from(offset - 1);
        six_snap.push(h);
    }
    let sys4 = ScriptedLiveSys::from_snapshots(vec![six_snap, vec![parent4.clone()]]);
    let got4 = run_launch_spacesd_with_budgets(
        &paths4,
        1,
        &clean_fg,
        &sys4,
        &clock,
        &fast_launch_budgets(),
    )
    .expect("six simultaneous bare child helpers settle to single adoption");
    assert_eq!(got4, parent4.identity);
    assert_eq!(sys4.spawn_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn launch_spacesd_pins_identity_rechecks_state_and_enforces_cumulative_and_default_budgets() {
    use cua_bootstrap::engine::BootstrapBudgets;

    struct VirtualClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
    }
    impl VirtualClock {
        fn new(now: u64) -> Self {
            Self {
                now: AtomicU64::new(now),
                elapsed_ms: AtomicU64::new(0),
            }
        }
        fn elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }
    impl Clock for VirtualClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            self.elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed);
        }
        fn monotonic_elapsed(&self) -> Duration {
            self.elapsed()
        }
    }

    let mid = "cloud-0123456789abcdef";
    let sha = "d".repeat(64);
    let clean_fg = MockProbe::new(
        Vec::new(),
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: None,
        }),
    );

    // 1. Identity pinning: parent replaced (new PID or recycled PID with new creation time)
    //    during helper-overlap wait fails closed without adopting or writing spacesd-proc.json.
    for (recycle_same_pid, expected_err) in [
        (false, "spacesd_wrong_identity:recorded_identity_mismatch"),
        (
            true,
            "spacesd_wrong_identity:recorded_creation_time_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        stage_launch_gate(&paths, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
        let (parent_a, helper) = make_spacesd_pair(&paths, mid);
        let mut parent_b = parent_a.clone();
        if recycle_same_pid {
            parent_b.identity.creation_time_100ns += 999;
        } else {
            parent_b.identity.pid = 6666;
            parent_b.identity.creation_time_100ns += 999;
        }
        let sys = ScriptedLiveSys::from_hook(move |n| {
            if n == 0 {
                vec![parent_a.clone(), helper.clone()]
            } else {
                vec![parent_b.clone()]
            }
        });
        let clock = VirtualClock::new(NOW);
        let err = run_launch_spacesd_with_budgets(
            &paths,
            1,
            &clean_fg,
            &sys,
            &clock,
            &fast_launch_budgets(),
        )
        .unwrap_err();
        assert_eq!(err, expected_err);
        assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
    }

    // 2. State flip to Rejected during helper-overlap wait (even on the settling poll)
    //    must refuse adoption and never write spacesd-proc.json.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        stage_launch_gate(&paths, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
        let (parent, helper) = make_spacesd_pair(&paths, mid);
        let state_path = paths.state_file();
        let mid_owned = mid.to_string();
        let sha_owned = sha.clone();
        let sys = ScriptedLiveSys::from_hook(move |n| {
            if n == 0 {
                vec![parent.clone(), helper.clone()]
            } else {
                write_state_atomic(
                    &state_path,
                    &BootstrapState {
                        machine_id: mid_owned.clone(),
                        config_sha256: sha_owned.clone(),
                        expires: NOW + 3600,
                        provider: "aliyun-ecs".into(),
                        phase: BootstrapPhase::Rejected,
                        owner_entrypoint: Entrypoint::Early,
                        owner_pid: 1,
                        session_id: Some(1),
                        session_user: Some("sandbox".into()),
                        session_sid: Some(USER_SID.into()),
                        spacesd_pid: None,
                        spacesd_identity: None,
                        ttl_scheduled: false,
                        ttl_shutdown_owned: false,
                        ttl_shutdown_boot_id: None,
                        takeover_reason: None,
                        rejection_reason: Some("multiple_spacesd_instances".into()),
                        updated_at: NOW + 1,
                    },
                )
                .unwrap();
                vec![parent.clone()]
            }
        });
        let clock = VirtualClock::new(NOW);
        let err = run_launch_spacesd_with_budgets(
            &paths,
            1,
            &clean_fg,
            &sys,
            &clock,
            &fast_launch_budgets(),
        )
        .unwrap_err();
        assert_eq!(err, "launch_prior_rejection_sticky");
        assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
    }

    // 3. Expiry crossed during helper-overlap wait refuses adoption and logs milestone event.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        stage_launch_gate(&paths, BootstrapPhase::Staged, NOW + 60, mid, &sha);
        let (parent, helper) = make_spacesd_pair(&paths, mid);
        let clock = std::sync::Arc::new(VirtualClock::new(NOW));
        let clk_for_poll = std::sync::Arc::clone(&clock);
        let sys = ScriptedLiveSys::from_hook(move |n| {
            if n == 0 {
                vec![parent.clone(), helper.clone()]
            } else {
                clk_for_poll.now.store(NOW + 60, Ordering::Relaxed);
                vec![parent.clone()]
            }
        });
        let err = run_launch_spacesd_with_budgets(
            &paths,
            1,
            &clean_fg,
            &sys,
            clock.as_ref(),
            &fast_launch_budgets(),
        )
        .unwrap_err();
        assert_eq!(err, "launch_expired");
        assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=launch_spacesd_expired"), "{log}");
    }

    // 4. Cumulative post-lock wait budget: desktop blocker (60ms) + subsequent persistent
    //    overlap shares ONE desktop_wait_budget (100ms) instead of doubling to 160ms+.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        stage_launch_gate(&paths, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
        let (parent, helper) = make_spacesd_pair(&paths, mid);
        let blocked_fg = Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Winlogon".into()),
            foreground_process: None,
        });
        let ready_fg = Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: None,
        });
        // 6 blocked foreground probes (6 * 10ms = 60ms), then ready.
        let fg_probe = MockProbe::sequence(vec![
            blocked_fg.clone(),
            blocked_fg.clone(),
            blocked_fg.clone(),
            blocked_fg.clone(),
            blocked_fg.clone(),
            blocked_fg,
            ready_fg,
        ]);
        // Initial and in-loop gate checks see empty (desktop still blocked); once desktop clears
        // (poll >= 7), final gate check encounters a persistent helper overlap.
        let sys = ScriptedLiveSys::from_hook(move |n| {
            if n < 7 {
                Vec::new()
            } else {
                vec![parent.clone(), helper.clone()]
            }
        });
        let clock = VirtualClock::new(NOW);
        let budgets = LaunchBudgets {
            lock_wait_budget: Duration::from_millis(500),
            desktop_wait_budget: Duration::from_millis(100),
            desktop_poll_interval: Duration::from_millis(10),
        };
        let err = run_launch_spacesd_with_budgets(&paths, 1, &fg_probe, &sys, &clock, &budgets)
            .unwrap_err();
        assert_eq!(err, "multiple_spacesd_instances");
        assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            clock.elapsed() <= Duration::from_millis(100),
            "cumulative desktop + overlap lock hold must stay <= desktop_wait_budget (100ms), got {:?}",
            clock.elapsed()
        );
    }

    // 5. Production default budgets cover desktop wait + observed 10s 6-probe startup window
    //    and ensure launcher lock wait exceeds cumulative post-lock hold time.
    let interactive = LaunchBudgets::default_interactive();
    assert!(
        interactive.lock_wait_budget > interactive.desktop_wait_budget,
        "launcher lock_wait_budget ({:?}) must exceed cumulative desktop_wait_budget ({:?})",
        interactive.lock_wait_budget,
        interactive.desktop_wait_budget
    );
    let min_spawn_budget = interactive.desktop_wait_budget + Duration::from_secs(10);
    for (name, b) in [
        ("early", BootstrapBudgets::default_early()),
        ("vminit", BootstrapBudgets::default_vminit()),
    ] {
        assert!(
            b.spacesd_spawn_wait_budget >= min_spawn_budget,
            "{name} spacesd_spawn_wait_budget ({:?}) must cover desktop_wait_budget + 10s probe window ({:?})",
            b.spacesd_spawn_wait_budget,
            min_spawn_budget
        );
    }
}

#[test]
fn launch_spacesd_normalizes_exe_and_sid_without_relaxing_other_identity_fields() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let mid = "cloud-0123456789abcdef";
    let sha = "e".repeat(64);
    let clock = FixedClock::new(NOW);
    let clean_fg = MockProbe::new(
        Vec::new(),
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: None,
        }),
    );

    // 1. ExactMatch & HandedOff state vs spacesd-proc.json differing only in \\?\ prefix,
    //    path separator/case, and SID ASCII case must adopt cleanly (never false conflict).
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    stage_launch_gate(&paths, BootstrapPhase::HandedOff, NOW + 3600, mid, &sha);
    let (parent, helper) = make_spacesd_pair(&paths, mid);
    let mut normalized_variant = parent.identity.clone();
    normalized_variant.exe_path = format!(
        r"\\?\{}",
        parent
            .identity
            .exe_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&parent.identity.exe_path)
            .replace('\\', "/")
            .to_ascii_lowercase()
    );
    normalized_variant.owner_sid = USER_SID.to_ascii_lowercase();

    // Put canonical identity in state.json and normalized variant in spacesd-proc.json.
    let mut state = cua_bootstrap::state::read_state(&paths.state_file())
        .unwrap()
        .unwrap();
    state.spacesd_pid = Some(parent.identity.pid);
    state.spacesd_identity = Some(parent.identity.clone());
    write_state_atomic(&paths.state_file(), &state).unwrap();
    write_bytes_atomic(
        &paths.launcher_record_file(),
        &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
            identity: normalized_variant.clone(),
            machine_id: mid.into(),
        })
        .unwrap(),
    )
    .unwrap();

    let sys =
        ScriptedLiveSys::from_snapshots(vec![vec![parent.clone(), helper], vec![parent.clone()]]);
    let adopted =
        run_launch_spacesd_with_budgets(&paths, 1, &clean_fg, &sys, &clock, &fast_launch_budgets())
            .expect("exe path prefix/case/slash and SID case differences must normalize cleanly");
    assert_eq!(adopted, parent.identity);
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);

    // 2. Non-normalized fields MUST remain strict: different exe dir, SID, session, creation_time,
    //    or machine_id casing must still fail closed.
    let mut bad_cases: Vec<(&str, ProcessIdentity, &str)> = Vec::new();
    let mut diff_exe = normalized_variant.clone();
    diff_exe.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    bad_cases.push(("diff_exe", diff_exe, mid));
    let mut diff_sid = normalized_variant.clone();
    diff_sid.owner_sid = "S-1-5-21-1-2-3-1002".into();
    bad_cases.push(("diff_sid", diff_sid, mid));
    let mut diff_session = normalized_variant.clone();
    diff_session.session_id = 2;
    bad_cases.push(("diff_session", diff_session, mid));
    let mut diff_ctime = normalized_variant.clone();
    diff_ctime.creation_time_100ns += 1;
    bad_cases.push(("diff_ctime", diff_ctime, mid));
    bad_cases.push((
        "diff_mid_case",
        normalized_variant,
        "CLOUD-0123456789ABCDEF",
    ));

    for (label, bad_id, rec_mid) in bad_cases {
        let d = tempfile::tempdir().unwrap();
        let p = BootstrapPaths::under_root(d.path());
        stage_launch_gate(&p, BootstrapPhase::Staged, NOW + 3600, mid, &sha);
        let (live_parent, _) = make_spacesd_pair(&p, mid);
        write_bytes_atomic(
            &p.launcher_record_file(),
            &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: bad_id,
                machine_id: rec_mid.into(),
            })
            .unwrap(),
        )
        .unwrap();
        let s = ScriptedLiveSys::from_snapshots(vec![vec![live_parent]]);
        let err =
            run_launch_spacesd_with_budgets(&p, 1, &clean_fg, &s, &clock, &fast_launch_budgets())
                .unwrap_err();
        assert!(
            err.contains("mismatch") || err.contains("conflict"),
            "{label}: expected strict identity failure, got {err}"
        );
        assert_eq!(s.spawn_calls.load(Ordering::Relaxed), 0);
    }
}

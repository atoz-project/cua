// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! End-to-end coordinator tests over real filesystem state, OS file locks,
//! concurrent threads, blocking setup UI postponement, 5-factor process
//! identity validation, crash recovery, no second registration after
//! rejection, symlink refusal, and log redaction.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cua_bootstrap::config::{CONFIG_VERSION, Config, PROVIDER_ALIYUN_ECS};
use cua_bootstrap::engine::{
    BootstrapBudgets, BootstrapError, BootstrapOutcome, Clock, Entrypoint, SystemOps, run_early,
    run_vminit,
};
use cua_bootstrap::imds::{Adapter, MetadataFetch, MetadataSource};
use cua_bootstrap::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use cua_bootstrap::session::{SessionProbe, SessionProbeOutcome, VerifiedSession, WtsSessionInfo};
use cua_bootstrap::state::{BootstrapPhase, BootstrapState, read_state, write_state_atomic};

const NOW: u64 = 1_800_000_000;
const USER_SID: &str = "S-1-5-21-100-200-300-1001";

fn sample_config() -> Config {
    Config {
        version: CONFIG_VERSION,
        machine_id: "cloud-0123456789abcdef".into(),
        relay_url: "https://relay.example.com/gw".into(),
        machine_token: "cmt_secret_relay_token_999".into(),
        jwks_json: r#"{"keys":[{"kty":"OKP","x":"JwksSecretMaterial"}]}"#.into(),
        policy_json: r#"{"owner":"acct-secret-1","sharing":true}"#.into(),
        env: BTreeMap::from([
            ("CUA_ENV_TOKEN".into(), "env_secret_token_888".into()),
            ("APP_SECRET".into(), "extra_env_secret_777".into()),
        ]),
        expires: NOW + 3600,
        provider: PROVIDER_ALIYUN_ECS.into(),
    }
}

fn verified_session() -> VerifiedSession {
    VerifiedSession {
        session_id: 1,
        username: "sandbox".into(),
        domain: "WIN-HOST".into(),
        user_sid: USER_SID.into(),
        explorer_pid: 2222,
    }
}

fn fast_budgets() -> BootstrapBudgets {
    BootstrapBudgets {
        metadata_retry_budget: Duration::from_millis(250),
        metadata_poll_interval: Duration::from_millis(10),
        lock_wait_budget: Duration::from_millis(1500),
        lock_poll_interval: Duration::from_millis(10),
        session_wait_budget: Duration::from_millis(250),
        session_poll_interval: Duration::from_millis(10),
        spacesd_spawn_wait_budget: Duration::from_millis(250),
        spacesd_spawn_poll_interval: Duration::from_millis(10),
    }
}

struct TestClock {
    now: AtomicU64,
    start: Instant,
}

impl TestClock {
    fn new(now: u64) -> Self {
        Self {
            now: AtomicU64::new(now),
            start: Instant::now(),
        }
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
    fn sleep(&self, d: Duration) {
        thread::sleep(d);
    }
    fn monotonic_elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}

struct ScriptedMetadata {
    responses: VecDeque<MetadataFetch>,
    calls: usize,
}

impl ScriptedMetadata {
    fn new(items: Vec<MetadataFetch>) -> Self {
        Self {
            responses: items.into(),
            calls: 0,
        }
    }
}

impl MetadataSource for ScriptedMetadata {
    fn fetch_user_data(&mut self) -> MetadataFetch {
        self.calls += 1;
        if self.responses.len() > 1 {
            self.responses.pop_front().unwrap()
        } else {
            self.responses
                .front()
                .cloned()
                .unwrap_or(MetadataFetch::Absent)
        }
    }
}

struct ScriptedSessions {
    outcomes: Mutex<VecDeque<SessionProbeOutcome>>,
}

impl ScriptedSessions {
    fn always_ready() -> Self {
        Self::sequence(vec![SessionProbeOutcome::Ready(verified_session())])
    }
    fn sequence(items: Vec<SessionProbeOutcome>) -> Self {
        Self {
            outcomes: Mutex::new(items.into()),
        }
    }
}

impl SessionProbe for ScriptedSessions {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        let mut q = self.outcomes.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q.front()
                .cloned()
                .unwrap_or_else(|| SessionProbeOutcome::NotReady("none".into()))
        }
    }
    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        Vec::new()
    }
}

struct FakeSystem {
    pid: AtomicU32,
    alive_pids: Mutex<Vec<u32>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    next_spacesd_pid: AtomicU32,
    next_creation_time: AtomicU64,
    start_task_calls: AtomicU32,
    register_task_calls: AtomicU32,
    ttl_delays: Mutex<Vec<u64>>,
    acl_locks: AtomicU32,
    policy_calls: AtomicU32,
    slow_start_delay: Mutex<Option<Duration>>,
    start_succeeds: AtomicBool,
    spacesd_exe: PathBuf,
    spacesd_data_dir: PathBuf,
    spawn_machine_id: String,
}

impl FakeSystem {
    fn new(pid: u32, paths: &BootstrapPaths, machine_id: &str) -> Self {
        Self {
            pid: AtomicU32::new(pid),
            alive_pids: Mutex::new(vec![pid]),
            live_spacesd: Mutex::new(Vec::new()),
            next_spacesd_pid: AtomicU32::new(9000),
            next_creation_time: AtomicU64::new(133_800_000_000_000_000),
            start_task_calls: AtomicU32::new(0),
            register_task_calls: AtomicU32::new(0),
            ttl_delays: Mutex::new(Vec::new()),
            acl_locks: AtomicU32::new(0),
            policy_calls: AtomicU32::new(0),
            slow_start_delay: Mutex::new(None),
            start_succeeds: AtomicBool::new(true),
            spacesd_exe: paths.spacesd_exe.clone(),
            spacesd_data_dir: paths.spacesd_data_dir.clone(),
            spawn_machine_id: machine_id.to_string(),
        }
    }

    fn make_live_proc(&self, pid: u32, machine_id: &str) -> LiveSpacesdProcess {
        LiveSpacesdProcess {
            identity: ProcessIdentity {
                pid,
                creation_time_100ns: self.next_creation_time.fetch_add(1, Ordering::Relaxed),
                exe_path: self.spacesd_exe.to_string_lossy().into_owned(),
                session_id: 1,
                owner_sid: USER_SID.into(),
            },
            parent_pid: Some(self.pid.load(Ordering::Relaxed)),
            bare_exe_cmdline: false,
            join_machine_id: Some(machine_id.to_string()),
            join_data_dir: Some(self.spacesd_data_dir.to_string_lossy().into_owned()),
        }
    }
}

impl SystemOps for FakeSystem {
    fn current_pid(&self) -> u32 {
        self.pid.load(Ordering::Relaxed)
    }
    fn current_user_sid(&self) -> Result<String, String> {
        Ok(USER_SID.into())
    }
    fn is_pid_alive(&self, pid: u32) -> bool {
        self.alive_pids.lock().unwrap().contains(&pid)
    }
    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        self.live_spacesd.lock().unwrap().clone()
    }
    fn ensure_secure_dir_system_only(&self, path: &Path) -> Result<(), String> {
        cua_bootstrap::state::reject_if_reparse_or_symlink(path)
            .map_err(|_| "reparse_point_refused".to_string())?;
        std::fs::create_dir_all(path).map_err(|e| e.kind().to_string())?;
        self.acl_locks.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn ensure_secure_spacesd_dirs(
        &self,
        spacesd_dir: &Path,
        data_dir: &Path,
        log_dir: &Path,
        _user_sid: &str,
    ) -> Result<(), String> {
        for p in [spacesd_dir, data_dir, log_dir] {
            cua_bootstrap::state::reject_if_reparse_or_symlink(p)
                .map_err(|_| "reparse_point_refused".to_string())?;
            std::fs::create_dir_all(p).map_err(|e| e.kind().to_string())?;
        }
        self.acl_locks.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn lock_system_only_file(&self, path: &Path) -> Result<(), String> {
        cua_bootstrap::state::reject_if_reparse_or_symlink(path)
            .map_err(|_| "reparse_point_refused".to_string())?;
        self.acl_locks.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn apply_desktop_policy(&self) -> Result<(), String> {
        self.policy_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn register_tasks(
        &self,
        _paths: &BootstrapPaths,
        _session: &VerifiedSession,
        _now_unix: u64,
    ) -> Result<(), String> {
        self.register_task_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn start_spacesd_task(&self) -> Result<(), String> {
        self.start_task_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(d) = *self.slow_start_delay.lock().unwrap() {
            thread::sleep(d);
        }
        if self.start_succeeds.load(Ordering::Relaxed) {
            let pid = self.next_spacesd_pid.fetch_add(1, Ordering::Relaxed);
            let proc_info = self.make_live_proc(pid, &self.spawn_machine_id);
            self.live_spacesd.lock().unwrap().push(proc_info);
            Ok(())
        } else {
            Err("simulated task launch failure".into())
        }
    }
    fn spawn_spacesd_detached(
        &self,
        _inv: &SpacesdInvocation,
        _session_id: u32,
        _owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        let pid = self.next_spacesd_pid.fetch_add(1, Ordering::Relaxed);
        let proc_info = self.make_live_proc(pid, &self.spawn_machine_id);
        let id = proc_info.identity.clone();
        self.live_spacesd.lock().unwrap().push(proc_info);
        Ok(id)
    }
    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<(), String> {
        self.ttl_delays.lock().unwrap().push(delay_secs);
        Ok(())
    }
    fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), String> {
        Ok(())
    }
}

fn setup_paths(dir: &Path) -> BootstrapPaths {
    let paths = BootstrapPaths::under_root(dir);
    std::fs::create_dir_all(paths.spacesd_exe.parent().unwrap()).unwrap();
    std::fs::write(&paths.spacesd_exe, b"fake-spacesd-exe").unwrap();
    paths
}

fn assert_no_secrets_leaked(paths: &BootstrapPaths) {
    let secrets = [
        "cmt_secret_relay_token_999",
        "env_secret_token_888",
        "extra_env_secret_777",
        "JwksSecretMaterial",
        "acct-secret-1",
    ];
    for file in [
        paths.log_file.as_path(),
        paths.state_file().as_path(),
        paths.launch_spec_file().as_path(),
    ] {
        if let Ok(content) = std::fs::read_to_string(file) {
            for secret in secrets {
                assert!(
                    !content.contains(secret),
                    "secret {secret:?} leaked into {}: {content}",
                    file.display()
                );
            }
        }
    }
}

#[test]
fn unconfigured_clone_exits_quietly_without_state_or_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(100, &paths, "unused");
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Absent]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .expect("absent userdata is quiet no-op");

    assert_eq!(out, BootstrapOutcome::NoConfig);
    assert!(!paths.state_file().exists());
    assert!(!paths.relay_token_file().exists());
    assert!(!paths.expires_file.exists());
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn imds_channel_unavailable_405_does_not_poison_vminit_takeover() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(105, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::ChannelUnavailable(
        "imds_token_unavailable_http_405".into(),
    )]);

    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(
        matches!(err, BootstrapError::Transient(_)),
        "expected non-sticky Transient for IMDS channel unavailability, got {err:?}"
    );
    assert_eq!(
        meta.calls, 1,
        "must not retry or downgrade IMDSv2 after 405"
    );
    assert!(
        read_state(&paths.state_file()).unwrap().is_none(),
        "IMDS 405 must not write sticky Rejected state"
    );

    // Independent delivery via Vminit stdin with valid same-version config succeeds!
    sys.pid.store(205, Ordering::Relaxed);
    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit must take over cleanly after IMDS 405");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
}

#[test]
fn early_postpones_on_blocking_setup_ui_then_hands_off_and_vminit_reuses() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(101, &paths, &cfg.machine_id);

    let mut meta = ScriptedMetadata::new(vec![
        MetadataFetch::TransientError("imds_connect_error".into()),
        MetadataFetch::Present(ud.clone()),
    ]);
    // Postpones while WWAHost setup privacy UI is active, then hands off once cleared.
    let sessions = ScriptedSessions::sequence(vec![
        SessionProbeOutcome::BlockingSetupUi("wwahost_setup_host".into()),
        SessionProbeOutcome::NotReady("explorer_not_running".into()),
        SessionProbeOutcome::Ready(verified_session()),
    ]);

    let early_out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .expect("early bootstrap succeeds once blocking setup UI clears");
    assert_eq!(
        early_out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    let st = read_state(&paths.state_file()).unwrap().unwrap();
    assert!(st.spacesd_identity.is_some());
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);

    // Vminit arrives later with exact same UserData -> reuses validated durable ProcessIdentity.
    sys.pid.store(202, Ordering::Relaxed);
    let vminit_out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit reuses existing handoff");
    assert_eq!(
        vminit_out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.ttl_delays.lock().unwrap().len(), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn vminit_takes_over_after_early_transient_blocking_setup_ui_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(101, &paths, &cfg.machine_id);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let blocked = ScriptedSessions::sequence(vec![SessionProbeOutcome::BlockingSetupUi(
        "wwahost_setup_host".into(),
    )]);

    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &blocked,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err, BootstrapError::Transient(_)), "{err:?}");
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

    // Early process exited; now vminit runs when setup UI has cleared.
    sys.alive_pids.lock().unwrap().clear();
    sys.pid.store(202, Ordering::Relaxed);
    sys.alive_pids.lock().unwrap().push(202);
    let ready = ScriptedSessions::always_ready();
    let out = run_vminit(&ud, &paths, &ready, &sys, &clock, &fast_budgets())
        .expect("vminit takes over cleanly");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn pre_marker_crash_adopts_validated_process_and_rejects_wrong_identity_or_multiples() {
    // 1. Valid 5-factor live process -> adopted into HandedOff without clobbering secrets or TTL.
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
    std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
    std::fs::write(paths.relay_token_file(), "original_staged_token_keep_me").unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();

    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: cfg.machine_id.clone(),
            config_sha256: cfg.fingerprint(),
            expires: cfg.expires,
            provider: cfg.provider.clone(),
            phase: BootstrapPhase::Staged,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 555,
            session_id: Some(1),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: None,
            spacesd_identity: None,
            ttl_scheduled: true,
            takeover_reason: None,
            rejection_reason: None,
            updated_at: NOW,
        },
    )
    .unwrap();

    let clock = TestClock::new(NOW + 120);
    let sys = FakeSystem::new(666, &paths, &cfg.machine_id);
    let live_proc = sys.make_live_proc(7777, &cfg.machine_id);
    sys.live_spacesd.lock().unwrap().push(live_proc.clone());
    let sessions = ScriptedSessions::always_ready();

    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("takeover adopts fully validated live spacesd");
    assert_eq!(
        out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys.ttl_delays.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(paths.relay_token_file()).unwrap(),
        "original_staged_token_keep_me"
    );
    let st = read_state(&paths.state_file()).unwrap().unwrap();
    assert_eq!(st.phase, BootstrapPhase::HandedOff);
    assert_eq!(st.spacesd_identity, Some(live_proc.identity));

    // 2. Wrong-identity spacesd (different --machine-id) with NO state.json ->
    // fails closed BEFORE overwriting existing relay-token, registering tasks, or scheduling shutdown!
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    std::fs::create_dir_all(&paths2.spacesd_dir).unwrap();
    std::fs::write(
        paths2.relay_token_file(),
        "existing_valid_relay_token_keep_me",
    )
    .unwrap();
    std::fs::write(paths2.machine_id_file(), "cloud-wrong-instance").unwrap();
    let sys2 = FakeSystem::new(667, &paths2, &cfg.machine_id);
    let rogue = sys2.make_live_proc(8888, "cloud-wrong-instance");
    sys2.live_spacesd.lock().unwrap().push(rogue);
    let err = run_vminit(&ud, &paths2, &sessions, &sys2, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err, BootstrapError::PermanentRejection(_)),
        "{err:?}"
    );
    assert_eq!(sys2.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys2.register_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys2.ttl_delays.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(paths2.relay_token_file()).unwrap(),
        "existing_valid_relay_token_keep_me",
        "conflicting live spacesd must never clobber existing relay-token"
    );
    assert!(
        read_state(&paths2.state_file()).unwrap().is_none(),
        "conflict with no prior state file must leave state untouched"
    );

    // 3. Even when machine-id file is absent, a live spacesd for another machine_id
    // must still fail BEFORE clobbering existing relay-token!
    let dir3 = tempfile::tempdir().unwrap();
    let paths3 = setup_paths(dir3.path());
    std::fs::create_dir_all(&paths3.spacesd_dir).unwrap();
    std::fs::write(paths3.relay_token_file(), "existing_token_without_mid_file").unwrap();
    let sys3 = FakeSystem::new(668, &paths3, &cfg.machine_id);
    let rogue3 = sys3.make_live_proc(8889, "cloud-other-live-id");
    sys3.live_spacesd.lock().unwrap().push(rogue3);
    let err3 = run_vminit(&ud, &paths3, &sessions, &sys3, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err3, BootstrapError::PermanentRejection(ref r) if r.contains("join_machine_id_mismatch")),
        "{err3:?}"
    );
    assert_eq!(
        std::fs::read_to_string(paths3.relay_token_file()).unwrap(),
        "existing_token_without_mid_file"
    );
    assert_eq!(sys3.register_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys3.ttl_delays.lock().unwrap().is_empty());
}

#[test]
fn handed_off_spacesd_exit_never_triggers_second_registration() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(502, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut good = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut good,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap();
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);

    // Simulate cua-spacesd exited (e.g. Relay rejected machine token).
    sys.live_spacesd.lock().unwrap().clear();
    clock.now.store(NOW + 60, Ordering::Relaxed);
    let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err, BootstrapError::PermanentRejection(_)),
        "{err:?}"
    );
    // MUST NOT trigger a second registration!
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn simultaneous_early_and_vminit_triggers_serialize_to_single_executor() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();

    let sys = Arc::new(FakeSystem::new(1000, &paths, &cfg.machine_id));
    *sys.slow_start_delay.lock().unwrap() = Some(Duration::from_millis(80));
    let clock = Arc::new(TestClock::new(NOW));
    let sessions = Arc::new(ScriptedSessions::always_ready());

    let p1 = paths.clone();
    let ud1 = ud.clone();
    let s1 = Arc::clone(&sys);
    let c1 = Arc::clone(&clock);
    let sess1 = Arc::clone(&sessions);
    let t1 = thread::spawn(move || {
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud1)]);
        run_early(
            Adapter::AliyunEcs,
            &p1,
            &mut meta,
            sess1.as_ref(),
            s1.as_ref(),
            c1.as_ref(),
            &fast_budgets(),
        )
    });

    let p2 = paths.clone();
    let ud2 = ud.clone();
    let s2 = Arc::clone(&sys);
    let c2 = Arc::clone(&clock);
    let sess2 = Arc::clone(&sessions);
    let t2 = thread::spawn(move || {
        run_vminit(
            &ud2,
            &p2,
            sess2.as_ref(),
            s2.as_ref(),
            c2.as_ref(),
            &fast_budgets(),
        )
    });

    let r1 = t1.join().unwrap().expect("early ok");
    let r2 = t2.join().unwrap().expect("vminit ok");

    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.live_spacesd.lock().unwrap().len(), 1);
    let outcomes = [r1, r2];
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, BootstrapOutcome::HandedOff { .. }))
    );
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, BootstrapOutcome::Reused { .. }))
    );
    assert_no_secrets_leaked(&paths);
}

#[test]
fn sticky_rejection_blocks_re_registration_and_symlinks_are_refused() {
    // 1. Sticky rejection: corrupt envelope -> vminit AND subsequent early fail closed without touching IMDS/tasks.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let valid_ud = cfg.user_data().unwrap();
    let corrupt_ud = valid_ud.replace("-----END CUA BOOTSTRAP V1-----", "");
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(300, &paths1, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut bad_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(corrupt_ud)]);

    let err1 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut bad_meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err1, BootstrapError::PermanentRejection(_)));

    let err2 =
        run_vminit(&valid_ud, &paths1, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert!(matches!(err2, BootstrapError::PermanentRejection(_)));

    let mut second_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(valid_ud.clone())]);
    let err3 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut second_meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err3, BootstrapError::PermanentRejection(_)));
    assert_eq!(
        second_meta.calls, 0,
        "early must fail closed before IMDS after sticky rejection"
    );
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

    // 2. Identity/TTL mismatch after valid handoff never clobbers credentials or extends TTL.
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    let sys2 = FakeSystem::new(400, &paths2, &cfg.machine_id);
    let mut good_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(valid_ud.clone())]);
    run_early(
        Adapter::AliyunEcs,
        &paths2,
        &mut good_meta,
        &sessions,
        &sys2,
        &clock,
        &fast_budgets(),
    )
    .unwrap();

    let mut extended_cfg = cfg.clone();
    extended_cfg.expires += 7200;
    let extended_ud = extended_cfg.user_data().unwrap();
    let mismatch_err = run_vminit(
        &extended_ud,
        &paths2,
        &sessions,
        &sys2,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(
        mismatch_err,
        BootstrapError::PermanentRejection(_)
    ));
    assert_eq!(
        std::fs::read_to_string(&paths2.expires_file)
            .unwrap()
            .trim(),
        cfg.expires.to_string()
    );
    assert_eq!(
        read_state(&paths2.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );
    assert_no_secrets_leaked(&paths2);

    // 3. Symlink/junction staged under ProgramData\cua is refused before writing any state/secrets.
    #[cfg(unix)]
    {
        let dir3 = tempfile::tempdir().unwrap();
        let decoy = tempfile::tempdir().unwrap();
        let paths3 = setup_paths(dir3.path());
        std::fs::create_dir_all(paths3.cua_data_root().unwrap().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(decoy.path(), paths3.cua_data_root().unwrap()).unwrap();
        let sys3 = FakeSystem::new(401, &paths3, &cfg.machine_id);
        let err = run_vminit(
            &valid_ud,
            &paths3,
            &sessions,
            &sys3,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert!(
            matches!(err, BootstrapError::PermanentRejection(_)),
            "{err:?}"
        );
        assert!(std::fs::read_dir(decoy.path()).unwrap().next().is_none());
    }
}

#[test]
fn interprocess_early_and_racing_launch_spacesd_produce_single_spawn_and_block_post_exit_relaunch()
{
    use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
    use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};

    struct InterprocessSystem {
        inner: FakeSystem,
        paths: BootstrapPaths,
        clock: Arc<TestClock>,
        spawn_count: AtomicU32,
        launcher_handles: Mutex<Vec<thread::JoinHandle<Result<ProcessIdentity, String>>>>,
    }

    struct CleanFgProbe {
        fg_calls: AtomicU32,
    }

    impl SessionProbe for CleanFgProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::Ready(verified_session())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            Vec::new()
        }
        fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
            // First probe returns transient unknown desktop; subsequent probes return clean Default.
            if self.fg_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Some(ForegroundDesktopInfo {
                    input_desktop_name: None,
                    foreground_process: None,
                })
            } else {
                Some(ForegroundDesktopInfo {
                    input_desktop_name: Some("Default".into()),
                    foreground_process: Some(SessionProcessInfo {
                        pid: 2222,
                        session_id: 1,
                        exe_name: "explorer.exe".into(),
                        image_path: Some(r"C:\Windows\explorer.exe".into()),
                        package_full_name: None,
                        command_line: None,
                    }),
                })
            }
        }
    }

    struct SharedSys(Arc<InterprocessSystem>);
    impl SystemOps for SharedSys {
        fn current_pid(&self) -> u32 {
            self.0.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.0.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.0.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            self.0.inner.list_live_spacesd_processes()
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.0.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.0.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.0.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.0.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.0.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            // Spawn two racing interactive `launch-spacesd` threads while coordinator holds bootstrap.lock!
            let lb = LaunchBudgets {
                lock_wait_budget: Duration::from_secs(2),
                desktop_wait_budget: Duration::from_millis(500),
                desktop_poll_interval: Duration::from_millis(10),
            };
            for _ in 0..2 {
                let sys_arc = Arc::clone(&self.0);
                let p = self.0.paths.clone();
                let clk = Arc::clone(&self.0.clock);
                let lb_clone = lb.clone();
                let handle = thread::spawn(move || {
                    let probe = CleanFgProbe {
                        fg_calls: AtomicU32::new(0),
                    };
                    run_launch_spacesd_with_budgets(
                        &p,
                        1,
                        &probe,
                        &SharedSys(sys_arc),
                        clk.as_ref(),
                        &lb_clone,
                    )
                });
                self.0.launcher_handles.lock().unwrap().push(handle);
            }
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.0.spawn_count.fetch_add(1, Ordering::Relaxed);
            self.0
                .inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
            self.0.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.0.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.0.inner.shutdown_now()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let inter = Arc::new(InterprocessSystem {
        inner: FakeSystem::new(700, &paths, &cfg.machine_id),
        paths: paths.clone(),
        clock: Arc::clone(&clock),
        spawn_count: AtomicU32::new(0),
        launcher_handles: Mutex::new(Vec::new()),
    });
    let shared = SharedSys(Arc::clone(&inter));
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &shared,
        clock.as_ref(),
        &fast_budgets(),
    )
    .expect(
        "initial interprocess startup succeeds with racing launchers and transient unknown desktop",
    );
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );

    let handles: Vec<_> = inter.launcher_handles.lock().unwrap().drain(..).collect();
    assert_eq!(handles.len(), 2);
    for h in handles {
        let id = h
            .join()
            .unwrap()
            .expect("launcher thread succeeds or adopts");
        assert_eq!(id.pid, 9000);
    }
    assert_eq!(
        inter.spawn_count.load(Ordering::Relaxed),
        1,
        "racing launch-spacesd triggers must spawn strictly once"
    );

    // Once handed-off spacesd exits, BOTH direct launch-spacesd AND vminit refuse to relaunch!
    inter.inner.live_spacesd.lock().unwrap().clear();
    let clean_probe = CleanFgProbe {
        fg_calls: AtomicU32::new(1),
    };
    let direct_err = run_launch_spacesd_with_budgets(
        &paths,
        1,
        &clean_probe,
        &shared,
        clock.as_ref(),
        &LaunchBudgets {
            lock_wait_budget: Duration::from_millis(500),
            desktop_wait_budget: Duration::from_millis(100),
            desktop_poll_interval: Duration::from_millis(10),
        },
    )
    .unwrap_err();
    assert!(
        direct_err.contains("handed_off") || direct_err.contains("consumed"),
        "{direct_err}"
    );
    let vminit_err = run_vminit(
        &ud,
        &paths,
        &sessions,
        &shared,
        clock.as_ref(),
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(vminit_err, BootstrapError::PermanentRejection(_)));
    assert_eq!(inter.spawn_count.load(Ordering::Relaxed), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn transient_spacesd_probe_child_overlap_during_spawn_wait_settles_to_single_handoff() {
    use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
    use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};

    struct ProbeOverlapSystem {
        inner: FakeSystem,
        paths: BootstrapPaths,
        clock: Arc<TestClock>,
        list_calls: AtomicU32,
        spawn_calls: AtomicU32,
        probe_child_active_polls: u32,
        saw_ambiguous_state_unmutated: AtomicBool,
        launcher_result: Mutex<Option<Result<ProcessIdentity, String>>>,
    }

    struct ReadyFgProbe;
    impl SessionProbe for ReadyFgProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::Ready(verified_session())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            Vec::new()
        }
        fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
            Some(ForegroundDesktopInfo {
                input_desktop_name: Some("Default".into()),
                foreground_process: Some(SessionProcessInfo {
                    pid: 2222,
                    session_id: 1,
                    exe_name: "explorer.exe".into(),
                    image_path: Some(r"C:\Windows\explorer.exe".into()),
                    package_full_name: None,
                    command_line: None,
                }),
            })
        }
    }

    impl SystemOps for ProbeOverlapSystem {
        fn current_pid(&self) -> u32 {
            self.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            let mut procs = self.inner.list_live_spacesd_processes();
            if procs.len() == 1 {
                // Simulate cua-spacesd's short-lived startup encoder-probe child
                // (Isolation::current_exe: same exe/session/owner, empty args, no join).
                let poll = self.list_calls.fetch_add(1, Ordering::Relaxed);
                if poll < self.probe_child_active_polls {
                    if let Ok(Some(st)) = read_state(&self.paths.state_file())
                        && st.phase == BootstrapPhase::Staged
                        && st.spacesd_pid.is_none()
                    {
                        self.saw_ambiguous_state_unmutated
                            .store(true, Ordering::Relaxed);
                    }
                    let parent = procs[0].clone();
                    // Exercise both multiple concurrent siblings (poll 0) and sequential
                    // probe children across all 6 backend slots.
                    let sibling_count = if poll == 0 { 2 } else { 1 };
                    for slot in 0..sibling_count {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1 + poll * 2 + slot,
                                creation_time_100ns: parent.identity.creation_time_100ns
                                    + u64::from(poll * 10 + slot),
                                exe_path: parent.identity.exe_path.clone(),
                                session_id: parent.identity.session_id,
                                owner_sid: parent.identity.owner_sid.clone(),
                            },
                            parent_pid: Some(parent.identity.pid),
                            bare_exe_cmdline: true,
                            join_machine_id: None,
                            join_data_dir: None,
                        });
                    }
                }
            }
            procs
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            self.inner.start_task_calls.fetch_add(1, Ordering::Relaxed);
            // Execute the real interactive `launch-spacesd` path once (records spacesd-proc.json
            // and logs launch_spacesd_start + launch_spacesd_detached_exit).
            let res = run_launch_spacesd_with_budgets(
                &self.paths,
                1,
                &ReadyFgProbe,
                self,
                self.clock.as_ref(),
                &LaunchBudgets {
                    lock_wait_budget: Duration::from_millis(500),
                    desktop_wait_budget: Duration::from_millis(200),
                    desktop_poll_interval: Duration::from_millis(10),
                },
            );
            *self.launcher_result.lock().unwrap() = Some(res);
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.spawn_calls.fetch_add(1, Ordering::Relaxed);
            self.inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
            self.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.inner.shutdown_now()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let sys = ProbeOverlapSystem {
        inner: FakeSystem::new(800, &paths, &cfg.machine_id),
        paths: paths.clone(),
        clock: Arc::clone(&clock),
        list_calls: AtomicU32::new(0),
        spawn_calls: AtomicU32::new(0),
        probe_child_active_polls: 6,
        saw_ambiguous_state_unmutated: AtomicBool::new(false),
        launcher_result: Mutex::new(None),
    };
    let sessions = ScriptedSessions::sequence(vec![
        SessionProbeOutcome::BlockingSetupUi("wwahost_setup_host".into()),
        SessionProbeOutcome::Ready(verified_session()),
    ]);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        clock.as_ref(),
        &fast_budgets(),
    );

    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert_eq!(
        out,
        Ok(BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }),
        "early must wait for transient spacesd probe child to exit and confirm single PID; log:\n{log}"
    );
    assert!(
        sys.saw_ambiguous_state_unmutated.load(Ordering::Relaxed),
        "state.json must stay Staged (no adoption/mutation) while helper child is alive"
    );
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 1);
    assert!(
        log.contains("event=spawn_wait_helper_overlap_wait"),
        "{log}"
    );
    assert!(!log.contains("event=spawn_wait_multiple_spacesd"), "{log}");
    assert!(log.contains("event=handoff_complete"), "{log}");
    assert!(
        sys.launcher_result
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .is_ok()
    );

    // Subsequent Vminit entry reuses the exact same PID cleanly.
    sys.inner.pid.store(801, Ordering::Relaxed);
    let vminit_out = run_vminit(
        &ud,
        &paths,
        &sessions,
        &sys,
        clock.as_ref(),
        &fast_budgets(),
    )
    .expect("vminit reuses settled handoff");
    assert_eq!(
        vminit_out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_no_secrets_leaked(&paths);
}

#[test]
fn persistent_overlap_true_duplicates_foreign_processes_and_expiry_fail_closed_without_relaunch() {
    #[derive(Clone, Copy)]
    enum OverlapScenario {
        PersistentHelper,
        TransientDuplicateJoin,
        TransientUnrelatedBare,
        TransientForeignExe,
        ExpireDuringHelper,
    }

    struct ScenarioSystem {
        inner: FakeSystem,
        clock: Arc<TestClock>,
        scenario: OverlapScenario,
        cfg_expires: u64,
        post_spawn_polls: AtomicU32,
    }

    impl SystemOps for ScenarioSystem {
        fn current_pid(&self) -> u32 {
            self.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            let mut procs = self.inner.list_live_spacesd_processes();
            if procs.len() != 1 {
                return procs;
            }
            let poll = self.post_spawn_polls.fetch_add(1, Ordering::Relaxed);
            let parent = procs[0].clone();
            match self.scenario {
                OverlapScenario::PersistentHelper => {
                    procs.push(LiveSpacesdProcess {
                        identity: ProcessIdentity {
                            pid: parent.identity.pid + 1,
                            creation_time_100ns: parent.identity.creation_time_100ns + 50,
                            exe_path: parent.identity.exe_path.clone(),
                            session_id: parent.identity.session_id,
                            owner_sid: parent.identity.owner_sid.clone(),
                        },
                        parent_pid: Some(parent.identity.pid),
                        bare_exe_cmdline: true,
                        join_machine_id: None,
                        join_data_dir: None,
                    });
                }
                OverlapScenario::TransientDuplicateJoin => {
                    // Real second `join` daemon present only on poll 0 (as if it died on port conflict).
                    if poll == 0 {
                        let mut dup = parent;
                        dup.identity.pid += 1;
                        dup.identity.creation_time_100ns += 50;
                        procs.push(dup);
                    }
                }
                OverlapScenario::TransientUnrelatedBare => {
                    // Bare `cua-spacesd.exe` (defaults to `serve`) NOT spawned by target PID.
                    if poll == 0 {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1,
                                creation_time_100ns: parent.identity.creation_time_100ns + 50,
                                exe_path: parent.identity.exe_path.clone(),
                                session_id: parent.identity.session_id,
                                owner_sid: parent.identity.owner_sid.clone(),
                            },
                            parent_pid: Some(99999),
                            bare_exe_cmdline: true,
                            join_machine_id: None,
                            join_data_dir: None,
                        });
                    }
                }
                OverlapScenario::TransientForeignExe => {
                    // Foreign binary path present only on poll 0.
                    if poll == 0 {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1,
                                creation_time_100ns: parent.identity.creation_time_100ns + 50,
                                exe_path: r"C:\Temp\cua-spacesd.exe".into(),
                                session_id: parent.identity.session_id,
                                owner_sid: parent.identity.owner_sid.clone(),
                            },
                            parent_pid: Some(parent.identity.pid),
                            bare_exe_cmdline: true,
                            join_machine_id: None,
                            join_data_dir: None,
                        });
                    }
                }
                OverlapScenario::ExpireDuringHelper => {
                    if poll == 0 {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1,
                                creation_time_100ns: parent.identity.creation_time_100ns + 50,
                                exe_path: parent.identity.exe_path.clone(),
                                session_id: parent.identity.session_id,
                                owner_sid: parent.identity.owner_sid.clone(),
                            },
                            parent_pid: Some(parent.identity.pid),
                            bare_exe_cmdline: true,
                            join_machine_id: None,
                            join_data_dir: None,
                        });
                    } else {
                        // Expiry crossed right as the helper exits: must NEVER adopt!
                        self.clock.now.store(self.cfg_expires, Ordering::Relaxed);
                    }
                }
            }
            procs
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            self.inner.start_spacesd_task()
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
            self.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.inner.shutdown_now()
        }
    }

    let cases = [
        (
            OverlapScenario::PersistentHelper,
            "multiple_spacesd_instances",
            false,
        ),
        (
            OverlapScenario::TransientDuplicateJoin,
            "multiple_spacesd_instances",
            true,
        ),
        (
            OverlapScenario::TransientUnrelatedBare,
            "multiple_spacesd_instances",
            true,
        ),
        (
            OverlapScenario::TransientForeignExe,
            "multiple_spacesd_instances",
            true,
        ),
        (OverlapScenario::ExpireDuringHelper, "expired", false),
    ];

    for (scenario, expected_reason, must_fail_first_poll) in cases {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let cfg = sample_config();
        let ud = cfg.user_data().unwrap();
        let clock = Arc::new(TestClock::new(NOW));
        let sys = ScenarioSystem {
            inner: FakeSystem::new(810, &paths, &cfg.machine_id),
            clock: Arc::clone(&clock),
            scenario,
            cfg_expires: cfg.expires,
            post_spawn_polls: AtomicU32::new(0),
        };
        let sessions = ScriptedSessions::always_ready();
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud)]);
        let mut budgets = fast_budgets();
        budgets.spacesd_spawn_wait_budget = Duration::from_millis(60);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            clock.as_ref(),
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_reason.into())
        );
        assert_eq!(
            sys.inner.start_task_calls.load(Ordering::Relaxed),
            1,
            "must never relaunch on overlap/conflict/expiry"
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(
            st.phase,
            BootstrapPhase::Staged,
            "must never mutate state to HandedOff on ambiguous/expired spawn_wait"
        );
        assert!(st.spacesd_pid.is_none());
        if must_fail_first_poll {
            assert_eq!(
                sys.post_spawn_polls.load(Ordering::Relaxed),
                1,
                "true duplicate / foreign / unrelated process must fail closed immediately on poll 1"
            );
        }
    }
}

#[test]
fn takeover_and_handed_off_reuse_settle_transient_helper_and_reject_persistent_overlap() {
    struct TakeoverHelperSystem {
        inner: FakeSystem,
        helper_polls: u32,
        polls_seen: AtomicU32,
    }

    impl SystemOps for TakeoverHelperSystem {
        fn current_pid(&self) -> u32 {
            self.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            let mut procs = self.inner.list_live_spacesd_processes();
            if procs.len() == 1 {
                let n = self.polls_seen.fetch_add(1, Ordering::Relaxed);
                if n < self.helper_polls {
                    let parent = &procs[0];
                    procs.push(LiveSpacesdProcess {
                        identity: ProcessIdentity {
                            pid: parent.identity.pid + 1,
                            creation_time_100ns: parent.identity.creation_time_100ns + 25,
                            exe_path: parent.identity.exe_path.clone(),
                            session_id: parent.identity.session_id,
                            owner_sid: parent.identity.owner_sid.clone(),
                        },
                        parent_pid: Some(parent.identity.pid),
                        bare_exe_cmdline: true,
                        join_machine_id: None,
                        join_data_dir: None,
                    });
                }
            }
            procs
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            self.inner.start_spacesd_task()
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
            self.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.inner.shutdown_now()
        }
    }

    let seed_staged = |paths: &BootstrapPaths, cfg: &Config| {
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "keep_original_staged_token").unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Staged,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 555,
                session_id: Some(1),
                session_user: Some("sandbox".into()),
                session_sid: Some(USER_SID.into()),
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();
    };

    // 1. Staged takeover with transient probe child settles and adopts cleanly without relaunch.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    seed_staged(&paths1, &cfg);
    let clock = TestClock::new(NOW + 5);
    let inner1 = FakeSystem::new(666, &paths1, &cfg.machine_id);
    let live1 = inner1.make_live_proc(7777, &cfg.machine_id);
    inner1.live_spacesd.lock().unwrap().push(live1.clone());
    let sys1 = TakeoverHelperSystem {
        inner: inner1,
        helper_polls: 2,
        polls_seen: AtomicU32::new(0),
    };
    let sessions = ScriptedSessions::always_ready();

    let out = run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets())
        .expect("takeover settles once probe child exits");
    assert_eq!(
        out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys1.inner.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        std::fs::read_to_string(paths1.relay_token_file()).unwrap(),
        "keep_original_staged_token"
    );
    assert_eq!(
        read_state(&paths1.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );

    // 2. Same-second HandedOff replay during multiple transient probe children settles and reuses cleanly,
    //    while persistent overlap or a transient true duplicate on HandedOff still fails closed.
    sys1.polls_seen.store(0, Ordering::Relaxed);
    let out_ho = run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets())
        .expect("handed_off reuse settles once probe child exits");
    assert_eq!(
        out_ho,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys1.inner.start_task_calls.load(Ordering::Relaxed), 0);

    // Same-second HandedOff recheck with a real duplicate join fails closed immediately.
    let mut dup_live = live1.clone();
    dup_live.identity.pid = 7799;
    sys1.inner.live_spacesd.lock().unwrap().push(dup_live);
    let err_ho_dup =
        run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        err_ho_dup,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    sys1.inner.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with an inaccessible process fails closed immediately.
    sys1.inner
        .live_spacesd
        .lock()
        .unwrap()
        .push(LiveSpacesdProcess {
            identity: ProcessIdentity {
                pid: 7798,
                creation_time_100ns: 0,
                exe_path: String::new(),
                session_id: 1,
                owner_sid: String::new(),
            },
            parent_pid: None,
            bare_exe_cmdline: false,
            join_machine_id: None,
            join_data_dir: None,
        });
    let err_ho_inacc =
        run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        err_ho_inacc,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    sys1.inner.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with persistent bare helper overlap fails closed at budget.
    let sys1_persist = TakeoverHelperSystem {
        inner: FakeSystem::new(668, &paths1, &cfg.machine_id),
        helper_polls: u32::MAX,
        polls_seen: AtomicU32::new(0),
    };
    sys1_persist.inner.live_spacesd.lock().unwrap().push(live1);
    let mut short_ho_budgets = fast_budgets();
    short_ho_budgets.spacesd_spawn_wait_budget = Duration::from_millis(50);
    let err_ho_persist = run_vminit(
        &ud,
        &paths1,
        &sessions,
        &sys1_persist,
        &clock,
        &short_ho_budgets,
    )
    .unwrap_err();
    assert_eq!(
        err_ho_persist,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    assert_eq!(
        read_state(&paths1.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff,
        "failed handed_off recheck must never overwrite existing HandedOff state"
    );

    // 3. Staged takeover with persistent helper overlap fails closed quickly (no launcher-lock self-deadlock!).
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    seed_staged(&paths2, &cfg);
    let inner2 = FakeSystem::new(667, &paths2, &cfg.machine_id);
    let live2 = inner2.make_live_proc(7778, &cfg.machine_id);
    inner2.live_spacesd.lock().unwrap().push(live2);
    let sys2 = TakeoverHelperSystem {
        inner: inner2,
        helper_polls: u32::MAX,
        polls_seen: AtomicU32::new(0),
    };
    let mut short_budgets = fast_budgets();
    short_budgets.spacesd_spawn_wait_budget = Duration::from_millis(60);
    short_budgets.lock_wait_budget = Duration::from_secs(5);
    let t0 = Instant::now();
    let err = run_vminit(&ud, &paths2, &sessions, &sys2, &clock, &short_budgets).unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "takeover rejection must not self-contend on spacesd-launcher.lock (elapsed {:?})",
        t0.elapsed()
    );
    assert_eq!(sys2.inner.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        read_state(&paths2.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );
}

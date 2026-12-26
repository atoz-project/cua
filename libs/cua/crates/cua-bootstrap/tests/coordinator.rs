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

type LiveHook = Box<dyn FnMut(Vec<LiveSpacesdProcess>) -> Vec<LiveSpacesdProcess> + Send>;

struct FakeSystem {
    pid: AtomicU32,
    alive_pids: Mutex<Vec<u32>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    live_hook: Mutex<Option<LiveHook>>,
    next_spacesd_pid: AtomicU32,
    next_creation_time: AtomicU64,
    start_task_calls: AtomicU32,
    register_task_calls: AtomicU32,
    ttl_delays: Mutex<Vec<u64>>,
    acl_locks: AtomicU32,
    policy_calls: AtomicU32,
    slow_start_delay: Mutex<Option<Duration>>,
    start_succeeds: AtomicBool,
    start_spawns_live: AtomicBool,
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
            live_hook: Mutex::new(None),
            next_spacesd_pid: AtomicU32::new(9000),
            next_creation_time: AtomicU64::new(133_800_000_000_000_000),
            start_task_calls: AtomicU32::new(0),
            register_task_calls: AtomicU32::new(0),
            ttl_delays: Mutex::new(Vec::new()),
            acl_locks: AtomicU32::new(0),
            policy_calls: AtomicU32::new(0),
            slow_start_delay: Mutex::new(None),
            start_succeeds: AtomicBool::new(true),
            start_spawns_live: AtomicBool::new(true),
            spacesd_exe: paths.spacesd_exe.clone(),
            spacesd_data_dir: paths.spacesd_data_dir.clone(),
            spawn_machine_id: machine_id.to_string(),
        }
    }

    fn set_live_hook<F>(&self, f: F)
    where
        F: FnMut(Vec<LiveSpacesdProcess>) -> Vec<LiveSpacesdProcess> + Send + 'static,
    {
        *self.live_hook.lock().unwrap() = Some(Box::new(f));
    }

    fn clear_live_hook(&self) {
        *self.live_hook.lock().unwrap() = None;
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
        let base = self.live_spacesd.lock().unwrap().clone();
        if let Some(hook) = self.live_hook.lock().unwrap().as_mut() {
            hook(base)
        } else {
            base
        }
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
            if self.start_spawns_live.load(Ordering::Relaxed) {
                let pid = self.next_spacesd_pid.fetch_add(1, Ordering::Relaxed);
                let proc_info = self.make_live_proc(pid, &self.spawn_machine_id);
                self.live_spacesd.lock().unwrap().push(proc_info);
            }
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
            ttl_shutdown_owned: true,
            ttl_shutdown_boot_id: None,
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
                    // Exercise live observation: 6 simultaneous direct bare-exe helper children
                    // on initial startup polls, tapering down until all exit cleanly.
                    let sibling_count = match poll {
                        0 => 6,
                        1..=2 => 3,
                        _ => 1,
                    };
                    for slot in 0..sibling_count {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1 + poll * 8 + slot,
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

fn make_bare_helper(parent: &LiveSpacesdProcess, pid_offset: u32) -> LiveSpacesdProcess {
    LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: parent.identity.pid + pid_offset,
            creation_time_100ns: parent.identity.creation_time_100ns + u64::from(pid_offset),
            exe_path: parent.identity.exe_path.clone(),
            session_id: parent.identity.session_id,
            owner_sid: parent.identity.owner_sid.clone(),
        },
        parent_pid: Some(parent.identity.pid),
        bare_exe_cmdline: true,
        join_machine_id: None,
        join_data_dir: None,
    }
}

fn seed_staged_state(paths: &BootstrapPaths, cfg: &Config) {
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
            ttl_shutdown_owned: true,
            ttl_shutdown_boot_id: None,
            takeover_reason: None,
            rejection_reason: None,
            updated_at: NOW,
        },
    )
    .unwrap();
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
        let sys = FakeSystem::new(810, &paths, &cfg.machine_id);
        let post_spawn_polls = Arc::new(AtomicU32::new(0));
        let polls_for_hook = Arc::clone(&post_spawn_polls);
        let clock_for_hook = Arc::clone(&clock);
        let cfg_expires = cfg.expires;
        sys.set_live_hook(move |mut procs| {
            if procs.len() != 1 {
                return procs;
            }
            let poll = polls_for_hook.fetch_add(1, Ordering::Relaxed);
            let parent = procs[0].clone();
            match scenario {
                OverlapScenario::PersistentHelper => procs.push(make_bare_helper(&parent, 1)),
                OverlapScenario::TransientDuplicateJoin if poll == 0 => {
                    let mut dup = parent;
                    dup.identity.pid += 1;
                    dup.identity.creation_time_100ns += 50;
                    procs.push(dup);
                }
                OverlapScenario::TransientUnrelatedBare if poll == 0 => {
                    let mut unrelated = make_bare_helper(&parent, 1);
                    unrelated.parent_pid = Some(99999);
                    procs.push(unrelated);
                }
                OverlapScenario::TransientForeignExe if poll == 0 => {
                    let mut foreign = make_bare_helper(&parent, 1);
                    foreign.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
                    procs.push(foreign);
                }
                OverlapScenario::ExpireDuringHelper => {
                    if poll == 0 {
                        procs.push(make_bare_helper(&parent, 1));
                    } else {
                        // Expiry crossed right as the helper exits: must NEVER adopt!
                        clock_for_hook.now.store(cfg_expires, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
            procs
        });

        let sessions = ScriptedSessions::always_ready();
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
            sys.start_task_calls.load(Ordering::Relaxed),
            1,
            "must never relaunch on overlap/conflict/expiry"
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(
            st.phase,
            BootstrapPhase::Rejected,
            "permanent spawn_wait rejection must durably write sticky Rejected"
        );
        assert!(st.spacesd_pid.is_none());
        if must_fail_first_poll {
            assert_eq!(
                post_spawn_polls.load(Ordering::Relaxed),
                1,
                "true duplicate / foreign / unrelated process must fail closed immediately on poll 1"
            );
        }

        // Subsequent vminit fallback MUST be blocked by sticky rejection even after the
        // conflicting process clears (no adoption, re-registration, credential overwrite, or relaunch).
        sys.clear_live_hook();
        clock.now.store(NOW + 1, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(811, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(811);
        let fallback_err =
            run_vminit(&ud, &paths, &sessions, &sys, clock.as_ref(), &budgets).unwrap_err();
        assert_eq!(
            fallback_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into()),
            "vminit fallback must not bypass permanent spawn_wait rejection"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.ttl_delays.lock().unwrap().len(), 1);
    }
}

#[test]
fn takeover_and_handed_off_reuse_settle_transient_helper_and_reject_persistent_overlap() {
    let attach_helper_polls = |sys: &FakeSystem, helper_polls: u32| -> Arc<AtomicU32> {
        let polls_seen = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&polls_seen);
        sys.set_live_hook(move |mut procs| {
            if procs.len() == 1 && counter.fetch_add(1, Ordering::Relaxed) < helper_polls {
                let helper = make_bare_helper(&procs[0], 1);
                procs.push(helper);
            }
            procs
        });
        polls_seen
    };

    // 1. Staged takeover with transient probe child settles and adopts cleanly without relaunch.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    seed_staged_state(&paths1, &cfg);
    let clock = TestClock::new(NOW + 5);
    let sys1 = FakeSystem::new(666, &paths1, &cfg.machine_id);
    let live1 = sys1.make_live_proc(7777, &cfg.machine_id);
    sys1.live_spacesd.lock().unwrap().push(live1.clone());
    let polls_seen = attach_helper_polls(&sys1, 2);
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
    assert_eq!(sys1.start_task_calls.load(Ordering::Relaxed), 0);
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
    polls_seen.store(0, Ordering::Relaxed);
    let out_ho = run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets())
        .expect("handed_off reuse settles once probe child exits");
    assert_eq!(
        out_ho,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys1.start_task_calls.load(Ordering::Relaxed), 0);

    // Same-second HandedOff recheck with a real duplicate join fails closed immediately.
    let mut dup_live = live1.clone();
    dup_live.identity.pid = 7799;
    sys1.live_spacesd.lock().unwrap().push(dup_live);
    let err_ho_dup =
        run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        err_ho_dup,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    sys1.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with an inaccessible process fails closed immediately.
    sys1.live_spacesd.lock().unwrap().push(LiveSpacesdProcess {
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
    sys1.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with persistent bare helper overlap fails closed at budget.
    let sys1_persist = FakeSystem::new(668, &paths1, &cfg.machine_id);
    sys1_persist.live_spacesd.lock().unwrap().push(live1);
    attach_helper_polls(&sys1_persist, u32::MAX);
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
    seed_staged_state(&paths2, &cfg);
    let sys2 = FakeSystem::new(667, &paths2, &cfg.machine_id);
    let live2 = sys2.make_live_proc(7778, &cfg.machine_id);
    sys2.live_spacesd.lock().unwrap().push(live2);
    attach_helper_polls(&sys2, u32::MAX);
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
    assert_eq!(sys2.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        read_state(&paths2.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );
}

#[test]
fn overlap_parent_loss_or_identity_replacement_fails_closed_across_coordinator_paths() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Takeover (Staged, no spacesd-proc.json): overlap followed by parent exit,
    //    parent PID replacement, or PID reuse with new creation time must all fail closed
    //    without overwriting credentials, extending TTL, or relaunching.
    enum Transition {
        Exit,
        ReplacedPid,
        RecycledPidNewCreationTime,
    }
    for (transition, expected_err) in [
        (Transition::Exit, "handed_off_spacesd_exited"),
        (
            Transition::ReplacedPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (
            Transition::RecycledPidNewCreationTime,
            "spacesd_wrong_identity:recorded_creation_time_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(666, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7777, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let replacement = match transition {
            Transition::Exit => None,
            Transition::ReplacedPid => Some(sys.make_live_proc(8888, &cfg.machine_id)),
            Transition::RecycledPidNewCreationTime => {
                let mut recycled = parent_a.clone();
                recycled.identity.creation_time_100ns += 500;
                Some(recycled)
            }
        };
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            if poll == 1 {
                vec![parent_a.clone(), helper.clone()]
            } else {
                replacement.clone().into_iter().collect()
            }
        });

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert!(sys.ttl_delays.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "keep_original_staged_token"
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        // Sticky rejection blocks subsequent retry cleanly.
        sys.clear_live_hook();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Prelaunch overlap followed by parent exit or replacement fails closed without launching.
    for (replace_parent, expected_err) in [
        (false, "handed_off_spacesd_exited"),
        (true, "spacesd_wrong_identity:recorded_identity_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(670, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7800, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let parent_b = sys.make_live_proc(7899, &cfg.machine_id);
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Calls 1 & 2 are prewrite (before Claimed and after session wait);
            // calls 3 & 4 are prelaunch (right before start_spacesd_task).
            match call {
                1 | 2 => Vec::new(),
                3 => vec![parent_a.clone(), helper.clone()],
                _ if replace_parent => vec![parent_b.clone()],
                _ => Vec::new(),
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 3. spawn_wait: overlap followed by parent exit fails closed IMMEDIATELY (no full-budget spin
    //    or Transient fallback) and blocks subsequent vminit.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(671, &paths, &cfg.machine_id);
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            if post_spawn_polls == 1 {
                let parent = base[0].clone();
                let helper = make_bare_helper(&parent, 1);
                vec![parent, helper]
            } else {
                Vec::new()
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut long_spawn_budget = fast_budgets();
        long_spawn_budget.spacesd_spawn_wait_budget = Duration::from_secs(2);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &long_spawn_budget,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "parent exit after overlap must fail closed immediately instead of spinning budget ({:?})",
            t0.elapsed()
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        sys.clear_live_hook();
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(672, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(672);
        let fallback_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            fallback_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    }

    // 4. spawn_wait: overlap followed by replaced parent identity fails closed and sticks.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(673, &paths, &cfg.machine_id);
        let replacement = sys.make_live_proc(9500, &cfg.machine_id);
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            if post_spawn_polls == 1 {
                let parent = base[0].clone();
                let helper = make_bare_helper(&parent, 1);
                vec![parent, helper]
            } else {
                vec![replacement.clone()]
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 5. spawn_wait: durable spacesd-proc.json recorded while process already exited fails
    //    closed immediately (never spins as Transient), whereas a true never-started task
    //    remains Transient so vminit can legitimately recover.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(674, &paths, &cfg.machine_id);
        sys.start_spawns_live.store(false, Ordering::Relaxed);
        let rec_path = paths.launcher_record_file();
        let recorded_proc = sys.make_live_proc(9600, &cfg.machine_id);
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call == 4 {
                // First spawn_wait poll: launcher recorded its spawned identity, then daemon exited.
                let bytes = serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                    identity: recorded_proc.identity.clone(),
                    machine_id: mid.clone(),
                })
                .unwrap();
                write_bytes_atomic(&rec_path, &bytes).unwrap();
            }
            Vec::new()
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut long_spawn_budget = fast_budgets();
        long_spawn_budget.spacesd_spawn_wait_budget = Duration::from_secs(2);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &long_spawn_budget,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 6. Legitimate transient no-spawn (no launcher record, no overlap observed) still
    //    returns Transient and stays Staged so vminit can recover cleanly.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(675, &paths, &cfg.machine_id);
        sys.start_spawns_live.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut short_spawn = fast_budgets();
        short_spawn.spacesd_spawn_wait_budget = Duration::from_millis(40);
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &short_spawn,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::Transient("spacesd_process_did_not_start".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Staged
        );

        // Vminit recovers cleanly once the task can spawn.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(676, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(676);
        sys.start_spawns_live.store(true, Ordering::Relaxed);
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("vminit recovers after legitimate transient no-spawn");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }
}

fn normalized_exe_variant(path: &str) -> String {
    format!(
        r"\\?\{}",
        path.strip_prefix(r"\\?\")
            .unwrap_or(path)
            .replace('\\', "/")
            .to_ascii_lowercase()
    )
}

#[test]
fn normalized_exe_and_sid_in_launcher_record_succeed_across_spawn_wait_and_reuse() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(680, &paths, &cfg.machine_id);
    let rec_path = paths.launcher_record_file();
    let mid = cfg.machine_id.clone();
    let mut wrote_record = false;
    sys.set_live_hook(move |base| {
        if base.len() == 1 && !wrote_record {
            wrote_record = true;
            // Write spacesd-proc.json with \\?\ prefix, lowercase/forward-slash exe path,
            // and lowercase SID while live process reports canonical casing.
            let mut rec_id = base[0].identity.clone();
            rec_id.exe_path = normalized_exe_variant(&rec_id.exe_path);
            rec_id.owner_sid = rec_id.owner_sid.to_ascii_lowercase();
            write_bytes_atomic(
                &rec_path,
                &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                    identity: rec_id,
                    machine_id: mid.clone(),
                })
                .unwrap(),
            )
            .unwrap();
        }
        base
    });
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .expect("spawn_wait must normalize exe path prefix/case/slash and SID case against spacesd-proc.json");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );

    // Subsequent vminit reuse also succeeds when state.json stores a normalized-variant
    // exe/SID and the live process reports \\?\ + lowercase exe path with valid uppercase SID.
    sys.clear_live_hook();
    {
        let mut st = read_state(&paths.state_file()).unwrap().unwrap();
        st.session_sid = Some(USER_SID.to_ascii_lowercase());
        if let Some(id) = st.spacesd_identity.as_mut() {
            id.owner_sid = USER_SID.to_ascii_lowercase();
        }
        write_state_atomic(&paths.state_file(), &st).unwrap();
        let mut live = sys.live_spacesd.lock().unwrap();
        live[0].identity.exe_path = normalized_exe_variant(&live[0].identity.exe_path);
    }
    let reused = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("handed_off reuse must normalize exe path and recorded SID case");
    assert_eq!(
        reused,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );

    // Non-normalized fields and strict live SID validation remain fail-closed.
    {
        let mut live = sys.live_spacesd.lock().unwrap();
        live[0].identity.creation_time_100ns += 1;
    }
    let drift_err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        drift_err,
        BootstrapError::PermanentRejection(
            "spacesd_wrong_identity:recorded_creation_time_mismatch".into()
        )
    );
}

#[test]
fn prelaunch_and_spawn_wait_refresh_launcher_record_across_empty_change_loss_and_conflict() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let write_rec = |paths: &BootstrapPaths, identity: &ProcessIdentity, machine_id: &str| {
        write_bytes_atomic(
            &paths.launcher_record_file(),
            &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: identity.clone(),
                machine_id: machine_id.to_string(),
            })
            .unwrap(),
        )
        .unwrap();
    };

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Prelaunch: existing spacesd-proc.json with exited PID -> fail closed WITHOUT calling start_spacesd_task.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(681, &paths, &cfg.machine_id);
        let rec_proc = sys.make_live_proc(7800, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Calls 1 & 2 are prewrite; call 3 is prelaunch (after Staged + register_tasks).
            if call == 3 {
                write_rec(&paths_h, &rec_proc.identity, &mid);
            }
            Vec::new()
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert_eq!(
            sys.start_task_calls.load(Ordering::Relaxed),
            0,
            "prelaunch must not retrigger start_spacesd_task when spacesd-proc.json already exited"
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 2. Prelaunch: existing spacesd-proc.json (PID A) conflicts with running PID B -> reject, never adopt B.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(682, &paths, &cfg.machine_id);
        let rec_a = sys.make_live_proc(7800, &cfg.machine_id);
        let live_b = sys.make_live_proc(7899, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call < 3 {
                Vec::new()
            } else {
                if call == 3 {
                    write_rec(&paths_h, &rec_a.identity, &mid);
                }
                vec![live_b.clone()]
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 3. Prelaunch: empty spacesd-proc.json at first during 6-helper overlap, then normalized
    //    record matching parent appears -> settles and adopts cleanly with zero retrigger.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(683, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7810, &cfg.machine_id);
        let mut norm_a = parent_a.identity.clone();
        norm_a.exe_path = normalized_exe_variant(&norm_a.exe_path);
        norm_a.owner_sid = norm_a.owner_sid.to_ascii_lowercase();
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    let mut snap = vec![parent_a.clone()];
                    for offset in 1..=6u32 {
                        snap.push(make_bare_helper(&parent_a, offset));
                    }
                    snap
                }
                _ => {
                    write_rec(&paths_h, &norm_a, &mid);
                    vec![parent_a.clone()]
                }
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .expect("prelaunch adopts parent once 6 helpers exit and normalized record appears");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 7810,
            }
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Prelaunch: empty at first during overlap, then conflicting/corrupt/wrong-machine record
    //    appears OR an initially valid record changes/vanishes mid-overlap -> fail closed, stick Rejected.
    #[derive(Clone, Copy)]
    enum RecordMutation {
        EmptyThenWrongPid,
        EmptyThenCorrupt,
        EmptyThenWrongMachine,
        ValidThenChangedPid,
        ValidThenDeleted,
    }
    for (mutation, expected_err) in [
        (
            RecordMutation::EmptyThenWrongPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (RecordMutation::EmptyThenCorrupt, "corrupt_launcher_record"),
        (
            RecordMutation::EmptyThenWrongMachine,
            "launcher_record_machine_id_mismatch",
        ),
        (
            RecordMutation::ValidThenChangedPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (
            RecordMutation::ValidThenDeleted,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(684, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7820, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let other_b = sys.make_live_proc(7829, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    if matches!(
                        mutation,
                        RecordMutation::ValidThenChangedPid | RecordMutation::ValidThenDeleted
                    ) {
                        write_rec(&paths_h, &parent_a.identity, &mid);
                    }
                    vec![parent_a.clone(), helper.clone()]
                }
                _ => {
                    match mutation {
                        RecordMutation::EmptyThenWrongPid | RecordMutation::ValidThenChangedPid => {
                            write_rec(&paths_h, &other_b.identity, &mid);
                        }
                        RecordMutation::EmptyThenCorrupt => {
                            write_bytes_atomic(&paths_h.launcher_record_file(), b"{not-json")
                                .unwrap();
                        }
                        RecordMutation::EmptyThenWrongMachine => {
                            write_rec(&paths_h, &parent_a.identity, "cloud-ffffffffffffffff");
                        }
                        RecordMutation::ValidThenDeleted => {
                            let _ = std::fs::remove_file(paths_h.launcher_record_file());
                        }
                    }
                    vec![parent_a.clone()]
                }
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 5. spawn_wait: record starts empty during overlap, appears matching, then vanishes before settle -> reject.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(685, &paths, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            let parent = base[0].clone();
            match post_spawn_polls {
                1 => vec![parent.clone(), make_bare_helper(&parent, 1)],
                2 => {
                    write_rec(&paths_h, &parent.identity, &mid);
                    vec![parent.clone(), make_bare_helper(&parent, 2)]
                }
                _ => {
                    let _ = std::fs::remove_file(paths_h.launcher_record_file());
                    vec![parent]
                }
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 6. Prelaunch race: spacesd-proc.json appears right as live snapshot returns empty:
    //    if daemon is now running -> adopts with 0 start_spacesd_task calls;
    //    if daemon already exited -> fails closed with 0 start_spacesd_task calls.
    for daemon_still_running in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(686, &paths, &cfg.machine_id);
        let spawned = sys.make_live_proc(7830, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    // Concurrent AtLogOn launcher writes spacesd-proc.json right as call 3 returns empty.
                    write_rec(&paths_h, &spawned.identity, &mid);
                    Vec::new()
                }
                _ if daemon_still_running => vec![spawned.clone()],
                _ => Vec::new(),
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let res = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        );
        assert_eq!(
            sys.start_task_calls.load(Ordering::Relaxed),
            0,
            "prelaunch must observe concurrently written spacesd-proc.json before triggering task"
        );
        if daemon_still_running {
            assert_eq!(
                res,
                Ok(BootstrapOutcome::HandedOff {
                    session_id: 1,
                    spacesd_pid: 7830,
                })
            );
        } else {
            assert_eq!(
                res,
                Err(BootstrapError::PermanentRejection(
                    "handed_off_spacesd_exited".into()
                ))
            );
            assert_eq!(
                read_state(&paths.state_file()).unwrap().unwrap().phase,
                BootstrapPhase::Rejected
            );
        }
    }
}

#[test]
fn coordinator_publishes_rejection_to_waiting_launcher_without_blocking_on_desktop_or_overlap() {
    use std::sync::mpsc;

    use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
    use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};
    use cua_bootstrap::state::{ExclusiveFileLock, read_launcher_record};

    struct GatedFgProbe {
        on_first_probe: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
        released: AtomicBool,
        clear_immediately_after_gate: bool,
    }

    impl SessionProbe for GatedFgProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::Ready(verified_session())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            Vec::new()
        }
        fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
            if let Some(tx) = self.on_first_probe.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if !self.released.load(Ordering::Acquire) {
                if self.clear_immediately_after_gate {
                    if let Some(rx) = self.release_rx.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                    self.released.store(true, Ordering::Release);
                } else if let Some(rx) = self.release_rx.lock().unwrap().as_ref()
                    && rx.try_recv().is_ok()
                {
                    self.released.store(true, Ordering::Release);
                }
            }
            if self.released.load(Ordering::Acquire) {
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
            } else {
                Some(ForegroundDesktopInfo {
                    input_desktop_name: Some("Winlogon".into()),
                    foreground_process: None,
                })
            }
        }
    }

    type SpawnHook = Box<dyn FnOnce(&BootstrapPaths) + Send>;

    // Compact SystemOps wrapper sharing one FakeSystem across coordinator and launcher threads,
    // with optional per-actor live hooks and spawn-boundary synchronization.
    struct RaceHarness {
        inner: FakeSystem,
        paths: BootstrapPaths,
        clock: Arc<TestClock>,
        spawn_calls: AtomicU32,
        launcher_handle: Mutex<Option<thread::JoinHandle<Result<ProcessIdentity, String>>>>,
        on_start_task: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        coord_live_hook: Mutex<Option<LiveHook>>,
        launcher_live_hook: Mutex<Option<LiveHook>>,
        on_spawn_enter: Mutex<Option<SpawnHook>>,
    }

    struct RaceActor {
        harness: Arc<RaceHarness>,
        is_launcher: bool,
    }

    impl SystemOps for RaceActor {
        fn current_pid(&self) -> u32 {
            self.harness.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.harness.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.harness.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
            let base = self.harness.inner.live_spacesd.lock().unwrap().clone();
            let hook_lock = if self.is_launcher {
                &self.harness.launcher_live_hook
            } else {
                &self.harness.coord_live_hook
            };
            if let Some(hook) = hook_lock.lock().unwrap().as_mut() {
                hook(base)
            } else {
                base
            }
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.harness.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.harness.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.harness.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.harness.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.harness.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            self.harness
                .inner
                .start_task_calls
                .fetch_add(1, Ordering::Relaxed);
            if let Some(f) = self.harness.on_start_task.lock().unwrap().take() {
                f();
            }
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            if let Some(f) = self.harness.on_spawn_enter.lock().unwrap().take() {
                f(&self.harness.paths);
            }
            self.harness.spawn_calls.fetch_add(1, Ordering::Relaxed);
            self.harness
                .inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
            self.harness.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.harness.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), String> {
            self.harness.inner.shutdown_now()
        }
    }

    let make_harness = |dir: &Path, pid: u32, cfg: &Config| {
        let paths = setup_paths(dir);
        let clock = Arc::new(TestClock::new(NOW));
        let harness = Arc::new(RaceHarness {
            inner: FakeSystem::new(pid, &paths, &cfg.machine_id),
            paths: paths.clone(),
            clock,
            spawn_calls: AtomicU32::new(0),
            launcher_handle: Mutex::new(None),
            on_start_task: Mutex::new(None),
            coord_live_hook: Mutex::new(None),
            launcher_live_hook: Mutex::new(None),
            on_spawn_enter: Mutex::new(None),
        });
        (paths, harness)
    };

    let attach_launcher = |harness: &Arc<RaceHarness>, probe: GatedFgProbe| {
        let h_start = Arc::clone(harness);
        *harness.on_start_task.lock().unwrap() = Some(Box::new(move || {
            let h_thread = Arc::clone(&h_start);
            let p = h_start.paths.clone();
            let clk = Arc::clone(&h_start.clock);
            let handle = thread::spawn(move || {
                run_launch_spacesd_with_budgets(
                    &p,
                    1,
                    &probe,
                    &RaceActor {
                        harness: h_thread,
                        is_launcher: true,
                    },
                    clk.as_ref(),
                    &LaunchBudgets {
                        lock_wait_budget: Duration::from_secs(2),
                        desktop_wait_budget: Duration::from_secs(4),
                        desktop_poll_interval: Duration::from_millis(10),
                    },
                )
            });
            *h_start.launcher_handle.lock().unwrap() = Some(handle);
        }));
    };

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Critical: launcher is waiting on Winlogon desktop; coordinator detects a transient
    //    wrong-identity process and MUST publish Rejected immediately WITHOUT blocking behind
    //    the waiting launcher. When desktop later clears to Default, launcher must abort with
    //    0 spawns and no spacesd-proc.json.
    {
        let dir = tempfile::tempdir().unwrap();
        let (paths, harness) = make_harness(dir.path(), 710, &cfg);
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        attach_launcher(
            &harness,
            GatedFgProbe {
                on_first_probe: Mutex::new(Some(waiting_tx)),
                release_rx: Mutex::new(Some(release_rx)),
                released: AtomicBool::new(false),
                clear_immediately_after_gate: false,
            },
        );

        let mut wrong_proc = harness.inner.make_live_proc(7999, &cfg.machine_id);
        wrong_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
        let mut coord_calls = 0u32;
        *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
            coord_calls += 1;
            if coord_calls <= 3 {
                Vec::new()
            } else {
                waiting_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("launcher must enter desktop wait");
                vec![wrong_proc.clone()]
            }
        }));

        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(2);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &RaceActor {
                harness: Arc::clone(&harness),
                is_launcher: false,
            },
            harness.clock.as_ref(),
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "coordinator must publish rejection immediately without blocking behind waiting launcher (elapsed {:?})",
            t0.elapsed()
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let _ = release_tx.send(());
        let launcher_res = harness
            .launcher_handle
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
        assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
    }

    // 2. Waiting on TransientHelperOverlap before adopt: coordinator publishes Rejected while
    //    launcher waits out helper overlap; once helper exits, launcher refuses to adopt and
    //    writes no spacesd-proc.json.
    {
        let dir = tempfile::tempdir().unwrap();
        let (paths, harness) = make_harness(dir.path(), 711, &cfg);
        let (overlap_tx, overlap_rx) = mpsc::channel();
        let (settle_tx, settle_rx) = mpsc::channel();
        let parent = harness.inner.make_live_proc(7840, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);

        let parent_l = parent.clone();
        let helper_l = helper.clone();
        let mut l_poll = 0u32;
        let settled = Arc::new(AtomicBool::new(false));
        let settled_l = Arc::clone(&settled);
        *harness.launcher_live_hook.lock().unwrap() = Some(Box::new(move |_| {
            l_poll += 1;
            if l_poll == 1 {
                let _ = overlap_tx.send(());
                vec![parent_l.clone(), helper_l.clone()]
            } else {
                if !settled_l.load(Ordering::Acquire) && settle_rx.try_recv().is_ok() {
                    settled_l.store(true, Ordering::Release);
                }
                if settled_l.load(Ordering::Acquire) {
                    vec![parent_l.clone()]
                } else {
                    vec![parent_l.clone(), helper_l.clone()]
                }
            }
        }));

        attach_launcher(
            &harness,
            GatedFgProbe {
                on_first_probe: Mutex::new(None),
                release_rx: Mutex::new(None),
                released: AtomicBool::new(true),
                clear_immediately_after_gate: false,
            },
        );

        let mut dup = parent.clone();
        dup.identity.pid = 7849;
        let mut c_poll = 0u32;
        *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
            c_poll += 1;
            if c_poll <= 3 {
                Vec::new()
            } else {
                overlap_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("launcher must enter helper overlap wait");
                vec![parent.clone(), dup.clone()]
            }
        }));

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &RaceActor {
                harness: Arc::clone(&harness),
                is_launcher: false,
            },
            harness.clock.as_ref(),
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let _ = settle_tx.send(());
        let launcher_res = harness
            .launcher_handle
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
        assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
    }

    // 3. Final check-to-action boundary, Interleaving A: desktop clears to Default, launcher
    //    pauses right before narrow commit lock; coordinator publishes Rejected first; launcher
    //    acquires narrow commit lock, re-checks state.json, and aborts with 0 spawns.
    {
        let dir = tempfile::tempdir().unwrap();
        let (paths, harness) = make_harness(dir.path(), 712, &cfg);
        let (cleared_tx, cleared_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        attach_launcher(
            &harness,
            GatedFgProbe {
                on_first_probe: Mutex::new(Some(cleared_tx)),
                release_rx: Mutex::new(Some(resume_rx)),
                released: AtomicBool::new(false),
                clear_immediately_after_gate: true,
            },
        );

        let mut bad_proc = harness.inner.make_live_proc(7859, &cfg.machine_id);
        bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
        let mut c_poll = 0u32;
        *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
            c_poll += 1;
            if c_poll <= 3 {
                Vec::new()
            } else {
                cleared_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("launcher must reach pre-commit foreground probe");
                vec![bad_proc.clone()]
            }
        }));

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &RaceActor {
                harness: Arc::clone(&harness),
                is_launcher: false,
            },
            harness.clock.as_ref(),
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let _ = resume_tx.send(());
        let launcher_res = harness
            .launcher_handle
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
        assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
        assert!(
            read_launcher_record(&paths.launcher_record_file())
                .unwrap()
                .is_none()
        );
    }

    // 4. Final check-to-action boundary, Interleaving B: launcher wins narrow commit lock first
    //    and pauses inside spawn_spacesd_detached; coordinator hits rejection concurrently and
    //    serializes on spacesd-launcher.lock so state.json stays Staged during spawn (never
    //    spawning after Rejected is on disk), then flips to Rejected immediately after commit.
    {
        let dir = tempfile::tempdir().unwrap();
        let (paths, harness) = make_harness(dir.path(), 713, &cfg);
        let (in_spawn_tx, in_spawn_rx) = mpsc::channel();
        let (coord_rejecting_tx, coord_rejecting_rx) = mpsc::channel();
        let observed_state_during_spawn = Arc::new(Mutex::new(None));
        let observed_lock_held_during_spawn = Arc::new(AtomicBool::new(false));

        let obs_state = Arc::clone(&observed_state_during_spawn);
        let obs_lock = Arc::clone(&observed_lock_held_during_spawn);
        *harness.on_spawn_enter.lock().unwrap() = Some(Box::new(move |p: &BootstrapPaths| {
            let _ = in_spawn_tx.send(());
            coord_rejecting_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("coordinator must enter rejection path");
            thread::sleep(Duration::from_millis(40));
            let lock_contended = ExclusiveFileLock::try_acquire(&p.launcher_lock_file())
                .unwrap()
                .is_none();
            obs_lock.store(lock_contended, Ordering::Release);
            *obs_state.lock().unwrap() = read_state(&p.state_file()).unwrap().map(|s| s.phase);
        }));

        attach_launcher(
            &harness,
            GatedFgProbe {
                on_first_probe: Mutex::new(None),
                release_rx: Mutex::new(None),
                released: AtomicBool::new(true),
                clear_immediately_after_gate: false,
            },
        );

        let mut bad_proc = harness.inner.make_live_proc(7869, &cfg.machine_id);
        bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
        let mut c_poll = 0u32;
        *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
            c_poll += 1;
            if c_poll <= 3 {
                Vec::new()
            } else {
                in_spawn_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("launcher must enter spawn_spacesd_detached under commit lock");
                let _ = coord_rejecting_tx.send(());
                vec![bad_proc.clone()]
            }
        }));

        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(2);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &RaceActor {
                harness: Arc::clone(&harness),
                is_launcher: false,
            },
            harness.clock.as_ref(),
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
        );
        let launcher_res = harness
            .launcher_handle
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .join()
            .unwrap();
        assert!(launcher_res.is_ok(), "{launcher_res:?}");
        assert!(
            observed_lock_held_during_spawn.load(Ordering::Acquire),
            "spacesd-launcher.lock must be held across the final check-to-spawn boundary"
        );
        assert_eq!(
            *observed_state_during_spawn.lock().unwrap(),
            Some(BootstrapPhase::Staged),
            "rejection must serialize with commit lock so spawn never executes after Rejected is published"
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let retry_err = run_vminit(
            &ud,
            &paths,
            &sessions,
            &RaceActor {
                harness: Arc::clone(&harness),
                is_launcher: false,
            },
            harness.clock.as_ref(),
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 1);
    }

    // 5. No silent success on failed rejection persistence (portable across Linux and Windows):
    //    (a) held spacesd-launcher.lock exceeds coordinator lock_wait_budget -> explicit persist error + log + best-effort Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(714, &paths, &cfg.machine_id);
        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let lock_holder = Arc::clone(&held_lock);
        let lock_path = paths.launcher_lock_file();
        let mut bad_proc = sys.make_live_proc(7879, &cfg.machine_id);
        bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call <= 3 {
                Vec::new()
            } else {
                // Hold spacesd-launcher.lock across coordinator's rejection persistence budget.
                let mut slot = lock_holder.lock().unwrap();
                if slot.is_none() {
                    *slot = ExclusiveFileLock::try_acquire(&lock_path).unwrap();
                }
                vec![bad_proc.clone()]
            }
        });
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_millis(60);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &budgets,
        )
        .unwrap_err();
        drop(held_lock.lock().unwrap().take());
        match &err {
            BootstrapError::PermanentRejection(msg) => {
                assert!(
                    msg.contains("rejection_persist_failed") && msg.contains("launcher_lock"),
                    "lock timeout during rejection persistence must not silently succeed: {msg}"
                );
            }
            other => panic!("expected PermanentRejection with persist error, got {other:?}"),
        }
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected,
            "best-effort Rejected write must still block future entries after lock timeout"
        );
    }

    //    (b) unwritable state.json (directory obstruction) and corrupt state.json must report
    //        rejection_persist_failed instead of silently succeeding.
    for make_dir_obstruction in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        if make_dir_obstruction {
            std::fs::create_dir_all(paths.state_file().join("blocker")).unwrap();
        } else {
            std::fs::write(paths.state_file(), b"{corrupt-state").unwrap();
        }
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(715, &paths, &cfg.machine_id);
        let err = run_vminit(
            "not-a-valid-envelope",
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        match &err {
            BootstrapError::PermanentRejection(msg) => {
                assert!(
                    msg.contains("rejection_persist_failed"),
                    "failed rejection write/read must surface rejection_persist_failed: {msg}"
                );
            }
            other => panic!("expected PermanentRejection with persist error, got {other:?}"),
        }
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
        if !make_dir_obstruction {
            assert_eq!(
                std::fs::read(paths.state_file()).unwrap(),
                b"{corrupt-state",
                "corrupt state.json must not be blindly overwritten during rejection"
            );
        }
    }

    // 6. Takeover check_pre_write_conflicts drops spacesd-launcher.lock while
    //    waiting out TransientHelperOverlap (never holds lock across long overlap waits).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(716, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(7880, &cfg.machine_id);
        let mut six_snap = vec![parent.clone()];
        for offset in 1..=6u32 {
            six_snap.push(make_bare_helper(&parent, offset));
        }
        let lock_path = paths.launcher_lock_file();
        let lock_free_during_overlap = Arc::new(AtomicBool::new(false));
        let lock_free_flag = Arc::clone(&lock_free_during_overlap);
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => six_snap.clone(),
                2 => {
                    // During overlap wait, spacesd-launcher.lock MUST be free for other callers.
                    if let Ok(Some(_guard)) = ExclusiveFileLock::try_acquire(&lock_path) {
                        lock_free_flag.store(true, Ordering::Release);
                    }
                    vec![parent.clone()]
                }
                _ => vec![parent.clone()],
            }
        });
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("takeover settles cleanly after 6-helper overlap");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 7880,
            }
        );
        assert!(
            lock_free_during_overlap.load(Ordering::Acquire),
            "check_pre_write_conflicts must not hold spacesd-launcher.lock across helper-overlap waits"
        );
    }

    // 7. Valid HandedOff state is preserved under a concurrent bad vminit rejection attempt
    //    (no clobber, no deadline reset, no credentials rewrite, no lock inversion).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(717, &paths, &cfg.machine_id);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
        let orig_token = std::fs::read_to_string(paths.relay_token_file()).unwrap();
        let orig_expires = std::fs::read_to_string(&paths.expires_file).unwrap();

        let bad_err = run_vminit(
            "not-a-valid-envelope",
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            bad_err,
            BootstrapError::PermanentRejection("vminit_missing_envelope".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.spacesd_pid, Some(9000));
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            orig_token
        );
        assert_eq!(
            std::fs::read_to_string(&paths.expires_file).unwrap(),
            orig_expires
        );
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=rejection_preserved_existing_handoff"),
            "{log}"
        );
    }
}

#[test]
fn takeover_sticks_rejected_on_corrupt_or_mismatched_launcher_record_and_preserves_unowned_state() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Owned Staged takeover with corrupt or wrong-machine spacesd-proc.json must
    //    persist sticky Rejected so subsequent retries and external record removal
    //    cannot relaunch.
    for (bad_bytes, expected_code) in [
        (b"{not-json".to_vec(), "corrupt_launcher_record"),
        (
            serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: ProcessIdentity {
                    pid: 7885,
                    creation_time_100ns: 133_800_000_000_000_555,
                    exe_path: r"C:\Program Files\Cua\spacesd\cua-spacesd.exe".into(),
                    session_id: 1,
                    owner_sid: USER_SID.into(),
                },
                machine_id: "cloud-ffffffffffffffff".into(),
            })
            .unwrap(),
            "launcher_record_machine_id_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        write_bytes_atomic(&paths.launcher_record_file(), &bad_bytes).unwrap();
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(720, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert!(sys.ttl_delays.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "keep_original_staged_token"
        );

        let repeat_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            repeat_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Removing the bad launcher record externally must NOT allow a relaunch.
        std::fs::remove_file(paths.launcher_record_file()).unwrap();
        let after_removal_vminit =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            after_removal_vminit,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let after_removal_early = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            after_removal_early,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(meta.calls, 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Explicit persistence error propagation on first-read owned-takeover rejection
    //    (corrupt state.json observed during rejection write must surface, not silently drop).
    {
        struct CorruptStateOnOwnerCheck {
            inner: FakeSystem,
            state_file: PathBuf,
        }
        impl SystemOps for CorruptStateOnOwnerCheck {
            fn current_pid(&self) -> u32 {
                self.inner.current_pid()
            }
            fn current_user_sid(&self) -> Result<String, String> {
                self.inner.current_user_sid()
            }
            fn is_pid_alive(&self, pid: u32) -> bool {
                std::fs::write(&self.state_file, b"{corrupt-state").unwrap();
                self.inner.is_pid_alive(pid)
            }
            fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
                self.inner.list_live_spacesd_processes()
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
                sid: u32,
                owner_sid: &str,
            ) -> Result<ProcessIdentity, String> {
                self.inner.spawn_spacesd_detached(inv, sid, owner_sid)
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
        seed_staged_state(&paths, &cfg);
        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let clock = TestClock::new(NOW + 5);
        let sys = CorruptStateOnOwnerCheck {
            inner: FakeSystem::new(721, &paths, &cfg.machine_id),
            state_file: paths.state_file(),
        };
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "corrupt_launcher_record:rejection_persist_failed:corrupt_state_file".into()
            )
        );
        assert_eq!(
            std::fs::read(paths.state_file()).unwrap(),
            b"{corrupt-state"
        );
        assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
    }

    // 3. Unowned prewrite (no state.json) must reject corrupt/mismatched launcher record
    //    WITHOUT creating state.json or clobbering existing credentials.
    for (bad_bytes, expected_code) in [
        (b"{not-json".to_vec(), "corrupt_launcher_record"),
        (
            serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: ProcessIdentity {
                    pid: 7886,
                    creation_time_100ns: 133_800_000_000_000_556,
                    exe_path: r"C:\Program Files\Cua\spacesd\cua-spacesd.exe".into(),
                    session_id: 1,
                    owner_sid: USER_SID.into(),
                },
                machine_id: "cloud-eeeeeeeeeeeeeeee".into(),
            })
            .unwrap(),
            "launcher_record_machine_id_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.relay_token_file(), "unowned_existing_token").unwrap();
        write_bytes_atomic(&paths.launcher_record_file(), &bad_bytes).unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(722, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned prewrite rejection must leave absent state.json untouched"
        );
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "unowned_existing_token"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Foreign state.json (different machine_id) and valid HandedOff state remain untouched
    //    even when spacesd-proc.json is corrupt.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let mut foreign_cfg = sample_config();
        foreign_cfg.machine_id = "cloud-foreign00000001".into();
        seed_staged_state(&paths, &foreign_cfg);
        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(723, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("identity_or_config_mismatch".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Staged);
        assert_eq!(st.machine_id, "cloud-foreign00000001");
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(724, &paths, &cfg.machine_id);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );

        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let reused = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("valid HandedOff state must remain reusable");
        assert_eq!(
            reused,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::HandedOff
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn takeover_post_overlap_reacquire_rejects_lost_recorded_identity_and_preserves_no_record_adoption()
{
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::{ExclusiveFileLock, write_bytes_atomic};

    struct ReacquireHookClock {
        inner: TestClock,
        held_lock: Arc<Mutex<Option<ExclusiveFileLock>>>,
        remove_record_path: Option<PathBuf>,
        triggered: Arc<AtomicBool>,
    }

    impl Clock for ReacquireHookClock {
        fn now_unix(&self) -> u64 {
            self.inner.now_unix()
        }
        fn sleep(&self, d: Duration) {
            if let Some(guard) = self.held_lock.lock().unwrap().take() {
                if let Some(rec_path) = self.remove_record_path.as_ref() {
                    std::fs::remove_file(rec_path).unwrap();
                }
                self.triggered.store(true, Ordering::Release);
                drop(guard);
                return;
            }
            self.inner.sleep(d);
        }
        fn monotonic_elapsed(&self) -> Duration {
            self.inner.monotonic_elapsed()
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Previously recorded exact identity disappears during final launcher-lock
    //    re-acquire after transient helper overlap -> fail closed and stick Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(725, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(7890, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);
        write_bytes_atomic(
            &paths.launcher_record_file(),
            &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: parent.identity.clone(),
                machine_id: cfg.machine_id.clone(),
            })
            .unwrap(),
        )
        .unwrap();

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = ReacquireHookClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            remove_record_path: Some(paths.launcher_record_file()),
            triggered: Arc::clone(&triggered),
        };

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ => vec![parent.clone()],
            }
        });

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise record removal right before final commit lock re-acquire"
        );
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.spacesd_pid.is_none());
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        sys.clear_live_hook();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Genuine no-record adoption (no spacesd-proc.json ever written before crash)
    //    across transient helper overlap and final commit lock re-acquire still succeeds.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(726, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(7891, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = ReacquireHookClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            remove_record_path: None,
            triggered: Arc::clone(&triggered),
        };

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let parent_expected = parent.identity.clone();
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ => vec![parent.clone()],
            }
        });

        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("genuine no-record adoption must still succeed after overlap re-acquire");
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise final commit lock re-acquire"
        );
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 7891,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.spacesd_identity, Some(parent_expected));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn session_0_spacesd_rejects_without_double_registration_and_sticks_on_owned_takeover() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Unowned prewrite with live Session 0 cua-spacesd.exe -> PermanentRejection,
    //    no tasks registered, no launch, absent state untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(730, &paths, &cfg.machine_id);
        let mut s0_proc = sys.make_live_proc(8100, &cfg.machine_id);
        s0_proc.identity.session_id = 0;
        s0_proc.identity.owner_sid = "S-1-5-18".into();
        sys.live_spacesd.lock().unwrap().push(s0_proc);

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:session_0_process".into())
        );
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert!(read_state(&paths.state_file()).unwrap().is_none());
    }

    // 2. Owned Staged takeover with live Session 0 cua-spacesd.exe -> PermanentRejection
    //    AND sticky Rejected so subsequent retries cannot launch a second instance.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(731, &paths, &cfg.machine_id);
        let mut s0_proc = sys.make_live_proc(8101, &cfg.machine_id);
        s0_proc.identity.session_id = 0;
        s0_proc.identity.owner_sid = "S-1-5-18".into();
        sys.live_spacesd.lock().unwrap().push(s0_proc);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:session_0_process".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("session_0_process"));
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Even if Session 0 process later exits, sticky rejection prevents relaunch.
        sys.live_spacesd.lock().unwrap().clear();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn claimed_and_untracked_takeover_enforces_target_session_owner_and_populates_session_user_for_tscon()
 {
    use cua_bootstrap::engine::run_tscon_recover;
    use cua_bootstrap::session::WtsSessionState;

    struct DisconnectedSandboxProbe;
    impl SessionProbe for DisconnectedSandboxProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::NotReady("disconnected".into())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            vec![WtsSessionInfo {
                session_id: 1,
                state: WtsSessionState::Disconnected,
                username: "sandbox".into(),
                domain: "WIN-HOST".into(),
            }]
        }
        fn local_computer_name(&self) -> Option<String> {
            Some("WIN-HOST".into())
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Post-session-wait check while state is Claimed: rogue process owned by
    //    Administrator (RID 500), another local user (RID 1002), or Session 2
    //    must fail closed and stick Rejected (never adopt).
    for (bad_sid, bad_session_id, expected_err) in [
        (
            "S-1-5-21-100-200-300-500",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (
            "S-1-5-21-100-200-300-1002",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (USER_SID, 2u32, "spacesd_wrong_identity:session_id_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "staged_token").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(740, &paths, &cfg.machine_id);
        let mut rogue = sys.make_live_proc(8200, &cfg.machine_id);
        rogue.identity.owner_sid = bad_sid.into();
        rogue.identity.session_id = bad_session_id;
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Call 1 is pre-Claimed check (empty); call 2 is post-session-wait check under Claimed.
            if call == 1 {
                Vec::new()
            } else {
                vec![rogue.clone()]
            }
        });
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Post-session-wait legitimate adoption under Claimed populates session_user
    //    so tscon-recover succeeds on RDP disconnect.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "staged_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(741, &paths, &cfg.machine_id);
        let valid_live = sys.make_live_proc(8201, &cfg.machine_id);
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call == 1 {
                Vec::new()
            } else {
                vec![valid_live.clone()]
            }
        });
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate Claimed post-session-wait adoption succeeds");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 8201,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.session_id, Some(1));
        assert_eq!(st.session_user.as_deref(), Some("sandbox"));
        assert_eq!(st.session_sid.as_deref(), Some(USER_SID));
        assert_eq!(
            run_tscon_recover(&paths, &DisconnectedSandboxProbe, &sys, &clock).unwrap(),
            Some(1),
            "tscon-recover must work after Claimed adoption"
        );
    }

    // 3. Untracked (no state.json) prewrite with live spacesd:
    //    (a) Administrator RID 500 rejected immediately;
    //    (b) Other local user RID 1002 or Session 2 rejected against verified sandbox session;
    //    (c) Valid sandbox process with staged machine-id adopted with session_user populated.
    for (bad_sid, bad_session_id, expected_err) in [
        (
            "S-1-5-21-100-200-300-500",
            1u32,
            "spacesd_wrong_identity:invalid_owner_sid",
        ),
        (
            "S-1-5-21-100-200-300-1002",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (USER_SID, 2u32, "spacesd_wrong_identity:session_id_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "existing_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(742, &paths, &cfg.machine_id);
        let mut rogue = sys.make_live_proc(8202, &cfg.machine_id);
        rogue.identity.owner_sid = bad_sid.into();
        rogue.identity.session_id = bad_session_id;
        sys.live_spacesd.lock().unwrap().push(rogue);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert!(read_state(&paths.state_file()).unwrap().is_none());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "existing_token_keep"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "existing_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(743, &paths, &cfg.machine_id);
        let valid_live = sys.make_live_proc(8203, &cfg.machine_id);
        sys.live_spacesd.lock().unwrap().push(valid_live);

        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate untracked recovery adopts verified sandbox spacesd");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 8203,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.session_id, Some(1));
        assert_eq!(st.session_user.as_deref(), Some("sandbox"));
        assert_eq!(st.session_sid.as_deref(), Some(USER_SID));
        assert_eq!(
            run_tscon_recover(&paths, &DisconnectedSandboxProbe, &sys, &clock).unwrap(),
            Some(1),
            "tscon-recover must work after untracked adoption"
        );
    }
}

#[test]
fn takeover_post_overlap_reacquire_rechecks_live_process_exit_and_duplicate() {
    use cua_bootstrap::state::ExclusiveFileLock;

    struct ReacquireClock {
        inner: TestClock,
        held_lock: Arc<Mutex<Option<ExclusiveFileLock>>>,
        triggered: Arc<AtomicBool>,
    }
    impl Clock for ReacquireClock {
        fn now_unix(&self) -> u64 {
            self.inner.now_unix()
        }
        fn sleep(&self, d: Duration) {
            if let Some(guard) = self.held_lock.lock().unwrap().take() {
                self.triggered.store(true, Ordering::Release);
                drop(guard);
                return;
            }
            self.inner.sleep(d);
        }
        fn monotonic_elapsed(&self) -> Duration {
            self.inner.monotonic_elapsed()
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    for (inject_duplicate, expected_err) in [
        (false, "handed_off_spacesd_exited"),
        (true, "multiple_spacesd_instances"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(745, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(8250, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);
        let dup = sys.make_live_proc(8259, &cfg.machine_id);

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = ReacquireClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            triggered: Arc::clone(&triggered),
        };

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ if inject_duplicate => vec![parent.clone(), dup.clone()],
                _ => Vec::new(),
            }
        });

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise lock re-acquire after overlap"
        );
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.spacesd_pid.is_none());
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn wall_clock_expiry_during_lock_or_session_wait_is_permanent_rejection_not_transient() {
    use cua_bootstrap::state::ExclusiveFileLock;

    struct AdvancingClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        step_now_on_sleep: u64,
    }
    impl Clock for AdvancingClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            self.elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed);
            self.now
                .fetch_add(self.step_now_on_sleep, Ordering::Relaxed);
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    let mut cfg = sample_config();
    cfg.expires = NOW + 10;
    let ud = cfg.user_data().unwrap();

    // 1. Expiry while waiting for bootstrap.lock -> PermanentRejection("expired"), NOT Transient("lock_wait_timeout").
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let _held = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let clock = AdvancingClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            step_now_on_sleep: 20,
        };
        let sys = FakeSystem::new(750, &paths, &cfg.machine_id);
        let sessions = ScriptedSessions::always_ready();
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(30);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &budgets).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Expiry while waiting for interactive session -> PermanentRejection("expired") AND sticky Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = AdvancingClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            step_now_on_sleep: 20,
        };
        let sys = FakeSystem::new(751, &paths, &cfg.machine_id);
        let not_ready = ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )]);
        let mut budgets = fast_budgets();
        budgets.session_wait_budget = Duration::from_secs(30);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready,
            &sys,
            &clock,
            &budgets,
        )
        .unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Even if clock is moved back or another entrypoint replays, sticky Rejected blocks launch.
        let earlier_clock = TestClock::new(NOW);
        let ready = ScriptedSessions::always_ready();
        let replay_err =
            run_vminit(&ud, &paths, &ready, &sys, &earlier_clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }
}

#[test]
fn owned_prewrite_conflicts_persist_sticky_rejected_and_unexpired_in_progress_survives_external_bad_input()
 {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Owned Staged takeover encountering machine-id conflict, expires mismatch/expired/corrupt,
    //    or live spacesd without staged machine-id must persist sticky Rejected so deleting the
    //    conflicting file cannot reopen registration.
    #[derive(Clone, Copy)]
    enum OwnedConflict {
        MachineIdMismatch,
        ExpiresMismatch,
        ExpiresExpired,
        ExpiresCorrupt,
        SpacesdWithoutStagedCreds,
    }
    for (kind, expected_code) in [
        (
            OwnedConflict::MachineIdMismatch,
            "existing_credentials_machine_id_mismatch",
        ),
        (OwnedConflict::ExpiresMismatch, "expires_file_mismatch"),
        (OwnedConflict::ExpiresExpired, "expired"),
        (OwnedConflict::ExpiresCorrupt, "expires_file_corrupt"),
        (
            OwnedConflict::SpacesdWithoutStagedCreds,
            "spacesd_running_without_staged_credentials",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(755, &paths, &cfg.machine_id);
        match kind {
            OwnedConflict::MachineIdMismatch => {
                std::fs::write(paths.machine_id_file(), "cloud-other00000000001").unwrap();
            }
            OwnedConflict::ExpiresMismatch => {
                std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires + 60)).unwrap();
            }
            OwnedConflict::ExpiresExpired => {
                std::fs::write(&paths.expires_file, format!("{}\n", NOW)).unwrap();
            }
            OwnedConflict::ExpiresCorrupt => {
                std::fs::write(&paths.expires_file, "not-a-timestamp\n").unwrap();
            }
            OwnedConflict::SpacesdWithoutStagedCreds => {
                std::fs::remove_file(paths.machine_id_file()).unwrap();
                let live = sys.make_live_proc(8300, &cfg.machine_id);
                sys.live_spacesd.lock().unwrap().push(live);
            }
        }

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Cleaning up the conflicting artifact must NOT bypass sticky Rejected.
        let _ = std::fs::write(paths.machine_id_file(), &cfg.machine_id);
        let _ = std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires));
        sys.live_spacesd.lock().unwrap().clear();
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }

    // 2. Valid unexpired Claimed state (e.g., after early transient session wait timeout)
    //    must NOT be clobbered by an unrelated/malformed vminit call; valid vminit still recovers!
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(756, &paths, &cfg.machine_id);
        let not_ready = ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )]);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut short_sess = fast_budgets();
        short_sess.session_wait_budget = Duration::from_millis(30);
        let err_early = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready,
            &sys,
            &clock,
            &short_sess,
        )
        .unwrap_err();
        assert!(matches!(err_early, BootstrapError::Transient(_)));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Claimed
        );

        // External bad stdin is rejected with PermanentRejection, but preserves unexpired Claimed state.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(757, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(757);
        let bad_err = run_vminit(
            "not-an-envelope",
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            bad_err,
            BootstrapError::PermanentRejection("vminit_missing_envelope".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Claimed
        );

        // Legitimate same-version vminit recovery succeeds cleanly!
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate vminit recovery succeeds after preserving unexpired Claimed");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }

    // 3. Expired Claimed state DOES transition to sticky Rejected when expired input arrives.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 555,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: false,
                ttl_shutdown_owned: false,
                ttl_shutdown_boot_id: None,
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();
        let expired_clock = TestClock::new(cfg.expires + 5);
        let sys = FakeSystem::new(758, &paths, &cfg.machine_id);
        let err = run_vminit(
            &ud,
            &paths,
            &sessions,
            &sys,
            &expired_clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
    }
}

#[test]
fn sticky_rejection_uses_full_lock_wait_budget_and_vminit_bytes_persists_invalid_stdin_and_metadata_exhausted_recovers()
 {
    use cua_bootstrap::engine::{MAX_VMINIT_STDIN_BYTES, run_vminit_bytes};
    use cua_bootstrap::state::ExclusiveFileLock;

    struct VirtualLockClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        release_after_ms: u64,
        held_lock: Mutex<Option<ExclusiveFileLock>>,
    }
    impl Clock for VirtualLockClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            let next = self
                .elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed)
                + d.as_millis() as u64;
            if next >= self.release_after_ms {
                let _ = self.held_lock.lock().unwrap().take();
            }
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. record_sticky_rejection waits beyond 5s up to configured lock_wait_budget (e.g. 10s).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let clock = VirtualLockClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            release_after_ms: 6_500, // > old hardcoded 5s cap, < 10s lock_wait_budget
            held_lock: Mutex::new(Some(guard)),
        };
        let sys = FakeSystem::new(760, &paths, &cfg.machine_id);
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(10);

        let err =
            run_vminit("not-an-envelope", &paths, &sessions, &sys, &clock, &budgets).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("vminit_missing_envelope".into()),
            "sticky rejection must wait up to lock_wait_budget instead of truncating at 5s"
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("vminit_missing_envelope")
        );
    }

    // 2. run_vminit_bytes persists sticky Rejected for oversized and non-UTF-8 stdin so
    //    early entrypoint cannot bypass the rejection.
    for (bad_bytes, expected_code) in [
        (
            vec![b'a'; MAX_VMINIT_STDIN_BYTES + 1],
            "vminit_stdin_too_large",
        ),
        (vec![0xFF, 0xFE, 0xFD], "vminit_stdin_non_utf8"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(761, &paths, &cfg.machine_id);

        let err = run_vminit_bytes(&bad_bytes, &paths, &sessions, &sys, &clock, &fast_budgets())
            .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let early_err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            early_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(meta.calls, 0);
    }

    // 3. Legitimate same-version recovery: early exhausts transient IMDS retries ->
    //    returns Transient("metadata_retry_exhausted:...") without writing sticky Rejected,
    //    and vminit takes over cleanly via run_vminit_bytes.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(762, &paths, &cfg.machine_id);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::TransientError(
            "imds_connect_error:timed_out".into(),
        )]);
        let mut budgets = fast_budgets();
        budgets.metadata_retry_budget = Duration::from_millis(30);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::Transient(
                "metadata_retry_exhausted:imds_connect_error:timed_out".into()
            )
        );
        assert!(read_state(&paths.state_file()).unwrap().is_none());

        sys.pid.store(763, Ordering::Relaxed);
        let out = run_vminit_bytes(
            ud.as_bytes(),
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .expect("vminit must recover cleanly after early metadata_retry_exhausted");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }
}

struct TtlOwnershipSys {
    inner: FakeSystem,
    schedule_status: cua_bootstrap::platform::TtlScheduleStatus,
    boot_id: Mutex<Option<String>>,
    shutdown_now_result: Mutex<Result<(), String>>,
    override_calls: AtomicU32,
}

impl TtlOwnershipSys {
    fn new(
        pid: u32,
        paths: &BootstrapPaths,
        machine_id: &str,
        schedule_status: cua_bootstrap::platform::TtlScheduleStatus,
        boot_id: Option<&str>,
    ) -> Self {
        Self {
            inner: FakeSystem::new(pid, paths, machine_id),
            schedule_status,
            boot_id: Mutex::new(boot_id.map(str::to_string)),
            shutdown_now_result: Mutex::new(Err(
                cua_bootstrap::platform::WIN_SHUTDOWN_BLOCKED_1190_ERR.into(),
            )),
            override_calls: AtomicU32::new(0),
        }
    }
}

impl SystemOps for TtlOwnershipSys {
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
        self.inner.list_live_spacesd_processes()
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
        i: &SpacesdInvocation,
        s: u32,
        o: &str,
    ) -> Result<ProcessIdentity, String> {
        self.inner.spawn_spacesd_detached(i, s, o)
    }
    fn schedule_ttl_shutdown(&self, d: u64) -> Result<(), String> {
        self.inner.schedule_ttl_shutdown(d)
    }
    fn schedule_ttl_shutdown_checked(
        &self,
        d: u64,
    ) -> Result<cua_bootstrap::platform::TtlScheduleStatus, String> {
        self.inner.schedule_ttl_shutdown(d)?;
        Ok(self.schedule_status)
    }
    fn run_tscon(&self, s: u32) -> Result<(), String> {
        self.inner.run_tscon(s)
    }
    fn shutdown_now(&self) -> Result<(), String> {
        self.shutdown_now_result.lock().unwrap().clone()
    }
    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        self.override_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn current_boot_id(&self) -> Option<String> {
        self.boot_id.lock().unwrap().clone()
    }
}

#[test]
fn coordinator_tracks_ttl_shutdown_ownership_for_ntp_forward_jump_and_preserves_external_1190_guard()
 {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";
    const BOOT_B: &str = "22222222222222222222222222222222";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Early arms TTL with exit 0 (lagging BIOS clock => long monotonic countdown),
    //    then NTP jumps wall clock forward to cfg.expires while 1190 blocks shutdown_now:
    //    same-boot expire-check overrides; after a reboot (new boot_id), stale proof is rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let lagging_clock = TestClock::new(NOW - 7200);
        let sys = TtlOwnershipSys::new(
            801,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &lagging_clock,
            &fast_budgets(),
        )
        .unwrap();
        assert!(matches!(out, BootstrapOutcome::HandedOff { .. }));
        assert_eq!(
            *sys.inner.ttl_delays.lock().unwrap(),
            vec![cfg.expires - (NOW - 7200)]
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        assert_eq!(st.expires, cfg.expires);

        let jumped_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);

        // After a reboot (kernel BootIdentifier changed), stale on-disk proof MUST be rejected.
        *sys.boot_id.lock().unwrap() = Some(BOOT_B.into());
        let err_after_reboot = run_expire_check(&paths, &sys, &jumped_clock).unwrap_err();
        assert_eq!(err_after_reboot, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 2. Pre-existing external shutdown (schedule_ttl_shutdown observed 1190 -> AlreadyScheduled):
    //    handoff still succeeds, ttl_shutdown_owned stays false + boot_id None, override refused.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            802,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::AlreadyScheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let expired_clock = TestClock::new(cfg.expires);
        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 3. Post-TTL-arming permanent rejection (e.g. wrong-identity spacesd during spawn_wait)
    //    preserves ttl_scheduled + ttl_shutdown_owned + ttl_shutdown_boot_id so same-boot
    //    expire-check still overrides on expiry.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            803,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.inner.start_spawns_live.store(false, Ordering::Relaxed);
        let wrong = sys.inner.make_live_proc(9111, "cloud-wrong00000000001");
        let mut polls = 0u32;
        sys.inner.set_live_hook(move |_| {
            polls += 1;
            // Polls 1..=3 (prewrite x2 + prelaunch): empty; poll 4 (spawn_wait): wrong identity.
            if polls <= 3 {
                Vec::new()
            } else {
                vec![wrong.clone()]
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:join_machine_id_mismatch".into()
            )
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        assert_eq!(st.expires, cfg.expires);

        let expired_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 4. Legacy state.json lacking `ttl_shutdown_owned` / `ttl_shutdown_boot_id` deserializes
    //    fail-closed (`false` / `None`) so expire-check refuses grace override.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        let legacy_json = format!(
            r#"{{
                "machine_id": "{}",
                "config_sha256": "{}",
                "expires": {},
                "provider": "aliyun-ecs",
                "phase": "handed_off",
                "owner_entrypoint": "early",
                "owner_pid": 100,
                "session_id": 1,
                "session_user": "sandbox",
                "session_sid": "{USER_SID}",
                "spacesd_pid": 9000,
                "ttl_scheduled": true,
                "takeover_reason": null,
                "rejection_reason": null,
                "updated_at": {NOW}
            }}"#,
            cfg.machine_id,
            cfg.fingerprint(),
            cfg.expires
        );
        std::fs::write(paths.state_file(), legacy_json).unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let sys = TtlOwnershipSys::new(
            804,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let expired_clock = TestClock::new(cfg.expires);
        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 5. If current_boot_id() is unavailable at schedule time, ttl_shutdown_owned stays false
    //    (fail-closed) even when schedule_ttl_shutdown exited 0.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            805,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            None,
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
    }
}

type SpacesdAclHook = Box<dyn FnMut(u32) -> Result<(), String> + Send>;
type LockFileHook = Box<dyn FnMut(&Path) -> Result<(), String> + Send>;

struct FaultyAclSys {
    inner: FakeSystem,
    spacesd_dir_calls: AtomicU32,
    spacesd_acl_hook: Mutex<Option<SpacesdAclHook>>,
    lock_file_hook: Mutex<Option<LockFileHook>>,
}

impl FaultyAclSys {
    fn new(pid: u32, paths: &BootstrapPaths, machine_id: &str) -> Self {
        Self {
            inner: FakeSystem::new(pid, paths, machine_id),
            spacesd_dir_calls: AtomicU32::new(0),
            spacesd_acl_hook: Mutex::new(None),
            lock_file_hook: Mutex::new(None),
        }
    }
}

impl SystemOps for FaultyAclSys {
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
        self.inner.list_live_spacesd_processes()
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
        let call_num = self.spacesd_dir_calls.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(hook) = self.spacesd_acl_hook.lock().unwrap().as_mut() {
            hook(call_num)?;
        }
        self.inner.ensure_secure_spacesd_dirs(a, b, c, d)
    }
    fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
        if let Some(hook) = self.lock_file_hook.lock().unwrap().as_mut() {
            hook(p)?;
        }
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
        i: &SpacesdInvocation,
        s: u32,
        o: &str,
    ) -> Result<ProcessIdentity, String> {
        self.inner.spawn_spacesd_detached(i, s, o)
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

#[test]
fn owned_staging_and_expires_permanent_rejections_persist_sticky_rejected() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW);

    #[derive(Clone, Copy)]
    enum StageFault {
        SecureSpacesdDirs,
        RelockSpacesdDirs,
        LockExpiresAcl,
        TamperedExpiresDuringStaging,
    }

    for (fault, expected_reason) in [
        (
            StageFault::SecureSpacesdDirs,
            "secure_spacesd_dirs:reparse_point_refused",
        ),
        (
            StageFault::RelockSpacesdDirs,
            "relock_spacesd_dirs:untrusted_path_owner_refused",
        ),
        (
            StageFault::LockExpiresAcl,
            "lock_expires_acl:set_security_info_failed_5",
        ),
        (
            StageFault::TamperedExpiresDuringStaging,
            "expires_file_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let sys = FaultyAclSys::new(810, &paths, &cfg.machine_id);
        match fault {
            StageFault::SecureSpacesdDirs => {
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(|call| {
                    if call == 1 {
                        Err("reparse_point_refused".into())
                    } else {
                        Ok(())
                    }
                }));
            }
            StageFault::RelockSpacesdDirs => {
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(|call| {
                    if call == 2 {
                        Err("untrusted_path_owner_refused".into())
                    } else {
                        Ok(())
                    }
                }));
            }
            StageFault::LockExpiresAcl => {
                *sys.lock_file_hook.lock().unwrap() =
                    Some(Box::new(|_| Err("set_security_info_failed_5".into())));
            }
            StageFault::TamperedExpiresDuringStaging => {
                let expires_path = paths.expires_file.clone();
                let tampered = cfg.expires + 120;
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(move |call| {
                    if call == 2 {
                        std::fs::write(&expires_path, format!("{tampered}\n")).unwrap();
                    }
                    Ok(())
                }));
            }
        }

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_reason.into())
        );

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_reason));
        assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 0);

        // Clearing the fault and replaying via vminit must remain blocked by sticky Rejected.
        *sys.spacesd_acl_hook.lock().unwrap() = None;
        *sys.lock_file_hook.lock().unwrap() = None;
        let _ = std::fs::remove_file(&paths.expires_file);
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // Missing cua-spacesd.exe: sticks Rejected when state is already owned, stays unowned when absent.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::remove_file(&paths.spacesd_exe).unwrap();
        let sys = FakeSystem::new(811, &paths, &cfg.machine_id);
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_binary_missing".into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned spacesd_binary_missing must not create state.json"
        );
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        std::fs::remove_file(&paths.spacesd_exe).unwrap();
        let sys = FakeSystem::new(812, &paths, &cfg.machine_id);
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_binary_missing".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("spacesd_binary_missing")
        );
    }
}

#[test]
fn takeover_adoption_ensure_expires_permanent_rejection_sticks_only_when_state_is_owned() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW + 5);

    // 1. Owned Staged takeover adopting live spacesd when ensure_expires_file fails with
    //    lock_expires_acl (while commit launcher lock is held) MUST persist sticky Rejected
    //    without deadlocking and block subsequent replay.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        std::fs::remove_file(&paths.expires_file).unwrap();

        let sys = FaultyAclSys::new(820, &paths, &cfg.machine_id);
        let live = sys.inner.make_live_proc(9201, &cfg.machine_id);
        sys.inner.live_spacesd.lock().unwrap().push(live);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("lock_expires_acl:reparse_point_refused".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("lock_expires_acl:reparse_point_refused")
        );

        *sys.lock_file_hook.lock().unwrap() = None;
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }

    // 2. Unowned pre-marker adoption (state.json absent) encountering the same ensure_expires_file
    //    PermanentRejection MUST keep state.json absent (never fabricate or overwrite unowned state).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();

        let sys = FaultyAclSys::new(821, &paths, &cfg.machine_id);
        let live = sys.inner.make_live_proc(9202, &cfg.machine_id);
        sys.inner.live_spacesd.lock().unwrap().push(live);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("lock_expires_acl:reparse_point_refused".into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned prewrite adoption failure must not create or overwrite state.json"
        );
    }

    // 3. Conflicting incoming identity MUST preserve existing owned Staged state untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let original = read_state(&paths.state_file()).unwrap().unwrap();

        let mut other = sample_config();
        other.machine_id = "cloud-other00000000009".into();
        let other_ud = other.user_data().unwrap();
        let sys = FaultyAclSys::new(822, &paths, &other.machine_id);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err =
            run_vminit(&other_ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("identity_or_config_mismatch".into())
        );
        assert_eq!(read_state(&paths.state_file()).unwrap().unwrap(), original);
    }
}

#[test]
fn takeover_chain_claimed_retains_ttl_override_across_repeated_takeovers_and_blocks_normal_or_forged_claimed()
 {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";
    const BOOT_B: &str = "22222222222222222222222222222222";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let ready = ScriptedSessions::always_ready();
    let not_ready = || {
        ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )])
    };
    let mut short_sess = fast_budgets();
    short_sess.session_wait_budget = Duration::from_millis(25);

    // 1. Real entrypoints: early arms TTL under lagging clock and fails transiently after Staged;
    //    takeover 1 (vminit -> Claimed with takeover_after_staged) fails transiently during
    //    session wait -> expire-check MUST override 1190;
    //    repeated takeovers 2 & 3 (Claimed -> takeover_after_claimed) fail transiently during
    //    session wait -> expire-check MUST still override on same boot and MUST refuse after reboot.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let lagging_clock = TestClock::new(NOW - 7200);
        let sys = TtlOwnershipSys::new(
            830,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.inner.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err1 = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &lagging_clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err1,
            BootstrapError::Transient("start_spacesd_task:simulated task launch failure".into())
        );
        let st1 = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st1.phase, BootstrapPhase::Staged);
        assert!(st1.ttl_scheduled);
        assert!(st1.ttl_shutdown_owned);
        assert_eq!(st1.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        // Takeover 1: Staged -> Claimed (takeover_after_staged), then transient session wait failure.
        sys.inner.alive_pids.lock().unwrap().clear();
        sys.inner.pid.store(831, Ordering::Relaxed);
        sys.inner.alive_pids.lock().unwrap().push(831);
        let err2 =
            run_vminit(&ud, &paths, &not_ready(), &sys, &lagging_clock, &short_sess).unwrap_err();
        assert_eq!(
            err2,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st2 = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st2.phase, BootstrapPhase::Claimed);
        assert_eq!(
            st2.takeover_reason.as_deref(),
            Some("takeover_after_staged")
        );
        assert!(st2.ttl_scheduled);
        assert!(st2.ttl_shutdown_owned);
        assert_eq!(st2.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        let jumped_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);

        // Takeover 2 & Takeover 3 (repeated takeovers): Claimed -> Claimed (takeover_after_claimed).
        for next_pid in [832u32, 833u32] {
            sys.inner.alive_pids.lock().unwrap().clear();
            sys.inner.pid.store(next_pid, Ordering::Relaxed);
            sys.inner.alive_pids.lock().unwrap().push(next_pid);
            let err_n = run_vminit(&ud, &paths, &not_ready(), &sys, &lagging_clock, &short_sess)
                .unwrap_err();
            assert_eq!(
                err_n,
                BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
            );
            let st_n = read_state(&paths.state_file()).unwrap().unwrap();
            assert_eq!(st_n.phase, BootstrapPhase::Claimed);
            assert_eq!(
                st_n.takeover_reason.as_deref(),
                Some("takeover_after_claimed")
            );
            assert!(st_n.ttl_scheduled);
            assert!(st_n.ttl_shutdown_owned);
            assert_eq!(st_n.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        }

        // Still eligible on the same boot after repeated takeovers.
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 2);

        // After a reboot (boot_id changes), repeated-takeover Claimed MUST fail closed.
        *sys.boot_id.lock().unwrap() = Some(BOOT_B.into());
        let err_reboot = run_expire_check(&paths, &sys, &jumped_clock).unwrap_err();
        assert_eq!(err_reboot, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 2);
    }

    // 2. Normal un-armed Claimed (and takeover of normal un-armed Claimed) MUST never override.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            834,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err_early = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready(),
            &sys,
            &clock,
            &short_sess,
        )
        .unwrap_err();
        assert_eq!(
            err_early,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();

        let expired_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);

        // Taking over normal un-armed Claimed yields takeover_after_claimed with ttl_scheduled=false -> still refused.
        sys.inner.alive_pids.lock().unwrap().clear();
        sys.inner.pid.store(835, Ordering::Relaxed);
        sys.inner.alive_pids.lock().unwrap().push(835);
        let err_vminit =
            run_vminit(&ud, &paths, &not_ready(), &sys, &clock, &short_sess).unwrap_err();
        assert_eq!(
            err_vminit,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Claimed);
        assert_eq!(
            st.takeover_reason.as_deref(),
            Some("takeover_after_claimed")
        );
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 3. Forged Claimed without takeover_reason MUST be refused directly AND MUST NOT be
    //    laundered into override-eligible state via takeover or rejection.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 500,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let clock = TestClock::new(NOW);
        let expired_clock = TestClock::new(cfg.expires);
        let sys = TtlOwnershipSys::new(
            836,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );

        // Direct check refused (phase_not_eligible).
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);

        // Taking over forged Claimed MUST drop forged ttl_shutdown_owned / boot_id.
        let err_takeover =
            run_vminit(&ud, &paths, &not_ready(), &sys, &clock, &short_sess).unwrap_err();
        assert_eq!(
            err_takeover,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st_after = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st_after.phase, BootstrapPhase::Claimed);
        assert!(!st_after.ttl_shutdown_owned);
        assert_eq!(st_after.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Forged Claimed without takeover_reason rejected upon expiry MUST NOT be laundered into Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 501,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let expired_clock = TestClock::new(cfg.expires + 5);
        let sys = TtlOwnershipSys::new(
            837,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let err =
            run_vminit(&ud, &paths, &ready, &sys, &expired_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn conflicting_expired_config_rejection_preserves_prior_armed_identity_and_expires_without_mixing()
{
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};
    use cua_bootstrap::state::ExclusiveFileLock;

    struct ReleaseAndJumpClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        jump_to: u64,
        held_lock: Mutex<Option<ExclusiveFileLock>>,
    }
    impl Clock for ReleaseAndJumpClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            self.elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed);
            self.now.store(self.jump_to, Ordering::Relaxed);
            let _ = self.held_lock.lock().unwrap().take();
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    const BOOT_A: &str = "11111111111111111111111111111111";

    let cfg_a = sample_config();
    let ud_a = cfg_a.user_data().unwrap();
    let t1 = cfg_a.expires;

    let mut cfg_b = sample_config();
    cfg_b.machine_id = "cloud-conflict0000000002".into();
    cfg_b.expires = NOW + 1800; // distinct from t1 (NOW + 3600)
    let t2 = cfg_b.expires;
    let ud_b = cfg_b.user_data().unwrap();

    let ready = ScriptedSessions::always_ready();
    let not_ready = || {
        ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )])
    };
    let mut short_sess = fast_budgets();
    short_sess.session_wait_budget = Duration::from_millis(25);

    // 1. Conflicting cfg_B acquires lock after wall clock jumps past both T1 and T2 (real
    //    coordinate_handoff post-lock expiry path) over expired TTL-armed Staged state for cfg_A:
    //    Rejected state MUST preserve cfg_A's coherent identity + expires=T1 + TTL proof (zero
    //    mixing with cfg_B), so expire-check still overrides 1190 cleanly at T1.
    for via_takeover_claimed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            840,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.inner.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let err_a = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err_a,
            BootstrapError::Transient("start_spacesd_task:simulated task launch failure".into())
        );

        if via_takeover_claimed {
            sys.inner.alive_pids.lock().unwrap().clear();
            sys.inner.pid.store(841, Ordering::Relaxed);
            sys.inner.alive_pids.lock().unwrap().push(841);
            let err_t =
                run_vminit(&ud_a, &paths, &not_ready(), &sys, &clock_a, &short_sess).unwrap_err();
            assert_eq!(
                err_t,
                BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
            );
            assert_eq!(
                read_state(&paths.state_file()).unwrap().unwrap().phase,
                BootstrapPhase::Claimed
            );
        }

        // Hold bootstrap.lock so cfg_B parses validly at NOW+10, then clock jumps to T1+60
        // and lock releases -> coordinate_handoff hits post-lock expiry with Some(&cfg_B).
        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        sys.inner.pid.store(842, Ordering::Relaxed);
        let mut lock_budgets = fast_budgets();
        lock_budgets.lock_wait_budget = Duration::from_secs(5);
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &lock_budgets).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
        assert_eq!(st.machine_id, cfg_a.machine_id);
        assert_eq!(st.config_sha256, cfg_a.fingerprint());
        assert_eq!(st.expires, t1);
        assert_eq!(st.provider, cfg_a.provider);
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        let expired_clock = TestClock::new(t1 + 60);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap(),
            ExpireDecision::Expired { expires: t1 }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 2. When cfg_A's Staged state is NOT yet expired (T2 < now < T1), conflicting cfg_B
    //    expiring after lock wait MUST leave cfg_A's unexpired Staged state completely untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            843,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.inner.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let _ = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();
        let before = read_state(&paths.state_file()).unwrap().unwrap();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let mid_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t2 + 10, // cfg_B expired, cfg_A still unexpired (t2 + 10 < t1)
            held_lock: Mutex::new(Some(guard)),
        };
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &mid_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));
        assert_eq!(read_state(&paths.state_file()).unwrap().unwrap(), before);
    }

    // 3. Expired Staged for cfg_A with pre-existing external 1190 (ttl_shutdown_owned=false)
    //    hit by conflicting expired cfg_B preserves cfg_A identity/expires and keeps owned=false.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = TtlOwnershipSys::new(
            844,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::AlreadyScheduled,
            Some(BOOT_A),
        );
        sys.inner.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let _ = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.machine_id, cfg_a.machine_id);
        assert_eq!(st.expires, t1);
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let expired_clock = TestClock::new(t1 + 60);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Incomplete/corrupted prior Staged state (empty machine_id) hit by conflicting expired
    //    cfg_B MUST NOT graft cfg_B's identity onto prior TTL ownership fields.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{t2}\n")).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: String::new(),
                config_sha256: String::new(),
                expires: t1,
                provider: "aliyun-ecs".into(),
                phase: BootstrapPhase::Staged,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 500,
                session_id: Some(1),
                session_user: Some("sandbox".into()),
                session_sid: Some(USER_SID.into()),
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        let sys = TtlOwnershipSys::new(
            845,
            &paths,
            &cfg_b.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &TestClock::new(t1 + 60)).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn adopting_live_spacesd_from_ineligible_claimed_strips_ttl_ownership_on_handed_off() {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let ready = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW + 5);
    let expired_clock = TestClock::new(cfg.expires);

    for takeover_reason in [None, Some("bogus_reason")] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 502,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: takeover_reason.map(str::to_string),
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let sys = TtlOwnershipSys::new(
            850,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let live = sys.inner.make_live_proc(9301, &cfg.machine_id);
        sys.inner.live_spacesd.lock().unwrap().push(live);

        let out = run_vminit(&ud, &paths, &ready, &sys, &clock, &fast_budgets())
            .expect("valid live spacesd adoption should succeed into HandedOff");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 9301,
            }
        );
        assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 0);

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=ttl_countdown_not_owned"),
            "{log}"
        );
    }
}

struct LoopbackImdsServer {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackImdsServer {
    fn spawn_repeating(raw_resp: Vec<u8>) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_bg.lock().unwrap().push(req);
                let _ = stream.write_all(&raw_resp);
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn spawn_sequence(responses: Vec<Vec<u8>>) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for raw_resp in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_bg.lock().unwrap().push(req);
                let _ = stream.write_all(&raw_resp);
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("loopback IMDS server thread");
        }
        self.seen.lock().unwrap().clone()
    }
}

#[test]
fn early_imds_framed_empty_token_stops_after_one_put_and_allows_vminit_takeover() {
    use cua_bootstrap::imds::AliyunImdsClient;

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(910, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();

    // Matches non-cloud MetadataStub(mode="empty"): explicit 200 OK with Content-Length: 0.
    let server = LoopbackImdsServer::spawn_repeating(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let mut client = AliyunImdsClient::new(server.addr, Duration::from_secs(2));

    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut client,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    let reqs = server.finish();

    assert_eq!(
        err,
        BootstrapError::Transient("imds_channel_unavailable:imds_token_empty".into())
    );
    assert_eq!(
        reqs.len(),
        1,
        "early must stop after 1 PUT /latest/api/token with zero retries and zero IMDSv1 GETs: {reqs:?}"
    );
    assert!(
        reqs[0].starts_with("PUT /latest/api/token HTTP/1.1"),
        "expected PUT /latest/api/token, got {:?}",
        reqs[0]
    );
    assert!(
        read_state(&paths.state_file()).unwrap().is_none(),
        "framed empty token must not write sticky Rejected state"
    );

    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert!(
        log.contains(
            "entry=early event=imds_channel_unavailable attempts=1 reason=imds_token_empty"
        ),
        "expected early:imds_channel_unavailable milestone, got:\n{log}"
    );
    assert!(
        !log.contains("event=imds_retry"),
        "must not emit imds_retry or imds_retry_exhausted:\n{log}"
    );

    // Subsequent Vminit stdin handoff succeeds cleanly without poisoning.
    sys.pid.store(911, Ordering::Relaxed);
    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit handoff must succeed after early IMDS empty-token refusal");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_no_secrets_leaked(&paths);
}

#[test]
fn early_imds_retries_and_recovers_from_ecs_boot_503_and_unframed_eof() {
    use cua_bootstrap::imds::AliyunImdsClient;

    // 1. ECS early-boot 503 -> 503 -> 200 valid token + valid user-data -> HandedOff.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock1 = TestClock::new(NOW);
    let sys1 = FakeSystem::new(920, &paths1, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();

    let server1 = LoopbackImdsServer::spawn_sequence(vec![
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntok_ecs1".to_vec(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ud}",
            ud.len()
        )
        .into_bytes(),
    ]);
    let mut client1 = AliyunImdsClient::new(server1.addr, Duration::from_secs(2));
    let out1 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut client1,
        &sessions,
        &sys1,
        &clock1,
        &fast_budgets(),
    )
    .expect("early must recover after transient 503s");
    let reqs1 = server1.finish();

    assert_eq!(
        out1,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(reqs1.len(), 4);
    assert!(reqs1[0].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[1].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[2].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[3].starts_with("GET /latest/user-data HTTP/1.1"));
    assert!(reqs1[3].contains("X-aliyun-ecs-metadata-token: tok_ecs1\r\n"));
    let log1 = std::fs::read_to_string(&paths1.log_file).unwrap_or_default();
    assert!(
        log1.contains("entry=early event=imds_retry attempts=1 reason=imds_token_http_503"),
        "{log1}"
    );
    assert_no_secrets_leaked(&paths1);

    // 2. Unframed 200 0-byte EOF -> 200 valid token + 404 user-data -> NoConfig.
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    let clock2 = TestClock::new(NOW);
    let sys2 = FakeSystem::new(921, &paths2, "unused");

    let server2 = LoopbackImdsServer::spawn_sequence(vec![
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntok_ecs2".to_vec(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ]);
    let mut client2 = AliyunImdsClient::new(server2.addr, Duration::from_secs(2));
    let out2 = run_early(
        Adapter::AliyunEcs,
        &paths2,
        &mut client2,
        &sessions,
        &sys2,
        &clock2,
        &fast_budgets(),
    )
    .expect("early must retry unframed 200 EOF and recover to NoConfig");
    let reqs2 = server2.finish();

    assert_eq!(out2, BootstrapOutcome::NoConfig);
    assert_eq!(reqs2.len(), 3);
    assert!(reqs2[0].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs2[1].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs2[2].starts_with("GET /latest/user-data HTTP/1.1"));
    assert!(!paths2.state_file().exists());
    let log2 = std::fs::read_to_string(&paths2.log_file).unwrap_or_default();
    assert!(
        log2.contains("entry=early event=imds_retry attempts=1 reason=imds_token_empty"),
        "{log2}"
    );
    assert!(
        log2.contains("entry=early event=imds_userdata_absent attempts=2"),
        "{log2}"
    );
}

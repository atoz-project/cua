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
use cua_bootstrap::platform::{ShutdownError, TtlScheduleStatus};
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

#[path = "../support/clock.rs"]
mod clock;
use clock::TestClock;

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

type SpacesdAclHook = Box<dyn FnMut(u32) -> Result<(), String> + Send>;
type LockFileHook = Box<dyn FnMut(&Path) -> Result<(), String> + Send>;

struct FakeSystem {
    spacesd_dir_calls: AtomicU32,
    spacesd_acl_hook: Mutex<Option<SpacesdAclHook>>,
    lock_file_hook: Mutex<Option<LockFileHook>>,
    on_owner_check: Option<Box<dyn Fn() + Send + Sync>>,
    schedule_status: TtlScheduleStatus,
    boot_id: Mutex<Option<String>>,
    shutdown_now_result: Result<(), ShutdownError>,
    override_calls: AtomicU32,
    pid: AtomicU32,
    alive_pids: Mutex<Vec<u32>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    live_hook: Mutex<Option<LiveHook>>,
    fail_next_scan: AtomicBool,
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
            spacesd_dir_calls: AtomicU32::new(0),
            spacesd_acl_hook: Mutex::new(None),
            lock_file_hook: Mutex::new(None),
            on_owner_check: None,
            schedule_status: TtlScheduleStatus::Scheduled,
            boot_id: Mutex::new(None),
            shutdown_now_result: Ok(()),
            override_calls: AtomicU32::new(0),
            pid: AtomicU32::new(pid),
            alive_pids: Mutex::new(vec![pid]),
            live_spacesd: Mutex::new(Vec::new()),
            live_hook: Mutex::new(None),
            fail_next_scan: AtomicBool::new(false),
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

    fn with_countdown(
        pid: u32,
        paths: &BootstrapPaths,
        machine_id: &str,
        schedule_status: TtlScheduleStatus,
        boot_id: Option<&str>,
    ) -> Self {
        Self {
            schedule_status,
            boot_id: Mutex::new(boot_id.map(str::to_owned)),
            shutdown_now_result: Err(ShutdownError::AlreadyScheduled),
            ..Self::new(pid, paths, machine_id)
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
        if let Some(hook) = &self.on_owner_check {
            hook();
        }
        self.alive_pids.lock().unwrap().contains(&pid)
    }
    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
        if self.fail_next_scan.swap(false, Ordering::Relaxed) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let base = self.live_spacesd.lock().unwrap().clone();
        if let Some(hook) = self.live_hook.lock().unwrap().as_mut() {
            Ok(hook(base))
        } else {
            Ok(base)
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
        let call_num = self.spacesd_dir_calls.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(hook) = self.spacesd_acl_hook.lock().unwrap().as_mut() {
            hook(call_num)?;
        }
        for p in [spacesd_dir, data_dir, log_dir] {
            cua_bootstrap::state::reject_if_reparse_or_symlink(p)
                .map_err(|_| "reparse_point_refused".to_string())?;
            std::fs::create_dir_all(p).map_err(|e| e.kind().to_string())?;
        }
        self.acl_locks.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn lock_system_only_file(&self, path: &Path) -> Result<(), String> {
        if let Some(hook) = self.lock_file_hook.lock().unwrap().as_mut() {
            hook(path)?;
        }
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
    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<TtlScheduleStatus, String> {
        self.ttl_delays.lock().unwrap().push(delay_secs);
        Ok(self.schedule_status)
    }
    fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), ShutdownError> {
        self.shutdown_now_result.clone()
    }
    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        self.override_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn current_boot_id(&self) -> Option<String> {
        self.boot_id.lock().unwrap().clone()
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

mod expiry;
mod imds;
mod overlap;
mod permissions;
mod publication;
mod races;
mod records;
mod rejection;
mod startup;
mod takeover;

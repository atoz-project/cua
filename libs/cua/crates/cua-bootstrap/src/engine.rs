// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Crash-safe bootstrap coordinator shared by `early`, `vminit`,
//! `launch-spacesd`, `tscon-recover`, and `expire-check`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Config, ConfigError, redact_url};
use crate::imds::{Adapter, MetadataFetch, MetadataSource};
use crate::log::MilestoneLogger;
use crate::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LaunchedSpacesdRecord, LiveSpacesdProcess,
    ProcessIdentity, SpacesdInvocation, SpacesdMatchOutcome, build_spacesd_invocation,
    compute_shutdown_delay_secs, evaluate_expire_check, is_reserved_join_env_var,
    validate_live_spacesd,
};
use crate::session::{
    SessionProbe, SessionProbeOutcome, VerifiedSession, detect_blocking_setup_ui,
    select_disconnected_session,
};
use crate::state::{
    BootstrapPhase, BootstrapState, ExclusiveFileLock, StateError, read_launcher_record,
    read_state, reject_if_reparse_or_symlink, write_bytes_atomic, write_state_atomic,
};

/// Which guest trigger initiated this bootstrap run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Entrypoint {
    Early,
    Vminit,
}

impl Entrypoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Vminit => "vminit",
        }
    }
}

/// Retry and wait budgets for one bootstrap run.
#[derive(Debug, Clone)]
pub struct BootstrapBudgets {
    pub metadata_retry_budget: Duration,
    pub metadata_poll_interval: Duration,
    pub lock_wait_budget: Duration,
    pub lock_poll_interval: Duration,
    pub session_wait_budget: Duration,
    pub session_poll_interval: Duration,
    pub spacesd_spawn_wait_budget: Duration,
    pub spacesd_spawn_poll_interval: Duration,
}

impl BootstrapBudgets {
    pub fn default_early() -> Self {
        Self {
            metadata_retry_budget: Duration::from_secs(90),
            metadata_poll_interval: Duration::from_millis(500),
            lock_wait_budget: Duration::from_secs(120),
            lock_poll_interval: Duration::from_millis(200),
            session_wait_budget: Duration::from_secs(120),
            session_poll_interval: Duration::from_millis(250),
            spacesd_spawn_wait_budget: Duration::from_secs(30),
            spacesd_spawn_poll_interval: Duration::from_millis(200),
        }
    }

    pub fn default_vminit() -> Self {
        Self {
            metadata_retry_budget: Duration::ZERO,
            metadata_poll_interval: Duration::from_millis(200),
            lock_wait_budget: Duration::from_secs(120),
            lock_poll_interval: Duration::from_millis(200),
            session_wait_budget: Duration::from_secs(60),
            session_poll_interval: Duration::from_millis(250),
            spacesd_spawn_wait_budget: Duration::from_secs(30),
            spacesd_spawn_poll_interval: Duration::from_millis(200),
        }
    }
}

/// Bounded wait budgets for the interactive `launch-spacesd` helper inside `SessionId >= 1`.
#[derive(Debug, Clone)]
pub struct LaunchBudgets {
    pub lock_wait_budget: Duration,
    pub desktop_wait_budget: Duration,
    pub desktop_poll_interval: Duration,
}

impl LaunchBudgets {
    pub fn default_interactive() -> Self {
        Self {
            lock_wait_budget: Duration::from_secs(15),
            desktop_wait_budget: Duration::from_secs(12),
            desktop_poll_interval: Duration::from_millis(200),
        }
    }
}

/// Observable outcome of a successful bootstrap run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapOutcome {
    /// Ordinary clone with no Cua bootstrap configuration — quiet exit 0.
    NoConfig,
    /// Staged credentials, registered tasks, armed TTL, and launched detached `cua-spacesd`.
    HandedOff { session_id: u32, spacesd_pid: u32 },
    /// Existing valid handoff (or live `cua-spacesd` adopted from pre-marker crash) reused untouched.
    Reused { session_id: u32, spacesd_pid: u32 },
}

/// Distinct failure classes for exit-code and takeover semantics.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BootstrapError {
    /// Retryable / temporary failure (never writes sticky `Rejected`).
    #[error("transient bootstrap failure: {0}")]
    Transient(String),

    /// Non-retryable contract, integrity, version, expiry, identity, or conflict failure.
    #[error("permanent bootstrap rejection: {0}")]
    PermanentRejection(String),
}

/// Wall-clock and sleep system boundary.
pub trait Clock {
    fn now_unix(&self) -> u64;
    fn sleep(&self, d: Duration);
    fn monotonic_elapsed(&self) -> Duration;
}

/// Real OS wall clock + monotonic timer.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }

    fn monotonic_elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}

/// OS side-effect boundary injected for platform separation and deterministic tests.
pub trait SystemOps {
    fn current_pid(&self) -> u32;
    fn current_user_sid(&self) -> Result<String, String>;
    fn is_pid_alive(&self, pid: u32) -> bool;
    /// Lists all live `cua-spacesd.exe` processes across interactive sessions (`SessionId >= 1`)
    /// with full durable identity (`pid`, `creation_time_100ns`, `exe_path`, `session_id`,
    /// `owner_sid`) and parsed `join` machine identity.
    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess>;
    /// Atomically creates/verifies `path` (and its `ProgramData\cua` root) with
    /// protected `SYSTEM` + `Administrators` ACLs, refusing junctions/reparse points
    /// and untrusted owners before any file is written.
    fn ensure_secure_dir_system_only(&self, path: &Path) -> Result<(), String>;
    /// Atomically creates/verifies `spacesd_dir`, `data_dir`, and `log_dir` with
    /// protected ACLs scoped to `SYSTEM`, `Administrators`, and `user_sid`, refusing
    /// junctions/reparse points and untrusted owners before any secret file is written.
    fn ensure_secure_spacesd_dirs(
        &self,
        spacesd_dir: &Path,
        data_dir: &Path,
        log_dir: &Path,
        user_sid: &str,
    ) -> Result<(), String>;
    /// Locks a single file (`expires`) to `SYSTEM` + `Administrators` only,
    /// refusing junctions/reparse points.
    fn lock_system_only_file(&self, path: &Path) -> Result<(), String>;
    fn apply_desktop_policy(&self) -> Result<(), String>;
    fn register_tasks(
        &self,
        paths: &BootstrapPaths,
        session: &VerifiedSession,
        now_unix: u64,
    ) -> Result<(), String>;
    fn start_spacesd_task(&self) -> Result<(), String>;
    /// Spawns `cua-spacesd.exe` detached with null stdio (`CREATE_NO_WINDOW |
    /// CREATE_NEW_PROCESS_GROUP` on Windows), captures its durable
    /// `ProcessIdentity` (`pid`, `creation_time_100ns`, `exe_path`,
    /// `session_id`, `owner_sid`), and returns immediately without waiting.
    fn spawn_spacesd_detached(
        &self,
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> Result<ProcessIdentity, String>;
    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<(), String>;
    fn run_tscon(&self, session_id: u32) -> Result<(), String>;
    fn shutdown_now(&self) -> Result<(), String>;
}

/// Shared per-run dependencies for `early` and `vminit` coordination.
struct RunContext<'a> {
    entry: Entrypoint,
    paths: &'a BootstrapPaths,
    sessions: &'a dyn SessionProbe,
    sys: &'a dyn SystemOps,
    clock: &'a dyn Clock,
    budgets: &'a BootstrapBudgets,
    logger: &'a MilestoneLogger,
}

impl RunContext<'_> {
    fn log(&self, event: &str, fields: &[(&str, &str)]) {
        self.logger.log(
            self.clock.now_unix(),
            self.clock.monotonic_elapsed(),
            event,
            fields,
        );
    }
}

/// Locks `ProgramData\cua` root and its `logs` directory before writing any file.
fn ensure_bootstrap_base_dirs(
    paths: &BootstrapPaths,
    sys: &dyn SystemOps,
) -> Result<(), BootstrapError> {
    if let Some(cua_root) = paths.cua_data_root()
        && let Err(e) = sys.ensure_secure_dir_system_only(cua_root)
    {
        return Err(BootstrapError::PermanentRejection(format!(
            "secure_root_dir:{e}"
        )));
    }
    if let Some(log_dir) = paths.log_file.parent()
        && let Err(e) = sys.ensure_secure_dir_system_only(log_dir)
    {
        return Err(BootstrapError::PermanentRejection(format!(
            "secure_log_dir:{e}"
        )));
    }
    Ok(())
}

/// Executes the `early --adapter aliyun-ecs` boot task path.
pub fn run_early(
    adapter: Adapter,
    paths: &BootstrapPaths,
    metadata: &mut dyn MetadataSource,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
) -> Result<BootstrapOutcome, BootstrapError> {
    let logger = MilestoneLogger::new(paths.log_file.clone(), Entrypoint::Early.as_str(), false);
    ensure_bootstrap_base_dirs(paths, sys)?;
    let ctx = RunContext {
        entry: Entrypoint::Early,
        paths,
        sessions,
        sys,
        clock,
        budgets,
        logger: &logger,
    };
    ctx.log("start", &[("adapter", adapter.as_str())]);

    // If a prior run already recorded a sticky rejection, fail closed immediately
    // without triggering any metadata retry or registration work.
    if let Ok(Some(prev)) = read_state(&paths.state_file())
        && prev.phase == BootstrapPhase::Rejected
    {
        ctx.log(
            "prior_rejection_sticky",
            &[(
                "prior_reason",
                prev.rejection_reason.as_deref().unwrap_or("unknown"),
            )],
        );
        return Err(BootstrapError::PermanentRejection(
            "prior_rejection_sticky".into(),
        ));
    }

    let cfg = match fetch_and_parse_metadata(&ctx, adapter, metadata)? {
        Some(cfg) => cfg,
        None => return Ok(BootstrapOutcome::NoConfig),
    };

    coordinate_handoff(&ctx, cfg)
}

/// Executes the `vminit --stdin` recovery/primary path using UserData already
/// delivered by Alibaba Cloud `vminit`.
pub fn run_vminit(
    raw_input: &str,
    paths: &BootstrapPaths,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
) -> Result<BootstrapOutcome, BootstrapError> {
    let logger = MilestoneLogger::new(paths.log_file.clone(), Entrypoint::Vminit.as_str(), true);
    ensure_bootstrap_base_dirs(paths, sys)?;
    let ctx = RunContext {
        entry: Entrypoint::Vminit,
        paths,
        sessions,
        sys,
        clock,
        budgets,
        logger: &logger,
    };
    ctx.log("start", &[]);

    let parsed = Config::parse_user_data_at(raw_input, clock.now_unix());
    let cfg = match parsed {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            record_sticky_rejection(&ctx, None, "vminit_missing_envelope");
            return Err(BootstrapError::PermanentRejection(
                "vminit_missing_envelope".into(),
            ));
        }
        Err(err) => {
            let code = config_error_code(&err);
            record_sticky_rejection(&ctx, None, code);
            return Err(BootstrapError::PermanentRejection(code.into()));
        }
    };

    coordinate_handoff(&ctx, cfg)
}

/// Executes the `tscon-recover` task action (reconnects the recorded disconnected
/// local `sandbox` session back to console without PowerShell or localized `quser`
/// output; skips when the recorded session cannot be found).
pub fn run_tscon_recover(
    paths: &BootstrapPaths,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
) -> Result<Option<u32>, String> {
    let logger = MilestoneLogger::new(paths.log_file.clone(), "tscon-recover", false);
    let Some(state) = read_state(&paths.state_file()).ok().flatten() else {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "tscon_recover_noop",
            &[("reason", "no_recorded_state")],
        );
        return Ok(None);
    };
    if state.phase != BootstrapPhase::HandedOff
        || state.expires == 0
        || clock.now_unix() >= state.expires
    {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "tscon_recover_noop",
            &[("reason", "state_not_active_handoff")],
        );
        return Ok(None);
    }

    let local_host = sessions.local_computer_name();
    let disconnected = sessions.disconnected_sessions();
    let Some(target_sid) = select_disconnected_session(
        &disconnected,
        local_host.as_deref(),
        state.session_id,
        state.session_user.as_deref(),
    ) else {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "tscon_recover_noop",
            &[("reason", "recorded_sandbox_session_not_disconnected")],
        );
        return Ok(None);
    };

    match sys.run_tscon(target_sid) {
        Ok(()) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "tscon_recover_ok",
                &[("session_id", &target_sid.to_string())],
            );
            Ok(Some(target_sid))
        }
        Err(err) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "tscon_recover_failed",
                &[("session_id", &target_sid.to_string()), ("reason", &err)],
            );
            Err(err)
        }
    }
}

/// Executes the `expire-check` periodic task action.
pub fn run_expire_check(
    paths: &BootstrapPaths,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
) -> Result<ExpireDecision, String> {
    let decision = evaluate_expire_check(&paths.expires_file, clock.now_unix());
    if let ExpireDecision::Expired { expires } = decision {
        let logger = MilestoneLogger::new(paths.log_file.clone(), "expire-check", false);
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "ttl_expired",
            &[("expires", &expires.to_string())],
        );
        sys.shutdown_now()?;
    }
    Ok(decision)
}

/// Executes the `launch-spacesd` interactive task action inside `SessionId >= 1`
/// using default production interactive wait budgets.
pub fn run_launch_spacesd(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
) -> Result<ProcessIdentity, String> {
    run_launch_spacesd_with_budgets(
        paths,
        current_session_id,
        sessions,
        sys,
        clock,
        &LaunchBudgets::default_interactive(),
    )
}

enum LaunchGateDecision {
    AlreadyRunning(ProcessIdentity),
    ReadyToLaunch(LaunchSpec),
}

/// Executes the `launch-spacesd` interactive task action inside `SessionId >= 1`.
///
/// Enforces under `spacesd-launcher.lock`:
/// 1. Interactive `SessionId >= 1` (never Session 0).
/// 2. Protected state/expiry/identity gate (`state.json`, `expires`, `launch.json`,
///    and `spacesd-proc.json`), refusing expired, rejected, mismatched, or
///    already-consumed handoffs so direct or stale triggers can never re-join.
/// 3. Bounded interactive foreground desktop check (retrying transient desktop
///    blockers or unknown input desktop within budget and re-checking expiry and
///    protected state before spawning).
/// 4. Strict 5-factor live process validation and single detached spawn.
pub fn run_launch_spacesd_with_budgets(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    launch_budgets: &LaunchBudgets,
) -> Result<ProcessIdentity, String> {
    let logger = MilestoneLogger::new(paths.log_file.clone(), "launch-spacesd", false);
    if current_session_id < 1 {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "launch_spacesd_refused_session0",
            &[("session_id", &current_session_id.to_string())],
        );
        return Err(format!(
            "cua-spacesd must run in interactive Session >= 1, got {current_session_id}"
        ));
    }

    // Acquire exclusive launcher lock (bounded wait so concurrent triggers serialize cleanly).
    let lock_start = clock.monotonic_elapsed();
    let _launcher_lock = loop {
        match ExclusiveFileLock::try_acquire(&paths.launcher_lock_file()) {
            Ok(Some(guard)) => break guard,
            Ok(None) => {
                if clock.monotonic_elapsed().saturating_sub(lock_start)
                    >= launch_budgets.lock_wait_budget
                {
                    return Err("launcher_lock_timeout".into());
                }
                clock.sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("launcher_lock_error:{}", e.kind())),
        }
    };

    // Share one cumulative post-lock deadline across desktop waits and all
    // launch-gate helper-overlap waits so total lock hold time stays bounded
    // within `launch_budgets.desktop_wait_budget`.
    let gate_start = clock.monotonic_elapsed();
    let desktop_poll = launch_budgets
        .desktop_poll_interval
        .max(Duration::from_millis(1));

    let mut spec = match verify_launch_gate(
        paths,
        current_session_id,
        sys,
        clock,
        gate_start,
        launch_budgets,
        &logger,
    )? {
        LaunchGateDecision::AlreadyRunning(identity) => return Ok(identity),
        LaunchGateDecision::ReadyToLaunch(spec) => spec,
    };

    // Bounded Session >= 1 foreground desktop check: wait through transient
    // setup/OOBE/Winlogon/unknown-desktop blockers and re-verify state & expiry.
    let mut last_blocker: Option<String> = None;
    loop {
        let blocker = match sessions.probe_foreground_desktop() {
            Some(fg) => detect_blocking_setup_ui(current_session_id, &[], Some(&fg)),
            None => Some("unknown_foreground_desktop".into()),
        };
        let Some(reason) = blocker else {
            break;
        };
        if last_blocker.as_deref() != Some(reason.as_str()) {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_blocked_setup_ui",
                &[
                    ("session_id", &current_session_id.to_string()),
                    ("reason", &reason),
                ],
            );
            last_blocker = Some(reason.clone());
        }
        if clock.now_unix() >= spec.expires {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_expired_waiting_desktop",
                &[("reason", &reason)],
            );
            return Err("launch_expired".into());
        }
        let elapsed = clock.monotonic_elapsed().saturating_sub(gate_start);
        if elapsed >= launch_budgets.desktop_wait_budget {
            return Err(format!("blocking_setup_ui:{reason}"));
        }
        let rem = launch_budgets.desktop_wait_budget.saturating_sub(elapsed);
        clock.sleep(desktop_poll.min(rem));

        // Re-check protected state, expiry, and live processes after each sleep.
        spec = match verify_launch_gate(
            paths,
            current_session_id,
            sys,
            clock,
            gate_start,
            launch_budgets,
            &logger,
        )? {
            LaunchGateDecision::AlreadyRunning(identity) => return Ok(identity),
            LaunchGateDecision::ReadyToLaunch(spec) => spec,
        };
    }

    // Final gate check immediately before spawning (catches expiry or state changes
    // right as the desktop cleared).
    spec = match verify_launch_gate(
        paths,
        current_session_id,
        sys,
        clock,
        gate_start,
        launch_budgets,
        &logger,
    )? {
        LaunchGateDecision::AlreadyRunning(identity) => return Ok(identity),
        LaunchGateDecision::ReadyToLaunch(spec) => spec,
    };

    let extra_env: BTreeMap<String, String> = if spec.has_extra_env {
        reject_if_reparse_or_symlink(&paths.extra_env_file())
            .map_err(|e| format!("extra_env_reparse:{}", e.kind()))?;
        let raw =
            fs::read(paths.extra_env_file()).map_err(|e| format!("read_extra_env:{}", e.kind()))?;
        serde_json::from_slice(&raw).map_err(|_| "corrupt_extra_env".to_string())?
    } else {
        BTreeMap::new()
    };

    let inv = build_spacesd_invocation(paths, &spec, &extra_env);
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "launch_spacesd_start",
        &[
            ("session_id", &current_session_id.to_string()),
            ("machine_id", &spec.machine_id),
        ],
    );

    let identity = sys.spawn_spacesd_detached(&inv, current_session_id, &spec.owner_sid)?;
    persist_launcher_record(paths, &spec.machine_id, &identity)?;

    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "launch_spacesd_detached_exit",
        &[
            ("session_id", &current_session_id.to_string()),
            ("spacesd_pid", &identity.pid.to_string()),
            ("creation_time", &identity.creation_time_100ns.to_string()),
        ],
    );
    Ok(identity)
}

fn persist_launcher_record(
    paths: &BootstrapPaths,
    machine_id: &str,
    identity: &ProcessIdentity,
) -> Result<(), String> {
    let rec = LaunchedSpacesdRecord {
        identity: identity.clone(),
        machine_id: machine_id.to_string(),
    };
    let rec_bytes =
        serde_json::to_vec_pretty(&rec).map_err(|_| "serialize_launcher_record".to_string())?;
    write_bytes_atomic(&paths.launcher_record_file(), &rec_bytes)
        .map_err(|e| format!("write_launcher_record:{}", e.kind()))
}

struct LaunchGateSnapshot {
    spec: LaunchSpec,
    state: BootstrapState,
    recorded_identity: Option<ProcessIdentity>,
}

fn read_launch_gate_snapshot(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    logger: &MilestoneLogger,
) -> Result<LaunchGateSnapshot, String> {
    reject_if_reparse_or_symlink(&paths.launch_spec_file())
        .map_err(|e| format!("launch_spec_reparse:{}", e.kind()))?;
    let spec_bytes =
        fs::read(paths.launch_spec_file()).map_err(|e| format!("read_launch_spec:{}", e.kind()))?;
    let spec: LaunchSpec =
        serde_json::from_slice(&spec_bytes).map_err(|_| "corrupt_launch_spec".to_string())?;

    if current_session_id != spec.expected_session_id {
        return Err(format!(
            "launch_session_mismatch:expected_{}_got_{}",
            spec.expected_session_id, current_session_id
        ));
    }
    let caller_sid = sys.current_user_sid()?;
    if !caller_sid.eq_ignore_ascii_case(&spec.owner_sid) {
        return Err("launch_owner_sid_mismatch".into());
    }
    let now = clock.now_unix();
    if spec.expires == 0 || now >= spec.expires {
        logger.log(
            now,
            clock.monotonic_elapsed(),
            "launch_spacesd_expired",
            &[],
        );
        return Err("launch_expired".into());
    }

    // Verify immutable expires file matches LaunchSpec and is still in the future.
    reject_if_reparse_or_symlink(&paths.expires_file)
        .map_err(|e| format!("expires_reparse:{}", e.kind()))?;
    match evaluate_expire_check(&paths.expires_file, now) {
        ExpireDecision::NotDue { expires, .. } if expires == spec.expires => {}
        ExpireDecision::NotDue { .. } => return Err("launch_expires_file_mismatch".into()),
        ExpireDecision::Expired { .. } => {
            logger.log(
                now,
                clock.monotonic_elapsed(),
                "launch_spacesd_expired",
                &[],
            );
            return Err("launch_expired".into());
        }
        ExpireDecision::NoFile => return Err("launch_expires_file_missing".into()),
        ExpireDecision::Malformed => return Err("launch_expires_file_corrupt".into()),
    }

    // Verify protected state.json matches phase, identity, config hash, session, and expires.
    let state = match read_state(&paths.state_file()) {
        Ok(Some(st)) => st,
        Ok(None) => return Err("launch_state_missing".into()),
        Err(StateError::Corrupt) => return Err("launch_state_corrupt".into()),
        Err(StateError::Io(e)) => return Err(format!("launch_state_io:{}", e.kind())),
    };
    match state.phase {
        BootstrapPhase::Rejected => {
            logger.log(
                now,
                clock.monotonic_elapsed(),
                "launch_spacesd_refused_rejected",
                &[(
                    "prior_reason",
                    state.rejection_reason.as_deref().unwrap_or("unknown"),
                )],
            );
            return Err("launch_prior_rejection_sticky".into());
        }
        BootstrapPhase::Claimed => return Err("launch_state_not_staged".into()),
        BootstrapPhase::Staged | BootstrapPhase::HandedOff => {}
    }
    if state.machine_id != spec.machine_id {
        return Err("launch_state_machine_id_mismatch".into());
    }
    if state.config_sha256 != spec.config_sha256 {
        return Err("launch_state_config_mismatch".into());
    }
    if state.expires != spec.expires || now >= state.expires {
        return Err("launch_state_expires_mismatch".into());
    }
    if state.session_id != Some(current_session_id) {
        return Err("launch_state_session_mismatch".into());
    }
    if !state
        .session_sid
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case(&spec.owner_sid))
    {
        return Err("launch_state_owner_sid_mismatch".into());
    }

    // Verify durable launcher record strictly (never ignore corrupt/mismatched records).
    let launcher_rec = match read_launcher_record(&paths.launcher_record_file()) {
        Ok(Some(rec)) => {
            if rec.machine_id != spec.machine_id {
                return Err("launch_record_machine_id_mismatch".into());
            }
            Some(rec.identity)
        }
        Ok(None) => None,
        Err(StateError::Corrupt) => return Err("corrupt_launcher_record".into()),
        Err(StateError::Io(e)) => return Err(format!("read_launcher_record:{}", e.kind())),
    };

    if let (Some(st_id), Some(rec_id)) = (state.spacesd_identity.as_ref(), launcher_rec.as_ref())
        && st_id != rec_id
    {
        return Err("launch_recorded_identity_conflict".into());
    }
    let recorded_identity = state.spacesd_identity.clone().or(launcher_rec);

    Ok(LaunchGateSnapshot {
        spec,
        state,
        recorded_identity,
    })
}

fn verify_launch_gate(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    gate_start: Duration,
    launch_budgets: &LaunchBudgets,
    logger: &MilestoneLogger,
) -> Result<LaunchGateDecision, String> {
    let initial = read_launch_gate_snapshot(paths, current_session_id, sys, clock, logger)?;
    let expected_exe = std::path::PathBuf::from(&initial.spec.spacesd_exe);
    let expected_owner_sid = initial.spec.owner_sid.clone();
    let expected_machine_id = initial.spec.machine_id.clone();
    let query = LiveProcessQuery {
        expected_exe: &expected_exe,
        expected_session_id: Some(current_session_id),
        expected_owner_sid: Some(&expected_owner_sid),
        machine_id: &expected_machine_id,
        expected_data_dir: &paths.spacesd_data_dir,
    };
    let window = ConvergeWindow {
        expires: initial.spec.expires,
        start: gate_start,
        budget: launch_budgets.desktop_wait_budget,
        poll_interval: launch_budgets.desktop_poll_interval,
        empty_policy: EmptySnapshotPolicy::ReturnNone,
    };

    let mut first_poll = true;
    let mut latest = initial;
    let result = converge_live_spacesd(
        sys,
        clock,
        &query,
        &window,
        |pinned| {
            if first_poll {
                first_poll = false;
            } else {
                let snap =
                    read_launch_gate_snapshot(paths, current_session_id, sys, clock, logger)?;
                if snap.spec.machine_id != latest.spec.machine_id
                    || snap.spec.config_sha256 != latest.spec.config_sha256
                    || snap.spec.expires != latest.spec.expires
                {
                    return Err("launch_state_config_mismatch".into());
                }
                latest = snap;
            }
            if let (Some(rec), Some(pin)) = (latest.recorded_identity.as_ref(), pinned)
                && rec != pin
            {
                return Err("launch_recorded_identity_conflict".into());
            }
            Ok(latest.recorded_identity.clone())
        },
        |now, target, helper_count| {
            logger.log(
                now,
                clock.monotonic_elapsed(),
                "launch_spacesd_helper_overlap_wait",
                &[
                    ("spacesd_pid", &target.pid.to_string()),
                    ("helper_count", &helper_count.to_string()),
                ],
            );
        },
    );

    match result {
        Ok(LiveCheck::Exact(proc_info) | LiveCheck::Adopted(proc_info)) => {
            let _ = persist_launcher_record(paths, &latest.spec.machine_id, &proc_info.identity);
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_adopted_existing",
                &[
                    ("session_id", &current_session_id.to_string()),
                    ("spacesd_pid", &proc_info.identity.pid.to_string()),
                ],
            );
            Ok(LaunchGateDecision::AlreadyRunning(proc_info.identity))
        }
        Ok(LiveCheck::None) => {
            if latest.state.phase == BootstrapPhase::HandedOff {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_refused_consumed_handoff",
                    &[],
                );
                return Err("launch_handed_off_already_consumed".into());
            }
            Ok(LaunchGateDecision::ReadyToLaunch(latest.spec))
        }
        Err(ConvergeFailure::Hook(err)) => Err(err),
        Err(ConvergeFailure::Expired) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_expired",
                &[],
            );
            Err("launch_expired".into())
        }
        Err(ConvergeFailure::WrongIdentity { pid, reason }) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_wrong_identity",
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            Err(format!("spacesd_wrong_identity:{reason}"))
        }
        Err(ConvergeFailure::MultipleInstances { count }) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_multiple_instances",
                &[("count", &count.to_string())],
            );
            Err("multiple_spacesd_instances".into())
        }
        Err(ConvergeFailure::TargetExitedAfterObserved) => {
            if latest.state.phase == BootstrapPhase::HandedOff {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_refused_consumed_handoff",
                    &[],
                );
                Err("launch_handed_off_already_consumed".into())
            } else {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_refused_exited_record",
                    &[],
                );
                Err("launch_already_consumed_exited".into())
            }
        }
        Err(ConvergeFailure::DidNotStart) => unreachable!(),
    }
}

fn fetch_and_parse_metadata(
    ctx: &RunContext<'_>,
    adapter: Adapter,
    metadata: &mut dyn MetadataSource,
) -> Result<Option<Config>, BootstrapError> {
    let start = ctx.clock.monotonic_elapsed();
    let mut attempts = 0u32;
    let mut backoff = ctx
        .budgets
        .metadata_poll_interval
        .max(Duration::from_millis(1));
    let max_backoff = Duration::from_secs(2).max(backoff);

    loop {
        attempts += 1;
        match metadata.fetch_user_data() {
            MetadataFetch::Absent => {
                ctx.log(
                    "imds_userdata_absent",
                    &[("attempts", &attempts.to_string())],
                );
                return Ok(None);
            }
            MetadataFetch::Present(raw) => {
                match Config::parse_user_data_at(&raw, ctx.clock.now_unix()) {
                    Ok(None) => {
                        ctx.log(
                            "userdata_not_cua_bootstrap",
                            &[("attempts", &attempts.to_string())],
                        );
                        return Ok(None);
                    }
                    Ok(Some(cfg)) => {
                        if cfg.provider != adapter.as_str() {
                            record_sticky_rejection(ctx, Some(&cfg), "provider_adapter_mismatch");
                            return Err(BootstrapError::PermanentRejection(
                                "provider_adapter_mismatch".into(),
                            ));
                        }
                        return Ok(Some(cfg));
                    }
                    Err(err) => {
                        let code = config_error_code(&err);
                        record_sticky_rejection(ctx, None, code);
                        return Err(BootstrapError::PermanentRejection(code.into()));
                    }
                }
            }
            MetadataFetch::ChannelUnavailable(reason) => {
                // Delivery channel unavailable (e.g. IMDSv2 403/404/405): do NOT downgrade
                // to IMDSv1 and do NOT write sticky Rejected so Vminit stdin can take over.
                ctx.log(
                    "imds_channel_unavailable",
                    &[("attempts", &attempts.to_string()), ("reason", &reason)],
                );
                return Err(BootstrapError::Transient(format!(
                    "imds_channel_unavailable:{reason}"
                )));
            }
            MetadataFetch::PermanentError(reason) => {
                record_sticky_rejection(ctx, None, &reason);
                return Err(BootstrapError::PermanentRejection(reason));
            }
            MetadataFetch::TransientError(reason) => {
                let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= ctx.budgets.metadata_retry_budget {
                    ctx.log(
                        "imds_retry_exhausted",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    return Err(BootstrapError::Transient(format!(
                        "metadata_retry_exhausted:{reason}"
                    )));
                }
                ctx.log(
                    "imds_retry",
                    &[("attempts", &attempts.to_string()), ("reason", &reason)],
                );
                let rem = ctx.budgets.metadata_retry_budget.saturating_sub(elapsed);
                ctx.clock.sleep(backoff.min(rem));
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

/// How a permanent live-process rejection persists sticky `Rejected` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StickyRejection {
    /// Leave `state.json` untouched (e.g., `HandedOff` recheck or unowned prewrite).
    None,
    /// Caller holds `bootstrap.lock` only; serialize with `spacesd-launcher.lock` first.
    AcquireLauncherLock,
    /// Caller already holds both `bootstrap.lock` and `spacesd-launcher.lock`.
    LauncherLockHeld,
}

impl StickyRejection {
    fn record(self, ctx: &RunContext<'_>, cfg: &Config, reason: &str) {
        match self {
            Self::None => {}
            Self::AcquireLauncherLock => record_rejection_under_lock(ctx, Some(cfg), reason),
            Self::LauncherLockHeld => write_rejection_state(ctx, Some(cfg), reason),
        }
    }
}

struct LiveProcessQuery<'a> {
    expected_exe: &'a Path,
    expected_session_id: Option<u32>,
    expected_owner_sid: Option<&'a str>,
    machine_id: &'a str,
    expected_data_dir: &'a Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptySnapshotPolicy {
    ReturnNone,
    WaitUntilSpawn,
}

struct ConvergeWindow {
    expires: u64,
    start: Duration,
    budget: Duration,
    poll_interval: Duration,
    empty_policy: EmptySnapshotPolicy,
}

/// Unified outcome of bounded live `cua-spacesd` validation across coordinator
/// and interactive launcher gates.
enum LiveCheck {
    None,
    Exact(LiveSpacesdProcess),
    Adopted(LiveSpacesdProcess),
}

enum ConvergeFailure<E> {
    Hook(E),
    Expired,
    WrongIdentity { pid: u32, reason: &'static str },
    MultipleInstances { count: usize },
    TargetExitedAfterObserved,
    DidNotStart,
}

/// Shared bounded live-process convergence loop used by coordinator checks,
/// post-spawn wait, and interactive `launch-spacesd` verification.
///
/// Pins the first validated `ProcessIdentity` observed during any
/// `TransientHelperOverlap` so parent loss, PID replacement, or PID reuse
/// mid-wait always fails closed without relaunch or identity drift.
fn converge_live_spacesd<E, RefreshFn, OnOverlapFn>(
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    query: &LiveProcessQuery<'_>,
    window: &ConvergeWindow,
    mut refresh_recorded: RefreshFn,
    mut on_first_overlap: OnOverlapFn,
) -> Result<LiveCheck, ConvergeFailure<E>>
where
    RefreshFn: FnMut(Option<&ProcessIdentity>) -> Result<Option<ProcessIdentity>, E>,
    OnOverlapFn: FnMut(u64, &ProcessIdentity, usize),
{
    let poll = window.poll_interval.max(Duration::from_millis(1));
    let mut pinned_target: Option<ProcessIdentity> = None;
    let mut logged_overlap = false;

    loop {
        let now = clock.now_unix();
        if window.expires == 0 || now >= window.expires {
            return Err(ConvergeFailure::Expired);
        }

        let recorded = refresh_recorded(pinned_target.as_ref()).map_err(ConvergeFailure::Hook)?;
        let effective_recorded = recorded.as_ref().or(pinned_target.as_ref());

        let live = sys.list_live_spacesd_processes();
        match validate_live_spacesd(
            &live,
            query.expected_exe,
            query.expected_session_id,
            query.expected_owner_sid,
            query.machine_id,
            query.expected_data_dir,
            effective_recorded,
        ) {
            SpacesdMatchOutcome::ExactMatch(p) => {
                if clock.now_unix() >= window.expires {
                    return Err(ConvergeFailure::Expired);
                }
                refresh_recorded(Some(&p.identity)).map_err(ConvergeFailure::Hook)?;
                return Ok(LiveCheck::Exact(p));
            }
            SpacesdMatchOutcome::AdoptedValid(p) => {
                if clock.now_unix() >= window.expires {
                    return Err(ConvergeFailure::Expired);
                }
                refresh_recorded(Some(&p.identity)).map_err(ConvergeFailure::Hook)?;
                return Ok(LiveCheck::Adopted(p));
            }
            SpacesdMatchOutcome::TransientHelperOverlap {
                target,
                helper_pids,
            } => {
                if pinned_target.is_none() {
                    pinned_target = Some(target.identity.clone());
                }
                if !logged_overlap {
                    logged_overlap = true;
                    on_first_overlap(now, &target.identity, helper_pids.len());
                }
                if clock.now_unix() >= window.expires {
                    return Err(ConvergeFailure::Expired);
                }
                let elapsed = clock.monotonic_elapsed().saturating_sub(window.start);
                if elapsed >= window.budget {
                    return Err(ConvergeFailure::MultipleInstances {
                        count: helper_pids.len() + 1,
                    });
                }
                let rem = window.budget.saturating_sub(elapsed);
                clock.sleep(poll.min(rem));
            }
            SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
                return Err(ConvergeFailure::WrongIdentity { pid, reason });
            }
            SpacesdMatchOutcome::MultipleInstances(pids) => {
                return Err(ConvergeFailure::MultipleInstances { count: pids.len() });
            }
            SpacesdMatchOutcome::None => {
                if pinned_target.is_some() || recorded.is_some() {
                    return Err(ConvergeFailure::TargetExitedAfterObserved);
                }
                match window.empty_policy {
                    EmptySnapshotPolicy::ReturnNone => return Ok(LiveCheck::None),
                    EmptySnapshotPolicy::WaitUntilSpawn => {
                        if clock.now_unix() >= window.expires {
                            return Err(ConvergeFailure::Expired);
                        }
                        let elapsed = clock.monotonic_elapsed().saturating_sub(window.start);
                        if elapsed >= window.budget {
                            return Err(ConvergeFailure::DidNotStart);
                        }
                        let rem = window.budget.saturating_sub(elapsed);
                        clock.sleep(poll.min(rem));
                    }
                }
            }
        }
    }
}

struct CoordinatorLiveExpectation<'a> {
    expected_session_id: Option<u32>,
    expected_owner_sid: Option<&'a str>,
    event_prefix: &'a str,
    sticky: StickyRejection,
    empty_policy: EmptySnapshotPolicy,
}

fn converge_coordinator_live_spacesd<RefreshFn>(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    refresh_recorded: RefreshFn,
) -> Result<LiveCheck, BootstrapError>
where
    RefreshFn: FnMut(Option<&ProcessIdentity>) -> Result<Option<ProcessIdentity>, BootstrapError>,
{
    let query = LiveProcessQuery {
        expected_exe: &ctx.paths.spacesd_exe,
        expected_session_id: expect.expected_session_id,
        expected_owner_sid: expect.expected_owner_sid,
        machine_id: &cfg.machine_id,
        expected_data_dir: &ctx.paths.spacesd_data_dir,
    };
    let window = ConvergeWindow {
        expires: cfg.expires,
        start: ctx.clock.monotonic_elapsed(),
        budget: ctx.budgets.spacesd_spawn_wait_budget,
        poll_interval: ctx.budgets.spacesd_spawn_poll_interval,
        empty_policy: expect.empty_policy,
    };
    match converge_live_spacesd(
        ctx.sys,
        ctx.clock,
        &query,
        &window,
        refresh_recorded,
        |_now, target, helper_count| {
            ctx.log(
                &format!("{}_helper_overlap_wait", expect.event_prefix),
                &[
                    ("spacesd_pid", &target.pid.to_string()),
                    ("helper_count", &helper_count.to_string()),
                ],
            );
        },
    ) {
        Ok(live) => Ok(live),
        Err(ConvergeFailure::Hook(err)) => {
            if let BootstrapError::PermanentRejection(ref reason) = err {
                let code = reason
                    .strip_prefix("spacesd_wrong_identity:")
                    .unwrap_or(reason.as_str());
                expect.sticky.record(ctx, cfg, code);
            }
            Err(err)
        }
        Err(ConvergeFailure::Expired) => {
            expect.sticky.record(ctx, cfg, "expired");
            ctx.log(&format!("{}_expired", expect.event_prefix), &[]);
            Err(BootstrapError::PermanentRejection("expired".into()))
        }
        Err(ConvergeFailure::WrongIdentity { pid, reason }) => {
            expect.sticky.record(ctx, cfg, reason);
            ctx.log(
                &format!("{}_wrong_spacesd_identity", expect.event_prefix),
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            Err(BootstrapError::PermanentRejection(format!(
                "spacesd_wrong_identity:{reason}"
            )))
        }
        Err(ConvergeFailure::MultipleInstances { count }) => {
            expect.sticky.record(ctx, cfg, "multiple_spacesd_instances");
            ctx.log(
                &format!("{}_multiple_spacesd", expect.event_prefix),
                &[("count", &count.to_string())],
            );
            Err(BootstrapError::PermanentRejection(
                "multiple_spacesd_instances".into(),
            ))
        }
        Err(ConvergeFailure::TargetExitedAfterObserved) => {
            expect.sticky.record(ctx, cfg, "handed_off_spacesd_exited");
            ctx.log(&format!("{}_spacesd_exited", expect.event_prefix), &[]);
            Err(BootstrapError::PermanentRejection(
                "handed_off_spacesd_exited".into(),
            ))
        }
        Err(ConvergeFailure::DidNotStart) => Err(BootstrapError::Transient(
            "spacesd_process_did_not_start".into(),
        )),
    }
}

fn check_live_spacesd(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    recorded_identity: Option<&ProcessIdentity>,
) -> Result<LiveCheck, BootstrapError> {
    converge_coordinator_live_spacesd(ctx, cfg, expect, |_| Ok(recorded_identity.cloned()))
}

fn acquire_launcher_lock_if_present(
    ctx: &RunContext<'_>,
) -> Result<Option<ExclusiveFileLock>, BootstrapError> {
    if !ctx.paths.spacesd_data_dir.is_dir() {
        return Ok(None);
    }
    let start = ctx.clock.monotonic_elapsed();
    let budget = ctx.budgets.lock_wait_budget.min(Duration::from_secs(15));
    loop {
        match ExclusiveFileLock::try_acquire(&ctx.paths.launcher_lock_file()) {
            Ok(Some(guard)) => return Ok(Some(guard)),
            Ok(None) => {
                let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budget {
                    return Err(BootstrapError::Transient("launcher_lock_timeout".into()));
                }
                let rem = budget.saturating_sub(elapsed);
                ctx.clock.sleep(Duration::from_millis(50).min(rem));
            }
            Err(e) => {
                return Err(BootstrapError::Transient(format!(
                    "launcher_lock_error:{}",
                    e.kind()
                )));
            }
        }
    }
}

/// Checks existing on-disk credentials, expiry record, launcher record, and live
/// `cua-spacesd` processes BEFORE writing `Claimed`, overwriting secrets,
/// registering tasks, or scheduling shutdown.
fn check_pre_write_conflicts(
    ctx: &RunContext<'_>,
    cfg: &Config,
    existing_state: Option<&BootstrapState>,
) -> Result<Option<BootstrapOutcome>, BootstrapError> {
    let _launcher_lock = acquire_launcher_lock_if_present(ctx)?;
    let owns_existing_state = existing_state.is_some();

    // 1. Existing machine-id file must not belong to a different instance.
    reject_if_reparse_or_symlink(&ctx.paths.machine_id_file()).map_err(|e| {
        BootstrapError::PermanentRejection(format!("machine_id_reparse:{}", e.kind()))
    })?;
    let staged_mid = match fs::read_to_string(ctx.paths.machine_id_file()) {
        Ok(s) => {
            let trimmed = s.trim().to_string();
            if !trimmed.is_empty() && trimmed != cfg.machine_id {
                ctx.log(
                    "existing_credentials_machine_id_mismatch",
                    &[
                        ("existing_machine_id", &trimmed),
                        ("incoming_machine_id", &cfg.machine_id),
                    ],
                );
                return Err(BootstrapError::PermanentRejection(
                    "existing_credentials_machine_id_mismatch".into(),
                ));
            }
            Some(trimmed).filter(|t| !t.is_empty())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(BootstrapError::Transient(format!(
                "read_machine_id_error:{}",
                e.kind()
            )));
        }
    };

    // 2. Existing expires file must agree with cfg.expires and not be expired/corrupt.
    reject_if_reparse_or_symlink(&ctx.paths.expires_file)
        .map_err(|e| BootstrapError::PermanentRejection(format!("expires_reparse:{}", e.kind())))?;
    match evaluate_expire_check(&ctx.paths.expires_file, ctx.clock.now_unix()) {
        ExpireDecision::NoFile => {}
        ExpireDecision::NotDue { expires, .. } if expires == cfg.expires => {}
        ExpireDecision::NotDue { .. } => {
            return Err(BootstrapError::PermanentRejection(
                "expires_file_mismatch".into(),
            ));
        }
        ExpireDecision::Expired { .. } => {
            return Err(BootstrapError::PermanentRejection("expired".into()));
        }
        ExpireDecision::Malformed => {
            return Err(BootstrapError::PermanentRejection(
                "expires_file_corrupt".into(),
            ));
        }
    }

    // 3. Durable launcher record must belong to this machine_id and match live state.
    let launcher_rec = match read_launcher_record(&ctx.paths.launcher_record_file()) {
        Ok(Some(rec)) => {
            if rec.machine_id != cfg.machine_id {
                ctx.log(
                    "launcher_record_machine_id_mismatch",
                    &[
                        ("record_machine_id", &rec.machine_id),
                        ("incoming_machine_id", &cfg.machine_id),
                    ],
                );
                return Err(BootstrapError::PermanentRejection(
                    "launcher_record_machine_id_mismatch".into(),
                ));
            }
            Some(rec.identity)
        }
        Ok(None) => None,
        Err(StateError::Corrupt) => {
            return Err(BootstrapError::PermanentRejection(
                "corrupt_launcher_record".into(),
            ));
        }
        Err(StateError::Io(e)) => {
            return Err(BootstrapError::Transient(format!(
                "launcher_record_read_error:{}",
                e.kind()
            )));
        }
    };

    // 4. Live process conflict/adoption check BEFORE any side effect.
    // `_launcher_lock` is already held here, so use `StickyRejection::LauncherLockHeld`
    // when we own prior state to avoid self-contention on `spacesd-launcher.lock`.
    let expect = CoordinatorLiveExpectation {
        expected_session_id: existing_state.and_then(|s| s.session_id),
        expected_owner_sid: existing_state.and_then(|s| s.session_sid.as_deref()),
        event_prefix: if owns_existing_state {
            "takeover"
        } else {
            "prewrite"
        },
        sticky: if owns_existing_state {
            StickyRejection::LauncherLockHeld
        } else {
            StickyRejection::None
        },
        empty_policy: EmptySnapshotPolicy::ReturnNone,
    };
    let live_outcome = check_live_spacesd(ctx, cfg, &expect, launcher_rec.as_ref())?;

    match live_outcome {
        LiveCheck::None => Ok(None),
        LiveCheck::Exact(proc_info) | LiveCheck::Adopted(proc_info) => {
            if staged_mid.as_deref() != Some(cfg.machine_id.as_str()) {
                return Err(BootstrapError::PermanentRejection(
                    "spacesd_running_without_staged_credentials".into(),
                ));
            }
            let fp = cfg.fingerprint();
            let mut reconciled = existing_state.cloned().unwrap_or(BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: fp,
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::HandedOff,
                owner_entrypoint: ctx.entry,
                owner_pid: ctx.sys.current_pid(),
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: false,
                takeover_reason: None,
                rejection_reason: None,
                updated_at: ctx.clock.now_unix(),
            });
            reconciled.phase = BootstrapPhase::HandedOff;
            reconciled.owner_entrypoint = ctx.entry;
            reconciled.owner_pid = ctx.sys.current_pid();
            reconciled.session_id = Some(proc_info.identity.session_id);
            reconciled.session_sid = Some(proc_info.identity.owner_sid.clone());
            reconciled.spacesd_pid = Some(proc_info.identity.pid);
            reconciled.spacesd_identity = Some(proc_info.identity.clone());
            reconciled.takeover_reason = Some("crash_after_spacesd_start".into());
            reconciled.updated_at = ctx.clock.now_unix();

            ensure_expires_file(ctx.paths, cfg.expires, ctx.sys)?;
            if !reconciled.ttl_scheduled {
                let delay = compute_shutdown_delay_secs(cfg.expires, ctx.clock.now_unix());
                ctx.sys
                    .schedule_ttl_shutdown(delay)
                    .map_err(|e| BootstrapError::Transient(format!("ttl_shutdown:{e}")))?;
                reconciled.ttl_scheduled = true;
            }
            write_state_atomic(&ctx.paths.state_file(), &reconciled)
                .map_err(|e| BootstrapError::Transient(format!("state_write:{e}")))?;
            ctx.log(
                "takeover_adopted_live_spacesd",
                &[
                    (
                        "old_pid",
                        &existing_state.map(|s| s.owner_pid).unwrap_or(0).to_string(),
                    ),
                    ("session_id", &proc_info.identity.session_id.to_string()),
                    ("spacesd_pid", &proc_info.identity.pid.to_string()),
                ],
            );
            Ok(Some(BootstrapOutcome::Reused {
                session_id: proc_info.identity.session_id,
                spacesd_pid: proc_info.identity.pid,
            }))
        }
    }
}

fn coordinate_handoff(
    ctx: &RunContext<'_>,
    cfg: Config,
) -> Result<BootstrapOutcome, BootstrapError> {
    let fp = cfg.fingerprint();
    let fp_short = &fp[..12];
    let redacted_relay = redact_url(&cfg.relay_url);
    ctx.log(
        "config_valid",
        &[
            ("machine_id", &cfg.machine_id),
            ("provider", &cfg.provider),
            ("expires", &cfg.expires.to_string()),
            ("config_sha", fp_short),
            ("relay", &redacted_relay),
            ("env_count", &cfg.env.len().to_string()),
        ],
    );

    // Atomically create/verify `ProgramData\cua` + `bootstrap` with protected ACLs
    // and refuse any junction/reparse point BEFORE touching lock or state files.
    ctx.sys
        .ensure_secure_dir_system_only(&ctx.paths.state_dir)
        .map_err(|e| BootstrapError::PermanentRejection(format!("secure_state_dir:{e}")))?;

    let _lock = acquire_lock_bounded(ctx, &cfg)?;

    // Re-check expiry after potentially waiting on the lock.
    if cfg.is_expired(ctx.clock.now_unix()) {
        record_rejection_under_lock(ctx, Some(&cfg), "expired");
        return Err(BootstrapError::PermanentRejection("expired".into()));
    }

    let existing = match read_state(&ctx.paths.state_file()) {
        Ok(s) => s,
        Err(StateError::Corrupt) => {
            ctx.log("state_corrupt", &[]);
            return Err(BootstrapError::PermanentRejection(
                "corrupt_state_file".into(),
            ));
        }
        Err(StateError::Io(e)) => {
            return Err(BootstrapError::Transient(format!(
                "state_read_error:{}",
                e.kind()
            )));
        }
    };

    let mut ttl_already_scheduled = false;
    let mut takeover_reason: Option<String> = None;

    if let Some(prev) = existing.as_ref() {
        if prev.phase == BootstrapPhase::Rejected {
            ctx.log(
                "prior_rejection_sticky",
                &[(
                    "prior_reason",
                    prev.rejection_reason.as_deref().unwrap_or("unknown"),
                )],
            );
            return Err(BootstrapError::PermanentRejection(
                "prior_rejection_sticky".into(),
            ));
        }

        if prev.machine_id != cfg.machine_id
            || prev.config_sha256 != fp
            || prev.expires != cfg.expires
        {
            ctx.log(
                "identity_or_config_mismatch",
                &[
                    ("existing_machine_id", &prev.machine_id),
                    ("incoming_machine_id", &cfg.machine_id),
                ],
            );
            // Preserve valid existing state and credentials untouched.
            return Err(BootstrapError::PermanentRejection(
                "identity_or_config_mismatch".into(),
            ));
        }

        ttl_already_scheduled = prev.ttl_scheduled;

        match prev.phase {
            BootstrapPhase::HandedOff => {
                let expect = CoordinatorLiveExpectation {
                    expected_session_id: prev.session_id,
                    expected_owner_sid: prev.session_sid.as_deref(),
                    event_prefix: "handed_off",
                    sticky: StickyRejection::None,
                    empty_policy: EmptySnapshotPolicy::ReturnNone,
                };
                match check_live_spacesd(ctx, &cfg, &expect, prev.spacesd_identity.as_ref())? {
                    LiveCheck::Exact(proc_info) => {
                        ctx.log(
                            "state_reused",
                            &[
                                ("reason", "already_handed_off"),
                                ("session_id", &proc_info.identity.session_id.to_string()),
                                ("spacesd_pid", &proc_info.identity.pid.to_string()),
                            ],
                        );
                        return Ok(BootstrapOutcome::Reused {
                            session_id: proc_info.identity.session_id,
                            spacesd_pid: proc_info.identity.pid,
                        });
                    }
                    LiveCheck::Adopted(proc_info) => {
                        let mut updated = prev.clone();
                        updated.spacesd_pid = Some(proc_info.identity.pid);
                        updated.spacesd_identity = Some(proc_info.identity.clone());
                        updated.updated_at = ctx.clock.now_unix();
                        let _ = write_state_atomic(&ctx.paths.state_file(), &updated);
                        return Ok(BootstrapOutcome::Reused {
                            session_id: proc_info.identity.session_id,
                            spacesd_pid: proc_info.identity.pid,
                        });
                    }
                    LiveCheck::None => {
                        // Do NOT trigger a second registration after handoff exit
                        // (e.g., Relay auth rejection or fatal runtime exit).
                        ctx.log("handed_off_spacesd_exited", &[]);
                        return Err(BootstrapError::PermanentRejection(
                            "handed_off_spacesd_exited".into(),
                        ));
                    }
                }
            }
            BootstrapPhase::Claimed | BootstrapPhase::Staged => {
                if prev.owner_pid != ctx.sys.current_pid() && ctx.sys.is_pid_alive(prev.owner_pid) {
                    return Err(BootstrapError::Transient(
                        "previous_owner_still_alive".into(),
                    ));
                }
                let reason = match prev.phase {
                    BootstrapPhase::Claimed => "takeover_after_claimed",
                    BootstrapPhase::Staged => "takeover_after_staged",
                    _ => "takeover",
                };
                takeover_reason = Some(reason.to_string());
                ctx.log(
                    "takeover",
                    &[("reason", reason), ("old_pid", &prev.owner_pid.to_string())],
                );
            }
            BootstrapPhase::Rejected => unreachable!(),
        }
    }

    // Check existing live processes, credentials, expires, and launcher record
    // BEFORE making any side effects (never clobber valid credentials on conflict!).
    if let Some(reused) = check_pre_write_conflicts(ctx, &cfg, existing.as_ref())? {
        return Ok(reused);
    }

    // Verify pre-installed cua-spacesd.exe exists before making side effects.
    if !ctx.paths.spacesd_exe.is_file() {
        ctx.log("spacesd_binary_missing", &[]);
        return Err(BootstrapError::PermanentRejection(
            "spacesd_binary_missing".into(),
        ));
    }

    // Persist `Claimed` before waiting/staging so any crash leaves durable identity.
    let mut state = BootstrapState {
        machine_id: cfg.machine_id.clone(),
        config_sha256: fp.clone(),
        expires: cfg.expires,
        provider: cfg.provider.clone(),
        phase: BootstrapPhase::Claimed,
        owner_entrypoint: ctx.entry,
        owner_pid: ctx.sys.current_pid(),
        session_id: None,
        session_user: None,
        session_sid: None,
        spacesd_pid: None,
        spacesd_identity: None,
        ttl_scheduled: ttl_already_scheduled,
        takeover_reason,
        rejection_reason: None,
        updated_at: ctx.clock.now_unix(),
    };
    write_state_atomic(&ctx.paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_claimed:{e}")))?;

    // Wait for qualified active interactive desktop session (bounded, postponing on OOBE/setup UI).
    let session = wait_for_interactive_session(ctx, &cfg)?;

    // Re-check expiry before staging or launching.
    if cfg.is_expired(ctx.clock.now_unix()) {
        record_rejection_under_lock(ctx, Some(&cfg), "expired");
        return Err(BootstrapError::PermanentRejection("expired".into()));
    }

    // Re-verify no conflicting process or credentials appeared while waiting for Session 1.
    if let Some(reused) = check_pre_write_conflicts(ctx, &cfg, Some(&state))? {
        return Ok(reused);
    }

    // Stage credentials & launch metadata inside junction-checked, pre-locked directories.
    stage_secrets_and_metadata(ctx.paths, &cfg, &fp, &session, ctx.sys)?;
    ensure_expires_file(ctx.paths, cfg.expires, ctx.sys)?;

    state.phase = BootstrapPhase::Staged;
    state.session_id = Some(session.session_id);
    state.session_user = Some(session.username.clone());
    state.session_sid = Some(session.user_sid.clone());
    state.updated_at = ctx.clock.now_unix();
    write_state_atomic(&ctx.paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_staged:{e}")))?;
    ctx.log(
        "staged_ok",
        &[
            ("session_id", &session.session_id.to_string()),
            ("session_user", &session.username),
        ],
    );

    // Apply desktop policy (lock screen / sleep timeouts; never Winlogon/privacy/passwords/reboot).
    if let Err(err) = ctx.sys.apply_desktop_policy() {
        ctx.log("desktop_policy_warn", &[("reason", &err)]);
    }

    // Register interactive spacesd, tscon-recover, and expire-check tasks natively.
    ctx.sys
        .register_tasks(ctx.paths, &session, ctx.clock.now_unix())
        .map_err(|e| BootstrapError::Transient(format!("register_tasks:{e}")))?;
    ctx.log("tasks_registered", &[]);

    // Arm TTL shutdown backstop once without ever extending immutable expires.
    if !state.ttl_scheduled {
        let delay = compute_shutdown_delay_secs(cfg.expires, ctx.clock.now_unix());
        ctx.sys
            .schedule_ttl_shutdown(delay)
            .map_err(|e| BootstrapError::Transient(format!("schedule_ttl_shutdown:{e}")))?;
        state.ttl_scheduled = true;
        state.updated_at = ctx.clock.now_unix();
        write_state_atomic(&ctx.paths.state_file(), &state)
            .map_err(|e| BootstrapError::Transient(format!("state_write_ttl:{e}")))?;
        ctx.log("ttl_scheduled", &[("remaining_secs", &delay.to_string())]);
    }

    // Final validated duplicate/conflict check right before triggering interactive task.
    let prelaunch_expect = CoordinatorLiveExpectation {
        expected_session_id: Some(session.session_id),
        expected_owner_sid: Some(&session.user_sid),
        event_prefix: "prelaunch",
        sticky: StickyRejection::AcquireLauncherLock,
        empty_policy: EmptySnapshotPolicy::ReturnNone,
    };
    let spacesd_identity = match check_live_spacesd(ctx, &cfg, &prelaunch_expect, None)? {
        LiveCheck::Exact(p) | LiveCheck::Adopted(p) => p.identity,
        LiveCheck::None => {
            ctx.sys
                .start_spacesd_task()
                .map_err(|e| BootstrapError::Transient(format!("start_spacesd_task:{e}")))?;
            wait_for_validated_spacesd(ctx, &cfg, &session)?
        }
    };

    let spacesd_pid = spacesd_identity.pid;
    state.phase = BootstrapPhase::HandedOff;
    state.spacesd_pid = Some(spacesd_pid);
    state.spacesd_identity = Some(spacesd_identity);
    state.updated_at = ctx.clock.now_unix();
    write_state_atomic(&ctx.paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_handed_off:{e}")))?;
    ctx.log(
        "handoff_complete",
        &[
            ("session_id", &session.session_id.to_string()),
            ("session_user", &session.username),
            ("spacesd_pid", &spacesd_pid.to_string()),
        ],
    );

    Ok(BootstrapOutcome::HandedOff {
        session_id: session.session_id,
        spacesd_pid,
    })
}

fn acquire_lock_bounded(
    ctx: &RunContext<'_>,
    cfg: &Config,
) -> Result<ExclusiveFileLock, BootstrapError> {
    let start = ctx.clock.monotonic_elapsed();
    let mut waited = false;
    loop {
        match ExclusiveFileLock::try_acquire(&ctx.paths.lock_file()) {
            Ok(Some(guard)) => {
                if waited {
                    ctx.log("lock_acquired_after_wait", &[]);
                }
                return Ok(guard);
            }
            Ok(None) => {
                if !waited {
                    waited = true;
                    ctx.log("lock_wait", &[]);
                }
                let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= ctx.budgets.lock_wait_budget || cfg.is_expired(ctx.clock.now_unix()) {
                    return Err(BootstrapError::Transient("lock_wait_timeout".into()));
                }
                let rem = ctx.budgets.lock_wait_budget.saturating_sub(elapsed);
                ctx.clock.sleep(ctx.budgets.lock_poll_interval.min(rem));
            }
            Err(e) => {
                return Err(BootstrapError::Transient(format!(
                    "lock_acquire_error:{}",
                    e.kind()
                )));
            }
        }
    }
}

fn wait_for_interactive_session(
    ctx: &RunContext<'_>,
    cfg: &Config,
) -> Result<VerifiedSession, BootstrapError> {
    let start = ctx.clock.monotonic_elapsed();
    let mut attempts = 0u32;
    let mut last_blocked_reason: Option<String> = None;
    ctx.log(
        "session_probe_start",
        &[(
            "budget_ms",
            &ctx.budgets.session_wait_budget.as_millis().to_string(),
        )],
    );

    loop {
        attempts += 1;
        let (log_reason, err_detail) = match ctx.sessions.probe_interactive() {
            SessionProbeOutcome::Ready(session) => {
                ctx.log(
                    "session_found",
                    &[
                        ("attempts", &attempts.to_string()),
                        ("session_id", &session.session_id.to_string()),
                        ("session_user", &session.username),
                        ("explorer_pid", &session.explorer_pid.to_string()),
                    ],
                );
                return Ok(session);
            }
            SessionProbeOutcome::BlockingSetupUi(reason) => {
                if last_blocked_reason.as_deref() != Some(reason.as_str()) {
                    ctx.log(
                        "session_probe_blocked_setup_ui",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    last_blocked_reason = Some(reason.clone());
                }
                let detail = format!("blocking_setup_ui:{reason}");
                (reason, detail)
            }
            SessionProbeOutcome::OobeInProgress => {
                ("oobe".to_string(), "oobe_in_progress".to_string())
            }
            SessionProbeOutcome::NotReady(reason) => (reason.clone(), reason),
        };

        let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
        if elapsed >= ctx.budgets.session_wait_budget || cfg.is_expired(ctx.clock.now_unix()) {
            ctx.log(
                "session_probe_timeout",
                &[("attempts", &attempts.to_string()), ("reason", &log_reason)],
            );
            return Err(BootstrapError::Transient(format!(
                "session_wait_timeout:{err_detail}"
            )));
        }
        let rem = ctx.budgets.session_wait_budget.saturating_sub(elapsed);
        ctx.clock.sleep(ctx.budgets.session_poll_interval.min(rem));
    }
}

fn wait_for_validated_spacesd(
    ctx: &RunContext<'_>,
    cfg: &Config,
    session: &VerifiedSession,
) -> Result<ProcessIdentity, BootstrapError> {
    let expect = CoordinatorLiveExpectation {
        expected_session_id: Some(session.session_id),
        expected_owner_sid: Some(&session.user_sid),
        event_prefix: "spawn_wait",
        sticky: StickyRejection::AcquireLauncherLock,
        empty_policy: EmptySnapshotPolicy::WaitUntilSpawn,
    };
    let live =
        converge_coordinator_live_spacesd(ctx, cfg, &expect, |pinned| match read_launcher_record(
            &ctx.paths.launcher_record_file(),
        ) {
            Ok(Some(rec)) => {
                if rec.machine_id != cfg.machine_id {
                    ctx.log(
                        "launcher_record_machine_id_mismatch",
                        &[
                            ("record_machine_id", &rec.machine_id),
                            ("incoming_machine_id", &cfg.machine_id),
                        ],
                    );
                    return Err(BootstrapError::PermanentRejection(
                        "launcher_record_machine_id_mismatch".into(),
                    ));
                }
                if let Some(pin) = pinned
                    && &rec.identity != pin
                {
                    let reason = if rec.identity.pid == pin.pid
                        && rec.identity.creation_time_100ns != pin.creation_time_100ns
                    {
                        "recorded_creation_time_mismatch"
                    } else {
                        "recorded_identity_mismatch"
                    };
                    ctx.log(
                        "spawn_wait_wrong_spacesd_identity",
                        &[("pid", &pin.pid.to_string()), ("reason", reason)],
                    );
                    return Err(BootstrapError::PermanentRejection(format!(
                        "spacesd_wrong_identity:{reason}"
                    )));
                }
                Ok(Some(rec.identity))
            }
            Ok(None) => Ok(None),
            Err(StateError::Corrupt) => Err(BootstrapError::PermanentRejection(
                "corrupt_launcher_record".into(),
            )),
            Err(StateError::Io(e)) => Err(BootstrapError::Transient(format!(
                "launcher_record_read_error:{}",
                e.kind()
            ))),
        })?;
    match live {
        LiveCheck::Exact(p) | LiveCheck::Adopted(p) => Ok(p.identity),
        LiveCheck::None => Err(BootstrapError::Transient(
            "spacesd_process_did_not_start".into(),
        )),
    }
}

fn stage_secrets_and_metadata(
    paths: &BootstrapPaths,
    cfg: &Config,
    config_sha256: &str,
    session: &VerifiedSession,
    sys: &dyn SystemOps,
) -> Result<(), BootstrapError> {
    let log_dir = paths.log_file.parent().unwrap_or_else(|| Path::new("."));

    // Atomically create/verify directories with protected ACLs and refuse any
    // junctions/reparse points BEFORE writing a single secret byte.
    sys.ensure_secure_spacesd_dirs(
        &paths.spacesd_dir,
        &paths.spacesd_data_dir,
        log_dir,
        &session.user_sid,
    )
    .map_err(|e| BootstrapError::PermanentRejection(format!("secure_spacesd_dirs:{e}")))?;

    write_bytes_atomic(&paths.relay_token_file(), cfg.machine_token.as_bytes())
        .map_err(|e| BootstrapError::Transient(format!("write_relay_token:{}", e.kind())))?;
    write_bytes_atomic(&paths.machine_id_file(), cfg.machine_id.as_bytes())
        .map_err(|e| BootstrapError::Transient(format!("write_machine_id:{}", e.kind())))?;
    write_bytes_atomic(&paths.host_policy_file(), cfg.policy_json.as_bytes())
        .map_err(|e| BootstrapError::Transient(format!("write_host_policy:{}", e.kind())))?;

    let has_jwks = !cfg.jwks_json.trim().is_empty();
    if has_jwks {
        write_bytes_atomic(&paths.jwks_file(), cfg.jwks_json.as_bytes())
            .map_err(|e| BootstrapError::Transient(format!("write_jwks:{}", e.kind())))?;
    } else {
        let _ = fs::remove_file(paths.jwks_file());
    }

    let env_token = cfg
        .resolved_env_token()
        .map_err(|e| BootstrapError::PermanentRejection(config_error_code(&e).into()))?;
    let has_env_token = env_token.is_some();
    if let Some(tok) = env_token {
        write_bytes_atomic(&paths.env_token_file(), tok.as_bytes())
            .map_err(|e| BootstrapError::Transient(format!("write_env_token:{}", e.kind())))?;
    } else {
        let _ = fs::remove_file(paths.env_token_file());
    }

    let extra_env: BTreeMap<&str, &str> = cfg
        .env
        .iter()
        .filter(|(k, _)| !is_reserved_join_env_var(k))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let has_extra_env = !extra_env.is_empty();
    if has_extra_env {
        let extra_bytes = serde_json::to_vec(&extra_env)
            .map_err(|_| BootstrapError::PermanentRejection("serialize_extra_env".into()))?;
        write_bytes_atomic(&paths.extra_env_file(), &extra_bytes)
            .map_err(|e| BootstrapError::Transient(format!("write_extra_env:{}", e.kind())))?;
    } else {
        let _ = fs::remove_file(paths.extra_env_file());
    }

    let spec = LaunchSpec {
        relay_url: cfg.relay_url.clone(),
        machine_id: cfg.machine_id.clone(),
        config_sha256: config_sha256.to_string(),
        expires: cfg.expires,
        spacesd_exe: paths.spacesd_exe.to_string_lossy().into_owned(),
        expected_session_id: session.session_id,
        owner_sid: session.user_sid.clone(),
        has_jwks,
        has_env_token,
        has_extra_env,
    };
    let spec_bytes = serde_json::to_vec_pretty(&spec)
        .map_err(|_| BootstrapError::PermanentRejection("serialize_launch_spec".into()))?;
    write_bytes_atomic(&paths.launch_spec_file(), &spec_bytes)
        .map_err(|e| BootstrapError::Transient(format!("write_launch_spec:{}", e.kind())))?;

    // Re-verify protected DACLs on every written artifact.
    sys.ensure_secure_spacesd_dirs(
        &paths.spacesd_dir,
        &paths.spacesd_data_dir,
        log_dir,
        &session.user_sid,
    )
    .map_err(|e| BootstrapError::PermanentRejection(format!("relock_spacesd_dirs:{e}")))?;
    Ok(())
}

fn ensure_expires_file(
    paths: &BootstrapPaths,
    expires: u64,
    sys: &dyn SystemOps,
) -> Result<(), BootstrapError> {
    reject_if_reparse_or_symlink(&paths.expires_file)
        .map_err(|e| BootstrapError::PermanentRejection(format!("expires_reparse:{}", e.kind())))?;
    if let Ok(existing) = fs::read_to_string(&paths.expires_file) {
        if existing.trim() == expires.to_string() {
            return Ok(());
        }
        return Err(BootstrapError::PermanentRejection(
            "expires_file_mismatch".into(),
        ));
    }
    write_bytes_atomic(&paths.expires_file, format!("{expires}\n").as_bytes())
        .map_err(|e| BootstrapError::Transient(format!("write_expires:{}", e.kind())))?;
    sys.lock_system_only_file(&paths.expires_file)
        .map_err(|e| BootstrapError::PermanentRejection(format!("lock_expires_acl:{e}")))?;
    Ok(())
}

fn record_sticky_rejection(ctx: &RunContext<'_>, cfg: Option<&Config>, reason: &str) {
    ctx.log("config_rejected", &[("reason", reason)]);
    if ctx
        .sys
        .ensure_secure_dir_system_only(&ctx.paths.state_dir)
        .is_err()
    {
        return;
    }
    let wait_start = ctx.clock.monotonic_elapsed();
    let _lock = loop {
        match ExclusiveFileLock::try_acquire(&ctx.paths.lock_file()) {
            Ok(Some(guard)) => break guard,
            Ok(None) => {
                if ctx.clock.monotonic_elapsed().saturating_sub(wait_start)
                    >= Duration::from_secs(5)
                {
                    return;
                }
                ctx.clock.sleep(Duration::from_millis(50));
            }
            Err(_) => return,
        }
    };
    record_rejection_under_lock(ctx, cfg, reason);
}

fn record_rejection_under_lock(ctx: &RunContext<'_>, cfg: Option<&Config>, reason: &str) {
    // Serialize with any in-flight interactive launcher before flipping state to Rejected.
    let _launcher_lock = acquire_launcher_lock_if_present(ctx).ok().flatten();
    write_rejection_state(ctx, cfg, reason);
}

fn write_rejection_state(ctx: &RunContext<'_>, cfg: Option<&Config>, reason: &str) {
    // Never overwrite an already-valid `HandedOff` state with a rejection from a bad caller.
    if let Ok(Some(existing)) = read_state(&ctx.paths.state_file())
        && existing.phase == BootstrapPhase::HandedOff
    {
        ctx.log(
            "rejection_preserved_existing_handoff",
            &[("reason", reason)],
        );
        return;
    }

    let state = BootstrapState {
        machine_id: cfg.map(|c| c.machine_id.clone()).unwrap_or_default(),
        config_sha256: cfg.map(Config::fingerprint).unwrap_or_default(),
        expires: cfg.map(|c| c.expires).unwrap_or(0),
        provider: cfg.map(|c| c.provider.clone()).unwrap_or_default(),
        phase: BootstrapPhase::Rejected,
        owner_entrypoint: ctx.entry,
        owner_pid: ctx.sys.current_pid(),
        session_id: None,
        session_user: None,
        session_sid: None,
        spacesd_pid: None,
        spacesd_identity: None,
        ttl_scheduled: false,
        takeover_reason: None,
        rejection_reason: Some(reason.to_string()),
        updated_at: ctx.clock.now_unix(),
    };
    let _ = write_state_atomic(&ctx.paths.state_file(), &state);
}

fn config_error_code(err: &ConfigError) -> &'static str {
    match err {
        ConfigError::UnsupportedVersion(_) => "unsupported_version",
        ConfigError::UnsupportedProvider => "unsupported_provider",
        ConfigError::InvalidMachineId(_) => "invalid_machine_id",
        ConfigError::InvalidRelayUrl(_) => "invalid_relay_url",
        ConfigError::InvalidMachineToken(_) => "invalid_machine_token",
        ConfigError::InvalidJwksJson(_) => "invalid_jwks_json",
        ConfigError::InvalidPolicyJson(_) => "invalid_policy_json",
        ConfigError::InvalidEnv(_) => "invalid_env",
        ConfigError::InvalidExpires(_) => "invalid_expires",
        ConfigError::Expired { .. } => "expired",
        ConfigError::UserDataTooLarge { .. } => "userdata_too_large",
        ConfigError::MalformedEnvelope(_) => "malformed_envelope",
        ConfigError::EnvelopeDigestMismatch => "envelope_digest_mismatch",
        ConfigError::InvalidEnvelopeJson(_) => "invalid_envelope_json",
    }
}

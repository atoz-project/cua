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
    compute_shutdown_delay_secs, evaluate_expire_check, validate_live_spacesd,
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
            spacesd_spawn_wait_budget: Duration::from_secs(15),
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
            spacesd_spawn_wait_budget: Duration::from_secs(15),
            spacesd_spawn_poll_interval: Duration::from_millis(200),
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
    /// DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows), captures its
    /// durable `ProcessIdentity` (`pid`, `creation_time_100ns`, `exe_path`,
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
    // Lock `ProgramData\cua` root before even creating `logs\bootstrap.log` so
    // no parent directory is ever created with world-writable inherited ACLs.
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
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "start",
        &[("adapter", adapter.as_str())],
    );

    // If a prior run already recorded a sticky rejection, fail closed immediately
    // without triggering any metadata retry or registration work.
    if let Ok(Some(prev)) = read_state(&paths.state_file())
        && prev.phase == BootstrapPhase::Rejected
    {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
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

    let cfg =
        match fetch_and_parse_metadata(adapter, paths, metadata, sys, clock, budgets, &logger)? {
            Some(cfg) => cfg,
            None => return Ok(BootstrapOutcome::NoConfig),
        };

    coordinate_handoff(
        Entrypoint::Early,
        cfg,
        paths,
        sessions,
        sys,
        clock,
        budgets,
        &logger,
    )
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
    logger.log(clock.now_unix(), clock.monotonic_elapsed(), "start", &[]);

    let parsed = Config::parse_user_data_at(raw_input, clock.now_unix());
    let cfg = match parsed {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            record_sticky_rejection(
                paths,
                sys,
                clock,
                Entrypoint::Vminit,
                None,
                "vminit_missing_envelope",
                &logger,
            );
            return Err(BootstrapError::PermanentRejection(
                "vminit_missing_envelope".into(),
            ));
        }
        Err(err) => {
            let code = config_error_code(&err);
            record_sticky_rejection(paths, sys, clock, Entrypoint::Vminit, None, code, &logger);
            return Err(BootstrapError::PermanentRejection(code.into()));
        }
    };

    coordinate_handoff(
        Entrypoint::Vminit,
        cfg,
        paths,
        sessions,
        sys,
        clock,
        budgets,
        &logger,
    )
}

/// Executes the `tscon-recover` task action (reconnects disconnected interactive
/// session back to console without PowerShell or localized `quser` output).
pub fn run_tscon_recover(
    paths: &BootstrapPaths,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
) -> Result<Option<u32>, String> {
    let logger = MilestoneLogger::new(paths.log_file.clone(), "tscon-recover", false);
    let state = read_state(&paths.state_file()).ok().flatten();
    let preferred_sid = state.as_ref().and_then(|s| s.session_id);
    let preferred_user = state.as_ref().and_then(|s| s.session_user.as_deref());
    let disconnected = sessions.disconnected_sessions();

    let Some(target_sid) =
        select_disconnected_session(&disconnected, preferred_sid, preferred_user)
    else {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "tscon_recover_noop",
            &[("reason", "no_disconnected_session")],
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

/// Executes the `launch-spacesd` interactive task action inside `SessionId >= 1`.
///
/// Enforces:
/// 1. Interactive `SessionId >= 1` (never Session 0).
/// 2. Authoritative Session 1 foreground/desktop check (`oobe.txt` gate: postpones
///    when a blocking setup/OOBE/WWAHost UI or `Winlogon` desktop is active,
///    without modifying privacy/consent state or interacting with dialogs).
/// 3. Mutual exclusion (`spacesd-launcher.lock`) held through spawn + atomic
///    persistence of durable `spacesd-proc.json` (`pid`, `creation_time_100ns`,
///    `exe_path`, `session_id`, `owner_sid`, `machine_id`).
/// 4. Strict 5-factor live process validation (never trusts process name alone;
///    refuses wrong identity or multiple instances).
/// 5. Spawns `cua-spacesd.exe` **detached with null stdio** and exits immediately
///    (zero resident bootstrap wrapper process per #113!).
pub fn run_launch_spacesd(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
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

    // Authoritative Session >= 1 interactive foreground check (observes WinSta0\Default,
    // which Session 0 cannot observe). Postpones without touching privacy state or UI.
    if let Some(fg) = sessions.probe_foreground_desktop()
        && let Some(reason) = detect_blocking_setup_ui(current_session_id, &[], Some(&fg))
    {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "launch_spacesd_blocked_setup_ui",
            &[
                ("session_id", &current_session_id.to_string()),
                ("reason", &reason),
            ],
        );
        return Err(format!("blocking_setup_ui:{reason}"));
    }

    // Acquire exclusive launcher lock (bounded wait so concurrent triggers serialize cleanly).
    let lock_start = clock.monotonic_elapsed();
    let _launcher_lock = loop {
        match ExclusiveFileLock::try_acquire(&paths.launcher_lock_file()) {
            Ok(Some(guard)) => break guard,
            Ok(None) => {
                if clock.monotonic_elapsed().saturating_sub(lock_start) >= Duration::from_secs(10) {
                    return Err("launcher_lock_timeout".into());
                }
                clock.sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("launcher_lock_error:{}", e.kind())),
        }
    };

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

    let prior_record = read_launcher_record(&paths.launcher_record_file())
        .ok()
        .flatten()
        .filter(|r| r.machine_id == spec.machine_id)
        .map(|r| r.identity);
    let live = sys.list_live_spacesd_processes();
    let expected_exe = Path::new(&spec.spacesd_exe);
    match validate_live_spacesd(
        &live,
        expected_exe,
        Some(current_session_id),
        Some(&spec.owner_sid),
        &spec.machine_id,
        &paths.spacesd_data_dir,
        prior_record.as_ref(),
    ) {
        SpacesdMatchOutcome::ExactMatch(proc_info)
        | SpacesdMatchOutcome::AdoptedValid(proc_info) => {
            let rec = LaunchedSpacesdRecord {
                identity: proc_info.identity.clone(),
                machine_id: spec.machine_id.clone(),
            };
            let bytes = serde_json::to_vec_pretty(&rec)
                .map_err(|_| "serialize_launcher_record".to_string())?;
            let _ = write_bytes_atomic(&paths.launcher_record_file(), &bytes);
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_adopted_existing",
                &[
                    ("session_id", &current_session_id.to_string()),
                    ("spacesd_pid", &proc_info.identity.pid.to_string()),
                ],
            );
            return Ok(proc_info.identity);
        }
        SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_wrong_identity",
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            return Err(format!("spacesd_wrong_identity:{reason}"));
        }
        SpacesdMatchOutcome::MultipleInstances(pids) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_multiple_instances",
                &[("count", &pids.len().to_string())],
            );
            return Err("multiple_spacesd_instances".into());
        }
        SpacesdMatchOutcome::None => {}
    }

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
    let rec = LaunchedSpacesdRecord {
        identity: identity.clone(),
        machine_id: spec.machine_id.clone(),
    };
    let rec_bytes =
        serde_json::to_vec_pretty(&rec).map_err(|_| "serialize_launcher_record".to_string())?;
    write_bytes_atomic(&paths.launcher_record_file(), &rec_bytes)
        .map_err(|e| format!("write_launcher_record:{}", e.kind()))?;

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

fn fetch_and_parse_metadata(
    adapter: Adapter,
    paths: &BootstrapPaths,
    metadata: &mut dyn MetadataSource,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
    logger: &MilestoneLogger,
) -> Result<Option<Config>, BootstrapError> {
    let start = clock.monotonic_elapsed();
    let mut attempts = 0u32;
    let mut backoff = budgets.metadata_poll_interval.max(Duration::from_millis(1));
    let max_backoff = Duration::from_secs(2).max(backoff);

    loop {
        attempts += 1;
        match metadata.fetch_user_data() {
            MetadataFetch::Absent => {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "imds_userdata_absent",
                    &[("attempts", &attempts.to_string())],
                );
                return Ok(None);
            }
            MetadataFetch::Present(raw) => {
                match Config::parse_user_data_at(&raw, clock.now_unix()) {
                    Ok(None) => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "userdata_not_cua_bootstrap",
                            &[("attempts", &attempts.to_string())],
                        );
                        return Ok(None);
                    }
                    Ok(Some(cfg)) => {
                        if cfg.provider != adapter.as_str() {
                            record_sticky_rejection(
                                paths,
                                sys,
                                clock,
                                Entrypoint::Early,
                                Some(&cfg),
                                "provider_adapter_mismatch",
                                logger,
                            );
                            return Err(BootstrapError::PermanentRejection(
                                "provider_adapter_mismatch".into(),
                            ));
                        }
                        return Ok(Some(cfg));
                    }
                    Err(err) => {
                        let code = config_error_code(&err);
                        record_sticky_rejection(
                            paths,
                            sys,
                            clock,
                            Entrypoint::Early,
                            None,
                            code,
                            logger,
                        );
                        return Err(BootstrapError::PermanentRejection(code.into()));
                    }
                }
            }
            MetadataFetch::PermanentError(reason) => {
                record_sticky_rejection(
                    paths,
                    sys,
                    clock,
                    Entrypoint::Early,
                    None,
                    &reason,
                    logger,
                );
                return Err(BootstrapError::PermanentRejection(reason));
            }
            MetadataFetch::TransientError(reason) => {
                let elapsed = clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budgets.metadata_retry_budget {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "imds_retry_exhausted",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    return Err(BootstrapError::Transient(format!(
                        "metadata_retry_exhausted:{reason}"
                    )));
                }
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "imds_retry",
                    &[("attempts", &attempts.to_string()), ("reason", &reason)],
                );
                let rem = budgets.metadata_retry_budget.saturating_sub(elapsed);
                clock.sleep(backoff.min(rem));
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn coordinate_handoff(
    entry: Entrypoint,
    cfg: Config,
    paths: &BootstrapPaths,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
    logger: &MilestoneLogger,
) -> Result<BootstrapOutcome, BootstrapError> {
    let fp = cfg.fingerprint();
    let fp_short = &fp[..12];
    let redacted_relay = redact_url(&cfg.relay_url);
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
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
    sys.ensure_secure_dir_system_only(&paths.state_dir)
        .map_err(|e| BootstrapError::PermanentRejection(format!("secure_state_dir:{e}")))?;

    let _lock = acquire_lock_bounded(paths, &cfg, clock, budgets, logger)?;

    // Re-check expiry after potentially waiting on the lock.
    if cfg.is_expired(clock.now_unix()) {
        record_rejection_under_lock(paths, sys, clock, entry, Some(&cfg), "expired", logger);
        return Err(BootstrapError::PermanentRejection("expired".into()));
    }

    let existing = match read_state(&paths.state_file()) {
        Ok(s) => s,
        Err(StateError::Corrupt) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "state_corrupt",
                &[],
            );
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

    if let Some(prev) = existing {
        if prev.phase == BootstrapPhase::Rejected {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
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
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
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
                let live = sys.list_live_spacesd_processes();
                match validate_live_spacesd(
                    &live,
                    &paths.spacesd_exe,
                    prev.session_id,
                    prev.session_sid.as_deref(),
                    &cfg.machine_id,
                    &paths.spacesd_data_dir,
                    prev.spacesd_identity.as_ref(),
                ) {
                    SpacesdMatchOutcome::ExactMatch(proc_info) => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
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
                    SpacesdMatchOutcome::AdoptedValid(proc_info)
                        if prev.spacesd_identity.is_none() =>
                    {
                        let mut updated = prev;
                        updated.spacesd_pid = Some(proc_info.identity.pid);
                        updated.spacesd_identity = Some(proc_info.identity.clone());
                        updated.updated_at = clock.now_unix();
                        let _ = write_state_atomic(&paths.state_file(), &updated);
                        return Ok(BootstrapOutcome::Reused {
                            session_id: proc_info.identity.session_id,
                            spacesd_pid: proc_info.identity.pid,
                        });
                    }
                    SpacesdMatchOutcome::AdoptedValid(_) => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "handed_off_identity_drifted",
                            &[],
                        );
                        return Err(BootstrapError::PermanentRejection(
                            "handed_off_process_identity_mismatch".into(),
                        ));
                    }
                    SpacesdMatchOutcome::None => {
                        // Do NOT trigger a second registration after handoff exit
                        // (e.g., Relay auth rejection or fatal runtime exit).
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "handed_off_spacesd_exited",
                            &[],
                        );
                        return Err(BootstrapError::PermanentRejection(
                            "handed_off_spacesd_exited".into(),
                        ));
                    }
                    SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "spacesd_wrong_identity",
                            &[("pid", &pid.to_string()), ("reason", reason)],
                        );
                        return Err(BootstrapError::PermanentRejection(format!(
                            "spacesd_wrong_identity:{reason}"
                        )));
                    }
                    SpacesdMatchOutcome::MultipleInstances(pids) => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "spacesd_multiple_instances",
                            &[("count", &pids.len().to_string())],
                        );
                        return Err(BootstrapError::PermanentRejection(
                            "multiple_spacesd_instances".into(),
                        ));
                    }
                }
            }
            BootstrapPhase::Claimed | BootstrapPhase::Staged => {
                if prev.owner_pid != sys.current_pid() && sys.is_pid_alive(prev.owner_pid) {
                    return Err(BootstrapError::Transient(
                        "previous_owner_still_alive".into(),
                    ));
                }

                // Pre-marker crash check: verify full 5-factor live process identity
                // (exe, session, owner SID, join --machine-id, data-dir, optional
                // launcher record) — NEVER adopt by process name alone!
                let staged_mid_matches = fs::read_to_string(paths.machine_id_file())
                    .map(|s| s.trim() == cfg.machine_id)
                    .unwrap_or(false);
                let launcher_rec = read_launcher_record(&paths.launcher_record_file())
                    .ok()
                    .flatten()
                    .filter(|r| r.machine_id == cfg.machine_id)
                    .map(|r| r.identity);
                let live = sys.list_live_spacesd_processes();
                match validate_live_spacesd(
                    &live,
                    &paths.spacesd_exe,
                    prev.session_id,
                    prev.session_sid.as_deref(),
                    &cfg.machine_id,
                    &paths.spacesd_data_dir,
                    launcher_rec.as_ref(),
                ) {
                    SpacesdMatchOutcome::ExactMatch(proc_info)
                    | SpacesdMatchOutcome::AdoptedValid(proc_info)
                        if staged_mid_matches =>
                    {
                        let mut reconciled = prev.clone();
                        reconciled.phase = BootstrapPhase::HandedOff;
                        reconciled.owner_entrypoint = entry;
                        reconciled.owner_pid = sys.current_pid();
                        reconciled.session_id = Some(proc_info.identity.session_id);
                        reconciled.session_sid = Some(proc_info.identity.owner_sid.clone());
                        reconciled.spacesd_pid = Some(proc_info.identity.pid);
                        reconciled.spacesd_identity = Some(proc_info.identity.clone());
                        reconciled.takeover_reason = Some("crash_after_spacesd_start".into());
                        reconciled.updated_at = clock.now_unix();

                        ensure_expires_file(paths, cfg.expires, sys)?;
                        if !reconciled.ttl_scheduled {
                            let delay = compute_shutdown_delay_secs(cfg.expires, clock.now_unix());
                            sys.schedule_ttl_shutdown(delay).map_err(|e| {
                                BootstrapError::Transient(format!("ttl_shutdown:{e}"))
                            })?;
                            reconciled.ttl_scheduled = true;
                        }
                        write_state_atomic(&paths.state_file(), &reconciled)
                            .map_err(|e| BootstrapError::Transient(format!("state_write:{e}")))?;
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "takeover_adopted_live_spacesd",
                            &[
                                ("old_pid", &prev.owner_pid.to_string()),
                                ("session_id", &proc_info.identity.session_id.to_string()),
                                ("spacesd_pid", &proc_info.identity.pid.to_string()),
                            ],
                        );
                        return Ok(BootstrapOutcome::Reused {
                            session_id: proc_info.identity.session_id,
                            spacesd_pid: proc_info.identity.pid,
                        });
                    }
                    SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
                        record_rejection_under_lock(
                            paths,
                            sys,
                            clock,
                            entry,
                            Some(&cfg),
                            reason,
                            logger,
                        );
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "takeover_wrong_spacesd_identity",
                            &[("pid", &pid.to_string()), ("reason", reason)],
                        );
                        return Err(BootstrapError::PermanentRejection(format!(
                            "spacesd_wrong_identity:{reason}"
                        )));
                    }
                    SpacesdMatchOutcome::MultipleInstances(pids) => {
                        record_rejection_under_lock(
                            paths,
                            sys,
                            clock,
                            entry,
                            Some(&cfg),
                            "multiple_spacesd_instances",
                            logger,
                        );
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "takeover_multiple_spacesd",
                            &[("count", &pids.len().to_string())],
                        );
                        return Err(BootstrapError::PermanentRejection(
                            "multiple_spacesd_instances".into(),
                        ));
                    }
                    SpacesdMatchOutcome::None
                    | SpacesdMatchOutcome::ExactMatch(_)
                    | SpacesdMatchOutcome::AdoptedValid(_) => {}
                }

                let reason = match prev.phase {
                    BootstrapPhase::Claimed => "takeover_after_claimed",
                    BootstrapPhase::Staged => "takeover_after_staged",
                    _ => "takeover",
                };
                takeover_reason = Some(reason.to_string());
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "takeover",
                    &[("reason", reason), ("old_pid", &prev.owner_pid.to_string())],
                );
            }
            BootstrapPhase::Rejected => unreachable!(),
        }
    }

    // Verify pre-installed cua-spacesd.exe exists before making side effects.
    if !paths.spacesd_exe.is_file() {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "spacesd_binary_missing",
            &[],
        );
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
        owner_entrypoint: entry,
        owner_pid: sys.current_pid(),
        session_id: None,
        session_user: None,
        session_sid: None,
        spacesd_pid: None,
        spacesd_identity: None,
        ttl_scheduled: ttl_already_scheduled,
        takeover_reason,
        rejection_reason: None,
        updated_at: clock.now_unix(),
    };
    write_state_atomic(&paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_claimed:{e}")))?;

    // Wait for qualified active interactive desktop session (bounded, postponing on OOBE/setup UI).
    let session = wait_for_interactive_session(&cfg, sessions, clock, budgets, logger)?;

    // Re-check expiry before staging or launching.
    if cfg.is_expired(clock.now_unix()) {
        record_rejection_under_lock(paths, sys, clock, entry, Some(&cfg), "expired", logger);
        return Err(BootstrapError::PermanentRejection("expired".into()));
    }

    // Stage credentials & launch metadata inside junction-checked, pre-locked directories.
    stage_secrets_and_metadata(paths, &cfg, &session, sys)?;
    ensure_expires_file(paths, cfg.expires, sys)?;

    state.phase = BootstrapPhase::Staged;
    state.session_id = Some(session.session_id);
    state.session_user = Some(session.username.clone());
    state.session_sid = Some(session.user_sid.clone());
    state.updated_at = clock.now_unix();
    write_state_atomic(&paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_staged:{e}")))?;
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "staged_ok",
        &[
            ("session_id", &session.session_id.to_string()),
            ("session_user", &session.username),
        ],
    );

    // Apply desktop policy (lock screen / sleep timeouts; never Winlogon/privacy/passwords/reboot).
    if let Err(err) = sys.apply_desktop_policy() {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "desktop_policy_warn",
            &[("reason", &err)],
        );
    }

    // Register interactive spacesd, tscon-recover, and expire-check tasks natively.
    sys.register_tasks(paths, &session, clock.now_unix())
        .map_err(|e| BootstrapError::Transient(format!("register_tasks:{e}")))?;
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "tasks_registered",
        &[],
    );

    // Arm TTL shutdown backstop once without ever extending immutable expires.
    if !state.ttl_scheduled {
        let delay = compute_shutdown_delay_secs(cfg.expires, clock.now_unix());
        sys.schedule_ttl_shutdown(delay)
            .map_err(|e| BootstrapError::Transient(format!("schedule_ttl_shutdown:{e}")))?;
        state.ttl_scheduled = true;
        state.updated_at = clock.now_unix();
        write_state_atomic(&paths.state_file(), &state)
            .map_err(|e| BootstrapError::Transient(format!("state_write_ttl:{e}")))?;
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "ttl_scheduled",
            &[("remaining_secs", &delay.to_string())],
        );
    }

    // Final validated duplicate/conflict check right before triggering interactive task.
    let spacesd_identity = match validate_live_spacesd(
        &sys.list_live_spacesd_processes(),
        &paths.spacesd_exe,
        Some(session.session_id),
        Some(&session.user_sid),
        &cfg.machine_id,
        &paths.spacesd_data_dir,
        None,
    ) {
        SpacesdMatchOutcome::ExactMatch(p) | SpacesdMatchOutcome::AdoptedValid(p) => p.identity,
        SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
            record_rejection_under_lock(paths, sys, clock, entry, Some(&cfg), reason, logger);
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "prelaunch_wrong_spacesd_identity",
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            return Err(BootstrapError::PermanentRejection(format!(
                "spacesd_wrong_identity:{reason}"
            )));
        }
        SpacesdMatchOutcome::MultipleInstances(pids) => {
            record_rejection_under_lock(
                paths,
                sys,
                clock,
                entry,
                Some(&cfg),
                "multiple_spacesd_instances",
                logger,
            );
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "prelaunch_multiple_spacesd",
                &[("count", &pids.len().to_string())],
            );
            return Err(BootstrapError::PermanentRejection(
                "multiple_spacesd_instances".into(),
            ));
        }
        SpacesdMatchOutcome::None => {
            sys.start_spacesd_task()
                .map_err(|e| BootstrapError::Transient(format!("start_spacesd_task:{e}")))?;
            wait_for_validated_spacesd(paths, &session, &cfg.machine_id, sys, clock, budgets)?
        }
    };

    let spacesd_pid = spacesd_identity.pid;
    state.phase = BootstrapPhase::HandedOff;
    state.spacesd_pid = Some(spacesd_pid);
    state.spacesd_identity = Some(spacesd_identity);
    state.updated_at = clock.now_unix();
    write_state_atomic(&paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_handed_off:{e}")))?;
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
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
    paths: &BootstrapPaths,
    cfg: &Config,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
    logger: &MilestoneLogger,
) -> Result<ExclusiveFileLock, BootstrapError> {
    let start = clock.monotonic_elapsed();
    let mut waited = false;
    loop {
        match ExclusiveFileLock::try_acquire(&paths.lock_file()) {
            Ok(Some(guard)) => {
                if waited {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "lock_acquired_after_wait",
                        &[],
                    );
                }
                return Ok(guard);
            }
            Ok(None) => {
                if !waited {
                    waited = true;
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "lock_wait",
                        &[],
                    );
                }
                let elapsed = clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budgets.lock_wait_budget || cfg.is_expired(clock.now_unix()) {
                    return Err(BootstrapError::Transient("lock_wait_timeout".into()));
                }
                let rem = budgets.lock_wait_budget.saturating_sub(elapsed);
                clock.sleep(budgets.lock_poll_interval.min(rem));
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
    cfg: &Config,
    sessions: &dyn SessionProbe,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
    logger: &MilestoneLogger,
) -> Result<VerifiedSession, BootstrapError> {
    let start = clock.monotonic_elapsed();
    let mut attempts = 0u32;
    let mut last_blocked_reason: Option<String> = None;
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "session_probe_start",
        &[(
            "budget_ms",
            &budgets.session_wait_budget.as_millis().to_string(),
        )],
    );

    loop {
        attempts += 1;
        match sessions.probe_interactive() {
            SessionProbeOutcome::Ready(session) => {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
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
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "session_probe_blocked_setup_ui",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    last_blocked_reason = Some(reason.clone());
                }
                let elapsed = clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budgets.session_wait_budget || cfg.is_expired(clock.now_unix()) {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "session_probe_timeout",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    return Err(BootstrapError::Transient(format!(
                        "session_wait_timeout:blocking_setup_ui:{reason}"
                    )));
                }
                let rem = budgets.session_wait_budget.saturating_sub(elapsed);
                clock.sleep(budgets.session_poll_interval.min(rem));
            }
            SessionProbeOutcome::OobeInProgress => {
                let elapsed = clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budgets.session_wait_budget || cfg.is_expired(clock.now_unix()) {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "session_probe_timeout",
                        &[("attempts", &attempts.to_string()), ("reason", "oobe")],
                    );
                    return Err(BootstrapError::Transient(
                        "session_wait_timeout:oobe_in_progress".into(),
                    ));
                }
                let rem = budgets.session_wait_budget.saturating_sub(elapsed);
                clock.sleep(budgets.session_poll_interval.min(rem));
            }
            SessionProbeOutcome::NotReady(reason) => {
                let elapsed = clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= budgets.session_wait_budget || cfg.is_expired(clock.now_unix()) {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "session_probe_timeout",
                        &[("attempts", &attempts.to_string()), ("reason", &reason)],
                    );
                    return Err(BootstrapError::Transient(format!(
                        "session_wait_timeout:{reason}"
                    )));
                }
                let rem = budgets.session_wait_budget.saturating_sub(elapsed);
                clock.sleep(budgets.session_poll_interval.min(rem));
            }
        }
    }
}

fn wait_for_validated_spacesd(
    paths: &BootstrapPaths,
    session: &VerifiedSession,
    machine_id: &str,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
) -> Result<ProcessIdentity, BootstrapError> {
    let start = clock.monotonic_elapsed();
    loop {
        let launcher_rec = read_launcher_record(&paths.launcher_record_file())
            .ok()
            .flatten()
            .filter(|r| r.machine_id == machine_id)
            .map(|r| r.identity);
        let live = sys.list_live_spacesd_processes();
        match validate_live_spacesd(
            &live,
            &paths.spacesd_exe,
            Some(session.session_id),
            Some(&session.user_sid),
            machine_id,
            &paths.spacesd_data_dir,
            launcher_rec.as_ref(),
        ) {
            SpacesdMatchOutcome::ExactMatch(p) | SpacesdMatchOutcome::AdoptedValid(p) => {
                return Ok(p.identity);
            }
            SpacesdMatchOutcome::WrongIdentity { reason, .. } => {
                return Err(BootstrapError::PermanentRejection(format!(
                    "spacesd_wrong_identity:{reason}"
                )));
            }
            SpacesdMatchOutcome::MultipleInstances(_) => {
                return Err(BootstrapError::PermanentRejection(
                    "multiple_spacesd_instances".into(),
                ));
            }
            SpacesdMatchOutcome::None => {}
        }

        let elapsed = clock.monotonic_elapsed().saturating_sub(start);
        if elapsed >= budgets.spacesd_spawn_wait_budget {
            return Err(BootstrapError::Transient(
                "spacesd_process_did_not_start".into(),
            ));
        }
        let rem = budgets.spacesd_spawn_wait_budget.saturating_sub(elapsed);
        clock.sleep(budgets.spacesd_spawn_poll_interval.min(rem));
    }
}

fn stage_secrets_and_metadata(
    paths: &BootstrapPaths,
    cfg: &Config,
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
        .env
        .get("CUA_ENV_TOKEN")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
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
        .filter(|(k, _)| k.as_str() != "CUA_ENV_TOKEN")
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

fn record_sticky_rejection(
    paths: &BootstrapPaths,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    entry: Entrypoint,
    cfg: Option<&Config>,
    reason: &str,
    logger: &MilestoneLogger,
) {
    logger.log(
        clock.now_unix(),
        clock.monotonic_elapsed(),
        "config_rejected",
        &[("reason", reason)],
    );
    if sys.ensure_secure_dir_system_only(&paths.state_dir).is_err() {
        return;
    }
    let wait_start = clock.monotonic_elapsed();
    let _lock = loop {
        match ExclusiveFileLock::try_acquire(&paths.lock_file()) {
            Ok(Some(guard)) => break guard,
            Ok(None) => {
                if clock.monotonic_elapsed().saturating_sub(wait_start) >= Duration::from_secs(5) {
                    return;
                }
                clock.sleep(Duration::from_millis(50));
            }
            Err(_) => return,
        }
    };
    record_rejection_under_lock(paths, sys, clock, entry, cfg, reason, logger);
}

fn record_rejection_under_lock(
    paths: &BootstrapPaths,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    entry: Entrypoint,
    cfg: Option<&Config>,
    reason: &str,
    logger: &MilestoneLogger,
) {
    // Never overwrite an already-valid `HandedOff` state with a rejection from a bad caller.
    if let Ok(Some(existing)) = read_state(&paths.state_file())
        && existing.phase == BootstrapPhase::HandedOff
    {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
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
        owner_entrypoint: entry,
        owner_pid: sys.current_pid(),
        session_id: None,
        session_user: None,
        session_sid: None,
        spacesd_pid: None,
        spacesd_identity: None,
        ttl_scheduled: false,
        takeover_reason: None,
        rejection_reason: Some(reason.to_string()),
        updated_at: clock.now_unix(),
    };
    let _ = write_state_atomic(&paths.state_file(), &state);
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

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Crash-safe bootstrap coordinator shared by `early`, `vminit`,
//! `launch-spacesd`, `tscon-recover`, and `expire-check`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Config, ConfigError, MAX_ENVELOPE_JSON_BYTES, redact_url};
use crate::imds::{Adapter, MetadataFetch, MetadataSource};
use crate::log::MilestoneLogger;
use crate::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LaunchedSpacesdRecord, LiveSpacesdProcess,
    ProcessIdentity, SpacesdInvocation, SpacesdMatchOutcome, build_spacesd_invocation,
    compute_shutdown_delay_secs, evaluate_expire_check, is_reserved_join_env_var,
    validate_live_spacesd,
};
use crate::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};
use crate::session::{
    EXPECTED_SESSION_ACCOUNT, SessionProbe, SessionProbeOutcome, VerifiedSession,
    detect_blocking_setup_ui, is_valid_local_sandbox_sid, normalize_account_name,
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
    /// Lists all live `cua-spacesd.exe` processes across all sessions (including
    /// Session 0 so `validate_live_spacesd` fails closed on `session_0_process`)
    /// with full durable identity (`pid`, `creation_time_100ns`, `exe_path`,
    /// `session_id`, `owner_sid`) and parsed `join` machine identity.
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
    /// Arms the monotonic OS TTL shutdown backstop and distinguishes a freshly
    /// created project-owned countdown (`Scheduled`) from a pre-existing pending
    /// shutdown (`AlreadyScheduled`, Win32 `1190`).
    fn schedule_ttl_shutdown_checked(&self, delay_secs: u64) -> Result<TtlScheduleStatus, String> {
        self.schedule_ttl_shutdown(delay_secs)
            .map(|()| TtlScheduleStatus::Scheduled)
    }
    fn run_tscon(&self, session_id: u32) -> Result<(), String>;
    fn shutdown_now(&self) -> Result<(), String>;
    /// Narrowed fallback invoked ONLY by `expire-check` after `shutdown_now()`
    /// returned `ERROR_SHUTDOWN_IS_SCHEDULED` (`1190`) AND durable state proves
    /// this project scheduled the pending TTL countdown for the verified expired
    /// deadline.
    ///
    /// On Windows this enables `SeShutdownPrivilege` with unconditional restore
    /// and invokes local `InitiateShutdownW` with `dwGracePeriod = 0` and
    /// `SHUTDOWN_POWEROFF | SHUTDOWN_FORCE_OTHERS | SHUTDOWN_FORCE_SELF |
    /// SHUTDOWN_GRACE_OVERRIDE` (never `shutdown /a`, never reboot).
    fn shutdown_now_override_scheduled(&self) -> Result<(), String> {
        Err(WIN_SHUTDOWN_BLOCKED_1190_ERR.into())
    }
    /// Returns a unique identifier for the current OS boot session (on Windows:
    /// `NtQuerySystemInformation(SystemBootEnvironmentInformation)` `BootIdentifier`
    /// GUID, immune to NTP wall-clock jumps and fresh on every reboot).
    ///
    /// Defaults to `None` (fail-closed) so existing callers without boot-ID support
    /// never treat stale on-disk TTL ownership proof as valid across reboots.
    fn current_boot_id(&self) -> Option<String> {
        None
    }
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

/// Maximum raw stdin payload accepted by `vminit --stdin` before permanent rejection.
pub const MAX_VMINIT_STDIN_BYTES: usize = MAX_ENVELOPE_JSON_BYTES * 2;

/// Executes the `vminit --stdin` recovery/primary path from raw stdin bytes,
/// persisting sticky `Rejected` on oversized or non-UTF-8 input identically to
/// IMDS `PermanentError`.
pub fn run_vminit_bytes(
    raw_bytes: &[u8],
    paths: &BootstrapPaths,
    sessions: &dyn SessionProbe,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    budgets: &BootstrapBudgets,
) -> Result<BootstrapOutcome, BootstrapError> {
    let raw_input = if raw_bytes.len() > MAX_VMINIT_STDIN_BYTES {
        Err("vminit_stdin_too_large")
    } else {
        std::str::from_utf8(raw_bytes).map_err(|_| "vminit_stdin_non_utf8")
    };
    match raw_input {
        Ok(s) => run_vminit(s, paths, sessions, sys, clock, budgets),
        Err(reason) => {
            let logger =
                MilestoneLogger::new(paths.log_file.clone(), Entrypoint::Vminit.as_str(), true);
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
            let persist = record_sticky_rejection(&ctx, None, reason);
            Err(permanent_rejection_with_persist(reason, persist))
        }
    }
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
            let persist = record_sticky_rejection(&ctx, None, "vminit_missing_envelope");
            return Err(permanent_rejection_with_persist(
                "vminit_missing_envelope",
                persist,
            ));
        }
        Err(err) => {
            let code = config_error_code(&err);
            let persist = record_sticky_rejection(&ctx, None, code);
            return Err(permanent_rejection_with_persist(code, persist));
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnedTtlCountdown {
    Confirmed { machine_id: String },
    NotConfirmed(&'static str),
}

fn resolve_ttl_shutdown_ownership(
    status: TtlScheduleStatus,
    current_boot_id: Option<String>,
) -> (bool, Option<String>) {
    match status {
        TtlScheduleStatus::Scheduled => match current_boot_id.filter(|id| !id.trim().is_empty()) {
            Some(id) => (true, Some(id)),
            None => (false, None),
        },
        TtlScheduleStatus::AlreadyScheduled => (false, None),
    }
}

fn is_phase_eligible_for_ttl_override(state: &BootstrapState) -> bool {
    match state.phase {
        BootstrapPhase::Staged | BootstrapPhase::HandedOff | BootstrapPhase::Rejected => true,
        // Normal initial `Claimed` (and forged `Claimed` lacking a valid
        // coordinator takeover reason) never arms a TTL countdown and stays
        // ineligible. Only a `Claimed` state written along a valid takeover
        // chain (`takeover_after_staged`, or repeated `takeover_after_claimed`
        // inheriting already-confirmed ownership) may retain eligibility.
        BootstrapPhase::Claimed => matches!(
            state.takeover_reason.as_deref(),
            Some("takeover_after_staged" | "takeover_after_claimed")
        ),
    }
}

fn verify_owned_ttl_countdown(
    paths: &BootstrapPaths,
    expires: u64,
    now_unix: u64,
    current_boot_id: Option<&str>,
) -> OwnedTtlCountdown {
    if expires == 0 || now_unix < expires {
        return OwnedTtlCountdown::NotConfirmed("not_expired");
    }
    if reject_if_reparse_or_symlink(&paths.state_dir).is_err() {
        return OwnedTtlCountdown::NotConfirmed("state_dir_reparse");
    }
    if reject_if_reparse_or_symlink(&paths.state_file()).is_err() {
        return OwnedTtlCountdown::NotConfirmed("state_file_reparse");
    }
    let state = match read_state(&paths.state_file()) {
        Ok(Some(st)) => st,
        Ok(None) => return OwnedTtlCountdown::NotConfirmed("state_missing"),
        Err(StateError::Corrupt) => return OwnedTtlCountdown::NotConfirmed("state_corrupt"),
        Err(StateError::Io(_)) => return OwnedTtlCountdown::NotConfirmed("state_unreadable"),
    };
    if !is_phase_eligible_for_ttl_override(&state) {
        return OwnedTtlCountdown::NotConfirmed("phase_not_eligible");
    }
    if state.machine_id.is_empty() || state.config_sha256.is_empty() || state.provider.is_empty() {
        return OwnedTtlCountdown::NotConfirmed("state_identity_incomplete");
    }
    if state.expires != expires {
        return OwnedTtlCountdown::NotConfirmed("state_expires_mismatch");
    }
    if !state.ttl_scheduled {
        return OwnedTtlCountdown::NotConfirmed("ttl_not_scheduled");
    }
    if !state.ttl_shutdown_owned {
        return OwnedTtlCountdown::NotConfirmed("ttl_countdown_not_owned");
    }
    let Some(recorded_boot_id) = state
        .ttl_shutdown_boot_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
    else {
        return OwnedTtlCountdown::NotConfirmed("ttl_boot_id_missing");
    };
    let Some(active_boot_id) = current_boot_id.filter(|id| !id.trim().is_empty()) else {
        return OwnedTtlCountdown::NotConfirmed("current_boot_id_unavailable");
    };
    if recorded_boot_id != active_boot_id {
        return OwnedTtlCountdown::NotConfirmed("ttl_boot_id_mismatch");
    }
    OwnedTtlCountdown::Confirmed {
        machine_id: state.machine_id,
    }
}

/// Executes the `expire-check` periodic task action.
pub fn run_expire_check(
    paths: &BootstrapPaths,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
) -> Result<ExpireDecision, String> {
    reject_if_reparse_or_symlink(&paths.expires_file)
        .map_err(|e| format!("expires_reparse:{}", e.kind()))?;
    let now = clock.now_unix();
    let decision = evaluate_expire_check(&paths.expires_file, now);
    if let ExpireDecision::Expired { expires } = decision {
        let logger = MilestoneLogger::new(paths.log_file.clone(), "expire-check", false);
        logger.log(
            now,
            clock.monotonic_elapsed(),
            "ttl_expired",
            &[("expires", &expires.to_string())],
        );
        if let Err(err) = sys.shutdown_now() {
            if err == WIN_SHUTDOWN_BLOCKED_1190_ERR {
                let current_boot_id = sys.current_boot_id();
                match verify_owned_ttl_countdown(
                    paths,
                    expires,
                    clock.now_unix(),
                    current_boot_id.as_deref(),
                ) {
                    OwnedTtlCountdown::Confirmed { machine_id } => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "ttl_shutdown_grace_override_attempt",
                            &[
                                ("expires", &expires.to_string()),
                                ("machine_id", &machine_id),
                            ],
                        );
                        match sys.shutdown_now_override_scheduled() {
                            Ok(()) => {
                                logger.log(
                                    clock.now_unix(),
                                    clock.monotonic_elapsed(),
                                    "ttl_shutdown_grace_override_ok",
                                    &[("expires", &expires.to_string())],
                                );
                                return Ok(decision);
                            }
                            Err(override_err) => {
                                logger.log(
                                    clock.now_unix(),
                                    clock.monotonic_elapsed(),
                                    "ttl_shutdown_now_failed",
                                    &[("expires", &expires.to_string()), ("reason", &override_err)],
                                );
                                return Err(override_err);
                            }
                        }
                    }
                    OwnedTtlCountdown::NotConfirmed(deny_reason) => {
                        logger.log(
                            clock.now_unix(),
                            clock.monotonic_elapsed(),
                            "ttl_shutdown_override_refused",
                            &[("expires", &expires.to_string()), ("reason", deny_reason)],
                        );
                    }
                }
            }
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "ttl_shutdown_now_failed",
                &[("expires", &expires.to_string()), ("reason", &err)],
            );
            return Err(err);
        }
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

/// Executes the `launch-spacesd` interactive task action inside `SessionId >= 1`.
///
/// Waits for interactive foreground desktop readiness and transient helper
/// overlap convergence WITHOUT holding `spacesd-launcher.lock`, then acquires
/// `spacesd-launcher.lock` ONLY for the narrow final commit critical section
/// (re-verifying `state.json`, `expires`, `launch.json`, `spacesd-proc.json`,
/// live processes, and foreground desktop immediately before spawning or
/// adopting). This ensures coordinator permanent rejections publish immediately
/// without blocking behind waiting launchers, while strictly serializing the
/// final check-to-action boundary against rejection commits and sibling
/// launchers.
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

    // Share one cumulative deadline across all desktop waits and helper-overlap
    // waits, and one cumulative lock-wait counter across narrow commit attempts
    // so retries never reset any budget.
    let gate_start = clock.monotonic_elapsed();
    let desktop_poll = launch_budgets
        .desktop_poll_interval
        .max(Duration::from_millis(1));
    let mut lock_wait_spent = Duration::ZERO;
    let mut tracker = LaunchGateTracker::default();

    loop {
        // Phase 1 (unlocked): wait for desktop readiness / helper-overlap settle
        // without holding `spacesd-launcher.lock` so permanent rejections remain
        // immediately publishable and visible to waiting launchers.
        let candidate_expires = loop {
            match evaluate_launch_step(
                paths,
                current_session_id,
                sys,
                clock,
                &logger,
                &mut tracker,
            )? {
                LaunchStepOutcome::Adopt { snap, .. } => break snap.spec.expires,
                LaunchStepOutcome::OverlapWait { helper_count } => {
                    wait_or_fail_launch_overlap(
                        helper_count,
                        gate_start,
                        desktop_poll,
                        launch_budgets,
                        clock,
                        &logger,
                    )?;
                }
                LaunchStepOutcome::ReadyToCheckDesktop { snap } => {
                    if let Some(reason) = probe_desktop_blocker(sessions, current_session_id) {
                        wait_or_fail_desktop_blocker(
                            &reason,
                            snap.spec.expires,
                            gate_start,
                            desktop_poll,
                            launch_budgets,
                            current_session_id,
                            clock,
                            &logger,
                            &mut tracker.last_blocker,
                        )?;
                        continue;
                    }
                    break snap.spec.expires;
                }
            }
        };

        // Phase 2 (narrow commit critical section): hold `spacesd-launcher.lock`
        // strictly across the final gate verification + side effect (spawn or adopt).
        let launcher_lock = acquire_launcher_lock_for_commit(
            paths,
            clock,
            launch_budgets,
            &mut lock_wait_spent,
            candidate_expires,
            &logger,
        )?;

        match evaluate_launch_step(paths, current_session_id, sys, clock, &logger, &mut tracker)? {
            LaunchStepOutcome::Adopt { snap, proc_info } => {
                persist_launcher_record(paths, &snap.spec.machine_id, &proc_info.identity)?;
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
            LaunchStepOutcome::OverlapWait { helper_count } => {
                drop(launcher_lock);
                wait_or_fail_launch_overlap(
                    helper_count,
                    gate_start,
                    desktop_poll,
                    launch_budgets,
                    clock,
                    &logger,
                )?;
            }
            LaunchStepOutcome::ReadyToCheckDesktop { snap } => {
                if let Some(reason) = probe_desktop_blocker(sessions, current_session_id) {
                    drop(launcher_lock);
                    wait_or_fail_desktop_blocker(
                        &reason,
                        snap.spec.expires,
                        gate_start,
                        desktop_poll,
                        launch_budgets,
                        current_session_id,
                        clock,
                        &logger,
                        &mut tracker.last_blocker,
                    )?;
                    continue;
                }
                if clock.now_unix() >= snap.spec.expires {
                    logger.log(
                        clock.now_unix(),
                        clock.monotonic_elapsed(),
                        "launch_spacesd_expired",
                        &[],
                    );
                    return Err("launch_expired".into());
                }

                let extra_env: BTreeMap<String, String> = if snap.spec.has_extra_env {
                    reject_if_reparse_or_symlink(&paths.extra_env_file())
                        .map_err(|e| format!("extra_env_reparse:{}", e.kind()))?;
                    let raw = fs::read(paths.extra_env_file())
                        .map_err(|e| format!("read_extra_env:{}", e.kind()))?;
                    serde_json::from_slice(&raw).map_err(|_| "corrupt_extra_env".to_string())?
                } else {
                    BTreeMap::new()
                };

                let inv = build_spacesd_invocation(paths, &snap.spec, &extra_env);
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_start",
                    &[
                        ("session_id", &current_session_id.to_string()),
                        ("machine_id", &snap.spec.machine_id),
                    ],
                );

                let identity =
                    sys.spawn_spacesd_detached(&inv, current_session_id, &snap.spec.owner_sid)?;
                persist_launcher_record(paths, &snap.spec.machine_id, &identity)?;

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
                return Ok(identity);
            }
        }
    }
}

fn probe_desktop_blocker(sessions: &dyn SessionProbe, current_session_id: u32) -> Option<String> {
    match sessions.probe_foreground_desktop() {
        Some(fg) => detect_blocking_setup_ui(current_session_id, &[], Some(&fg)),
        None => Some("unknown_foreground_desktop".into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn wait_or_fail_desktop_blocker(
    reason: &str,
    expires: u64,
    gate_start: Duration,
    desktop_poll: Duration,
    launch_budgets: &LaunchBudgets,
    current_session_id: u32,
    clock: &dyn Clock,
    logger: &MilestoneLogger,
    last_blocker: &mut Option<String>,
) -> Result<(), String> {
    if last_blocker.as_deref() != Some(reason) {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "launch_spacesd_blocked_setup_ui",
            &[
                ("session_id", &current_session_id.to_string()),
                ("reason", reason),
            ],
        );
        *last_blocker = Some(reason.to_string());
    }
    if clock.now_unix() >= expires {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "launch_spacesd_expired_waiting_desktop",
            &[("reason", reason)],
        );
        return Err("launch_expired".into());
    }
    let elapsed = clock.monotonic_elapsed().saturating_sub(gate_start);
    if elapsed >= launch_budgets.desktop_wait_budget {
        return Err(format!("blocking_setup_ui:{reason}"));
    }
    let rem = launch_budgets.desktop_wait_budget.saturating_sub(elapsed);
    clock.sleep(desktop_poll.min(rem));
    Ok(())
}

fn wait_or_fail_launch_overlap(
    helper_count: usize,
    gate_start: Duration,
    desktop_poll: Duration,
    launch_budgets: &LaunchBudgets,
    clock: &dyn Clock,
    logger: &MilestoneLogger,
) -> Result<(), String> {
    let elapsed = clock.monotonic_elapsed().saturating_sub(gate_start);
    if elapsed >= launch_budgets.desktop_wait_budget {
        logger.log(
            clock.now_unix(),
            clock.monotonic_elapsed(),
            "launch_spacesd_multiple_instances",
            &[("count", &(helper_count + 1).to_string())],
        );
        return Err("multiple_spacesd_instances".into());
    }
    let rem = launch_budgets.desktop_wait_budget.saturating_sub(elapsed);
    clock.sleep(desktop_poll.min(rem));
    Ok(())
}

fn acquire_launcher_lock_for_commit(
    paths: &BootstrapPaths,
    clock: &dyn Clock,
    launch_budgets: &LaunchBudgets,
    lock_wait_spent: &mut Duration,
    expires: u64,
    logger: &MilestoneLogger,
) -> Result<ExclusiveFileLock, String> {
    let attempt_start = clock.monotonic_elapsed();
    loop {
        match ExclusiveFileLock::try_acquire(&paths.launcher_lock_file()) {
            Ok(Some(guard)) => {
                *lock_wait_spent = lock_wait_spent
                    .saturating_add(clock.monotonic_elapsed().saturating_sub(attempt_start));
                return Ok(guard);
            }
            Ok(None) => {
                let now = clock.now_unix();
                if expires == 0 || now >= expires {
                    logger.log(
                        now,
                        clock.monotonic_elapsed(),
                        "launch_spacesd_expired",
                        &[],
                    );
                    return Err("launch_expired".into());
                }
                let spent = lock_wait_spent
                    .saturating_add(clock.monotonic_elapsed().saturating_sub(attempt_start));
                if spent >= launch_budgets.lock_wait_budget {
                    return Err("launcher_lock_timeout".into());
                }
                let rem = launch_budgets.lock_wait_budget.saturating_sub(spent);
                clock.sleep(Duration::from_millis(50).min(rem));
            }
            Err(e) => return Err(format!("launcher_lock_error:{}", e.kind())),
        }
    }
}

#[derive(Default)]
struct LaunchGateTracker {
    spec_key: Option<(String, String, u64)>,
    pinned_target: Option<ProcessIdentity>,
    first_recorded: Option<ProcessIdentity>,
    logged_overlap: bool,
    last_blocker: Option<String>,
}

enum LaunchStepOutcome {
    Adopt {
        snap: LaunchGateSnapshot,
        proc_info: LiveSpacesdProcess,
    },
    OverlapWait {
        helper_count: usize,
    },
    ReadyToCheckDesktop {
        snap: LaunchGateSnapshot,
    },
}

fn evaluate_launch_step(
    paths: &BootstrapPaths,
    current_session_id: u32,
    sys: &dyn SystemOps,
    clock: &dyn Clock,
    logger: &MilestoneLogger,
    tracker: &mut LaunchGateTracker,
) -> Result<LaunchStepOutcome, String> {
    let snap = read_launch_gate_snapshot(paths, current_session_id, sys, clock, logger)?;
    let key = (
        snap.spec.machine_id.clone(),
        snap.spec.config_sha256.clone(),
        snap.spec.expires,
    );
    match tracker.spec_key.as_ref() {
        Some(prev) if prev != &key => return Err("launch_state_config_mismatch".into()),
        None => tracker.spec_key = Some(key),
        Some(_) => {}
    }

    if let Some(rec) = snap.recorded_identity.as_ref() {
        if let Some(first) = tracker.first_recorded.as_ref()
            && !rec.matches_normalized(first)
        {
            return Err("launch_recorded_identity_conflict".into());
        }
        if tracker.first_recorded.is_none() {
            tracker.first_recorded = Some(rec.clone());
        }
        if let Some(pin) = tracker.pinned_target.as_ref()
            && !rec.matches_normalized(pin)
        {
            return Err("launch_recorded_identity_conflict".into());
        }
    } else if tracker.first_recorded.is_some() {
        return Err("launch_recorded_identity_conflict".into());
    }

    let expected_exe = std::path::PathBuf::from(&snap.spec.spacesd_exe);
    let effective_recorded = snap
        .recorded_identity
        .as_ref()
        .or(tracker.pinned_target.as_ref());
    let live = sys.list_live_spacesd_processes();
    match validate_live_spacesd(
        &live,
        &expected_exe,
        Some(current_session_id),
        Some(&snap.spec.owner_sid),
        &snap.spec.machine_id,
        &paths.spacesd_data_dir,
        effective_recorded,
    ) {
        SpacesdMatchOutcome::ExactMatch(proc_info)
        | SpacesdMatchOutcome::AdoptedValid(proc_info) => {
            if clock.now_unix() >= snap.spec.expires {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_expired",
                    &[],
                );
                return Err("launch_expired".into());
            }
            tracker
                .pinned_target
                .get_or_insert_with(|| proc_info.identity.clone());
            Ok(LaunchStepOutcome::Adopt { snap, proc_info })
        }
        SpacesdMatchOutcome::TransientHelperOverlap {
            target,
            helper_pids,
        } => {
            tracker
                .pinned_target
                .get_or_insert_with(|| target.identity.clone());
            if !tracker.logged_overlap {
                tracker.logged_overlap = true;
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_helper_overlap_wait",
                    &[
                        ("spacesd_pid", &target.identity.pid.to_string()),
                        ("helper_count", &helper_pids.len().to_string()),
                    ],
                );
            }
            if clock.now_unix() >= snap.spec.expires {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_expired",
                    &[],
                );
                return Err("launch_expired".into());
            }
            Ok(LaunchStepOutcome::OverlapWait {
                helper_count: helper_pids.len(),
            })
        }
        SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_wrong_identity",
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            Err(format!("spacesd_wrong_identity:{reason}"))
        }
        SpacesdMatchOutcome::MultipleInstances(pids) => {
            logger.log(
                clock.now_unix(),
                clock.monotonic_elapsed(),
                "launch_spacesd_multiple_instances",
                &[("count", &pids.len().to_string())],
            );
            Err("multiple_spacesd_instances".into())
        }
        SpacesdMatchOutcome::None => {
            if snap.state.phase == BootstrapPhase::HandedOff {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_refused_consumed_handoff",
                    &[],
                );
                return Err("launch_handed_off_already_consumed".into());
            }
            if tracker.pinned_target.is_some() || snap.recorded_identity.is_some() {
                logger.log(
                    clock.now_unix(),
                    clock.monotonic_elapsed(),
                    "launch_spacesd_refused_exited_record",
                    &[],
                );
                return Err("launch_already_consumed_exited".into());
            }
            Ok(LaunchStepOutcome::ReadyToCheckDesktop { snap })
        }
    }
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
        && !st_id.matches_normalized(rec_id)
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
                            let persist = record_sticky_rejection(
                                ctx,
                                Some(&cfg),
                                "provider_adapter_mismatch",
                            );
                            return Err(permanent_rejection_with_persist(
                                "provider_adapter_mismatch",
                                persist,
                            ));
                        }
                        return Ok(Some(cfg));
                    }
                    Err(err) => {
                        let code = config_error_code(&err);
                        let persist = record_sticky_rejection(ctx, None, code);
                        return Err(permanent_rejection_with_persist(code, persist));
                    }
                }
            }
            MetadataFetch::ChannelUnavailable(reason) => {
                // Delivery channel unavailable (e.g. IMDSv2 403/404/405, redirect, or
                // framed empty/invalid token): do NOT downgrade to IMDSv1 and do NOT
                // write sticky Rejected so Vminit stdin can take over.
                ctx.log(
                    "imds_channel_unavailable",
                    &[("attempts", &attempts.to_string()), ("reason", &reason)],
                );
                return Err(BootstrapError::Transient(format!(
                    "imds_channel_unavailable:{reason}"
                )));
            }
            MetadataFetch::PermanentError(reason) => {
                let persist = record_sticky_rejection(ctx, None, &reason);
                return Err(permanent_rejection_with_persist(reason, persist));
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
    /// Caller holds `bootstrap.lock` only; serialize with the narrow `spacesd-launcher.lock`.
    AcquireLauncherLock,
}

impl StickyRejection {
    fn record(
        self,
        ctx: &RunContext<'_>,
        cfg: &Config,
        reason: &str,
        held_launcher_lock: &Option<ExclusiveFileLock>,
    ) -> Result<(), String> {
        match self {
            Self::None => Ok(()),
            Self::AcquireLauncherLock => {
                if held_launcher_lock.is_some() {
                    write_rejection_state(ctx, Some(cfg), reason)
                } else {
                    record_rejection_under_lock(ctx, Some(cfg), reason)
                }
            }
        }
    }
}

fn permanent_rejection_with_persist(
    primary: impl Into<String>,
    persist: Result<(), String>,
) -> BootstrapError {
    let primary = primary.into();
    match persist {
        Ok(()) => BootstrapError::PermanentRejection(primary),
        Err(detail) => BootstrapError::PermanentRejection(format!(
            "{primary}:rejection_persist_failed:{detail}"
        )),
    }
}

fn persist_owned_permanent_rejection(
    ctx: &RunContext<'_>,
    cfg: &Config,
    sticky: StickyRejection,
    held_launcher_lock: &Option<ExclusiveFileLock>,
    res: Result<(), BootstrapError>,
) -> Result<(), BootstrapError> {
    match res {
        Ok(()) => Ok(()),
        Err(BootstrapError::PermanentRejection(reason)) => {
            let persist = sticky.record(ctx, cfg, &reason, held_launcher_lock);
            Err(permanent_rejection_with_persist(reason, persist))
        }
        Err(err @ BootstrapError::Transient(_)) => Err(err),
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

/// Unified outcome of bounded live `cua-spacesd` validation across coordinator gates.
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

/// Shared bounded live-process convergence loop used by coordinator checks and
/// post-spawn wait.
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
                    EmptySnapshotPolicy::ReturnNone => {
                        if refresh_recorded(None)
                            .map_err(ConvergeFailure::Hook)?
                            .is_some()
                        {
                            continue;
                        }
                        return Ok(LiveCheck::None);
                    }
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

enum CoordinatorHookError {
    WrongIdentity { pid: u32, reason: &'static str },
    Permanent(&'static str),
    Transient(String),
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
    held_launcher_lock: &mut Option<ExclusiveFileLock>,
    refresh_recorded: RefreshFn,
) -> Result<LiveCheck, BootstrapError>
where
    RefreshFn:
        FnMut(Option<&ProcessIdentity>) -> Result<Option<ProcessIdentity>, CoordinatorHookError>,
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
            // Release any held `spacesd-launcher.lock` BEFORE sleeping on overlap
            // so the lock is never held across bounded multi-second waits.
            let _ = held_launcher_lock.take();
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
        Err(ConvergeFailure::Hook(err)) => Err(handle_coordinator_hook_error(
            ctx,
            cfg,
            expect,
            held_launcher_lock,
            err,
        )),
        Err(ConvergeFailure::WrongIdentity { pid, reason }) => Err(handle_coordinator_hook_error(
            ctx,
            cfg,
            expect,
            held_launcher_lock,
            CoordinatorHookError::WrongIdentity { pid, reason },
        )),
        Err(ConvergeFailure::Expired) => {
            let persist = expect
                .sticky
                .record(ctx, cfg, "expired", held_launcher_lock);
            ctx.log(&format!("{}_expired", expect.event_prefix), &[]);
            Err(permanent_rejection_with_persist("expired", persist))
        }
        Err(ConvergeFailure::MultipleInstances { count }) => {
            let persist =
                expect
                    .sticky
                    .record(ctx, cfg, "multiple_spacesd_instances", held_launcher_lock);
            ctx.log(
                &format!("{}_multiple_spacesd", expect.event_prefix),
                &[("count", &count.to_string())],
            );
            Err(permanent_rejection_with_persist(
                "multiple_spacesd_instances",
                persist,
            ))
        }
        Err(ConvergeFailure::TargetExitedAfterObserved) => {
            let persist =
                expect
                    .sticky
                    .record(ctx, cfg, "handed_off_spacesd_exited", held_launcher_lock);
            ctx.log(&format!("{}_spacesd_exited", expect.event_prefix), &[]);
            Err(permanent_rejection_with_persist(
                "handed_off_spacesd_exited",
                persist,
            ))
        }
        Err(ConvergeFailure::DidNotStart) => Err(BootstrapError::Transient(
            "spacesd_process_did_not_start".into(),
        )),
    }
}

fn handle_coordinator_hook_error(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    held_launcher_lock: &Option<ExclusiveFileLock>,
    err: CoordinatorHookError,
) -> BootstrapError {
    match err {
        CoordinatorHookError::WrongIdentity { pid, reason } => {
            let persist = expect.sticky.record(ctx, cfg, reason, held_launcher_lock);
            ctx.log(
                &format!("{}_wrong_spacesd_identity", expect.event_prefix),
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            permanent_rejection_with_persist(format!("spacesd_wrong_identity:{reason}"), persist)
        }
        CoordinatorHookError::Permanent(code) => {
            let persist = expect.sticky.record(ctx, cfg, code, held_launcher_lock);
            permanent_rejection_with_persist(code, persist)
        }
        CoordinatorHookError::Transient(detail) => BootstrapError::Transient(detail),
    }
}

fn read_validated_launcher_record(
    ctx: &RunContext<'_>,
    cfg: &Config,
    first_recorded: &mut Option<ProcessIdentity>,
    pinned: Option<&ProcessIdentity>,
) -> Result<Option<ProcessIdentity>, CoordinatorHookError> {
    match read_launcher_record(&ctx.paths.launcher_record_file()) {
        Ok(Some(rec)) => {
            if rec.machine_id != cfg.machine_id {
                ctx.log(
                    "launcher_record_machine_id_mismatch",
                    &[
                        ("record_machine_id", &rec.machine_id),
                        ("incoming_machine_id", &cfg.machine_id),
                    ],
                );
                return Err(CoordinatorHookError::Permanent(
                    "launcher_record_machine_id_mismatch",
                ));
            }
            if let Some(first) = first_recorded.as_ref()
                && !rec.identity.matches_normalized(first)
            {
                return Err(CoordinatorHookError::WrongIdentity {
                    pid: first.pid,
                    reason: rec.identity.mismatch_reason(first),
                });
            }
            if let Some(pin) = pinned
                && !rec.identity.matches_normalized(pin)
            {
                return Err(CoordinatorHookError::WrongIdentity {
                    pid: pin.pid,
                    reason: rec.identity.mismatch_reason(pin),
                });
            }
            if first_recorded.is_none() {
                *first_recorded = Some(rec.identity.clone());
            }
            Ok(Some(rec.identity))
        }
        Ok(None) => {
            if let Some(first) = first_recorded.as_ref() {
                return Err(CoordinatorHookError::WrongIdentity {
                    pid: first.pid,
                    reason: "recorded_identity_mismatch",
                });
            }
            Ok(None)
        }
        Err(StateError::Corrupt) => Err(CoordinatorHookError::Permanent("corrupt_launcher_record")),
        Err(StateError::Io(e)) => Err(CoordinatorHookError::Transient(format!(
            "launcher_record_read_error:{}",
            e.kind()
        ))),
    }
}

fn converge_coordinator_with_launcher_record_lock(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    first_recorded: &mut Option<ProcessIdentity>,
    held_launcher_lock: &mut Option<ExclusiveFileLock>,
) -> Result<LiveCheck, BootstrapError> {
    converge_coordinator_live_spacesd(ctx, cfg, expect, held_launcher_lock, |pinned| {
        read_validated_launcher_record(ctx, cfg, first_recorded, pinned)
    })
}

fn converge_coordinator_with_launcher_record(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
) -> Result<LiveCheck, BootstrapError> {
    let mut first_recorded = None;
    let mut no_lock = None;
    converge_coordinator_with_launcher_record_lock(
        ctx,
        cfg,
        expect,
        &mut first_recorded,
        &mut no_lock,
    )
}

fn check_live_spacesd(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    recorded_identity: Option<&ProcessIdentity>,
) -> Result<LiveCheck, BootstrapError> {
    let mut no_lock = None;
    converge_coordinator_live_spacesd(ctx, cfg, expect, &mut no_lock, |_| {
        Ok(recorded_identity.cloned())
    })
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

struct VerifiedSessionTarget {
    session_id: u32,
    session_user: String,
    session_sid: String,
}

fn resolve_known_session_target(
    existing_state: Option<&BootstrapState>,
    verified_session: Option<&VerifiedSession>,
) -> Option<VerifiedSessionTarget> {
    if let Some(vs) = verified_session {
        return Some(VerifiedSessionTarget {
            session_id: vs.session_id,
            session_user: vs.username.clone(),
            session_sid: vs.user_sid.clone(),
        });
    }
    let st = existing_state?;
    let session_id = st.session_id.filter(|&id| id >= 1)?;
    let session_user = st
        .session_user
        .as_deref()
        .map(normalize_account_name)
        .filter(|u| u.eq_ignore_ascii_case(EXPECTED_SESSION_ACCOUNT))?
        .to_string();
    let session_sid = st
        .session_sid
        .as_deref()
        .filter(|sid| is_valid_local_sandbox_sid(sid))?
        .to_string();
    Some(VerifiedSessionTarget {
        session_id,
        session_user,
        session_sid,
    })
}

/// Checks existing on-disk credentials, expiry record, launcher record, and live
/// `cua-spacesd` processes BEFORE writing `Claimed`, overwriting secrets,
/// registering tasks, or scheduling shutdown.
fn check_pre_write_conflicts(
    ctx: &RunContext<'_>,
    cfg: &Config,
    existing_state: Option<&BootstrapState>,
    verified_session: Option<&VerifiedSession>,
) -> Result<Option<BootstrapOutcome>, BootstrapError> {
    let mut launcher_lock = acquire_launcher_lock_if_present(ctx)?;
    let owns_existing_state = existing_state.is_some();
    let sticky = if owns_existing_state {
        StickyRejection::AcquireLauncherLock
    } else {
        StickyRejection::None
    };

    // 1. Existing machine-id file must not belong to a different instance.
    if let Err(e) = reject_if_reparse_or_symlink(&ctx.paths.machine_id_file()) {
        let reason = format!("machine_id_reparse:{}", e.kind());
        let persist = sticky.record(ctx, cfg, &reason, &launcher_lock);
        return Err(permanent_rejection_with_persist(reason, persist));
    }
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
                let persist = sticky.record(
                    ctx,
                    cfg,
                    "existing_credentials_machine_id_mismatch",
                    &launcher_lock,
                );
                return Err(permanent_rejection_with_persist(
                    "existing_credentials_machine_id_mismatch",
                    persist,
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
    if let Err(e) = reject_if_reparse_or_symlink(&ctx.paths.expires_file) {
        let reason = format!("expires_reparse:{}", e.kind());
        let persist = sticky.record(ctx, cfg, &reason, &launcher_lock);
        return Err(permanent_rejection_with_persist(reason, persist));
    }
    match evaluate_expire_check(&ctx.paths.expires_file, ctx.clock.now_unix()) {
        ExpireDecision::NoFile => {}
        ExpireDecision::NotDue { expires, .. } if expires == cfg.expires => {}
        ExpireDecision::NotDue { .. } => {
            let persist = sticky.record(ctx, cfg, "expires_file_mismatch", &launcher_lock);
            return Err(permanent_rejection_with_persist(
                "expires_file_mismatch",
                persist,
            ));
        }
        ExpireDecision::Expired { .. } => {
            let persist = sticky.record(ctx, cfg, "expired", &launcher_lock);
            return Err(permanent_rejection_with_persist("expired", persist));
        }
        ExpireDecision::Malformed => {
            let persist = sticky.record(ctx, cfg, "expires_file_corrupt", &launcher_lock);
            return Err(permanent_rejection_with_persist(
                "expires_file_corrupt",
                persist,
            ));
        }
    }

    // 3. Durable launcher record and live process conflict/adoption check BEFORE
    // any side effect. `converge_coordinator_live_spacesd` validates
    // `spacesd-proc.json` on the initial poll and every refresh, dropping
    // `launcher_lock` before sleeping on any `TransientHelperOverlap` so
    // `spacesd-launcher.lock` is never held across multi-second waits; if
    // dropped, re-acquire briefly and re-verify both `spacesd-proc.json` and
    // live processes against the retained pinned identity before committing.
    let mut target = resolve_known_session_target(existing_state, verified_session);
    let expected_session_id = verified_session
        .map(|s| s.session_id)
        .or_else(|| existing_state.and_then(|s| s.session_id));
    let expected_owner_sid = verified_session
        .map(|s| s.user_sid.as_str())
        .or_else(|| existing_state.and_then(|s| s.session_sid.as_deref()));
    let expect = CoordinatorLiveExpectation {
        expected_session_id,
        expected_owner_sid,
        event_prefix: if owns_existing_state {
            "takeover"
        } else {
            "prewrite"
        },
        sticky,
        empty_policy: EmptySnapshotPolicy::ReturnNone,
    };
    let mut first_recorded = None;
    let live_outcome = converge_coordinator_with_launcher_record_lock(
        ctx,
        cfg,
        &expect,
        &mut first_recorded,
        &mut launcher_lock,
    )?;

    let mut verified_proc = match live_outcome {
        LiveCheck::None => return Ok(None),
        LiveCheck::Exact(p) | LiveCheck::Adopted(p) => p,
    };

    if staged_mid.as_deref() != Some(cfg.machine_id.as_str()) {
        let persist = sticky.record(
            ctx,
            cfg,
            "spacesd_running_without_staged_credentials",
            &launcher_lock,
        );
        return Err(permanent_rejection_with_persist(
            "spacesd_running_without_staged_credentials",
            persist,
        ));
    }

    let mut need_reverify = launcher_lock.is_none() && ctx.paths.spacesd_data_dir.is_dir();

    // When adopting from absent/Claimed state (no recorded verified session yet),
    // resolve the target interactive session without holding `spacesd-launcher.lock`,
    // then re-verify the live process against that session & owner SID before commit.
    let target = match target.take() {
        Some(t) => t,
        None => {
            let _ = launcher_lock.take();
            need_reverify = true;
            let vs = wait_for_interactive_session(ctx, cfg, sticky)?;
            VerifiedSessionTarget {
                session_id: vs.session_id,
                session_user: vs.username,
                session_sid: vs.user_sid,
            }
        }
    };

    let _commit_lock = if need_reverify {
        let recheck_start = ctx.clock.monotonic_elapsed();
        let recheck_poll = ctx
            .budgets
            .spacesd_spawn_poll_interval
            .max(Duration::from_millis(1));
        loop {
            let lock = acquire_launcher_lock_if_present(ctx)?;
            if cfg.is_expired(ctx.clock.now_unix()) {
                let persist = expect.sticky.record(ctx, cfg, "expired", &lock);
                ctx.log(&format!("{}_expired", expect.event_prefix), &[]);
                return Err(permanent_rejection_with_persist("expired", persist));
            }
            if let Err(err) = read_validated_launcher_record(
                ctx,
                cfg,
                &mut first_recorded,
                Some(&verified_proc.identity),
            ) {
                return Err(handle_coordinator_hook_error(ctx, cfg, &expect, &lock, err));
            }
            let live = ctx.sys.list_live_spacesd_processes();
            match validate_live_spacesd(
                &live,
                &ctx.paths.spacesd_exe,
                Some(target.session_id),
                Some(&target.session_sid),
                &cfg.machine_id,
                &ctx.paths.spacesd_data_dir,
                Some(&verified_proc.identity),
            ) {
                SpacesdMatchOutcome::ExactMatch(p) | SpacesdMatchOutcome::AdoptedValid(p) => {
                    verified_proc = p;
                    break lock;
                }
                SpacesdMatchOutcome::TransientHelperOverlap { helper_pids, .. } => {
                    drop(lock);
                    if cfg.is_expired(ctx.clock.now_unix()) {
                        let persist = expect.sticky.record(ctx, cfg, "expired", &None);
                        ctx.log(&format!("{}_expired", expect.event_prefix), &[]);
                        return Err(permanent_rejection_with_persist("expired", persist));
                    }
                    let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(recheck_start);
                    if elapsed >= ctx.budgets.spacesd_spawn_wait_budget {
                        let persist =
                            expect
                                .sticky
                                .record(ctx, cfg, "multiple_spacesd_instances", &None);
                        ctx.log(
                            &format!("{}_multiple_spacesd", expect.event_prefix),
                            &[("count", &(helper_pids.len() + 1).to_string())],
                        );
                        return Err(permanent_rejection_with_persist(
                            "multiple_spacesd_instances",
                            persist,
                        ));
                    }
                    let rem = ctx
                        .budgets
                        .spacesd_spawn_wait_budget
                        .saturating_sub(elapsed);
                    ctx.clock.sleep(recheck_poll.min(rem));
                }
                SpacesdMatchOutcome::WrongIdentity { pid, reason } => {
                    return Err(handle_coordinator_hook_error(
                        ctx,
                        cfg,
                        &expect,
                        &lock,
                        CoordinatorHookError::WrongIdentity { pid, reason },
                    ));
                }
                SpacesdMatchOutcome::MultipleInstances(pids) => {
                    let persist =
                        expect
                            .sticky
                            .record(ctx, cfg, "multiple_spacesd_instances", &lock);
                    ctx.log(
                        &format!("{}_multiple_spacesd", expect.event_prefix),
                        &[("count", &pids.len().to_string())],
                    );
                    return Err(permanent_rejection_with_persist(
                        "multiple_spacesd_instances",
                        persist,
                    ));
                }
                SpacesdMatchOutcome::None => {
                    let persist =
                        expect
                            .sticky
                            .record(ctx, cfg, "handed_off_spacesd_exited", &lock);
                    ctx.log(&format!("{}_spacesd_exited", expect.event_prefix), &[]);
                    return Err(permanent_rejection_with_persist(
                        "handed_off_spacesd_exited",
                        persist,
                    ));
                }
            }
        }
    } else {
        launcher_lock
    };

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
        ttl_shutdown_owned: false,
        ttl_shutdown_boot_id: None,
        takeover_reason: None,
        rejection_reason: None,
        updated_at: ctx.clock.now_unix(),
    });
    reconciled.phase = BootstrapPhase::HandedOff;
    reconciled.owner_entrypoint = ctx.entry;
    reconciled.owner_pid = ctx.sys.current_pid();
    reconciled.session_id = Some(target.session_id);
    reconciled.session_user = Some(target.session_user);
    reconciled.session_sid = Some(target.session_sid);
    reconciled.spacesd_pid = Some(verified_proc.identity.pid);
    reconciled.spacesd_identity = Some(verified_proc.identity.clone());
    reconciled.takeover_reason = Some("crash_after_spacesd_start".into());
    reconciled.updated_at = ctx.clock.now_unix();
    if existing_state.is_some_and(|prev| !is_phase_eligible_for_ttl_override(prev)) {
        reconciled.ttl_shutdown_owned = false;
        reconciled.ttl_shutdown_boot_id = None;
    }

    persist_owned_permanent_rejection(
        ctx,
        cfg,
        sticky,
        &_commit_lock,
        ensure_expires_file(ctx.paths, cfg.expires, ctx.sys),
    )?;
    if !reconciled.ttl_scheduled {
        let delay = compute_shutdown_delay_secs(cfg.expires, ctx.clock.now_unix());
        let schedule_status = ctx
            .sys
            .schedule_ttl_shutdown_checked(delay)
            .map_err(|e| BootstrapError::Transient(format!("ttl_shutdown:{e}")))?;
        reconciled.ttl_scheduled = true;
        let (owned, boot_id) =
            resolve_ttl_shutdown_ownership(schedule_status, ctx.sys.current_boot_id());
        reconciled.ttl_shutdown_owned = owned;
        reconciled.ttl_shutdown_boot_id = boot_id;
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
            ("session_id", &verified_proc.identity.session_id.to_string()),
            ("spacesd_pid", &verified_proc.identity.pid.to_string()),
        ],
    );
    Ok(Some(BootstrapOutcome::Reused {
        session_id: verified_proc.identity.session_id,
        spacesd_pid: verified_proc.identity.pid,
    }))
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
        let persist = record_rejection_under_lock(ctx, Some(&cfg), "expired");
        return Err(permanent_rejection_with_persist("expired", persist));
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
    let mut ttl_shutdown_owned = false;
    let mut ttl_shutdown_boot_id: Option<String> = None;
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
        if is_phase_eligible_for_ttl_override(prev) {
            ttl_shutdown_owned = prev.ttl_shutdown_owned;
            ttl_shutdown_boot_id = prev.ttl_shutdown_boot_id.clone();
        }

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
    if let Some(reused) = check_pre_write_conflicts(ctx, &cfg, existing.as_ref(), None)? {
        return Ok(reused);
    }

    // Verify pre-installed cua-spacesd.exe exists before making side effects.
    if !ctx.paths.spacesd_exe.is_file() {
        ctx.log("spacesd_binary_missing", &[]);
        if existing.is_some() {
            let persist = record_rejection_under_lock(ctx, Some(&cfg), "spacesd_binary_missing");
            return Err(permanent_rejection_with_persist(
                "spacesd_binary_missing",
                persist,
            ));
        }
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
        ttl_shutdown_owned,
        ttl_shutdown_boot_id,
        takeover_reason,
        rejection_reason: None,
        updated_at: ctx.clock.now_unix(),
    };
    write_state_atomic(&ctx.paths.state_file(), &state)
        .map_err(|e| BootstrapError::Transient(format!("state_write_claimed:{e}")))?;

    // Wait for qualified active interactive desktop session (bounded, postponing on OOBE/setup UI).
    let session = wait_for_interactive_session(ctx, &cfg, StickyRejection::AcquireLauncherLock)?;

    // Re-check expiry before staging or launching.
    if cfg.is_expired(ctx.clock.now_unix()) {
        let persist = record_rejection_under_lock(ctx, Some(&cfg), "expired");
        return Err(permanent_rejection_with_persist("expired", persist));
    }

    // Re-verify no conflicting process or credentials appeared while waiting for Session 1.
    if let Some(reused) = check_pre_write_conflicts(ctx, &cfg, Some(&state), Some(&session))? {
        return Ok(reused);
    }

    // Stage credentials & launch metadata inside junction-checked, pre-locked directories.
    persist_owned_permanent_rejection(
        ctx,
        &cfg,
        StickyRejection::AcquireLauncherLock,
        &None,
        stage_secrets_and_metadata(ctx.paths, &cfg, &fp, &session, ctx.sys),
    )?;
    persist_owned_permanent_rejection(
        ctx,
        &cfg,
        StickyRejection::AcquireLauncherLock,
        &None,
        ensure_expires_file(ctx.paths, cfg.expires, ctx.sys),
    )?;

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
        let schedule_status = ctx
            .sys
            .schedule_ttl_shutdown_checked(delay)
            .map_err(|e| BootstrapError::Transient(format!("schedule_ttl_shutdown:{e}")))?;
        state.ttl_scheduled = true;
        let (owned, boot_id) =
            resolve_ttl_shutdown_ownership(schedule_status, ctx.sys.current_boot_id());
        state.ttl_shutdown_owned = owned;
        state.ttl_shutdown_boot_id = boot_id;
        state.updated_at = ctx.clock.now_unix();
        write_state_atomic(&ctx.paths.state_file(), &state)
            .map_err(|e| BootstrapError::Transient(format!("state_write_ttl:{e}")))?;
        ctx.log(
            "ttl_scheduled",
            &[
                ("remaining_secs", &delay.to_string()),
                (
                    "countdown_owned",
                    if state.ttl_shutdown_owned {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ],
        );
    }

    // Final validated duplicate/conflict check right before triggering interactive task.
    let prelaunch_expect = CoordinatorLiveExpectation {
        expected_session_id: Some(session.session_id),
        expected_owner_sid: Some(&session.user_sid),
        event_prefix: "prelaunch",
        sticky: StickyRejection::AcquireLauncherLock,
        empty_policy: EmptySnapshotPolicy::ReturnNone,
    };
    let spacesd_identity =
        match converge_coordinator_with_launcher_record(ctx, &cfg, &prelaunch_expect)? {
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
                if cfg.is_expired(ctx.clock.now_unix()) {
                    ctx.log("lock_wait_expired", &[]);
                    return Err(BootstrapError::PermanentRejection("expired".into()));
                }
                let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
                if elapsed >= ctx.budgets.lock_wait_budget {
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
    sticky: StickyRejection,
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

        if cfg.is_expired(ctx.clock.now_unix()) {
            ctx.log(
                "session_probe_expired",
                &[("attempts", &attempts.to_string()), ("reason", &log_reason)],
            );
            let persist = sticky.record(ctx, cfg, "expired", &None);
            return Err(permanent_rejection_with_persist("expired", persist));
        }
        let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(start);
        if elapsed >= ctx.budgets.session_wait_budget {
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
    match converge_coordinator_with_launcher_record(ctx, cfg, &expect)? {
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

fn record_sticky_rejection(
    ctx: &RunContext<'_>,
    cfg: Option<&Config>,
    reason: &str,
) -> Result<(), String> {
    ctx.log("config_rejected", &[("reason", reason)]);
    if let Err(e) = ctx.sys.ensure_secure_dir_system_only(&ctx.paths.state_dir) {
        let detail = format!("secure_state_dir:{e}");
        ctx.log(
            "rejection_persist_failed",
            &[("reason", reason), ("detail", &detail)],
        );
        return Err(detail);
    }
    let wait_start = ctx.clock.monotonic_elapsed();
    let lock_budget = ctx.budgets.lock_wait_budget;
    let _lock = loop {
        match ExclusiveFileLock::try_acquire(&ctx.paths.lock_file()) {
            Ok(Some(guard)) => break guard,
            Ok(None) => {
                let elapsed = ctx.clock.monotonic_elapsed().saturating_sub(wait_start);
                if elapsed >= lock_budget {
                    ctx.log(
                        "rejection_persist_failed",
                        &[("reason", reason), ("detail", "bootstrap_lock_timeout")],
                    );
                    return Err("bootstrap_lock_timeout".into());
                }
                let rem = lock_budget.saturating_sub(elapsed);
                ctx.clock.sleep(Duration::from_millis(50).min(rem));
            }
            Err(e) => {
                let detail = format!("bootstrap_lock_error:{}", e.kind());
                ctx.log(
                    "rejection_persist_failed",
                    &[("reason", reason), ("detail", &detail)],
                );
                return Err(detail);
            }
        }
    };
    record_rejection_under_lock(ctx, cfg, reason)
}

fn record_rejection_under_lock(
    ctx: &RunContext<'_>,
    cfg: Option<&Config>,
    reason: &str,
) -> Result<(), String> {
    // Serialize with any interactive launcher inside its narrow commit critical section
    // (final gate check -> spawn/adopt + record write). Launchers waiting on desktop or
    // helper overlap do not hold this lock, so rejection publishes without waiting on them.
    match acquire_launcher_lock_if_present(ctx) {
        Ok(_launcher_lock) => write_rejection_state(ctx, cfg, reason),
        Err(lock_err) => {
            let lock_detail = match lock_err {
                BootstrapError::Transient(msg) | BootstrapError::PermanentRejection(msg) => msg,
            };
            // Best-effort publish Rejected on disk even if the launcher lock was externally
            // wedged, while reporting the serialization failure instead of returning silently.
            let write_res = write_rejection_state(ctx, cfg, reason);
            let detail = match write_res {
                Ok(()) => format!("launcher_lock:{lock_detail}"),
                Err(write_err) => format!("launcher_lock:{lock_detail};{write_err}"),
            };
            ctx.log(
                "rejection_persist_failed",
                &[("reason", reason), ("detail", &detail)],
            );
            Err(detail)
        }
    }
}

fn can_overwrite_in_progress_with_rejection(
    existing: &BootstrapState,
    cfg: Option<&Config>,
    now_unix: u64,
) -> bool {
    if existing.expires == 0 || now_unix >= existing.expires {
        return true;
    }
    match cfg {
        Some(c) => {
            existing.machine_id == c.machine_id
                && existing.config_sha256 == c.fingerprint()
                && existing.expires == c.expires
        }
        None => false,
    }
}

fn write_rejection_state(
    ctx: &RunContext<'_>,
    cfg: Option<&Config>,
    reason: &str,
) -> Result<(), String> {
    // Never overwrite an already-valid `HandedOff` state, an earlier `Rejected`
    // root reason, a valid unexpired in-progress `Claimed`/`Staged` state from an
    // external/unparsed payload, or a corrupt/unreadable state file.
    let prev = match read_state(&ctx.paths.state_file()) {
        Ok(Some(existing)) if existing.phase == BootstrapPhase::HandedOff => {
            ctx.log(
                "rejection_preserved_existing_handoff",
                &[("reason", reason)],
            );
            return Ok(());
        }
        Ok(Some(existing)) if existing.phase == BootstrapPhase::Rejected => {
            ctx.log(
                "rejection_preserved_existing_rejected",
                &[(
                    "prior_reason",
                    existing.rejection_reason.as_deref().unwrap_or("unknown"),
                )],
            );
            return Ok(());
        }
        Ok(Some(existing))
            if matches!(
                existing.phase,
                BootstrapPhase::Claimed | BootstrapPhase::Staged
            ) && !can_overwrite_in_progress_with_rejection(
                &existing,
                cfg,
                ctx.clock.now_unix(),
            ) =>
        {
            ctx.log(
                "rejection_preserved_existing_in_progress",
                &[("reason", reason)],
            );
            return Ok(());
        }
        Ok(existing) => existing,
        Err(StateError::Corrupt) => {
            ctx.log(
                "rejection_persist_failed",
                &[("reason", reason), ("detail", "corrupt_state_file")],
            );
            return Err("corrupt_state_file".into());
        }
        Err(StateError::Io(e)) => {
            let detail = format!("state_read_error:{}", e.kind());
            ctx.log(
                "rejection_persist_failed",
                &[("reason", reason), ("detail", &detail)],
            );
            return Err(detail);
        }
    };

    // Preserve coherent prior TTL-armed identity + expires + TTL ownership
    // together so a conflicting expired payload can never mix its own
    // machine_id/config_sha256/expires with the prior run's TTL evidence.
    let preserve_ttl = prev.as_ref().filter(|s| {
        s.ttl_scheduled
            && is_phase_eligible_for_ttl_override(s)
            && s.expires > 0
            && !s.machine_id.is_empty()
            && !s.config_sha256.is_empty()
            && !s.provider.is_empty()
    });
    let state = BootstrapState {
        machine_id: preserve_ttl
            .map(|s| s.machine_id.clone())
            .or_else(|| cfg.map(|c| c.machine_id.clone()))
            .unwrap_or_default(),
        config_sha256: preserve_ttl
            .map(|s| s.config_sha256.clone())
            .or_else(|| cfg.map(Config::fingerprint))
            .unwrap_or_default(),
        expires: preserve_ttl
            .map(|s| s.expires)
            .or_else(|| cfg.map(|c| c.expires))
            .unwrap_or(0),
        provider: preserve_ttl
            .map(|s| s.provider.clone())
            .or_else(|| cfg.map(|c| c.provider.clone()))
            .unwrap_or_default(),
        phase: BootstrapPhase::Rejected,
        owner_entrypoint: ctx.entry,
        owner_pid: ctx.sys.current_pid(),
        session_id: None,
        session_user: None,
        session_sid: None,
        spacesd_pid: None,
        spacesd_identity: None,
        ttl_scheduled: preserve_ttl.is_some(),
        ttl_shutdown_owned: preserve_ttl.is_some_and(|s| s.ttl_shutdown_owned),
        ttl_shutdown_boot_id: preserve_ttl.and_then(|s| s.ttl_shutdown_boot_id.clone()),
        takeover_reason: None,
        rejection_reason: Some(reason.to_string()),
        updated_at: ctx.clock.now_unix(),
    };
    write_state_atomic(&ctx.paths.state_file(), &state).map_err(|e| {
        let detail = match e {
            StateError::Corrupt => "state_serialize_error".to_string(),
            StateError::Io(io_err) => format!("state_write_error:{}", io_err.kind()),
        };
        ctx.log(
            "rejection_persist_failed",
            &[("reason", reason), ("detail", &detail)],
        );
        detail
    })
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

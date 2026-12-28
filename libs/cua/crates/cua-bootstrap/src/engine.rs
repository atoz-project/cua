// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Crash-safe bootstrap coordinator shared by `early`, `vminit`,
//! `launch-spacesd`, `tscon-recover`, and `expire-check`.

mod expiry;
mod handoff;
mod launcher;
mod rejection;

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Config, ConfigError, MAX_ENVELOPE_JSON_BYTES};
use crate::imds::{Adapter, MetadataFetch, MetadataSource};
use crate::log::MilestoneLogger;
use crate::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use crate::platform::{ShutdownError, TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};
use crate::session::{SessionProbe, VerifiedSession, select_disconnected_session};
use crate::state::{BootstrapPhase, read_state};

use handoff::coordinate_handoff;
use rejection::{permanent_rejection_with_persist, record_sticky_rejection};

pub use expiry::run_expire_check;
pub use launcher::{run_launch_spacesd, run_launch_spacesd_with_budgets};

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
    /// An unavailable or partial snapshot is an error, never evidence of absence.
    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>>;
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
    /// Arms the monotonic OS TTL shutdown backstop and distinguishes a freshly
    /// created project-owned countdown (`Scheduled`) from a pre-existing pending
    /// shutdown (`AlreadyScheduled`, Win32 `1190`).
    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> Result<TtlScheduleStatus, String>;
    fn run_tscon(&self, session_id: u32) -> Result<(), String>;
    fn shutdown_now(&self) -> Result<(), ShutdownError>;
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

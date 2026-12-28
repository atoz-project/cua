// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Serialize permanent rejection with launcher commits and preserve existing ownership.

use std::time::Duration;

use crate::config::Config;
use crate::state::{
    BootstrapPhase, BootstrapState, ExclusiveFileLock, StateError, read_state, write_state_atomic,
};

use super::expiry::is_phase_eligible_for_ttl_override;
use super::{BootstrapError, RunContext};

/// How a permanent live-process rejection persists sticky `Rejected` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StickyRejection {
    /// Leave `state.json` untouched (e.g., `HandedOff` recheck or unowned prewrite).
    None,
    /// Caller holds `bootstrap.lock` only; serialize with the narrow `spacesd-launcher.lock`.
    AcquireLauncherLock,
}

impl StickyRejection {
    pub(super) fn record(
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

pub(super) fn permanent_rejection_with_persist(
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

pub(super) fn persist_owned_permanent_rejection(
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

pub(super) fn acquire_launcher_lock_if_present(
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

pub(super) fn record_sticky_rejection(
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

pub(super) fn record_rejection_under_lock(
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

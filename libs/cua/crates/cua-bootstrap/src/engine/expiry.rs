// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! TTL countdown ownership, boot binding and the scheduled expiry check.

use crate::log::MilestoneLogger;
use crate::ops::{BootstrapPaths, ExpireDecision, evaluate_expire_check};
use crate::platform::{ShutdownError, TtlScheduleStatus};
use crate::state::{
    BootstrapPhase, BootstrapState, StateError, read_state, reject_if_reparse_or_symlink,
};

use super::{Clock, SystemOps};

#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnedTtlCountdown {
    Confirmed { machine_id: String },
    NotConfirmed(&'static str),
}

pub(super) fn resolve_ttl_shutdown_ownership(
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

pub(super) fn is_phase_eligible_for_ttl_override(state: &BootstrapState) -> bool {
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
            if err == ShutdownError::AlreadyScheduled {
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
            let err = err.to_string();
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

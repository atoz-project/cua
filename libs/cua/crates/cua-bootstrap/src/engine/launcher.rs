// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Interactive scheduled task. Wait outside the launcher lock and commit under it.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use crate::log::MilestoneLogger;
use crate::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LaunchedSpacesdRecord, LiveSpacesdProcess,
    ProcessIdentity, SpacesdMatchOutcome, build_spacesd_invocation, evaluate_expire_check,
    validate_live_spacesd,
};
use crate::session::{SessionProbe, detect_blocking_setup_ui};
use crate::state::{
    BootstrapPhase, BootstrapState, ExclusiveFileLock, StateError, read_launcher_record,
    read_state, reject_if_reparse_or_symlink, write_bytes_atomic,
};

use super::{Clock, LaunchBudgets, SystemOps};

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
    let retry_scan = || -> Result<(), String> {
        let elapsed = clock.monotonic_elapsed().saturating_sub(gate_start);
        let remaining = launch_budgets.desktop_wait_budget.saturating_sub(elapsed);
        if remaining.is_zero() {
            return Err("process_snapshot_unavailable".into());
        }
        clock.sleep(desktop_poll.min(remaining));
        Ok(())
    };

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
                LaunchStepOutcome::ScanUnavailable => retry_scan()?,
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
            LaunchStepOutcome::ScanUnavailable => {
                drop(launcher_lock);
                retry_scan()?;
            }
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
    ScanUnavailable,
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
    let Ok(live) = sys.list_live_spacesd_processes() else {
        return Ok(LaunchStepOutcome::ScanUnavailable);
    };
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

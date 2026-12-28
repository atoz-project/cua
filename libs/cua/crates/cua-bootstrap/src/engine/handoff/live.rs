// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Pin the process identity across launcher-record refresh, helper overlap and crash recovery.

use std::fs;
use std::time::Duration;

use crate::config::Config;
use crate::ops::{
    ExpireDecision, LiveSpacesdProcess, ProcessIdentity, SpacesdMatchOutcome,
    compute_shutdown_delay_secs, evaluate_expire_check, validate_live_spacesd,
};
use crate::session::{
    EXPECTED_SESSION_ACCOUNT, VerifiedSession, is_valid_local_sandbox_sid, normalize_account_name,
};
use crate::state::{
    BootstrapPhase, BootstrapState, ExclusiveFileLock, StateError, read_launcher_record,
    reject_if_reparse_or_symlink, write_state_atomic,
};

use super::{ensure_expires_file, wait_for_interactive_session};
use crate::engine::expiry::{is_phase_eligible_for_ttl_override, resolve_ttl_shutdown_ownership};
use crate::engine::rejection::{
    StickyRejection, acquire_launcher_lock_if_present, permanent_rejection_with_persist,
    persist_owned_permanent_rejection,
};
use crate::engine::{BootstrapError, BootstrapOutcome, RunContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmptySnapshotPolicy {
    ReturnNone,
    WaitUntilSpawn,
}

/// Unified outcome of bounded live `cua-spacesd` validation across coordinator gates.
pub(super) enum LiveCheck {
    None,
    Exact(LiveSpacesdProcess),
    Adopted(LiveSpacesdProcess),
}

enum RecordError {
    WrongIdentity { pid: u32, reason: &'static str },
    Permanent(&'static str),
    Transient(String),
}

pub(super) struct CoordinatorLiveExpectation<'a> {
    pub(super) expected_session_id: Option<u32>,
    pub(super) expected_owner_sid: Option<&'a str>,
    pub(super) event_prefix: &'a str,
    pub(super) sticky: StickyRejection,
    pub(super) empty_policy: EmptySnapshotPolicy,
}

/// A completed handoff uses its durable identity. In-progress launches follow
/// the launcher record, remembering its first value even if it later disappears.
enum RecordSource<'a> {
    HandedOff(Option<&'a ProcessIdentity>),
    Launcher(&'a mut Option<ProcessIdentity>),
}

impl RecordSource<'_> {
    fn refresh(
        &mut self,
        ctx: &RunContext<'_>,
        cfg: &Config,
        pinned: Option<&ProcessIdentity>,
    ) -> Result<Option<ProcessIdentity>, RecordError> {
        match self {
            Self::HandedOff(identity) => Ok(identity.cloned()),
            Self::Launcher(first) => read_validated_launcher_record(ctx, cfg, first, pinned),
        }
    }
}

/// Use one observation loop for normal handoff, crash recovery and the final
/// locked recheck. Only a complete scan can authorize absence or adoption.
/// The commit path re-acquires the launcher lock after every bounded wait.
fn observe(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    mut source: RecordSource<'_>,
    lock: &mut Option<ExclusiveFileLock>,
    commit_target: Option<&ProcessIdentity>,
) -> Result<LiveCheck, BootstrapError> {
    let start = ctx.clock.monotonic_elapsed();
    let budget = ctx.budgets.spacesd_spawn_wait_budget;
    let poll = ctx
        .budgets
        .spacesd_spawn_poll_interval
        .max(Duration::from_millis(1));
    let started_locked = lock.is_some();
    let mut pinned = commit_target.cloned();
    let mut logged_overlap = false;
    loop {
        // An unavailable initial snapshot proves nothing. Reacquire before
        // accepting an empty pre-write scan. Pinned helper overlap can settle
        // outside the lock because the commit path always rechecks it.
        let needs_lock = commit_target.is_some() || (started_locked && pinned.is_none());
        if needs_lock && lock.is_none() {
            *lock = acquire_launcher_lock_if_present(ctx)?;
        }
        let reject = |reason, event: &str, fields: &[(&str, &str)]| {
            let persist = expect.sticky.record(ctx, cfg, reason, lock);
            ctx.log(&format!("{}_{event}", expect.event_prefix), fields);
            permanent_rejection_with_persist(reason, persist)
        };
        let ensure_unexpired = || {
            if cfg.is_expired(ctx.clock.now_unix()) {
                Err(reject("expired", "expired", &[]))
            } else {
                Ok(())
            }
        };
        let mut refresh = |pin: Option<&ProcessIdentity>| {
            source
                .refresh(ctx, cfg, pin)
                .map_err(|e| record_error(ctx, cfg, expect, lock, e))
        };
        ensure_unexpired()?;
        let recorded = refresh(pinned.as_ref())?;
        let identity = recorded.as_ref().or(pinned.as_ref());
        let scan = ctx.sys.list_live_spacesd_processes();
        ensure_unexpired()?;
        let remaining = budget.saturating_sub(ctx.clock.monotonic_elapsed().saturating_sub(start));
        let observation = scan.map(|live| {
            validate_live_spacesd(
                &live,
                &ctx.paths.spacesd_exe,
                expect.expected_session_id,
                expect.expected_owner_sid,
                &cfg.machine_id,
                &ctx.paths.spacesd_data_dir,
                identity,
            )
        });
        match observation {
            Err(_) if remaining.is_zero() => {
                return Err(BootstrapError::Transient(
                    "process_snapshot_unavailable".into(),
                ));
            }
            Err(_) => {}
            Ok(SpacesdMatchOutcome::ExactMatch(p) | SpacesdMatchOutcome::AdoptedValid(p)) => {
                refresh(Some(&p.identity))?;
                ensure_unexpired()?;
                return Ok(if identity.is_some() {
                    LiveCheck::Exact(p)
                } else {
                    LiveCheck::Adopted(p)
                });
            }
            Ok(SpacesdMatchOutcome::TransientHelperOverlap {
                target,
                helper_pids,
            }) => {
                if !logged_overlap {
                    logged_overlap = true;
                    ctx.log(
                        &format!("{}_helper_overlap_wait", expect.event_prefix),
                        &[
                            ("spacesd_pid", &target.identity.pid.to_string()),
                            ("helper_count", &helper_pids.len().to_string()),
                        ],
                    );
                }
                if remaining.is_zero() {
                    return Err(reject(
                        "multiple_spacesd_instances",
                        "multiple_spacesd",
                        &[("count", &(helper_pids.len() + 1).to_string())],
                    ));
                }
                pinned.get_or_insert(target.identity);
            }
            Ok(SpacesdMatchOutcome::WrongIdentity { pid, reason }) => {
                return Err(record_error(
                    ctx,
                    cfg,
                    expect,
                    lock,
                    RecordError::WrongIdentity { pid, reason },
                ));
            }
            Ok(SpacesdMatchOutcome::MultipleInstances(pids)) => {
                return Err(reject(
                    "multiple_spacesd_instances",
                    "multiple_spacesd",
                    &[("count", &pids.len().to_string())],
                ));
            }
            Ok(SpacesdMatchOutcome::None) => {
                if identity.is_some() {
                    return Err(reject("handed_off_spacesd_exited", "spacesd_exited", &[]));
                }
                if expect.empty_policy == EmptySnapshotPolicy::ReturnNone {
                    if refresh(None)?.is_some() {
                        continue;
                    }
                    ensure_unexpired()?;
                    return Ok(LiveCheck::None);
                }
                if remaining.is_zero() {
                    return Err(BootstrapError::Transient(
                        "spacesd_process_did_not_start".into(),
                    ));
                }
            }
        }
        drop(lock.take());
        ctx.clock.sleep(poll.min(remaining));
    }
}

fn record_error(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    held_launcher_lock: &Option<ExclusiveFileLock>,
    err: RecordError,
) -> BootstrapError {
    match err {
        RecordError::WrongIdentity { pid, reason } => {
            let persist = expect.sticky.record(ctx, cfg, reason, held_launcher_lock);
            ctx.log(
                &format!("{}_wrong_spacesd_identity", expect.event_prefix),
                &[("pid", &pid.to_string()), ("reason", reason)],
            );
            permanent_rejection_with_persist(format!("spacesd_wrong_identity:{reason}"), persist)
        }
        RecordError::Permanent(code) => {
            let persist = expect.sticky.record(ctx, cfg, code, held_launcher_lock);
            permanent_rejection_with_persist(code, persist)
        }
        RecordError::Transient(detail) => BootstrapError::Transient(detail),
    }
}

fn read_validated_launcher_record(
    ctx: &RunContext<'_>,
    cfg: &Config,
    first_recorded: &mut Option<ProcessIdentity>,
    pinned: Option<&ProcessIdentity>,
) -> Result<Option<ProcessIdentity>, RecordError> {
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
                return Err(RecordError::Permanent(
                    "launcher_record_machine_id_mismatch",
                ));
            }
            if let Some(first) = first_recorded.as_ref()
                && !rec.identity.matches_normalized(first)
            {
                return Err(RecordError::WrongIdentity {
                    pid: first.pid,
                    reason: rec.identity.mismatch_reason(first),
                });
            }
            if let Some(pin) = pinned
                && !rec.identity.matches_normalized(pin)
            {
                return Err(RecordError::WrongIdentity {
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
                return Err(RecordError::WrongIdentity {
                    pid: first.pid,
                    reason: "recorded_identity_mismatch",
                });
            }
            Ok(None)
        }
        Err(StateError::Corrupt) => Err(RecordError::Permanent("corrupt_launcher_record")),
        Err(StateError::Io(e)) => Err(RecordError::Transient(format!(
            "launcher_record_read_error:{}",
            e.kind()
        ))),
    }
}

pub(super) fn converge_coordinator_with_launcher_record(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
) -> Result<LiveCheck, BootstrapError> {
    observe(
        ctx,
        cfg,
        expect,
        RecordSource::Launcher(&mut None),
        &mut None,
        None,
    )
}

pub(super) fn check_live_spacesd(
    ctx: &RunContext<'_>,
    cfg: &Config,
    expect: &CoordinatorLiveExpectation<'_>,
    recorded_identity: Option<&ProcessIdentity>,
) -> Result<LiveCheck, BootstrapError> {
    observe(
        ctx,
        cfg,
        expect,
        RecordSource::HandedOff(recorded_identity),
        &mut None,
        None,
    )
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
pub(super) fn check_pre_write_conflicts(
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
    // any side effect. `observe` validates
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
    let live_outcome = observe(
        ctx,
        cfg,
        &expect,
        RecordSource::Launcher(&mut first_recorded),
        &mut launcher_lock,
        None,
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

    if need_reverify {
        let commit = CoordinatorLiveExpectation {
            expected_session_id: Some(target.session_id),
            expected_owner_sid: Some(&target.session_sid),
            ..expect
        };
        verified_proc = match observe(
            ctx,
            cfg,
            &commit,
            RecordSource::Launcher(&mut first_recorded),
            &mut launcher_lock,
            Some(&verified_proc.identity),
        )? {
            LiveCheck::Exact(p) | LiveCheck::Adopted(p) => p,
            LiveCheck::None => unreachable!("pinned identities cannot yield an empty observation"),
        };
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
        &launcher_lock,
        ensure_expires_file(ctx.paths, cfg.expires, ctx.sys),
    )?;
    if !reconciled.ttl_scheduled {
        let delay = compute_shutdown_delay_secs(cfg.expires, ctx.clock.now_unix());
        let schedule_status = ctx
            .sys
            .schedule_ttl_shutdown(delay)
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

pub(super) fn wait_for_validated_spacesd(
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

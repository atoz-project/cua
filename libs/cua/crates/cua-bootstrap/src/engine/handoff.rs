// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Claim, stage and hand off one immutable configuration to the verified session.

mod live;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::config::{Config, redact_url};
use crate::ops::{
    BootstrapPaths, LaunchSpec, compute_shutdown_delay_secs, is_reserved_join_env_var,
};
use crate::session::{SessionProbeOutcome, VerifiedSession};
use crate::state::{
    BootstrapPhase, BootstrapState, ExclusiveFileLock, StateError, read_state,
    reject_if_reparse_or_symlink, write_bytes_atomic, write_state_atomic,
};

use super::expiry::{is_phase_eligible_for_ttl_override, resolve_ttl_shutdown_ownership};
use super::rejection::{
    StickyRejection, permanent_rejection_with_persist, persist_owned_permanent_rejection,
    record_rejection_under_lock,
};
use super::{BootstrapError, BootstrapOutcome, RunContext, SystemOps, config_error_code};
use live::{
    CoordinatorLiveExpectation, EmptySnapshotPolicy, LiveCheck, check_live_spacesd,
    check_pre_write_conflicts, converge_coordinator_with_launcher_record,
    wait_for_validated_spacesd,
};

pub(super) fn coordinate_handoff(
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
            .schedule_ttl_shutdown(delay)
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

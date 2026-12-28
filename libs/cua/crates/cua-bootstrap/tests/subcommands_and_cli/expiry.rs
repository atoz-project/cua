// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn expire_check_triggers_shutdown_only_at_or_past_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", NOW + 60)).unwrap();

    let sys = RecordingSys::new();
    let before = TestClock::new(NOW);
    assert!(matches!(
        run_expire_check(&paths, &sys, &before).unwrap(),
        ExpireDecision::NotDue { .. }
    ));
    assert!(!sys.shutdown_called.load(Ordering::Relaxed));

    let at_deadline = TestClock::new(NOW + 60);
    assert_eq!(
        run_expire_check(&paths, &sys, &at_deadline).unwrap(),
        ExpireDecision::Expired { expires: NOW + 60 }
    );
    assert!(sys.shutdown_called.load(Ordering::Relaxed));
}

#[test]
fn expire_check_propagates_scheduled_shutdown_error_and_refuses_symlinked_expires() {
    struct FailingShutdownSys {
        calls: AtomicU32,
        err: String,
    }
    impl SystemOps for FailingShutdownSys {
        fn current_pid(&self) -> u32 {
            std::process::id()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            Ok(USER_SID.into())
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            false
        }
        fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
            Ok(Vec::new())
        }
        fn ensure_secure_dir_system_only(&self, _path: &Path) -> Result<(), String> {
            Ok(())
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            _: &Path,
            _: &Path,
            _: &Path,
            _: &str,
        ) -> Result<(), String> {
            Ok(())
        }
        fn lock_system_only_file(&self, _path: &Path) -> Result<(), String> {
            Ok(())
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            Ok(())
        }
        fn register_tasks(
            &self,
            _: &BootstrapPaths,
            _: &VerifiedSession,
            _: u64,
        ) -> Result<(), String> {
            Ok(())
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            _: &SpacesdInvocation,
            _: u32,
            _: &str,
        ) -> Result<ProcessIdentity, String> {
            Err("unused".into())
        }
        fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<TtlScheduleStatus, String> {
            Ok(TtlScheduleStatus::Scheduled)
        }
        fn run_tscon(&self, _session_id: u32) -> Result<(), String> {
            Ok(())
        }
        fn shutdown_now(&self) -> Result<(), ShutdownError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(ShutdownError::Failed(self.err.clone()))
        }
    }

    // 1. When shutdown_now fails (e.g. ERROR_SHUTDOWN_IS_SCHEDULED 1190), expire-check
    //    must log the failure and return Err rather than falsely succeeding.
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", NOW + 60)).unwrap();

    let sys = FailingShutdownSys {
        calls: AtomicU32::new(0),
        err: "shutdown_now_blocked_by_scheduled_shutdown_1190".into(),
    };
    let at_deadline = TestClock::new(NOW + 60);
    let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
    assert_eq!(err, "shutdown_now_blocked_by_scheduled_shutdown_1190");
    assert_eq!(sys.calls.load(Ordering::Relaxed), 1);
    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert!(log.contains("event=ttl_expired"), "{log}");
    assert!(log.contains("event=ttl_shutdown_now_failed"), "{log}");

    // 2. Symlinked expires file is refused before reading or calling shutdown_now.
    #[cfg(unix)]
    {
        let dir2 = tempfile::tempdir().unwrap();
        let paths2 = BootstrapPaths::under_root(dir2.path());
        std::fs::create_dir_all(paths2.expires_file.parent().unwrap()).unwrap();
        let decoy = dir2.path().join("decoy-expires");
        std::fs::write(&decoy, format!("{}\n", NOW - 10)).unwrap();
        std::os::unix::fs::symlink(&decoy, &paths2.expires_file).unwrap();

        let sys2 = FailingShutdownSys {
            calls: AtomicU32::new(0),
            err: "must_not_be_called".into(),
        };
        let err2 = run_expire_check(&paths2, &sys2, &at_deadline).unwrap_err();
        assert!(err2.starts_with("expires_reparse:"), "{err2}");
        assert_eq!(sys2.calls.load(Ordering::Relaxed), 0);
    }
}

fn seed_expire_state(
    paths: &BootstrapPaths,
    phase: BootstrapPhase,
    expires: u64,
    ttl_scheduled: bool,
    ttl_shutdown_owned: bool,
    ttl_shutdown_boot_id: Option<&str>,
) {
    seed_expire_state_with_takeover(
        paths,
        phase,
        expires,
        ttl_scheduled,
        ttl_shutdown_owned,
        ttl_shutdown_boot_id,
        None,
    );
}

fn seed_expire_state_with_takeover(
    paths: &BootstrapPaths,
    phase: BootstrapPhase,
    expires: u64,
    ttl_scheduled: bool,
    ttl_shutdown_owned: bool,
    ttl_shutdown_boot_id: Option<&str>,
    takeover_reason: Option<&str>,
) {
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: "cloud-0123456789abcdef".into(),
            config_sha256: "a".repeat(64),
            expires,
            provider: "aliyun-ecs".into(),
            phase,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 100,
            session_id: Some(1),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: (phase == BootstrapPhase::HandedOff).then_some(5000),
            spacesd_identity: None,
            ttl_scheduled,
            ttl_shutdown_owned,
            ttl_shutdown_boot_id: ttl_shutdown_boot_id.map(str::to_string),
            takeover_reason: takeover_reason.map(str::to_string),
            rejection_reason: (phase == BootstrapPhase::Rejected).then(|| "prior_err".into()),
            updated_at: NOW,
        },
    )
    .unwrap();
}

#[test]
fn expire_check_overrides_1190_for_verified_expired_project_owned_countdown() {
    let deadline = NOW + 60;
    let at_deadline = TestClock::new(deadline);

    // 1. HandedOff, Staged, post-arm Rejected, and valid takeover-chain Claimed states with
    //    ttl_scheduled + ttl_shutdown_owned + matching current boot_id and expires all invoke
    //    the narrowed grace override after 1190.
    for (phase, takeover_reason) in [
        (BootstrapPhase::HandedOff, None),
        (BootstrapPhase::Staged, None),
        (BootstrapPhase::Rejected, None),
        (BootstrapPhase::Claimed, Some("takeover_after_staged")),
        (BootstrapPhase::Claimed, Some("takeover_after_claimed")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state_with_takeover(
            &paths,
            phase,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
            takeover_reason,
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        *sys.shutdown_override_result.lock().unwrap() = Ok(());

        let decision = run_expire_check(&paths, &sys, &at_deadline)
            .unwrap_or_else(|e| panic!("phase {phase:?} should override owned 1190: {e}"));
        assert_eq!(decision, ExpireDecision::Expired { expires: deadline });
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 1);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=ttl_expired"), "{log}");
        assert!(
            log.contains("event=ttl_shutdown_grace_override_attempt"),
            "{log}"
        );
        assert!(
            log.contains("event=ttl_shutdown_grace_override_ok"),
            "{log}"
        );
    }

    // 2. When grace override itself fails, expire-check MUST return that error and never succeed.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        *sys.shutdown_override_result.lock().unwrap() =
            Err("shutdown_override_privilege_not_held_1314".into());

        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, "shutdown_override_privilege_not_held_1314");
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 1);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=ttl_shutdown_now_failed"), "{log}");
        assert!(
            !log.contains("event=ttl_shutdown_grace_override_ok"),
            "{log}"
        );
    }

    // 3. Before deadline, neither shutdown_now nor override is invoked.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        let before = TestClock::new(deadline - 1);
        assert_eq!(
            run_expire_check(&paths, &sys, &before).unwrap(),
            ExpireDecision::NotDue {
                expires: deadline,
                remaining_secs: 1,
            }
        );
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn expire_check_refuses_1190_override_when_countdown_ownership_is_unproven() {
    use cua_bootstrap::platform::WIN_SHUTDOWN_BLOCKED_1190_ERR;

    let deadline = NOW + 60;
    let at_deadline = TestClock::new(deadline);

    enum DenyCase {
        MissingState,
        CorruptState,
        ExpiresMismatch,
        TtlNotScheduled,
        TtlNotOwned,
        BootIdMissing,
        CurrentBootIdUnavailable,
        RebootedBootIdMismatch,
        PhaseClaimed,
        PhaseClaimedBogusTakeoverReason,
        PhaseClaimedNonTakeoverReason,
        IncompleteIdentity,
    }

    for (case, expected_reason) in [
        (DenyCase::MissingState, "state_missing"),
        (DenyCase::CorruptState, "state_corrupt"),
        (DenyCase::ExpiresMismatch, "state_expires_mismatch"),
        (DenyCase::TtlNotScheduled, "ttl_not_scheduled"),
        (DenyCase::TtlNotOwned, "ttl_countdown_not_owned"),
        (DenyCase::BootIdMissing, "ttl_boot_id_missing"),
        (
            DenyCase::CurrentBootIdUnavailable,
            "current_boot_id_unavailable",
        ),
        (DenyCase::RebootedBootIdMismatch, "ttl_boot_id_mismatch"),
        (DenyCase::PhaseClaimed, "phase_not_eligible"),
        (
            DenyCase::PhaseClaimedBogusTakeoverReason,
            "phase_not_eligible",
        ),
        (
            DenyCase::PhaseClaimedNonTakeoverReason,
            "phase_not_eligible",
        ),
        (DenyCase::IncompleteIdentity, "state_identity_incomplete"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();

        let sys = RecordingSys::new();
        match case {
            DenyCase::MissingState => {}
            DenyCase::CorruptState => {
                std::fs::create_dir_all(&paths.state_dir).unwrap();
                std::fs::write(paths.state_file(), b"{not-json").unwrap();
            }
            DenyCase::ExpiresMismatch => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline + 10,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::TtlNotScheduled => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    false,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::TtlNotOwned => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    false,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::BootIdMissing => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    None,
                );
            }
            DenyCase::CurrentBootIdUnavailable => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
                *sys.boot_id.lock().unwrap() = None;
            }
            DenyCase::RebootedBootIdMismatch => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::HandedOff,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
                *sys.boot_id.lock().unwrap() = Some("fedcba9876543210fedcba9876543210".into());
            }
            DenyCase::PhaseClaimed => {
                seed_expire_state(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                );
            }
            DenyCase::PhaseClaimedBogusTakeoverReason => {
                seed_expire_state_with_takeover(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                    Some("bogus_reason"),
                );
            }
            DenyCase::PhaseClaimedNonTakeoverReason => {
                seed_expire_state_with_takeover(
                    &paths,
                    BootstrapPhase::Claimed,
                    deadline,
                    true,
                    true,
                    Some(TEST_BOOT_ID),
                    Some("crash_after_spacesd_start"),
                );
            }
            DenyCase::IncompleteIdentity => {
                std::fs::create_dir_all(&paths.state_dir).unwrap();
                write_state_atomic(
                    &paths.state_file(),
                    &BootstrapState {
                        machine_id: String::new(),
                        config_sha256: String::new(),
                        expires: deadline,
                        provider: "aliyun-ecs".into(),
                        phase: BootstrapPhase::Rejected,
                        owner_entrypoint: Entrypoint::Early,
                        owner_pid: 100,
                        session_id: None,
                        session_user: None,
                        session_sid: None,
                        spacesd_pid: None,
                        spacesd_identity: None,
                        ttl_scheduled: true,
                        ttl_shutdown_owned: true,
                        ttl_shutdown_boot_id: Some(TEST_BOOT_ID.into()),
                        takeover_reason: None,
                        rejection_reason: Some("bad_input".into()),
                        updated_at: NOW,
                    },
                )
                .unwrap();
            }
        }

        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_now_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            sys.shutdown_override_calls.load(Ordering::Relaxed),
            0,
            "override must NOT run for deny case {expected_reason}"
        );
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains(&format!("reason={expected_reason}")),
            "expected override refusal reason {expected_reason} in log: {log}"
        );
    }

    // Non-1190 error from shutdown_now must NEVER trigger grace override even with owned state.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        // Even a diagnostic with identical text is not proof of Win32 1190.
        for diagnostic in ["shutdown_now_exit_5", WIN_SHUTDOWN_BLOCKED_1190_ERR] {
            *sys.shutdown_now_result.lock().unwrap() =
                Err(ShutdownError::Failed(diagnostic.into()));
            let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
            assert_eq!(err, diagnostic);
            assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
        }
    }

    // Symlinked state.json refuses grace override fail-closed.
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        let decoy = dir.path().join("decoy-state.json");
        write_state_atomic(
            &decoy,
            &BootstrapState {
                machine_id: "cloud-0123456789abcdef".into(),
                config_sha256: "a".repeat(64),
                expires: deadline,
                provider: "aliyun-ecs".into(),
                phase: BootstrapPhase::HandedOff,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 100,
                session_id: Some(1),
                session_user: Some("sandbox".into()),
                session_sid: Some(USER_SID.into()),
                spacesd_pid: Some(5000),
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(TEST_BOOT_ID.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();
        std::os::unix::fs::symlink(&decoy, paths.state_file()).unwrap();

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        let err = run_expire_check(&paths, &sys, &at_deadline).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=state_file_reparse"),
            "{log}"
        );
    }

    // Wall clock stepping backward before override check refuses override.
    {
        struct SteppingBackClock {
            reads: AtomicU32,
            deadline: u64,
        }
        impl Clock for SteppingBackClock {
            fn now_unix(&self) -> u64 {
                if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                    self.deadline
                } else {
                    self.deadline - 5
                }
            }
            fn sleep(&self, _: Duration) {}
            fn monotonic_elapsed(&self) -> Duration {
                Duration::from_millis(1)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = BootstrapPaths::under_root(dir.path());
        std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.expires_file, format!("{deadline}\n")).unwrap();
        seed_expire_state(
            &paths,
            BootstrapPhase::HandedOff,
            deadline,
            true,
            true,
            Some(TEST_BOOT_ID),
        );

        let sys = RecordingSys::new();
        *sys.shutdown_now_result.lock().unwrap() = Err(ShutdownError::AlreadyScheduled);
        let clock = SteppingBackClock {
            reads: AtomicU32::new(0),
            deadline,
        };
        let err = run_expire_check(&paths, &sys, &clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.shutdown_override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=not_expired"),
            "{log}"
        );
    }
}

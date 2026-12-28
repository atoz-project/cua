// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn wall_clock_expiry_during_lock_or_session_wait_is_permanent_rejection_not_transient() {
    use cua_bootstrap::state::ExclusiveFileLock;

    struct AdvancingClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        step_now_on_sleep: u64,
    }
    impl Clock for AdvancingClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            self.elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed);
            self.now
                .fetch_add(self.step_now_on_sleep, Ordering::Relaxed);
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    let mut cfg = sample_config();
    cfg.expires = NOW + 10;
    let ud = cfg.user_data().unwrap();

    // 1. Expiry while waiting for bootstrap.lock -> PermanentRejection("expired"), NOT Transient("lock_wait_timeout").
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let _held = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let clock = AdvancingClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            step_now_on_sleep: 20,
        };
        let sys = FakeSystem::new(750, &paths, &cfg.machine_id);
        let sessions = ScriptedSessions::always_ready();
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(30);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &budgets).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Expiry while waiting for interactive session -> PermanentRejection("expired") AND sticky Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = AdvancingClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            step_now_on_sleep: 20,
        };
        let sys = FakeSystem::new(751, &paths, &cfg.machine_id);
        let not_ready = ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )]);
        let mut budgets = fast_budgets();
        budgets.session_wait_budget = Duration::from_secs(30);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready,
            &sys,
            &clock,
            &budgets,
        )
        .unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Even if clock is moved back or another entrypoint replays, sticky Rejected blocks launch.
        let earlier_clock = TestClock::new(NOW);
        let ready = ScriptedSessions::always_ready();
        let replay_err =
            run_vminit(&ud, &paths, &ready, &sys, &earlier_clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }
}

#[test]
fn owned_prewrite_conflicts_persist_sticky_rejected_and_unexpired_in_progress_survives_external_bad_input()
 {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Owned Staged takeover encountering machine-id conflict, expires mismatch/expired/corrupt,
    //    or live spacesd without staged machine-id must persist sticky Rejected so deleting the
    //    conflicting file cannot reopen registration.
    #[derive(Clone, Copy)]
    enum OwnedConflict {
        MachineIdMismatch,
        ExpiresMismatch,
        ExpiresExpired,
        ExpiresCorrupt,
        SpacesdWithoutStagedCreds,
    }
    for (kind, expected_code) in [
        (
            OwnedConflict::MachineIdMismatch,
            "existing_credentials_machine_id_mismatch",
        ),
        (OwnedConflict::ExpiresMismatch, "expires_file_mismatch"),
        (OwnedConflict::ExpiresExpired, "expired"),
        (OwnedConflict::ExpiresCorrupt, "expires_file_corrupt"),
        (
            OwnedConflict::SpacesdWithoutStagedCreds,
            "spacesd_running_without_staged_credentials",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(755, &paths, &cfg.machine_id);
        match kind {
            OwnedConflict::MachineIdMismatch => {
                std::fs::write(paths.machine_id_file(), "cloud-other00000000001").unwrap();
            }
            OwnedConflict::ExpiresMismatch => {
                std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires + 60)).unwrap();
            }
            OwnedConflict::ExpiresExpired => {
                std::fs::write(&paths.expires_file, format!("{}\n", NOW)).unwrap();
            }
            OwnedConflict::ExpiresCorrupt => {
                std::fs::write(&paths.expires_file, "not-a-timestamp\n").unwrap();
            }
            OwnedConflict::SpacesdWithoutStagedCreds => {
                std::fs::remove_file(paths.machine_id_file()).unwrap();
                let live = sys.make_live_proc(8300, &cfg.machine_id);
                sys.live_spacesd.lock().unwrap().push(live);
            }
        }

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Cleaning up the conflicting artifact must NOT bypass sticky Rejected.
        let _ = std::fs::write(paths.machine_id_file(), &cfg.machine_id);
        let _ = std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires));
        sys.live_spacesd.lock().unwrap().clear();
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }

    // 2. Valid unexpired Claimed state (e.g., after early transient session wait timeout)
    //    must NOT be clobbered by an unrelated/malformed vminit call; valid vminit still recovers!
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(756, &paths, &cfg.machine_id);
        let not_ready = ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )]);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut short_sess = fast_budgets();
        short_sess.session_wait_budget = Duration::from_millis(30);
        let err_early = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready,
            &sys,
            &clock,
            &short_sess,
        )
        .unwrap_err();
        assert!(matches!(err_early, BootstrapError::Transient(_)));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Claimed
        );

        // External bad stdin is rejected with PermanentRejection, but preserves unexpired Claimed state.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(757, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(757);
        let bad_err = run_vminit(
            "not-an-envelope",
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            bad_err,
            BootstrapError::PermanentRejection("vminit_missing_envelope".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Claimed
        );

        // Legitimate same-version vminit recovery succeeds cleanly!
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate vminit recovery succeeds after preserving unexpired Claimed");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }

    // 3. Expired Claimed state DOES transition to sticky Rejected when expired input arrives.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 555,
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
                updated_at: NOW,
            },
        )
        .unwrap();
        let expired_clock = TestClock::new(cfg.expires + 5);
        let sys = FakeSystem::new(758, &paths, &cfg.machine_id);
        let err = run_vminit(
            &ud,
            &paths,
            &sessions,
            &sys,
            &expired_clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
    }
}

#[test]
fn sticky_rejection_uses_full_lock_wait_budget_and_vminit_bytes_persists_invalid_stdin_and_metadata_exhausted_recovers()
 {
    use cua_bootstrap::engine::{MAX_VMINIT_STDIN_BYTES, run_vminit_bytes};
    use cua_bootstrap::state::ExclusiveFileLock;

    struct VirtualLockClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        release_after_ms: u64,
        held_lock: Mutex<Option<ExclusiveFileLock>>,
    }
    impl Clock for VirtualLockClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            let next = self
                .elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed)
                + d.as_millis() as u64;
            if next >= self.release_after_ms {
                let _ = self.held_lock.lock().unwrap().take();
            }
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. record_sticky_rejection waits beyond 5s up to configured lock_wait_budget (e.g. 10s).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let clock = VirtualLockClock {
            now: AtomicU64::new(NOW),
            elapsed_ms: AtomicU64::new(0),
            release_after_ms: 6_500, // > old hardcoded 5s cap, < 10s lock_wait_budget
            held_lock: Mutex::new(Some(guard)),
        };
        let sys = FakeSystem::new(760, &paths, &cfg.machine_id);
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_secs(10);

        let err =
            run_vminit("not-an-envelope", &paths, &sessions, &sys, &clock, &budgets).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("vminit_missing_envelope".into()),
            "sticky rejection must wait up to lock_wait_budget instead of truncating at 5s"
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("vminit_missing_envelope")
        );
    }

    // 2. run_vminit_bytes persists sticky Rejected for oversized and non-UTF-8 stdin so
    //    early entrypoint cannot bypass the rejection.
    for (bad_bytes, expected_code) in [
        (
            vec![b'a'; MAX_VMINIT_STDIN_BYTES + 1],
            "vminit_stdin_too_large",
        ),
        (vec![0xFF, 0xFE, 0xFD], "vminit_stdin_non_utf8"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(761, &paths, &cfg.machine_id);

        let err = run_vminit_bytes(&bad_bytes, &paths, &sessions, &sys, &clock, &fast_budgets())
            .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let early_err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            early_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(meta.calls, 0);
    }

    // 3. Legitimate same-version recovery: early exhausts transient IMDS retries ->
    //    returns Transient("metadata_retry_exhausted:...") without writing sticky Rejected,
    //    and vminit takes over cleanly via run_vminit_bytes.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(762, &paths, &cfg.machine_id);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::TransientError(
            "imds_connect_error:timed_out".into(),
        )]);
        let mut budgets = fast_budgets();
        budgets.metadata_retry_budget = Duration::from_millis(30);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::Transient(
                "metadata_retry_exhausted:imds_connect_error:timed_out".into()
            )
        );
        assert!(read_state(&paths.state_file()).unwrap().is_none());

        sys.pid.store(763, Ordering::Relaxed);
        let out = run_vminit_bytes(
            ud.as_bytes(),
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .expect("vminit must recover cleanly after early metadata_retry_exhausted");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn takeover_sticks_rejected_on_corrupt_or_mismatched_launcher_record_and_preserves_unowned_state() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Owned Staged takeover with corrupt or wrong-machine spacesd-proc.json must
    //    persist sticky Rejected so subsequent retries and external record removal
    //    cannot relaunch.
    for (bad_bytes, expected_code) in [
        (b"{not-json".to_vec(), "corrupt_launcher_record"),
        (
            serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: ProcessIdentity {
                    pid: 7885,
                    creation_time_100ns: 133_800_000_000_000_555,
                    exe_path: r"C:\Program Files\Cua\spacesd\cua-spacesd.exe".into(),
                    session_id: 1,
                    owner_sid: USER_SID.into(),
                },
                machine_id: "cloud-ffffffffffffffff".into(),
            })
            .unwrap(),
            "launcher_record_machine_id_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        write_bytes_atomic(&paths.launcher_record_file(), &bad_bytes).unwrap();
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(720, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_code));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert!(sys.ttl_delays.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "keep_original_staged_token"
        );

        let repeat_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            repeat_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Removing the bad launcher record externally must NOT allow a relaunch.
        std::fs::remove_file(paths.launcher_record_file()).unwrap();
        let after_removal_vminit =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            after_removal_vminit,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let after_removal_early = run_early(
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
            after_removal_early,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(meta.calls, 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Explicit persistence error propagation on first-read owned-takeover rejection
    //    (corrupt state.json observed during rejection write must surface, not silently drop).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let clock = TestClock::new(NOW + 5);
        let mut sys = FakeSystem::new(721, &paths, &cfg.machine_id);
        let state_file = paths.state_file();
        sys.on_owner_check = Some(Box::new(move || {
            std::fs::write(&state_file, b"{corrupt-state").unwrap();
        }));
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "corrupt_launcher_record:rejection_persist_failed:corrupt_state_file".into()
            )
        );
        assert_eq!(
            std::fs::read(paths.state_file()).unwrap(),
            b"{corrupt-state"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
    }

    // 3. Unowned prewrite (no state.json) must reject corrupt/mismatched launcher record
    //    WITHOUT creating state.json or clobbering existing credentials.
    for (bad_bytes, expected_code) in [
        (b"{not-json".to_vec(), "corrupt_launcher_record"),
        (
            serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: ProcessIdentity {
                    pid: 7886,
                    creation_time_100ns: 133_800_000_000_000_556,
                    exe_path: r"C:\Program Files\Cua\spacesd\cua-spacesd.exe".into(),
                    session_id: 1,
                    owner_sid: USER_SID.into(),
                },
                machine_id: "cloud-eeeeeeeeeeeeeeee".into(),
            })
            .unwrap(),
            "launcher_record_machine_id_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.relay_token_file(), "unowned_existing_token").unwrap();
        write_bytes_atomic(&paths.launcher_record_file(), &bad_bytes).unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(722, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_code.into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned prewrite rejection must leave absent state.json untouched"
        );
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "unowned_existing_token"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Foreign state.json (different machine_id) and valid HandedOff state remain untouched
    //    even when spacesd-proc.json is corrupt.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let mut foreign_cfg = sample_config();
        foreign_cfg.machine_id = "cloud-foreign00000001".into();
        seed_staged_state(&paths, &foreign_cfg);
        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(723, &paths, &cfg.machine_id);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("identity_or_config_mismatch".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Staged);
        assert_eq!(st.machine_id, "cloud-foreign00000001");
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(724, &paths, &cfg.machine_id);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );

        write_bytes_atomic(&paths.launcher_record_file(), b"{not-json").unwrap();
        let reused = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("valid HandedOff state must remain reusable");
        assert_eq!(
            reused,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::HandedOff
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn takeover_post_overlap_reacquire_rejects_lost_recorded_identity_and_preserves_no_record_adoption()
{
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::{ExclusiveFileLock, write_bytes_atomic};

    struct ReacquireHookClock {
        inner: TestClock,
        held_lock: Arc<Mutex<Option<ExclusiveFileLock>>>,
        remove_record_path: Option<PathBuf>,
        triggered: Arc<AtomicBool>,
    }

    impl Clock for ReacquireHookClock {
        fn now_unix(&self) -> u64 {
            self.inner.now_unix()
        }
        fn sleep(&self, d: Duration) {
            if let Some(guard) = self.held_lock.lock().unwrap().take() {
                if let Some(rec_path) = self.remove_record_path.as_ref() {
                    std::fs::remove_file(rec_path).unwrap();
                }
                self.triggered.store(true, Ordering::Release);
                drop(guard);
                return;
            }
            self.inner.sleep(d);
        }
        fn monotonic_elapsed(&self) -> Duration {
            self.inner.monotonic_elapsed()
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Previously recorded exact identity disappears during final launcher-lock
    //    re-acquire after transient helper overlap -> fail closed and stick Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(725, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(7890, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);
        write_bytes_atomic(
            &paths.launcher_record_file(),
            &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: parent.identity.clone(),
                machine_id: cfg.machine_id.clone(),
            })
            .unwrap(),
        )
        .unwrap();

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = ReacquireHookClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            remove_record_path: Some(paths.launcher_record_file()),
            triggered: Arc::clone(&triggered),
        };

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ => vec![parent.clone()],
            }
        });

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise record removal right before final commit lock re-acquire"
        );
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.spacesd_pid.is_none());
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        sys.clear_live_hook();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Genuine no-record adoption (no spacesd-proc.json ever written before crash)
    //    across transient helper overlap and final commit lock re-acquire still succeeds.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(726, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(7891, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = ReacquireHookClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            remove_record_path: None,
            triggered: Arc::clone(&triggered),
        };

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let parent_expected = parent.identity.clone();
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ => vec![parent.clone()],
            }
        });

        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("genuine no-record adoption must still succeed after overlap re-acquire");
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise final commit lock re-acquire"
        );
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 7891,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.spacesd_identity, Some(parent_expected));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn session_0_spacesd_rejects_without_double_registration_and_sticks_on_owned_takeover() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Unowned prewrite with live Session 0 cua-spacesd.exe -> PermanentRejection,
    //    no tasks registered, no launch, absent state untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(730, &paths, &cfg.machine_id);
        let mut s0_proc = sys.make_live_proc(8100, &cfg.machine_id);
        s0_proc.identity.session_id = 0;
        s0_proc.identity.owner_sid = "S-1-5-18".into();
        sys.live_spacesd.lock().unwrap().push(s0_proc);

        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let err = run_early(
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
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:session_0_process".into())
        );
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert!(read_state(&paths.state_file()).unwrap().is_none());
    }

    // 2. Owned Staged takeover with live Session 0 cua-spacesd.exe -> PermanentRejection
    //    AND sticky Rejected so subsequent retries cannot launch a second instance.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(731, &paths, &cfg.machine_id);
        let mut s0_proc = sys.make_live_proc(8101, &cfg.machine_id);
        s0_proc.identity.session_id = 0;
        s0_proc.identity.owner_sid = "S-1-5-18".into();
        sys.live_spacesd.lock().unwrap().push(s0_proc);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_wrong_identity:session_0_process".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("session_0_process"));
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Even if Session 0 process later exits, sticky rejection prevents relaunch.
        sys.live_spacesd.lock().unwrap().clear();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn claimed_and_untracked_takeover_enforces_target_session_owner_and_populates_session_user_for_tscon()
 {
    use cua_bootstrap::engine::run_tscon_recover;
    use cua_bootstrap::session::WtsSessionState;

    struct DisconnectedSandboxProbe;
    impl SessionProbe for DisconnectedSandboxProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::NotReady("disconnected".into())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            vec![WtsSessionInfo {
                session_id: 1,
                state: WtsSessionState::Disconnected,
                username: "sandbox".into(),
                domain: "WIN-HOST".into(),
            }]
        }
        fn local_computer_name(&self) -> Option<String> {
            Some("WIN-HOST".into())
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Post-session-wait check while state is Claimed: rogue process owned by
    //    Administrator (RID 500), another local user (RID 1002), or Session 2
    //    must fail closed and stick Rejected (never adopt).
    for (bad_sid, bad_session_id, expected_err) in [
        (
            "S-1-5-21-100-200-300-500",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (
            "S-1-5-21-100-200-300-1002",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (USER_SID, 2u32, "spacesd_wrong_identity:session_id_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "staged_token").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(740, &paths, &cfg.machine_id);
        let mut rogue = sys.make_live_proc(8200, &cfg.machine_id);
        rogue.identity.owner_sid = bad_sid.into();
        rogue.identity.session_id = bad_session_id;
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Call 1 is pre-Claimed check (empty); call 2 is post-session-wait check under Claimed.
            if call == 1 {
                Vec::new()
            } else {
                vec![rogue.clone()]
            }
        });
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Post-session-wait legitimate adoption under Claimed populates session_user
    //    so tscon-recover succeeds on RDP disconnect.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "staged_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(741, &paths, &cfg.machine_id);
        let valid_live = sys.make_live_proc(8201, &cfg.machine_id);
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call == 1 {
                Vec::new()
            } else {
                vec![valid_live.clone()]
            }
        });
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate Claimed post-session-wait adoption succeeds");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 8201,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.session_id, Some(1));
        assert_eq!(st.session_user.as_deref(), Some("sandbox"));
        assert_eq!(st.session_sid.as_deref(), Some(USER_SID));
        assert_eq!(
            run_tscon_recover(&paths, &DisconnectedSandboxProbe, &sys, &clock).unwrap(),
            Some(1),
            "tscon-recover must work after Claimed adoption"
        );
    }

    // 3. Untracked (no state.json) prewrite with live spacesd:
    //    (a) Administrator RID 500 rejected immediately;
    //    (b) Other local user RID 1002 or Session 2 rejected against verified sandbox session;
    //    (c) Valid sandbox process with staged machine-id adopted with session_user populated.
    for (bad_sid, bad_session_id, expected_err) in [
        (
            "S-1-5-21-100-200-300-500",
            1u32,
            "spacesd_wrong_identity:invalid_owner_sid",
        ),
        (
            "S-1-5-21-100-200-300-1002",
            1u32,
            "spacesd_wrong_identity:owner_sid_mismatch",
        ),
        (USER_SID, 2u32, "spacesd_wrong_identity:session_id_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "existing_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(742, &paths, &cfg.machine_id);
        let mut rogue = sys.make_live_proc(8202, &cfg.machine_id);
        rogue.identity.owner_sid = bad_sid.into();
        rogue.identity.session_id = bad_session_id;
        sys.live_spacesd.lock().unwrap().push(rogue);

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert!(read_state(&paths.state_file()).unwrap().is_none());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "existing_token_keep"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(paths.relay_token_file(), "existing_token_keep").unwrap();
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(743, &paths, &cfg.machine_id);
        let valid_live = sys.make_live_proc(8203, &cfg.machine_id);
        sys.live_spacesd.lock().unwrap().push(valid_live);

        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("legitimate untracked recovery adopts verified sandbox spacesd");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 8203,
            }
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert_eq!(st.session_id, Some(1));
        assert_eq!(st.session_user.as_deref(), Some("sandbox"));
        assert_eq!(st.session_sid.as_deref(), Some(USER_SID));
        assert_eq!(
            run_tscon_recover(&paths, &DisconnectedSandboxProbe, &sys, &clock).unwrap(),
            Some(1),
            "tscon-recover must work after untracked adoption"
        );
    }
}

#[test]
fn takeover_post_overlap_reacquire_rechecks_live_process_exit_and_duplicate() {
    use cua_bootstrap::state::ExclusiveFileLock;

    struct ReacquireClock {
        inner: TestClock,
        held_lock: Arc<Mutex<Option<ExclusiveFileLock>>>,
        triggered: Arc<AtomicBool>,
    }
    impl Clock for ReacquireClock {
        fn now_unix(&self) -> u64 {
            self.inner.now_unix()
        }
        fn sleep(&self, d: Duration) {
            if let Some(guard) = self.held_lock.lock().unwrap().take() {
                self.triggered.store(true, Ordering::Release);
                drop(guard);
                return;
            }
            self.inner.sleep(d);
        }
        fn monotonic_elapsed(&self) -> Duration {
            self.inner.monotonic_elapsed()
        }
    }

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    for expected_err in [
        "handed_off_spacesd_exited",
        "multiple_spacesd_instances",
        "expired",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let sys = FakeSystem::new(745, &paths, &cfg.machine_id);
        let parent = sys.make_live_proc(8250, &cfg.machine_id);
        let helper = make_bare_helper(&parent, 1);
        let dup = sys.make_live_proc(8259, &cfg.machine_id);

        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let triggered = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(ReacquireClock {
            inner: TestClock::new(NOW + 5),
            held_lock: Arc::clone(&held_lock),
            triggered: Arc::clone(&triggered),
        });
        let scan_clock = Arc::clone(&clock);

        let lock_path = paths.launcher_lock_file();
        let lock_slot = Arc::clone(&held_lock);
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            match poll {
                1 => vec![parent.clone(), helper.clone()],
                2 => {
                    let guard = ExclusiveFileLock::try_acquire(&lock_path)
                        .unwrap()
                        .expect("spacesd-launcher.lock must be free after overlap drop");
                    *lock_slot.lock().unwrap() = Some(guard);
                    vec![parent.clone()]
                }
                _ if expected_err == "expired" => {
                    scan_clock.inner.now.store(cfg.expires, Ordering::Relaxed);
                    vec![parent.clone()]
                }
                _ if expected_err == "multiple_spacesd_instances" => {
                    vec![parent.clone(), dup.clone()]
                }
                _ => Vec::new(),
            }
        });

        let err = run_vminit(
            &ud,
            &paths,
            &sessions,
            &sys,
            clock.as_ref(),
            &fast_budgets(),
        )
        .unwrap_err();
        assert!(
            triggered.load(Ordering::Acquire),
            "test must exercise lock re-acquire after overlap"
        );
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.spacesd_pid.is_none());
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn incomplete_snapshot_is_transient_and_never_consumes_a_staged_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    seed_staged_state(&paths, &cfg);
    let sys = FakeSystem::new(750, &paths, &cfg.machine_id);
    let clock = TestClock::new(NOW);
    let sessions = ScriptedSessions::always_ready();
    let ud = cfg.user_data().unwrap();
    let mut budgets = fast_budgets();
    budgets.spacesd_spawn_wait_budget = Duration::ZERO;
    sys.fail_next_scan.store(true, Ordering::Relaxed);
    let result = run_vminit(&ud, &paths, &sessions, &sys, &clock, &budgets);
    assert_eq!(
        result,
        Err(BootstrapError::Transient(
            "process_snapshot_unavailable".into()
        ))
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Staged
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    // A successful retry that reports no process must be under the same
    // launcher exclusion as the initial pre-write check.
    let lock = paths.launcher_lock_file();
    let mut first = true;
    sys.set_live_hook(move |rows| {
        if first {
            first = false;
            assert!(
                cua_bootstrap::state::ExclusiveFileLock::try_acquire(&lock)
                    .unwrap()
                    .is_none()
            );
        }
        rows
    });
    sys.fail_next_scan.store(true, Ordering::Relaxed);
    assert!(matches!(
        run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()),
        Ok(BootstrapOutcome::HandedOff { .. })
    ));
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
}

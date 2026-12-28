// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn persistent_overlap_true_duplicates_foreign_processes_and_expiry_fail_closed_without_relaunch() {
    #[derive(Clone, Copy)]
    enum OverlapScenario {
        PersistentHelper,
        TransientDuplicateJoin,
        TransientUnrelatedBare,
        TransientForeignExe,
        ExpireDuringHelper,
    }

    let cases = [
        (
            OverlapScenario::PersistentHelper,
            "multiple_spacesd_instances",
            false,
        ),
        (
            OverlapScenario::TransientDuplicateJoin,
            "multiple_spacesd_instances",
            true,
        ),
        (
            OverlapScenario::TransientUnrelatedBare,
            "multiple_spacesd_instances",
            true,
        ),
        (
            OverlapScenario::TransientForeignExe,
            "multiple_spacesd_instances",
            true,
        ),
        (OverlapScenario::ExpireDuringHelper, "expired", false),
    ];

    for (scenario, expected_reason, must_fail_first_poll) in cases {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let cfg = sample_config();
        let ud = cfg.user_data().unwrap();
        let clock = Arc::new(TestClock::new(NOW));
        let sys = FakeSystem::new(810, &paths, &cfg.machine_id);
        let post_spawn_polls = Arc::new(AtomicU32::new(0));
        let polls_for_hook = Arc::clone(&post_spawn_polls);
        let clock_for_hook = Arc::clone(&clock);
        let cfg_expires = cfg.expires;
        sys.set_live_hook(move |mut procs| {
            if procs.len() != 1 {
                return procs;
            }
            let poll = polls_for_hook.fetch_add(1, Ordering::Relaxed);
            let parent = procs[0].clone();
            match scenario {
                OverlapScenario::PersistentHelper => procs.push(make_bare_helper(&parent, 1)),
                OverlapScenario::TransientDuplicateJoin if poll == 0 => {
                    let mut dup = parent;
                    dup.identity.pid += 1;
                    dup.identity.creation_time_100ns += 50;
                    procs.push(dup);
                }
                OverlapScenario::TransientUnrelatedBare if poll == 0 => {
                    let mut unrelated = make_bare_helper(&parent, 1);
                    unrelated.parent_pid = Some(99999);
                    procs.push(unrelated);
                }
                OverlapScenario::TransientForeignExe if poll == 0 => {
                    let mut foreign = make_bare_helper(&parent, 1);
                    foreign.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
                    procs.push(foreign);
                }
                OverlapScenario::ExpireDuringHelper => {
                    if poll == 0 {
                        procs.push(make_bare_helper(&parent, 1));
                    } else {
                        // Expiry crossed right as the helper exits: must NEVER adopt!
                        clock_for_hook.now.store(cfg_expires, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
            procs
        });

        let sessions = ScriptedSessions::always_ready();
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut budgets = fast_budgets();
        budgets.spacesd_spawn_wait_budget = Duration::from_millis(60);

        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            clock.as_ref(),
            &budgets,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection(expected_reason.into())
        );
        assert_eq!(
            sys.start_task_calls.load(Ordering::Relaxed),
            1,
            "must never relaunch on overlap/conflict/expiry"
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(
            st.phase,
            BootstrapPhase::Rejected,
            "permanent spawn_wait rejection must durably write sticky Rejected"
        );
        assert!(st.spacesd_pid.is_none());
        if must_fail_first_poll {
            assert_eq!(
                post_spawn_polls.load(Ordering::Relaxed),
                1,
                "true duplicate / foreign / unrelated process must fail closed immediately on poll 1"
            );
        }

        // Subsequent vminit fallback MUST be blocked by sticky rejection even after the
        // conflicting process clears (no adoption, re-registration, credential overwrite, or relaunch).
        sys.clear_live_hook();
        clock.now.store(NOW + 1, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(811, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(811);
        let fallback_err =
            run_vminit(&ud, &paths, &sessions, &sys, clock.as_ref(), &budgets).unwrap_err();
        assert_eq!(
            fallback_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into()),
            "vminit fallback must not bypass permanent spawn_wait rejection"
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 1);
        assert_eq!(sys.ttl_delays.lock().unwrap().len(), 1);
    }
}

#[test]
fn takeover_and_handed_off_reuse_settle_transient_helper_and_reject_persistent_overlap() {
    let attach_helper_polls = |sys: &FakeSystem, helper_polls: u32| -> Arc<AtomicU32> {
        let polls_seen = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&polls_seen);
        sys.set_live_hook(move |mut procs| {
            if procs.len() == 1 && counter.fetch_add(1, Ordering::Relaxed) < helper_polls {
                let helper = make_bare_helper(&procs[0], 1);
                procs.push(helper);
            }
            procs
        });
        polls_seen
    };

    // 1. Staged takeover with transient probe child settles and adopts cleanly without relaunch.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    seed_staged_state(&paths1, &cfg);
    let clock = TestClock::new(NOW + 5);
    let sys1 = FakeSystem::new(666, &paths1, &cfg.machine_id);
    let live1 = sys1.make_live_proc(7777, &cfg.machine_id);
    sys1.live_spacesd.lock().unwrap().push(live1.clone());
    let polls_seen = attach_helper_polls(&sys1, 2);
    let sessions = ScriptedSessions::always_ready();

    let out = run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets())
        .expect("takeover settles once probe child exits");
    assert_eq!(
        out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys1.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        std::fs::read_to_string(paths1.relay_token_file()).unwrap(),
        "keep_original_staged_token"
    );
    assert_eq!(
        read_state(&paths1.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );

    // 2. Same-second HandedOff replay during multiple transient probe children settles and reuses cleanly,
    //    while persistent overlap or a transient true duplicate on HandedOff still fails closed.
    polls_seen.store(0, Ordering::Relaxed);
    let out_ho = run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets())
        .expect("handed_off reuse settles once probe child exits");
    assert_eq!(
        out_ho,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys1.start_task_calls.load(Ordering::Relaxed), 0);

    // Same-second HandedOff recheck with a real duplicate join fails closed immediately.
    let mut dup_live = live1.clone();
    dup_live.identity.pid = 7799;
    sys1.live_spacesd.lock().unwrap().push(dup_live);
    let err_ho_dup =
        run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        err_ho_dup,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    sys1.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with an inaccessible process fails closed immediately.
    sys1.live_spacesd.lock().unwrap().push(LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 7798,
            creation_time_100ns: 0,
            exe_path: String::new(),
            session_id: 1,
            owner_sid: String::new(),
        },
        parent_pid: None,
        bare_exe_cmdline: false,
        join_machine_id: None,
        join_data_dir: None,
    });
    let err_ho_inacc =
        run_vminit(&ud, &paths1, &sessions, &sys1, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        err_ho_inacc,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    sys1.live_spacesd.lock().unwrap().pop();

    // Same-second HandedOff recheck with persistent bare helper overlap fails closed at budget.
    let sys1_persist = FakeSystem::new(668, &paths1, &cfg.machine_id);
    sys1_persist.live_spacesd.lock().unwrap().push(live1);
    attach_helper_polls(&sys1_persist, u32::MAX);
    let mut short_ho_budgets = fast_budgets();
    short_ho_budgets.spacesd_spawn_wait_budget = Duration::from_millis(50);
    let err_ho_persist = run_vminit(
        &ud,
        &paths1,
        &sessions,
        &sys1_persist,
        &clock,
        &short_ho_budgets,
    )
    .unwrap_err();
    assert_eq!(
        err_ho_persist,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    assert_eq!(
        read_state(&paths1.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff,
        "failed handed_off recheck must never overwrite existing HandedOff state"
    );

    // 3. Staged takeover with persistent helper overlap fails closed quickly (no launcher-lock self-deadlock!).
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    seed_staged_state(&paths2, &cfg);
    let sys2 = FakeSystem::new(667, &paths2, &cfg.machine_id);
    let live2 = sys2.make_live_proc(7778, &cfg.machine_id);
    sys2.live_spacesd.lock().unwrap().push(live2);
    attach_helper_polls(&sys2, u32::MAX);
    let mut short_budgets = fast_budgets();
    short_budgets.spacesd_spawn_wait_budget = Duration::from_millis(60);
    short_budgets.lock_wait_budget = Duration::from_secs(5);
    let t0 = Instant::now();
    let err = run_vminit(&ud, &paths2, &sessions, &sys2, &clock, &short_budgets).unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "takeover rejection must not self-contend on spacesd-launcher.lock (elapsed {:?})",
        t0.elapsed()
    );
    assert_eq!(sys2.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        read_state(&paths2.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );
}

#[test]
fn overlap_parent_loss_or_identity_replacement_fails_closed_across_coordinator_paths() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Takeover (Staged, no spacesd-proc.json): overlap followed by parent exit,
    //    parent PID replacement, or PID reuse with new creation time must all fail closed
    //    without overwriting credentials, extending TTL, or relaunching.
    enum Transition {
        Exit,
        ReplacedPid,
        RecycledPidNewCreationTime,
    }
    for (transition, expected_err) in [
        (Transition::Exit, "handed_off_spacesd_exited"),
        (
            Transition::ReplacedPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (
            Transition::RecycledPidNewCreationTime,
            "spacesd_wrong_identity:recorded_creation_time_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let clock = TestClock::new(NOW + 5);
        let sys = FakeSystem::new(666, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7777, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let replacement = match transition {
            Transition::Exit => None,
            Transition::ReplacedPid => Some(sys.make_live_proc(8888, &cfg.machine_id)),
            Transition::RecycledPidNewCreationTime => {
                let mut recycled = parent_a.clone();
                recycled.identity.creation_time_100ns += 500;
                Some(recycled)
            }
        };
        let mut poll = 0u32;
        sys.set_live_hook(move |_| {
            poll += 1;
            if poll == 1 {
                vec![parent_a.clone(), helper.clone()]
            } else {
                replacement.clone().into_iter().collect()
            }
        });

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
        assert!(sys.ttl_delays.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.relay_token_file()).unwrap(),
            "keep_original_staged_token"
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        // Sticky rejection blocks subsequent retry cleanly.
        sys.clear_live_hook();
        let retry_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            retry_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 2. Prelaunch overlap followed by parent exit or replacement fails closed without launching.
    for (replace_parent, expected_err) in [
        (false, "handed_off_spacesd_exited"),
        (true, "spacesd_wrong_identity:recorded_identity_mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(670, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7800, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let parent_b = sys.make_live_proc(7899, &cfg.machine_id);
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Calls 1 & 2 are prewrite (before Claimed and after session wait);
            // calls 3 & 4 are prelaunch (right before start_spacesd_task).
            match call {
                1 | 2 => Vec::new(),
                3 => vec![parent_a.clone(), helper.clone()],
                _ if replace_parent => vec![parent_b.clone()],
                _ => Vec::new(),
            }
        });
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
        assert_eq!(err, BootstrapError::PermanentRejection(expected_err.into()));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 3. spawn_wait: overlap followed by parent exit fails closed IMMEDIATELY (no full-budget spin
    //    or Transient fallback) and blocks subsequent vminit.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(671, &paths, &cfg.machine_id);
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            if post_spawn_polls == 1 {
                let parent = base[0].clone();
                let helper = make_bare_helper(&parent, 1);
                vec![parent, helper]
            } else {
                Vec::new()
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut long_spawn_budget = fast_budgets();
        long_spawn_budget.spacesd_spawn_wait_budget = Duration::from_secs(2);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &long_spawn_budget,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "parent exit after overlap must fail closed immediately instead of spinning budget ({:?})",
            t0.elapsed()
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );

        sys.clear_live_hook();
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(672, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(672);
        let fallback_err =
            run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            fallback_err,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    }

    // 4. spawn_wait: overlap followed by replaced parent identity fails closed and sticks.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(673, &paths, &cfg.machine_id);
        let replacement = sys.make_live_proc(9500, &cfg.machine_id);
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            if post_spawn_polls == 1 {
                let parent = base[0].clone();
                let helper = make_bare_helper(&parent, 1);
                vec![parent, helper]
            } else {
                vec![replacement.clone()]
            }
        });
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
            BootstrapError::PermanentRejection(
                "spacesd_wrong_identity:recorded_identity_mismatch".into()
            )
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 5. spawn_wait: durable spacesd-proc.json recorded while process already exited fails
    //    closed immediately (never spins as Transient), whereas a true never-started task
    //    remains Transient so vminit can legitimately recover.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(674, &paths, &cfg.machine_id);
        sys.start_spawns_live.store(false, Ordering::Relaxed);
        let rec_path = paths.launcher_record_file();
        let recorded_proc = sys.make_live_proc(9600, &cfg.machine_id);
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call == 4 {
                // First spawn_wait poll: launcher recorded its spawned identity, then daemon exited.
                let bytes = serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                    identity: recorded_proc.identity.clone(),
                    machine_id: mid.clone(),
                })
                .unwrap();
                write_bytes_atomic(&rec_path, &bytes).unwrap();
            }
            Vec::new()
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut long_spawn_budget = fast_budgets();
        long_spawn_budget.spacesd_spawn_wait_budget = Duration::from_secs(2);
        let t0 = Instant::now();
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &long_spawn_budget,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 6. Legitimate transient no-spawn (no launcher record, no overlap observed) still
    //    returns Transient and stays Staged so vminit can recover cleanly.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(675, &paths, &cfg.machine_id);
        sys.start_spawns_live.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let mut short_spawn = fast_budgets();
        short_spawn.spacesd_spawn_wait_budget = Duration::from_millis(40);
        let err = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &short_spawn,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BootstrapError::Transient("spacesd_process_did_not_start".into())
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Staged
        );

        // Vminit recovers cleanly once the task can spawn.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(676, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(676);
        sys.start_spawns_live.store(true, Ordering::Relaxed);
        let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
            .expect("vminit recovers after legitimate transient no-spawn");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 9000,
            }
        );
    }
}

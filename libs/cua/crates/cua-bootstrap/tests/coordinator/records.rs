// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

fn normalized_exe_variant(path: &str) -> String {
    format!(
        r"\\?\{}",
        path.strip_prefix(r"\\?\")
            .unwrap_or(path)
            .replace('\\', "/")
            .to_ascii_lowercase()
    )
}

#[test]
fn normalized_exe_and_sid_in_launcher_record_succeed_across_spawn_wait_and_reuse() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(680, &paths, &cfg.machine_id);
    let rec_path = paths.launcher_record_file();
    let mid = cfg.machine_id.clone();
    let mut wrote_record = false;
    sys.set_live_hook(move |base| {
        if base.len() == 1 && !wrote_record {
            wrote_record = true;
            // Write spacesd-proc.json with \\?\ prefix, lowercase/forward-slash exe path,
            // and lowercase SID while live process reports canonical casing.
            let mut rec_id = base[0].identity.clone();
            rec_id.exe_path = normalized_exe_variant(&rec_id.exe_path);
            rec_id.owner_sid = rec_id.owner_sid.to_ascii_lowercase();
            write_bytes_atomic(
                &rec_path,
                &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                    identity: rec_id,
                    machine_id: mid.clone(),
                })
                .unwrap(),
            )
            .unwrap();
        }
        base
    });
    let sessions = ScriptedSessions::always_ready();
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
    .expect("spawn_wait must normalize exe path prefix/case/slash and SID case against spacesd-proc.json");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );

    // Subsequent vminit reuse also succeeds when state.json stores a normalized-variant
    // exe/SID and the live process reports \\?\ + lowercase exe path with valid uppercase SID.
    sys.clear_live_hook();
    {
        let mut st = read_state(&paths.state_file()).unwrap().unwrap();
        st.session_sid = Some(USER_SID.to_ascii_lowercase());
        if let Some(id) = st.spacesd_identity.as_mut() {
            id.owner_sid = USER_SID.to_ascii_lowercase();
        }
        write_state_atomic(&paths.state_file(), &st).unwrap();
        let mut live = sys.live_spacesd.lock().unwrap();
        live[0].identity.exe_path = normalized_exe_variant(&live[0].identity.exe_path);
    }
    let reused = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("handed_off reuse must normalize exe path and recorded SID case");
    assert_eq!(
        reused,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );

    // Non-normalized fields and strict live SID validation remain fail-closed.
    {
        let mut live = sys.live_spacesd.lock().unwrap();
        live[0].identity.creation_time_100ns += 1;
    }
    let drift_err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert_eq!(
        drift_err,
        BootstrapError::PermanentRejection(
            "spacesd_wrong_identity:recorded_creation_time_mismatch".into()
        )
    );
}

#[test]
fn prelaunch_and_spawn_wait_refresh_launcher_record_across_empty_change_loss_and_conflict() {
    use cua_bootstrap::ops::LaunchedSpacesdRecord;
    use cua_bootstrap::state::write_bytes_atomic;

    let write_rec = |paths: &BootstrapPaths, identity: &ProcessIdentity, machine_id: &str| {
        write_bytes_atomic(
            &paths.launcher_record_file(),
            &serde_json::to_vec_pretty(&LaunchedSpacesdRecord {
                identity: identity.clone(),
                machine_id: machine_id.to_string(),
            })
            .unwrap(),
        )
        .unwrap();
    };

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Prelaunch: existing spacesd-proc.json with exited PID -> fail closed WITHOUT calling start_spacesd_task.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(681, &paths, &cfg.machine_id);
        let rec_proc = sys.make_live_proc(7800, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            // Calls 1 & 2 are prewrite; call 3 is prelaunch (after Staged + register_tasks).
            if call == 3 {
                write_rec(&paths_h, &rec_proc.identity, &mid);
            }
            Vec::new()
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
            BootstrapError::PermanentRejection("handed_off_spacesd_exited".into())
        );
        assert_eq!(
            sys.start_task_calls.load(Ordering::Relaxed),
            0,
            "prelaunch must not retrigger start_spacesd_task when spacesd-proc.json already exited"
        );
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 2. Prelaunch: existing spacesd-proc.json (PID A) conflicts with running PID B -> reject, never adopt B.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(682, &paths, &cfg.machine_id);
        let rec_a = sys.make_live_proc(7800, &cfg.machine_id);
        let live_b = sys.make_live_proc(7899, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call < 3 {
                Vec::new()
            } else {
                if call == 3 {
                    write_rec(&paths_h, &rec_a.identity, &mid);
                }
                vec![live_b.clone()]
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
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected
        );
    }

    // 3. Prelaunch: empty spacesd-proc.json at first during 6-helper overlap, then normalized
    //    record matching parent appears -> settles and adopts cleanly with zero retrigger.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(683, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7810, &cfg.machine_id);
        let mut norm_a = parent_a.identity.clone();
        norm_a.exe_path = normalized_exe_variant(&norm_a.exe_path);
        norm_a.owner_sid = norm_a.owner_sid.to_ascii_lowercase();
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    let mut snap = vec![parent_a.clone()];
                    for offset in 1..=6u32 {
                        snap.push(make_bare_helper(&parent_a, offset));
                    }
                    snap
                }
                _ => {
                    write_rec(&paths_h, &norm_a, &mid);
                    vec![parent_a.clone()]
                }
            }
        });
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
        .expect("prelaunch adopts parent once 6 helpers exit and normalized record appears");
        assert_eq!(
            out,
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid: 7810,
            }
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Prelaunch: empty at first during overlap, then conflicting/corrupt/wrong-machine record
    //    appears OR an initially valid record changes/vanishes mid-overlap -> fail closed, stick Rejected.
    #[derive(Clone, Copy)]
    enum RecordMutation {
        EmptyThenWrongPid,
        EmptyThenCorrupt,
        EmptyThenWrongMachine,
        ValidThenChangedPid,
        ValidThenDeleted,
    }
    for (mutation, expected_err) in [
        (
            RecordMutation::EmptyThenWrongPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (RecordMutation::EmptyThenCorrupt, "corrupt_launcher_record"),
        (
            RecordMutation::EmptyThenWrongMachine,
            "launcher_record_machine_id_mismatch",
        ),
        (
            RecordMutation::ValidThenChangedPid,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
        (
            RecordMutation::ValidThenDeleted,
            "spacesd_wrong_identity:recorded_identity_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(684, &paths, &cfg.machine_id);
        let parent_a = sys.make_live_proc(7820, &cfg.machine_id);
        let helper = make_bare_helper(&parent_a, 1);
        let other_b = sys.make_live_proc(7829, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    if matches!(
                        mutation,
                        RecordMutation::ValidThenChangedPid | RecordMutation::ValidThenDeleted
                    ) {
                        write_rec(&paths_h, &parent_a.identity, &mid);
                    }
                    vec![parent_a.clone(), helper.clone()]
                }
                _ => {
                    match mutation {
                        RecordMutation::EmptyThenWrongPid | RecordMutation::ValidThenChangedPid => {
                            write_rec(&paths_h, &other_b.identity, &mid);
                        }
                        RecordMutation::EmptyThenCorrupt => {
                            write_bytes_atomic(&paths_h.launcher_record_file(), b"{not-json")
                                .unwrap();
                        }
                        RecordMutation::EmptyThenWrongMachine => {
                            write_rec(&paths_h, &parent_a.identity, "cloud-ffffffffffffffff");
                        }
                        RecordMutation::ValidThenDeleted => {
                            let _ = std::fs::remove_file(paths_h.launcher_record_file());
                        }
                    }
                    vec![parent_a.clone()]
                }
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

    // 5. spawn_wait: record starts empty during overlap, appears matching, then vanishes before settle -> reject.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(685, &paths, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut post_spawn_polls = 0u32;
        sys.set_live_hook(move |base| {
            if base.len() != 1 {
                return base;
            }
            post_spawn_polls += 1;
            let parent = base[0].clone();
            match post_spawn_polls {
                1 => vec![parent.clone(), make_bare_helper(&parent, 1)],
                2 => {
                    write_rec(&paths_h, &parent.identity, &mid);
                    vec![parent.clone(), make_bare_helper(&parent, 2)]
                }
                _ => {
                    let _ = std::fs::remove_file(paths_h.launcher_record_file());
                    vec![parent]
                }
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

    // 6. Prelaunch race: spacesd-proc.json appears right as live snapshot returns empty:
    //    if daemon is now running -> adopts with 0 start_spacesd_task calls;
    //    if daemon already exited -> fails closed with 0 start_spacesd_task calls.
    for daemon_still_running in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(686, &paths, &cfg.machine_id);
        let spawned = sys.make_live_proc(7830, &cfg.machine_id);
        let paths_h = paths.clone();
        let mid = cfg.machine_id.clone();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            match call {
                1 | 2 => Vec::new(),
                3 => {
                    // Concurrent AtLogOn launcher writes spacesd-proc.json right as call 3 returns empty.
                    write_rec(&paths_h, &spawned.identity, &mid);
                    Vec::new()
                }
                _ if daemon_still_running => vec![spawned.clone()],
                _ => Vec::new(),
            }
        });
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
        let res = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        );
        assert_eq!(
            sys.start_task_calls.load(Ordering::Relaxed),
            0,
            "prelaunch must observe concurrently written spacesd-proc.json before triggering task"
        );
        if daemon_still_running {
            assert_eq!(
                res,
                Ok(BootstrapOutcome::HandedOff {
                    session_id: 1,
                    spacesd_pid: 7830,
                })
            );
        } else {
            assert_eq!(
                res,
                Err(BootstrapError::PermanentRejection(
                    "handed_off_spacesd_exited".into()
                ))
            );
            assert_eq!(
                read_state(&paths.state_file()).unwrap().unwrap().phase,
                BootstrapPhase::Rejected
            );
        }
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn owned_staging_and_expires_permanent_rejections_persist_sticky_rejected() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW);

    #[derive(Clone, Copy)]
    enum StageFault {
        SecureSpacesdDirs,
        RelockSpacesdDirs,
        LockExpiresAcl,
        TamperedExpiresDuringStaging,
    }

    for (fault, expected_reason) in [
        (
            StageFault::SecureSpacesdDirs,
            "secure_spacesd_dirs:reparse_point_refused",
        ),
        (
            StageFault::RelockSpacesdDirs,
            "relock_spacesd_dirs:untrusted_path_owner_refused",
        ),
        (
            StageFault::LockExpiresAcl,
            "lock_expires_acl:set_security_info_failed_5",
        ),
        (
            StageFault::TamperedExpiresDuringStaging,
            "expires_file_mismatch",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let sys = FakeSystem::new(810, &paths, &cfg.machine_id);
        match fault {
            StageFault::SecureSpacesdDirs => {
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(|call| {
                    if call == 1 {
                        Err("reparse_point_refused".into())
                    } else {
                        Ok(())
                    }
                }));
            }
            StageFault::RelockSpacesdDirs => {
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(|call| {
                    if call == 2 {
                        Err("untrusted_path_owner_refused".into())
                    } else {
                        Ok(())
                    }
                }));
            }
            StageFault::LockExpiresAcl => {
                *sys.lock_file_hook.lock().unwrap() =
                    Some(Box::new(|_| Err("set_security_info_failed_5".into())));
            }
            StageFault::TamperedExpiresDuringStaging => {
                let expires_path = paths.expires_file.clone();
                let tampered = cfg.expires + 120;
                *sys.spacesd_acl_hook.lock().unwrap() = Some(Box::new(move |call| {
                    if call == 2 {
                        std::fs::write(&expires_path, format!("{tampered}\n")).unwrap();
                    }
                    Ok(())
                }));
            }
        }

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
            BootstrapError::PermanentRejection(expected_reason.into())
        );

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some(expected_reason));
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        // Clearing the fault and replaying via vminit must remain blocked by sticky Rejected.
        *sys.spacesd_acl_hook.lock().unwrap() = None;
        *sys.lock_file_hook.lock().unwrap() = None;
        let _ = std::fs::remove_file(&paths.expires_file);
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    }

    // Missing cua-spacesd.exe: sticks Rejected when state is already owned, stays unowned when absent.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::remove_file(&paths.spacesd_exe).unwrap();
        let sys = FakeSystem::new(811, &paths, &cfg.machine_id);
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_binary_missing".into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned spacesd_binary_missing must not create state.json"
        );
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        std::fs::remove_file(&paths.spacesd_exe).unwrap();
        let sys = FakeSystem::new(812, &paths, &cfg.machine_id);
        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("spacesd_binary_missing".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("spacesd_binary_missing")
        );
    }
}

#[test]
fn takeover_adoption_ensure_expires_permanent_rejection_sticks_only_when_state_is_owned() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW + 5);

    // 1. Owned Staged takeover adopting live spacesd when ensure_expires_file fails with
    //    lock_expires_acl (while commit launcher lock is held) MUST persist sticky Rejected
    //    without deadlocking and block subsequent replay.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        std::fs::remove_file(&paths.expires_file).unwrap();

        let sys = FakeSystem::new(820, &paths, &cfg.machine_id);
        let live = sys.make_live_proc(9201, &cfg.machine_id);
        sys.live_spacesd.lock().unwrap().push(live);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("lock_expires_acl:reparse_point_refused".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(
            st.rejection_reason.as_deref(),
            Some("lock_expires_acl:reparse_point_refused")
        );

        *sys.lock_file_hook.lock().unwrap() = None;
        let replay = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            replay,
            BootstrapError::PermanentRejection("prior_rejection_sticky".into())
        );
    }

    // 2. Unowned pre-marker adoption (state.json absent) encountering the same ensure_expires_file
    //    PermanentRejection MUST keep state.json absent (never fabricate or overwrite unowned state).
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();

        let sys = FakeSystem::new(821, &paths, &cfg.machine_id);
        let live = sys.make_live_proc(9202, &cfg.machine_id);
        sys.live_spacesd.lock().unwrap().push(live);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("lock_expires_acl:reparse_point_refused".into())
        );
        assert!(
            read_state(&paths.state_file()).unwrap().is_none(),
            "unowned prewrite adoption failure must not create or overwrite state.json"
        );
    }

    // 3. Conflicting incoming identity MUST preserve existing owned Staged state untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        seed_staged_state(&paths, &cfg);
        let original = read_state(&paths.state_file()).unwrap().unwrap();

        let mut other = sample_config();
        other.machine_id = "cloud-other00000000009".into();
        let other_ud = other.user_data().unwrap();
        let sys = FakeSystem::new(822, &paths, &other.machine_id);
        *sys.lock_file_hook.lock().unwrap() =
            Some(Box::new(|_| Err("reparse_point_refused".into())));

        let err =
            run_vminit(&other_ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
        assert_eq!(
            err,
            BootstrapError::PermanentRejection("identity_or_config_mismatch".into())
        );
        assert_eq!(read_state(&paths.state_file()).unwrap().unwrap(), original);
    }
}

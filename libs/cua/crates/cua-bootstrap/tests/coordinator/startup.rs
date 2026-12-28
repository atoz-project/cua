// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn unconfigured_clone_exits_quietly_without_state_or_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(100, &paths, "unused");
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Absent]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .expect("absent userdata is quiet no-op");

    assert_eq!(out, BootstrapOutcome::NoConfig);
    assert!(!paths.state_file().exists());
    assert!(!paths.relay_token_file().exists());
    assert!(!paths.expires_file.exists());
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn imds_channel_unavailable_405_does_not_poison_vminit_takeover() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(105, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::ChannelUnavailable(
        "imds_token_unavailable_http_405".into(),
    )]);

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
    assert!(
        matches!(err, BootstrapError::Transient(_)),
        "expected non-sticky Transient for IMDS channel unavailability, got {err:?}"
    );
    assert_eq!(
        meta.calls, 1,
        "must not retry or downgrade IMDSv2 after 405"
    );
    assert!(
        read_state(&paths.state_file()).unwrap().is_none(),
        "IMDS 405 must not write sticky Rejected state"
    );

    // Independent delivery via Vminit stdin with valid same-version config succeeds!
    sys.pid.store(205, Ordering::Relaxed);
    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit must take over cleanly after IMDS 405");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
}

#[test]
fn early_postpones_on_blocking_setup_ui_then_hands_off_and_vminit_reuses() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(101, &paths, &cfg.machine_id);

    let mut meta = ScriptedMetadata::new(vec![
        MetadataFetch::TransientError("imds_connect_error".into()),
        MetadataFetch::Present(ud.clone()),
    ]);
    // Postpones while WWAHost setup privacy UI is active, then hands off once cleared.
    let sessions = ScriptedSessions::sequence(vec![
        SessionProbeOutcome::BlockingSetupUi("wwahost_setup_host".into()),
        SessionProbeOutcome::NotReady("explorer_not_running".into()),
        SessionProbeOutcome::Ready(verified_session()),
    ]);

    let early_out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .expect("early bootstrap succeeds once blocking setup UI clears");
    assert_eq!(
        early_out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    let st = read_state(&paths.state_file()).unwrap().unwrap();
    assert!(st.spacesd_identity.is_some());
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);

    // Vminit arrives later with exact same UserData -> reuses validated durable ProcessIdentity.
    sys.pid.store(202, Ordering::Relaxed);
    let vminit_out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit reuses existing handoff");
    assert_eq!(
        vminit_out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.ttl_delays.lock().unwrap().len(), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn vminit_takes_over_after_early_transient_blocking_setup_ui_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(101, &paths, &cfg.machine_id);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let blocked = ScriptedSessions::sequence(vec![SessionProbeOutcome::BlockingSetupUi(
        "wwahost_setup_host".into(),
    )]);

    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &blocked,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err, BootstrapError::Transient(_)), "{err:?}");
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

    // Early process exited; now vminit runs when setup UI has cleared.
    sys.alive_pids.lock().unwrap().clear();
    sys.pid.store(202, Ordering::Relaxed);
    sys.alive_pids.lock().unwrap().push(202);
    let ready = ScriptedSessions::always_ready();
    let out = run_vminit(&ud, &paths, &ready, &sys, &clock, &fast_budgets())
        .expect("vminit takes over cleanly");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn pre_marker_crash_adopts_validated_process_and_rejects_wrong_identity_or_multiples() {
    // 1. Valid 5-factor live process -> adopted into HandedOff without clobbering secrets or TTL.
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::create_dir_all(&paths.spacesd_dir).unwrap();
    std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
    std::fs::write(paths.relay_token_file(), "original_staged_token_keep_me").unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();

    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: cfg.machine_id.clone(),
            config_sha256: cfg.fingerprint(),
            expires: cfg.expires,
            provider: cfg.provider.clone(),
            phase: BootstrapPhase::Staged,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 555,
            session_id: Some(1),
            session_user: Some("sandbox".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: None,
            spacesd_identity: None,
            ttl_scheduled: true,
            ttl_shutdown_owned: true,
            ttl_shutdown_boot_id: None,
            takeover_reason: None,
            rejection_reason: None,
            updated_at: NOW,
        },
    )
    .unwrap();

    let clock = TestClock::new(NOW + 120);
    let sys = FakeSystem::new(666, &paths, &cfg.machine_id);
    let live_proc = sys.make_live_proc(7777, &cfg.machine_id);
    sys.live_spacesd.lock().unwrap().push(live_proc.clone());
    let sessions = ScriptedSessions::always_ready();

    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("takeover adopts fully validated live spacesd");
    assert_eq!(
        out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7777,
        }
    );
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys.ttl_delays.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(paths.relay_token_file()).unwrap(),
        "original_staged_token_keep_me"
    );
    let st = read_state(&paths.state_file()).unwrap().unwrap();
    assert_eq!(st.phase, BootstrapPhase::HandedOff);
    assert_eq!(st.spacesd_identity, Some(live_proc.identity));

    // 2. Wrong-identity spacesd (different --machine-id) with NO state.json ->
    // fails closed BEFORE overwriting existing relay-token, registering tasks, or scheduling shutdown!
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    std::fs::create_dir_all(&paths2.spacesd_dir).unwrap();
    std::fs::write(
        paths2.relay_token_file(),
        "existing_valid_relay_token_keep_me",
    )
    .unwrap();
    std::fs::write(paths2.machine_id_file(), "cloud-wrong-instance").unwrap();
    let sys2 = FakeSystem::new(667, &paths2, &cfg.machine_id);
    let rogue = sys2.make_live_proc(8888, "cloud-wrong-instance");
    sys2.live_spacesd.lock().unwrap().push(rogue);
    let err = run_vminit(&ud, &paths2, &sessions, &sys2, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err, BootstrapError::PermanentRejection(_)),
        "{err:?}"
    );
    assert_eq!(sys2.start_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys2.register_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys2.ttl_delays.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(paths2.relay_token_file()).unwrap(),
        "existing_valid_relay_token_keep_me",
        "conflicting live spacesd must never clobber existing relay-token"
    );
    assert!(
        read_state(&paths2.state_file()).unwrap().is_none(),
        "conflict with no prior state file must leave state untouched"
    );

    // 3. Even when machine-id file is absent, a live spacesd for another machine_id
    // must still fail BEFORE clobbering existing relay-token!
    let dir3 = tempfile::tempdir().unwrap();
    let paths3 = setup_paths(dir3.path());
    std::fs::create_dir_all(&paths3.spacesd_dir).unwrap();
    std::fs::write(paths3.relay_token_file(), "existing_token_without_mid_file").unwrap();
    let sys3 = FakeSystem::new(668, &paths3, &cfg.machine_id);
    let rogue3 = sys3.make_live_proc(8889, "cloud-other-live-id");
    sys3.live_spacesd.lock().unwrap().push(rogue3);
    let err3 = run_vminit(&ud, &paths3, &sessions, &sys3, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err3, BootstrapError::PermanentRejection(ref r) if r.contains("join_machine_id_mismatch")),
        "{err3:?}"
    );
    assert_eq!(
        std::fs::read_to_string(paths3.relay_token_file()).unwrap(),
        "existing_token_without_mid_file"
    );
    assert_eq!(sys3.register_task_calls.load(Ordering::Relaxed), 0);
    assert!(sys3.ttl_delays.lock().unwrap().is_empty());
}

#[test]
fn handed_off_spacesd_exit_never_triggers_second_registration() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(502, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut good = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut good,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap();
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);

    // Simulate cua-spacesd exited (e.g. Relay rejected machine token).
    sys.live_spacesd.lock().unwrap().clear();
    clock.now.store(NOW + 60, Ordering::Relaxed);
    let err = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert!(
        matches!(err, BootstrapError::PermanentRejection(_)),
        "{err:?}"
    );
    // MUST NOT trigger a second registration!
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn simultaneous_early_and_vminit_triggers_serialize_to_single_executor() {
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();

    let sys = Arc::new(FakeSystem::new(1000, &paths, &cfg.machine_id));
    *sys.slow_start_delay.lock().unwrap() = Some(Duration::from_millis(80));
    let clock = Arc::new(TestClock::new(NOW));
    let sessions = Arc::new(ScriptedSessions::always_ready());

    let p1 = paths.clone();
    let ud1 = ud.clone();
    let s1 = Arc::clone(&sys);
    let c1 = Arc::clone(&clock);
    let sess1 = Arc::clone(&sessions);
    let t1 = thread::spawn(move || {
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud1)]);
        run_early(
            Adapter::AliyunEcs,
            &p1,
            &mut meta,
            sess1.as_ref(),
            s1.as_ref(),
            c1.as_ref(),
            &fast_budgets(),
        )
    });

    let p2 = paths.clone();
    let ud2 = ud.clone();
    let s2 = Arc::clone(&sys);
    let c2 = Arc::clone(&clock);
    let sess2 = Arc::clone(&sessions);
    let t2 = thread::spawn(move || {
        run_vminit(
            &ud2,
            &p2,
            sess2.as_ref(),
            s2.as_ref(),
            c2.as_ref(),
            &fast_budgets(),
        )
    });

    let r1 = t1.join().unwrap().expect("early ok");
    let r2 = t2.join().unwrap().expect("vminit ok");

    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.live_spacesd.lock().unwrap().len(), 1);
    let outcomes = [r1, r2];
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, BootstrapOutcome::HandedOff { .. }))
    );
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, BootstrapOutcome::Reused { .. }))
    );
    assert_no_secrets_leaked(&paths);
}

#[test]
fn sticky_rejection_blocks_re_registration_and_symlinks_are_refused() {
    // 1. Sticky rejection: corrupt envelope -> vminit AND subsequent early fail closed without touching IMDS/tasks.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let valid_ud = cfg.user_data().unwrap();
    let corrupt_ud = valid_ud.replace("-----END CUA BOOTSTRAP V1-----", "");
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(300, &paths1, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();
    let mut bad_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(corrupt_ud)]);

    let err1 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut bad_meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err1, BootstrapError::PermanentRejection(_)));

    let err2 =
        run_vminit(&valid_ud, &paths1, &sessions, &sys, &clock, &fast_budgets()).unwrap_err();
    assert!(matches!(err2, BootstrapError::PermanentRejection(_)));

    let mut second_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(valid_ud.clone())]);
    let err3 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut second_meta,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(err3, BootstrapError::PermanentRejection(_)));
    assert_eq!(
        second_meta.calls, 0,
        "early must fail closed before IMDS after sticky rejection"
    );
    assert_eq!(sys.register_task_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

    // 2. Identity/TTL mismatch after valid handoff never clobbers credentials or extends TTL.
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    let sys2 = FakeSystem::new(400, &paths2, &cfg.machine_id);
    let mut good_meta = ScriptedMetadata::new(vec![MetadataFetch::Present(valid_ud.clone())]);
    run_early(
        Adapter::AliyunEcs,
        &paths2,
        &mut good_meta,
        &sessions,
        &sys2,
        &clock,
        &fast_budgets(),
    )
    .unwrap();

    let mut extended_cfg = cfg.clone();
    extended_cfg.expires += 7200;
    let extended_ud = extended_cfg.user_data().unwrap();
    let mismatch_err = run_vminit(
        &extended_ud,
        &paths2,
        &sessions,
        &sys2,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(
        mismatch_err,
        BootstrapError::PermanentRejection(_)
    ));
    assert_eq!(
        std::fs::read_to_string(&paths2.expires_file)
            .unwrap()
            .trim(),
        cfg.expires.to_string()
    );
    assert_eq!(
        read_state(&paths2.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::HandedOff
    );
    assert_no_secrets_leaked(&paths2);

    // 3. Symlink/junction staged under ProgramData\cua is refused before writing any state/secrets.
    #[cfg(unix)]
    {
        let dir3 = tempfile::tempdir().unwrap();
        let decoy = tempfile::tempdir().unwrap();
        let paths3 = setup_paths(dir3.path());
        std::fs::create_dir_all(paths3.cua_data_root().unwrap().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(decoy.path(), paths3.cua_data_root().unwrap()).unwrap();
        let sys3 = FakeSystem::new(401, &paths3, &cfg.machine_id);
        let err = run_vminit(
            &valid_ud,
            &paths3,
            &sessions,
            &sys3,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert!(
            matches!(err, BootstrapError::PermanentRejection(_)),
            "{err:?}"
        );
        assert!(std::fs::read_dir(decoy.path()).unwrap().next().is_none());
    }
}

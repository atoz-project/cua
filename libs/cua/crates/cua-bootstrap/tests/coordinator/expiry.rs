// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn coordinator_tracks_ttl_shutdown_ownership_for_ntp_forward_jump_and_preserves_external_1190_guard()
 {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";
    const BOOT_B: &str = "22222222222222222222222222222222";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();

    // 1. Early arms TTL with exit 0 (lagging BIOS clock => long monotonic countdown),
    //    then NTP jumps wall clock forward to cfg.expires while 1190 blocks shutdown_now:
    //    same-boot expire-check overrides; after a reboot (new boot_id), stale proof is rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let lagging_clock = TestClock::new(NOW - 7200);
        let sys = FakeSystem::with_countdown(
            801,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let out = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &lagging_clock,
            &fast_budgets(),
        )
        .unwrap();
        assert!(matches!(out, BootstrapOutcome::HandedOff { .. }));
        assert_eq!(
            *sys.ttl_delays.lock().unwrap(),
            vec![cfg.expires - (NOW - 7200)]
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        assert_eq!(st.expires, cfg.expires);

        let jumped_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);

        // After a reboot (kernel BootIdentifier changed), stale on-disk proof MUST be rejected.
        *sys.boot_id.lock().unwrap() = Some(BOOT_B.into());
        let err_after_reboot = run_expire_check(&paths, &sys, &jumped_clock).unwrap_err();
        assert_eq!(err_after_reboot, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 2. Pre-existing external shutdown (schedule_ttl_shutdown observed 1190 -> AlreadyScheduled):
    //    handoff still succeeds, ttl_shutdown_owned stays false + boot_id None, override refused.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            802,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::AlreadyScheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let expired_clock = TestClock::new(cfg.expires);
        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 3. Post-TTL-arming permanent rejection (e.g. wrong-identity spacesd during spawn_wait)
    //    preserves ttl_scheduled + ttl_shutdown_owned + ttl_shutdown_boot_id so same-boot
    //    expire-check still overrides on expiry.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            803,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.start_spawns_live.store(false, Ordering::Relaxed);
        let wrong = sys.make_live_proc(9111, "cloud-wrong00000000001");
        let mut polls = 0u32;
        sys.set_live_hook(move |_| {
            polls += 1;
            // Polls 1..=3 (prewrite x2 + prelaunch): empty; poll 4 (spawn_wait): wrong identity.
            if polls <= 3 {
                Vec::new()
            } else {
                vec![wrong.clone()]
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
                "spacesd_wrong_identity:join_machine_id_mismatch".into()
            )
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        assert_eq!(st.expires, cfg.expires);

        let expired_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 4. Legacy state.json lacking `ttl_shutdown_owned` / `ttl_shutdown_boot_id` deserializes
    //    fail-closed (`false` / `None`) so expire-check refuses grace override.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        let legacy_json = format!(
            r#"{{
                "machine_id": "{}",
                "config_sha256": "{}",
                "expires": {},
                "provider": "aliyun-ecs",
                "phase": "handed_off",
                "owner_entrypoint": "early",
                "owner_pid": 100,
                "session_id": 1,
                "session_user": "sandbox",
                "session_sid": "{USER_SID}",
                "spacesd_pid": 9000,
                "ttl_scheduled": true,
                "takeover_reason": null,
                "rejection_reason": null,
                "updated_at": {NOW}
            }}"#,
            cfg.machine_id,
            cfg.fingerprint(),
            cfg.expires
        );
        std::fs::write(paths.state_file(), legacy_json).unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let sys = FakeSystem::with_countdown(
            804,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let expired_clock = TestClock::new(cfg.expires);
        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 5. If current_boot_id() is unavailable at schedule time, ttl_shutdown_owned stays false
    //    (fail-closed) even when schedule_ttl_shutdown exited 0.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            805,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            None,
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap();
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
    }
}

#[test]
fn takeover_chain_claimed_retains_ttl_override_across_repeated_takeovers_and_blocks_normal_or_forged_claimed()
 {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";
    const BOOT_B: &str = "22222222222222222222222222222222";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let ready = ScriptedSessions::always_ready();
    let not_ready = || {
        ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )])
    };
    let mut short_sess = fast_budgets();
    short_sess.session_wait_budget = Duration::from_millis(25);

    // 1. Real entrypoints: early arms TTL under lagging clock and fails transiently after Staged;
    //    takeover 1 (vminit -> Claimed with takeover_after_staged) fails transiently during
    //    session wait -> expire-check MUST override 1190;
    //    repeated takeovers 2 & 3 (Claimed -> takeover_after_claimed) fail transiently during
    //    session wait -> expire-check MUST still override on same boot and MUST refuse after reboot.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let lagging_clock = TestClock::new(NOW - 7200);
        let sys = FakeSystem::with_countdown(
            830,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err1 = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &lagging_clock,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err1,
            BootstrapError::Transient("start_spacesd_task:simulated task launch failure".into())
        );
        let st1 = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st1.phase, BootstrapPhase::Staged);
        assert!(st1.ttl_scheduled);
        assert!(st1.ttl_shutdown_owned);
        assert_eq!(st1.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        // Takeover 1: Staged -> Claimed (takeover_after_staged), then transient session wait failure.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(831, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(831);
        let err2 =
            run_vminit(&ud, &paths, &not_ready(), &sys, &lagging_clock, &short_sess).unwrap_err();
        assert_eq!(
            err2,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st2 = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st2.phase, BootstrapPhase::Claimed);
        assert_eq!(
            st2.takeover_reason.as_deref(),
            Some("takeover_after_staged")
        );
        assert!(st2.ttl_scheduled);
        assert!(st2.ttl_shutdown_owned);
        assert_eq!(st2.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        let jumped_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);

        // Takeover 2 & Takeover 3 (repeated takeovers): Claimed -> Claimed (takeover_after_claimed).
        for next_pid in [832u32, 833u32] {
            sys.alive_pids.lock().unwrap().clear();
            sys.pid.store(next_pid, Ordering::Relaxed);
            sys.alive_pids.lock().unwrap().push(next_pid);
            let err_n = run_vminit(&ud, &paths, &not_ready(), &sys, &lagging_clock, &short_sess)
                .unwrap_err();
            assert_eq!(
                err_n,
                BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
            );
            let st_n = read_state(&paths.state_file()).unwrap().unwrap();
            assert_eq!(st_n.phase, BootstrapPhase::Claimed);
            assert_eq!(
                st_n.takeover_reason.as_deref(),
                Some("takeover_after_claimed")
            );
            assert!(st_n.ttl_scheduled);
            assert!(st_n.ttl_shutdown_owned);
            assert_eq!(st_n.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));
        }

        // Still eligible on the same boot after repeated takeovers.
        assert_eq!(
            run_expire_check(&paths, &sys, &jumped_clock).unwrap(),
            ExpireDecision::Expired {
                expires: cfg.expires
            }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 2);

        // After a reboot (boot_id changes), repeated-takeover Claimed MUST fail closed.
        *sys.boot_id.lock().unwrap() = Some(BOOT_B.into());
        let err_reboot = run_expire_check(&paths, &sys, &jumped_clock).unwrap_err();
        assert_eq!(err_reboot, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 2);
    }

    // 2. Normal un-armed Claimed (and takeover of normal un-armed Claimed) MUST never override.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            834,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

        let err_early = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &not_ready(),
            &sys,
            &clock,
            &short_sess,
        )
        .unwrap_err();
        assert_eq!(
            err_early,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();

        let expired_clock = TestClock::new(cfg.expires);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);

        // Taking over normal un-armed Claimed yields takeover_after_claimed with ttl_scheduled=false -> still refused.
        sys.alive_pids.lock().unwrap().clear();
        sys.pid.store(835, Ordering::Relaxed);
        sys.alive_pids.lock().unwrap().push(835);
        let err_vminit =
            run_vminit(&ud, &paths, &not_ready(), &sys, &clock, &short_sess).unwrap_err();
        assert_eq!(
            err_vminit,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Claimed);
        assert_eq!(
            st.takeover_reason.as_deref(),
            Some("takeover_after_claimed")
        );
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 3. Forged Claimed without takeover_reason MUST be refused directly AND MUST NOT be
    //    laundered into override-eligible state via takeover or rejection.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 500,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let clock = TestClock::new(NOW);
        let expired_clock = TestClock::new(cfg.expires);
        let sys = FakeSystem::with_countdown(
            836,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );

        // Direct check refused (phase_not_eligible).
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);

        // Taking over forged Claimed MUST drop forged ttl_shutdown_owned / boot_id.
        let err_takeover =
            run_vminit(&ud, &paths, &not_ready(), &sys, &clock, &short_sess).unwrap_err();
        assert_eq!(
            err_takeover,
            BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
        );
        let st_after = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st_after.phase, BootstrapPhase::Claimed);
        assert!(!st_after.ttl_shutdown_owned);
        assert_eq!(st_after.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Forged Claimed without takeover_reason rejected upon expiry MUST NOT be laundered into Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 501,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let expired_clock = TestClock::new(cfg.expires + 5);
        let sys = FakeSystem::with_countdown(
            837,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let err =
            run_vminit(&ud, &paths, &ready, &sys, &expired_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err, BootstrapError::PermanentRejection("expired".into()));
        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn conflicting_expired_config_rejection_preserves_prior_armed_identity_and_expires_without_mixing()
{
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::ops::ExpireDecision;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};
    use cua_bootstrap::state::ExclusiveFileLock;

    struct ReleaseAndJumpClock {
        now: AtomicU64,
        elapsed_ms: AtomicU64,
        jump_to: u64,
        held_lock: Mutex<Option<ExclusiveFileLock>>,
    }
    impl Clock for ReleaseAndJumpClock {
        fn now_unix(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn sleep(&self, d: Duration) {
            self.elapsed_ms
                .fetch_add(d.as_millis() as u64, Ordering::Relaxed);
            self.now.store(self.jump_to, Ordering::Relaxed);
            let _ = self.held_lock.lock().unwrap().take();
        }
        fn monotonic_elapsed(&self) -> Duration {
            Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
        }
    }

    const BOOT_A: &str = "11111111111111111111111111111111";

    let cfg_a = sample_config();
    let ud_a = cfg_a.user_data().unwrap();
    let t1 = cfg_a.expires;

    let mut cfg_b = sample_config();
    cfg_b.machine_id = "cloud-conflict0000000002".into();
    cfg_b.expires = NOW + 1800; // distinct from t1 (NOW + 3600)
    let t2 = cfg_b.expires;
    let ud_b = cfg_b.user_data().unwrap();

    let ready = ScriptedSessions::always_ready();
    let not_ready = || {
        ScriptedSessions::sequence(vec![SessionProbeOutcome::NotReady(
            "explorer_not_running".into(),
        )])
    };
    let mut short_sess = fast_budgets();
    short_sess.session_wait_budget = Duration::from_millis(25);

    // 1. Conflicting cfg_B acquires lock after wall clock jumps past both T1 and T2 (real
    //    coordinate_handoff post-lock expiry path) over expired TTL-armed Staged state for cfg_A:
    //    Rejected state MUST preserve cfg_A's coherent identity + expires=T1 + TTL proof (zero
    //    mixing with cfg_B), so expire-check still overrides 1190 cleanly at T1.
    for via_takeover_claimed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            840,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let err_a = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();
        assert_eq!(
            err_a,
            BootstrapError::Transient("start_spacesd_task:simulated task launch failure".into())
        );

        if via_takeover_claimed {
            sys.alive_pids.lock().unwrap().clear();
            sys.pid.store(841, Ordering::Relaxed);
            sys.alive_pids.lock().unwrap().push(841);
            let err_t =
                run_vminit(&ud_a, &paths, &not_ready(), &sys, &clock_a, &short_sess).unwrap_err();
            assert_eq!(
                err_t,
                BootstrapError::Transient("session_wait_timeout:explorer_not_running".into())
            );
            assert_eq!(
                read_state(&paths.state_file()).unwrap().unwrap().phase,
                BootstrapPhase::Claimed
            );
        }

        // Hold bootstrap.lock so cfg_B parses validly at NOW+10, then clock jumps to T1+60
        // and lock releases -> coordinate_handoff hits post-lock expiry with Some(&cfg_B).
        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        sys.pid.store(842, Ordering::Relaxed);
        let mut lock_budgets = fast_budgets();
        lock_budgets.lock_wait_budget = Duration::from_secs(5);
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &lock_budgets).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.rejection_reason.as_deref(), Some("expired"));
        assert_eq!(st.machine_id, cfg_a.machine_id);
        assert_eq!(st.config_sha256, cfg_a.fingerprint());
        assert_eq!(st.expires, t1);
        assert_eq!(st.provider, cfg_a.provider);
        assert!(st.ttl_scheduled);
        assert!(st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id.as_deref(), Some(BOOT_A));

        let expired_clock = TestClock::new(t1 + 60);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap(),
            ExpireDecision::Expired { expires: t1 }
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 1);
    }

    // 2. When cfg_A's Staged state is NOT yet expired (T2 < now < T1), conflicting cfg_B
    //    expiring after lock wait MUST leave cfg_A's unexpired Staged state completely untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            843,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        sys.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let _ = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();
        let before = read_state(&paths.state_file()).unwrap().unwrap();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let mid_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t2 + 10, // cfg_B expired, cfg_A still unexpired (t2 + 10 < t1)
            held_lock: Mutex::new(Some(guard)),
        };
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &mid_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));
        assert_eq!(read_state(&paths.state_file()).unwrap().unwrap(), before);
    }

    // 3. Expired Staged for cfg_A with pre-existing external 1190 (ttl_shutdown_owned=false)
    //    hit by conflicting expired cfg_B preserves cfg_A identity/expires and keeps owned=false.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock_a = TestClock::new(NOW);
        let sys = FakeSystem::with_countdown(
            844,
            &paths,
            &cfg_a.machine_id,
            TtlScheduleStatus::AlreadyScheduled,
            Some(BOOT_A),
        );
        sys.start_succeeds.store(false, Ordering::Relaxed);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud_a.clone())]);
        let _ = run_early(
            Adapter::AliyunEcs,
            &paths,
            &mut meta,
            &ready,
            &sys,
            &clock_a,
            &fast_budgets(),
        )
        .unwrap_err();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert_eq!(st.machine_id, cfg_a.machine_id);
        assert_eq!(st.expires, t1);
        assert!(st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let expired_clock = TestClock::new(t1 + 60);
        assert_eq!(
            run_expire_check(&paths, &sys, &expired_clock).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }

    // 4. Incomplete/corrupted prior Staged state (empty machine_id) hit by conflicting expired
    //    cfg_B MUST NOT graft cfg_B's identity onto prior TTL ownership fields.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.expires_file, format!("{t2}\n")).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: String::new(),
                config_sha256: String::new(),
                expires: t1,
                provider: "aliyun-ecs".into(),
                phase: BootstrapPhase::Staged,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 500,
                session_id: Some(1),
                session_user: Some("sandbox".into()),
                session_sid: Some(USER_SID.into()),
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: None,
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let guard = ExclusiveFileLock::try_acquire(&paths.lock_file())
            .unwrap()
            .expect("hold bootstrap.lock");
        let jump_clock = ReleaseAndJumpClock {
            now: AtomicU64::new(NOW + 10),
            elapsed_ms: AtomicU64::new(0),
            jump_to: t1 + 60,
            held_lock: Mutex::new(Some(guard)),
        };
        let sys = FakeSystem::with_countdown(
            845,
            &paths,
            &cfg_b.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let err_b =
            run_vminit(&ud_b, &paths, &ready, &sys, &jump_clock, &fast_budgets()).unwrap_err();
        assert_eq!(err_b, BootstrapError::PermanentRejection("expired".into()));

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::Rejected);
        assert!(!st.ttl_scheduled);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);
        assert_eq!(
            run_expire_check(&paths, &sys, &TestClock::new(t1 + 60)).unwrap_err(),
            WIN_SHUTDOWN_BLOCKED_1190_ERR
        );
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn adopting_live_spacesd_from_ineligible_claimed_strips_ttl_ownership_on_handed_off() {
    use cua_bootstrap::engine::run_expire_check;
    use cua_bootstrap::platform::{TtlScheduleStatus, WIN_SHUTDOWN_BLOCKED_1190_ERR};

    const BOOT_A: &str = "11111111111111111111111111111111";

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let ready = ScriptedSessions::always_ready();
    let clock = TestClock::new(NOW + 5);
    let expired_clock = TestClock::new(cfg.expires);

    for takeover_reason in [None, Some("bogus_reason")] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
        std::fs::write(paths.machine_id_file(), &cfg.machine_id).unwrap();
        std::fs::write(&paths.expires_file, format!("{}\n", cfg.expires)).unwrap();
        write_state_atomic(
            &paths.state_file(),
            &BootstrapState {
                machine_id: cfg.machine_id.clone(),
                config_sha256: cfg.fingerprint(),
                expires: cfg.expires,
                provider: cfg.provider.clone(),
                phase: BootstrapPhase::Claimed,
                owner_entrypoint: Entrypoint::Early,
                owner_pid: 502,
                session_id: None,
                session_user: None,
                session_sid: None,
                spacesd_pid: None,
                spacesd_identity: None,
                ttl_scheduled: true,
                ttl_shutdown_owned: true,
                ttl_shutdown_boot_id: Some(BOOT_A.into()),
                takeover_reason: takeover_reason.map(str::to_string),
                rejection_reason: None,
                updated_at: NOW,
            },
        )
        .unwrap();

        let sys = FakeSystem::with_countdown(
            850,
            &paths,
            &cfg.machine_id,
            TtlScheduleStatus::Scheduled,
            Some(BOOT_A),
        );
        let live = sys.make_live_proc(9301, &cfg.machine_id);
        sys.live_spacesd.lock().unwrap().push(live);

        let out = run_vminit(&ud, &paths, &ready, &sys, &clock, &fast_budgets())
            .expect("valid live spacesd adoption should succeed into HandedOff");
        assert_eq!(
            out,
            BootstrapOutcome::Reused {
                session_id: 1,
                spacesd_pid: 9301,
            }
        );
        assert_eq!(sys.start_task_calls.load(Ordering::Relaxed), 0);

        let st = read_state(&paths.state_file()).unwrap().unwrap();
        assert_eq!(st.phase, BootstrapPhase::HandedOff);
        assert!(!st.ttl_shutdown_owned);
        assert_eq!(st.ttl_shutdown_boot_id, None);

        let err = run_expire_check(&paths, &sys, &expired_clock).unwrap_err();
        assert_eq!(err, WIN_SHUTDOWN_BLOCKED_1190_ERR);
        assert_eq!(sys.override_calls.load(Ordering::Relaxed), 0);
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(
            log.contains("event=ttl_shutdown_override_refused")
                && log.contains("reason=ttl_countdown_not_owned"),
            "{log}"
        );
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn interprocess_early_and_racing_launch_spacesd_produce_single_spawn_and_block_post_exit_relaunch()
{
    use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
    use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};

    struct InterprocessSystem {
        inner: FakeSystem,
        paths: BootstrapPaths,
        clock: Arc<TestClock>,
        spawn_count: AtomicU32,
        launcher_handles: Mutex<Vec<thread::JoinHandle<Result<ProcessIdentity, String>>>>,
    }

    struct CleanFgProbe {
        fg_calls: AtomicU32,
    }

    impl SessionProbe for CleanFgProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::Ready(verified_session())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            Vec::new()
        }
        fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
            // First probe returns transient unknown desktop; subsequent probes return clean Default.
            if self.fg_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Some(ForegroundDesktopInfo {
                    input_desktop_name: None,
                    foreground_process: None,
                })
            } else {
                Some(ForegroundDesktopInfo {
                    input_desktop_name: Some("Default".into()),
                    foreground_process: Some(SessionProcessInfo {
                        pid: 2222,
                        session_id: 1,
                        exe_name: "explorer.exe".into(),
                        image_path: Some(r"C:\Windows\explorer.exe".into()),
                        package_full_name: None,
                        command_line: None,
                    }),
                })
            }
        }
    }

    struct SharedSys(Arc<InterprocessSystem>);
    impl SystemOps for SharedSys {
        fn current_pid(&self) -> u32 {
            self.0.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.0.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.0.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
            self.0.inner.list_live_spacesd_processes()
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.0.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.0.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.0.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.0.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.0.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            // Spawn two racing interactive `launch-spacesd` threads while coordinator holds bootstrap.lock!
            let lb = LaunchBudgets {
                lock_wait_budget: Duration::from_secs(2),
                desktop_wait_budget: Duration::from_millis(500),
                desktop_poll_interval: Duration::from_millis(10),
            };
            for _ in 0..2 {
                let sys_arc = Arc::clone(&self.0);
                let p = self.0.paths.clone();
                let clk = Arc::clone(&self.0.clock);
                let lb_clone = lb.clone();
                let handle = thread::spawn(move || {
                    let probe = CleanFgProbe {
                        fg_calls: AtomicU32::new(0),
                    };
                    run_launch_spacesd_with_budgets(
                        &p,
                        1,
                        &probe,
                        &SharedSys(sys_arc),
                        clk.as_ref(),
                        &lb_clone,
                    )
                });
                self.0.launcher_handles.lock().unwrap().push(handle);
            }
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.0.spawn_count.fetch_add(1, Ordering::Relaxed);
            self.0
                .inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<TtlScheduleStatus, String> {
            self.0.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.0.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), ShutdownError> {
            self.0.inner.shutdown_now()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let inter = Arc::new(InterprocessSystem {
        inner: FakeSystem::new(700, &paths, &cfg.machine_id),
        paths: paths.clone(),
        clock: Arc::clone(&clock),
        spawn_count: AtomicU32::new(0),
        launcher_handles: Mutex::new(Vec::new()),
    });
    let shared = SharedSys(Arc::clone(&inter));
    let sessions = ScriptedSessions::always_ready();
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &shared,
        clock.as_ref(),
        &fast_budgets(),
    )
    .expect(
        "initial interprocess startup succeeds with racing launchers and transient unknown desktop",
    );
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );

    let handles: Vec<_> = inter.launcher_handles.lock().unwrap().drain(..).collect();
    assert_eq!(handles.len(), 2);
    for h in handles {
        let id = h
            .join()
            .unwrap()
            .expect("launcher thread succeeds or adopts");
        assert_eq!(id.pid, 9000);
    }
    assert_eq!(
        inter.spawn_count.load(Ordering::Relaxed),
        1,
        "racing launch-spacesd triggers must spawn strictly once"
    );

    // Once handed-off spacesd exits, BOTH direct launch-spacesd AND vminit refuse to relaunch!
    inter.inner.live_spacesd.lock().unwrap().clear();
    let clean_probe = CleanFgProbe {
        fg_calls: AtomicU32::new(1),
    };
    let direct_err = run_launch_spacesd_with_budgets(
        &paths,
        1,
        &clean_probe,
        &shared,
        clock.as_ref(),
        &LaunchBudgets {
            lock_wait_budget: Duration::from_millis(500),
            desktop_wait_budget: Duration::from_millis(100),
            desktop_poll_interval: Duration::from_millis(10),
        },
    )
    .unwrap_err();
    assert!(
        direct_err.contains("handed_off") || direct_err.contains("consumed"),
        "{direct_err}"
    );
    let vminit_err = run_vminit(
        &ud,
        &paths,
        &sessions,
        &shared,
        clock.as_ref(),
        &fast_budgets(),
    )
    .unwrap_err();
    assert!(matches!(vminit_err, BootstrapError::PermanentRejection(_)));
    assert_eq!(inter.spawn_count.load(Ordering::Relaxed), 1);
    assert_no_secrets_leaked(&paths);
}

#[test]
fn transient_spacesd_probe_child_overlap_during_spawn_wait_settles_to_single_handoff() {
    use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
    use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};

    struct ProbeOverlapSystem {
        inner: FakeSystem,
        paths: BootstrapPaths,
        clock: Arc<TestClock>,
        list_calls: AtomicU32,
        spawn_calls: AtomicU32,
        probe_child_active_polls: u32,
        saw_ambiguous_state_unmutated: AtomicBool,
        launcher_result: Mutex<Option<Result<ProcessIdentity, String>>>,
    }

    struct ReadyFgProbe;
    impl SessionProbe for ReadyFgProbe {
        fn probe_interactive(&self) -> SessionProbeOutcome {
            SessionProbeOutcome::Ready(verified_session())
        }
        fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
            Vec::new()
        }
        fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
            Some(ForegroundDesktopInfo {
                input_desktop_name: Some("Default".into()),
                foreground_process: Some(SessionProcessInfo {
                    pid: 2222,
                    session_id: 1,
                    exe_name: "explorer.exe".into(),
                    image_path: Some(r"C:\Windows\explorer.exe".into()),
                    package_full_name: None,
                    command_line: None,
                }),
            })
        }
    }

    impl SystemOps for ProbeOverlapSystem {
        fn current_pid(&self) -> u32 {
            self.inner.current_pid()
        }
        fn current_user_sid(&self) -> Result<String, String> {
            self.inner.current_user_sid()
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            self.inner.is_pid_alive(pid)
        }
        fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
            let mut procs = self.inner.list_live_spacesd_processes()?;
            if procs.len() == 1 {
                // Simulate cua-spacesd's short-lived startup encoder-probe child
                // (Isolation::current_exe: same exe/session/owner, empty args, no join).
                let poll = self.list_calls.fetch_add(1, Ordering::Relaxed);
                if poll < self.probe_child_active_polls {
                    if let Ok(Some(st)) = read_state(&self.paths.state_file())
                        && st.phase == BootstrapPhase::Staged
                        && st.spacesd_pid.is_none()
                    {
                        self.saw_ambiguous_state_unmutated
                            .store(true, Ordering::Relaxed);
                    }
                    let parent = procs[0].clone();
                    // Exercise live observation: 6 simultaneous direct bare-exe helper children
                    // on initial startup polls, tapering down until all exit cleanly.
                    let sibling_count = match poll {
                        0 => 6,
                        1..=2 => 3,
                        _ => 1,
                    };
                    for slot in 0..sibling_count {
                        procs.push(LiveSpacesdProcess {
                            identity: ProcessIdentity {
                                pid: parent.identity.pid + 1 + poll * 8 + slot,
                                creation_time_100ns: parent.identity.creation_time_100ns
                                    + u64::from(poll * 10 + slot),
                                exe_path: parent.identity.exe_path.clone(),
                                session_id: parent.identity.session_id,
                                owner_sid: parent.identity.owner_sid.clone(),
                            },
                            parent_pid: Some(parent.identity.pid),
                            bare_exe_cmdline: true,
                            join_machine_id: None,
                            join_data_dir: None,
                        });
                    }
                }
            }
            Ok(procs)
        }
        fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
            self.inner.ensure_secure_dir_system_only(p)
        }
        fn ensure_secure_spacesd_dirs(
            &self,
            a: &Path,
            b: &Path,
            c: &Path,
            d: &str,
        ) -> Result<(), String> {
            self.inner.ensure_secure_spacesd_dirs(a, b, c, d)
        }
        fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
            self.inner.lock_system_only_file(p)
        }
        fn apply_desktop_policy(&self) -> Result<(), String> {
            self.inner.apply_desktop_policy()
        }
        fn register_tasks(
            &self,
            p: &BootstrapPaths,
            s: &VerifiedSession,
            n: u64,
        ) -> Result<(), String> {
            self.inner.register_tasks(p, s, n)
        }
        fn start_spacesd_task(&self) -> Result<(), String> {
            self.inner.start_task_calls.fetch_add(1, Ordering::Relaxed);
            // Execute the real interactive `launch-spacesd` path once (records spacesd-proc.json
            // and logs launch_spacesd_start + launch_spacesd_detached_exit).
            let res = run_launch_spacesd_with_budgets(
                &self.paths,
                1,
                &ReadyFgProbe,
                self,
                self.clock.as_ref(),
                &LaunchBudgets {
                    lock_wait_budget: Duration::from_millis(500),
                    desktop_wait_budget: Duration::from_millis(200),
                    desktop_poll_interval: Duration::from_millis(10),
                },
            );
            *self.launcher_result.lock().unwrap() = Some(res);
            Ok(())
        }
        fn spawn_spacesd_detached(
            &self,
            inv: &SpacesdInvocation,
            session_id: u32,
            owner_sid: &str,
        ) -> Result<ProcessIdentity, String> {
            self.spawn_calls.fetch_add(1, Ordering::Relaxed);
            self.inner
                .spawn_spacesd_detached(inv, session_id, owner_sid)
        }
        fn schedule_ttl_shutdown(&self, d: u64) -> Result<TtlScheduleStatus, String> {
            self.inner.schedule_ttl_shutdown(d)
        }
        fn run_tscon(&self, s: u32) -> Result<(), String> {
            self.inner.run_tscon(s)
        }
        fn shutdown_now(&self) -> Result<(), ShutdownError> {
            self.inner.shutdown_now()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let sys = ProbeOverlapSystem {
        inner: FakeSystem::new(800, &paths, &cfg.machine_id),
        paths: paths.clone(),
        clock: Arc::clone(&clock),
        list_calls: AtomicU32::new(0),
        spawn_calls: AtomicU32::new(0),
        probe_child_active_polls: 6,
        saw_ambiguous_state_unmutated: AtomicBool::new(false),
        launcher_result: Mutex::new(None),
    };
    let sessions = ScriptedSessions::sequence(vec![
        SessionProbeOutcome::BlockingSetupUi("wwahost_setup_host".into()),
        SessionProbeOutcome::Ready(verified_session()),
    ]);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);

    let out = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &sys,
        clock.as_ref(),
        &fast_budgets(),
    );

    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert_eq!(
        out,
        Ok(BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }),
        "early must wait for transient spacesd probe child to exit and confirm single PID; log:\n{log}"
    );
    assert!(
        sys.saw_ambiguous_state_unmutated.load(Ordering::Relaxed),
        "state.json must stay Staged (no adoption/mutation) while helper child is alive"
    );
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);
    assert_eq!(sys.inner.start_task_calls.load(Ordering::Relaxed), 1);
    assert!(
        log.contains("event=spawn_wait_helper_overlap_wait"),
        "{log}"
    );
    assert!(!log.contains("event=spawn_wait_multiple_spacesd"), "{log}");
    assert!(log.contains("event=handoff_complete"), "{log}");
    assert!(
        sys.launcher_result
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .is_ok()
    );

    // Subsequent Vminit entry reuses the exact same PID cleanly.
    sys.inner.pid.store(801, Ordering::Relaxed);
    let vminit_out = run_vminit(
        &ud,
        &paths,
        &sessions,
        &sys,
        clock.as_ref(),
        &fast_budgets(),
    )
    .expect("vminit reuses settled handoff");
    assert_eq!(
        vminit_out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_no_secrets_leaked(&paths);
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

use std::sync::mpsc;

use cua_bootstrap::engine::{LaunchBudgets, run_launch_spacesd_with_budgets};
use cua_bootstrap::session::{ForegroundDesktopInfo, SessionProcessInfo};
use cua_bootstrap::state::{ExclusiveFileLock, read_launcher_record};

struct GatedFgProbe {
    on_first_probe: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    released: AtomicBool,
    clear_immediately_after_gate: bool,
}

impl SessionProbe for GatedFgProbe {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        SessionProbeOutcome::Ready(verified_session())
    }
    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        Vec::new()
    }
    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        if let Some(tx) = self.on_first_probe.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if !self.released.load(Ordering::Acquire) {
            if self.clear_immediately_after_gate {
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                self.released.store(true, Ordering::Release);
            } else if let Some(rx) = self.release_rx.lock().unwrap().as_ref()
                && rx.try_recv().is_ok()
            {
                self.released.store(true, Ordering::Release);
            }
        }
        if self.released.load(Ordering::Acquire) {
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
        } else {
            Some(ForegroundDesktopInfo {
                input_desktop_name: Some("Winlogon".into()),
                foreground_process: None,
            })
        }
    }
}

type SpawnHook = Box<dyn FnOnce(&BootstrapPaths) + Send>;

// Compact SystemOps wrapper sharing one FakeSystem across coordinator and launcher threads,
// with optional per-actor live hooks and spawn-boundary synchronization.
struct RaceHarness {
    inner: FakeSystem,
    paths: BootstrapPaths,
    clock: Arc<TestClock>,
    spawn_calls: AtomicU32,
    launcher_handle: Mutex<Option<thread::JoinHandle<Result<ProcessIdentity, String>>>>,
    on_start_task: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    coord_live_hook: Mutex<Option<LiveHook>>,
    launcher_live_hook: Mutex<Option<LiveHook>>,
    on_spawn_enter: Mutex<Option<SpawnHook>>,
}

struct RaceActor {
    harness: Arc<RaceHarness>,
    is_launcher: bool,
}

impl SystemOps for RaceActor {
    fn current_pid(&self) -> u32 {
        self.harness.inner.current_pid()
    }
    fn current_user_sid(&self) -> Result<String, String> {
        self.harness.inner.current_user_sid()
    }
    fn is_pid_alive(&self, pid: u32) -> bool {
        self.harness.inner.is_pid_alive(pid)
    }
    fn list_live_spacesd_processes(&self) -> std::io::Result<Vec<LiveSpacesdProcess>> {
        let base = self.harness.inner.live_spacesd.lock().unwrap().clone();
        let hook_lock = if self.is_launcher {
            &self.harness.launcher_live_hook
        } else {
            &self.harness.coord_live_hook
        };
        if let Some(hook) = hook_lock.lock().unwrap().as_mut() {
            Ok(hook(base))
        } else {
            Ok(base)
        }
    }
    fn ensure_secure_dir_system_only(&self, p: &Path) -> Result<(), String> {
        self.harness.inner.ensure_secure_dir_system_only(p)
    }
    fn ensure_secure_spacesd_dirs(
        &self,
        a: &Path,
        b: &Path,
        c: &Path,
        d: &str,
    ) -> Result<(), String> {
        self.harness.inner.ensure_secure_spacesd_dirs(a, b, c, d)
    }
    fn lock_system_only_file(&self, p: &Path) -> Result<(), String> {
        self.harness.inner.lock_system_only_file(p)
    }
    fn apply_desktop_policy(&self) -> Result<(), String> {
        self.harness.inner.apply_desktop_policy()
    }
    fn register_tasks(
        &self,
        p: &BootstrapPaths,
        s: &VerifiedSession,
        n: u64,
    ) -> Result<(), String> {
        self.harness.inner.register_tasks(p, s, n)
    }
    fn start_spacesd_task(&self) -> Result<(), String> {
        self.harness
            .inner
            .start_task_calls
            .fetch_add(1, Ordering::Relaxed);
        if let Some(f) = self.harness.on_start_task.lock().unwrap().take() {
            f();
        }
        Ok(())
    }
    fn spawn_spacesd_detached(
        &self,
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        if let Some(f) = self.harness.on_spawn_enter.lock().unwrap().take() {
            f(&self.harness.paths);
        }
        self.harness.spawn_calls.fetch_add(1, Ordering::Relaxed);
        self.harness
            .inner
            .spawn_spacesd_detached(inv, session_id, owner_sid)
    }
    fn schedule_ttl_shutdown(&self, d: u64) -> Result<TtlScheduleStatus, String> {
        self.harness.inner.schedule_ttl_shutdown(d)
    }
    fn run_tscon(&self, s: u32) -> Result<(), String> {
        self.harness.inner.run_tscon(s)
    }
    fn shutdown_now(&self) -> Result<(), ShutdownError> {
        self.harness.inner.shutdown_now()
    }
}

fn make_harness(dir: &Path, pid: u32, cfg: &Config) -> (BootstrapPaths, Arc<RaceHarness>) {
    let paths = setup_paths(dir);
    let clock = Arc::new(TestClock::new(NOW));
    let harness = Arc::new(RaceHarness {
        inner: FakeSystem::new(pid, &paths, &cfg.machine_id),
        paths: paths.clone(),
        clock,
        spawn_calls: AtomicU32::new(0),
        launcher_handle: Mutex::new(None),
        on_start_task: Mutex::new(None),
        coord_live_hook: Mutex::new(None),
        launcher_live_hook: Mutex::new(None),
        on_spawn_enter: Mutex::new(None),
    });
    (paths, harness)
}

fn attach_launcher(harness: &Arc<RaceHarness>, probe: GatedFgProbe) {
    let h_start = Arc::clone(harness);
    *harness.on_start_task.lock().unwrap() = Some(Box::new(move || {
        let h_thread = Arc::clone(&h_start);
        let p = h_start.paths.clone();
        let clk = Arc::clone(&h_start.clock);
        let handle = thread::spawn(move || {
            run_launch_spacesd_with_budgets(
                &p,
                1,
                &probe,
                &RaceActor {
                    harness: h_thread,
                    is_launcher: true,
                },
                clk.as_ref(),
                &LaunchBudgets {
                    lock_wait_budget: Duration::from_secs(2),
                    desktop_wait_budget: Duration::from_secs(4),
                    desktop_poll_interval: Duration::from_millis(10),
                },
            )
        });
        *h_start.launcher_handle.lock().unwrap() = Some(handle);
    }));
}

#[test]
fn waiting_desktop_observes_rejection_before_spawn() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let (paths, harness) = make_harness(dir.path(), 710, &cfg);
    let (waiting_tx, waiting_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    attach_launcher(
        &harness,
        GatedFgProbe {
            on_first_probe: Mutex::new(Some(waiting_tx)),
            release_rx: Mutex::new(Some(release_rx)),
            released: AtomicBool::new(false),
            clear_immediately_after_gate: false,
        },
    );

    let mut wrong_proc = harness.inner.make_live_proc(7999, &cfg.machine_id);
    wrong_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    let mut coord_calls = 0u32;
    *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
        coord_calls += 1;
        if coord_calls <= 3 {
            Vec::new()
        } else {
            waiting_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("launcher must enter desktop wait");
            vec![wrong_proc.clone()]
        }
    }));

    let mut budgets = fast_budgets();
    budgets.lock_wait_budget = Duration::from_secs(2);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let t0 = Instant::now();
    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &RaceActor {
            harness: Arc::clone(&harness),
            is_launcher: false,
        },
        harness.clock.as_ref(),
        &budgets,
    )
    .unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "coordinator must publish rejection immediately without blocking behind waiting launcher (elapsed {:?})",
        t0.elapsed()
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );

    let _ = release_tx.send(());
    let launcher_res = harness
        .launcher_handle
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
    assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
    assert!(
        read_launcher_record(&paths.launcher_record_file())
            .unwrap()
            .is_none()
    );
}

#[test]
fn helper_overlap_observes_rejection_before_adoption() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let (paths, harness) = make_harness(dir.path(), 711, &cfg);
    let (overlap_tx, overlap_rx) = mpsc::channel();
    let (settle_tx, settle_rx) = mpsc::channel();
    let parent = harness.inner.make_live_proc(7840, &cfg.machine_id);
    let helper = make_bare_helper(&parent, 1);

    let parent_l = parent.clone();
    let helper_l = helper.clone();
    let mut l_poll = 0u32;
    let settled = Arc::new(AtomicBool::new(false));
    let settled_l = Arc::clone(&settled);
    *harness.launcher_live_hook.lock().unwrap() = Some(Box::new(move |_| {
        l_poll += 1;
        if l_poll == 1 {
            let _ = overlap_tx.send(());
            vec![parent_l.clone(), helper_l.clone()]
        } else {
            if !settled_l.load(Ordering::Acquire) && settle_rx.try_recv().is_ok() {
                settled_l.store(true, Ordering::Release);
            }
            if settled_l.load(Ordering::Acquire) {
                vec![parent_l.clone()]
            } else {
                vec![parent_l.clone(), helper_l.clone()]
            }
        }
    }));

    attach_launcher(
        &harness,
        GatedFgProbe {
            on_first_probe: Mutex::new(None),
            release_rx: Mutex::new(None),
            released: AtomicBool::new(true),
            clear_immediately_after_gate: false,
        },
    );

    let mut dup = parent.clone();
    dup.identity.pid = 7849;
    let mut c_poll = 0u32;
    *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
        c_poll += 1;
        if c_poll <= 3 {
            Vec::new()
        } else {
            overlap_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("launcher must enter helper overlap wait");
            vec![parent.clone(), dup.clone()]
        }
    }));

    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let t0 = Instant::now();
    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &RaceActor {
            harness: Arc::clone(&harness),
            is_launcher: false,
        },
        harness.clock.as_ref(),
        &fast_budgets(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("multiple_spacesd_instances".into())
    );
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );

    let _ = settle_tx.send(());
    let launcher_res = harness
        .launcher_handle
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
    assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
    assert!(
        read_launcher_record(&paths.launcher_record_file())
            .unwrap()
            .is_none()
    );
}

#[test]
fn launcher_rechecks_rejection_after_desktop_clears() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let (paths, harness) = make_harness(dir.path(), 712, &cfg);
    let (cleared_tx, cleared_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    attach_launcher(
        &harness,
        GatedFgProbe {
            on_first_probe: Mutex::new(Some(cleared_tx)),
            release_rx: Mutex::new(Some(resume_rx)),
            released: AtomicBool::new(false),
            clear_immediately_after_gate: true,
        },
    );

    let mut bad_proc = harness.inner.make_live_proc(7859, &cfg.machine_id);
    bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    let mut c_poll = 0u32;
    *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
        c_poll += 1;
        if c_poll <= 3 {
            Vec::new()
        } else {
            cleared_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("launcher must reach pre-commit foreground probe");
            vec![bad_proc.clone()]
        }
    }));

    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &RaceActor {
            harness: Arc::clone(&harness),
            is_launcher: false,
        },
        harness.clock.as_ref(),
        &fast_budgets(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );

    let _ = resume_tx.send(());
    let launcher_res = harness
        .launcher_handle
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(launcher_res, Err("launch_prior_rejection_sticky".into()));
    assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 0);
    assert!(
        read_launcher_record(&paths.launcher_record_file())
            .unwrap()
            .is_none()
    );
}

#[test]
fn rejection_serializes_with_spawn_after_launcher_wins_lock() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let (paths, harness) = make_harness(dir.path(), 713, &cfg);
    let (in_spawn_tx, in_spawn_rx) = mpsc::channel();
    let (coord_rejecting_tx, coord_rejecting_rx) = mpsc::channel();
    let observed_state_during_spawn = Arc::new(Mutex::new(None));
    let observed_lock_held_during_spawn = Arc::new(AtomicBool::new(false));

    let obs_state = Arc::clone(&observed_state_during_spawn);
    let obs_lock = Arc::clone(&observed_lock_held_during_spawn);
    *harness.on_spawn_enter.lock().unwrap() = Some(Box::new(move |p: &BootstrapPaths| {
        let _ = in_spawn_tx.send(());
        coord_rejecting_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("coordinator must enter rejection path");
        thread::sleep(Duration::from_millis(40));
        let lock_contended = ExclusiveFileLock::try_acquire(&p.launcher_lock_file())
            .unwrap()
            .is_none();
        obs_lock.store(lock_contended, Ordering::Release);
        *obs_state.lock().unwrap() = read_state(&p.state_file()).unwrap().map(|s| s.phase);
    }));

    attach_launcher(
        &harness,
        GatedFgProbe {
            on_first_probe: Mutex::new(None),
            release_rx: Mutex::new(None),
            released: AtomicBool::new(true),
            clear_immediately_after_gate: false,
        },
    );

    let mut bad_proc = harness.inner.make_live_proc(7869, &cfg.machine_id);
    bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    let mut c_poll = 0u32;
    *harness.coord_live_hook.lock().unwrap() = Some(Box::new(move |_| {
        c_poll += 1;
        if c_poll <= 3 {
            Vec::new()
        } else {
            in_spawn_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("launcher must enter spawn_spacesd_detached under commit lock");
            let _ = coord_rejecting_tx.send(());
            vec![bad_proc.clone()]
        }
    }));

    let mut budgets = fast_budgets();
    budgets.lock_wait_budget = Duration::from_secs(2);
    let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut meta,
        &sessions,
        &RaceActor {
            harness: Arc::clone(&harness),
            is_launcher: false,
        },
        harness.clock.as_ref(),
        &budgets,
    )
    .unwrap_err();
    assert_eq!(
        err,
        BootstrapError::PermanentRejection("spacesd_wrong_identity:exe_path_mismatch".into())
    );
    let launcher_res = harness
        .launcher_handle
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    assert!(launcher_res.is_ok(), "{launcher_res:?}");
    assert!(
        observed_lock_held_during_spawn.load(Ordering::Acquire),
        "spacesd-launcher.lock must be held across the final check-to-spawn boundary"
    );
    assert_eq!(
        *observed_state_during_spawn.lock().unwrap(),
        Some(BootstrapPhase::Staged),
        "rejection must serialize with commit lock so spawn never executes after Rejected is published"
    );
    assert_eq!(
        read_state(&paths.state_file()).unwrap().unwrap().phase,
        BootstrapPhase::Rejected
    );

    let retry_err = run_vminit(
        &ud,
        &paths,
        &sessions,
        &RaceActor {
            harness: Arc::clone(&harness),
            is_launcher: false,
        },
        harness.clock.as_ref(),
        &fast_budgets(),
    )
    .unwrap_err();
    assert_eq!(
        retry_err,
        BootstrapError::PermanentRejection("prior_rejection_sticky".into())
    );
    assert_eq!(harness.spawn_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn rejection_persistence_failure_is_reported() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    //    (a) held spacesd-launcher.lock exceeds coordinator lock_wait_budget -> explicit persist error + log + best-effort Rejected.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(714, &paths, &cfg.machine_id);
        let held_lock: Arc<Mutex<Option<ExclusiveFileLock>>> = Arc::new(Mutex::new(None));
        let lock_holder = Arc::clone(&held_lock);
        let lock_path = paths.launcher_lock_file();
        let mut bad_proc = sys.make_live_proc(7879, &cfg.machine_id);
        bad_proc.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
        let mut call = 0u32;
        sys.set_live_hook(move |_| {
            call += 1;
            if call <= 3 {
                Vec::new()
            } else {
                // Hold spacesd-launcher.lock across coordinator's rejection persistence budget.
                let mut slot = lock_holder.lock().unwrap();
                if slot.is_none() {
                    *slot = ExclusiveFileLock::try_acquire(&lock_path).unwrap();
                }
                vec![bad_proc.clone()]
            }
        });
        let mut budgets = fast_budgets();
        budgets.lock_wait_budget = Duration::from_millis(60);
        let mut meta = ScriptedMetadata::new(vec![MetadataFetch::Present(ud.clone())]);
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
        drop(held_lock.lock().unwrap().take());
        match &err {
            BootstrapError::PermanentRejection(msg) => {
                assert!(
                    msg.contains("rejection_persist_failed") && msg.contains("launcher_lock"),
                    "lock timeout during rejection persistence must not silently succeed: {msg}"
                );
            }
            other => panic!("expected PermanentRejection with persist error, got {other:?}"),
        }
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
        assert_eq!(
            read_state(&paths.state_file()).unwrap().unwrap().phase,
            BootstrapPhase::Rejected,
            "best-effort Rejected write must still block future entries after lock timeout"
        );
    }

    //    (b) unwritable state.json (directory obstruction) and corrupt state.json must report
    //        rejection_persist_failed instead of silently succeeding.
    for make_dir_obstruction in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let paths = setup_paths(dir.path());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        if make_dir_obstruction {
            std::fs::create_dir_all(paths.state_file().join("blocker")).unwrap();
        } else {
            std::fs::write(paths.state_file(), b"{corrupt-state").unwrap();
        }
        let clock = TestClock::new(NOW);
        let sys = FakeSystem::new(715, &paths, &cfg.machine_id);
        let err = run_vminit(
            "not-a-valid-envelope",
            &paths,
            &sessions,
            &sys,
            &clock,
            &fast_budgets(),
        )
        .unwrap_err();
        match &err {
            BootstrapError::PermanentRejection(msg) => {
                assert!(
                    msg.contains("rejection_persist_failed"),
                    "failed rejection write/read must surface rejection_persist_failed: {msg}"
                );
            }
            other => panic!("expected PermanentRejection with persist error, got {other:?}"),
        }
        let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
        assert!(log.contains("event=rejection_persist_failed"), "{log}");
        if !make_dir_obstruction {
            assert_eq!(
                std::fs::read(paths.state_file()).unwrap(),
                b"{corrupt-state",
                "corrupt state.json must not be blindly overwritten during rejection"
            );
        }
    }
}

#[test]
fn takeover_releases_launcher_lock_during_helper_overlap() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    seed_staged_state(&paths, &cfg);
    let clock = TestClock::new(NOW + 5);
    let sys = FakeSystem::new(716, &paths, &cfg.machine_id);
    let parent = sys.make_live_proc(7880, &cfg.machine_id);
    let mut six_snap = vec![parent.clone()];
    for offset in 1..=6u32 {
        six_snap.push(make_bare_helper(&parent, offset));
    }
    let lock_path = paths.launcher_lock_file();
    let lock_free_during_overlap = Arc::new(AtomicBool::new(false));
    let lock_free_flag = Arc::clone(&lock_free_during_overlap);
    let mut poll = 0u32;
    sys.set_live_hook(move |_| {
        poll += 1;
        match poll {
            1 => six_snap.clone(),
            2 => {
                // During overlap wait, spacesd-launcher.lock MUST be free for other callers.
                if let Ok(Some(_guard)) = ExclusiveFileLock::try_acquire(&lock_path) {
                    lock_free_flag.store(true, Ordering::Release);
                }
                vec![parent.clone()]
            }
            _ => vec![parent.clone()],
        }
    });
    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("takeover settles cleanly after 6-helper overlap");
    assert_eq!(
        out,
        BootstrapOutcome::Reused {
            session_id: 1,
            spacesd_pid: 7880,
        }
    );
    assert!(
        lock_free_during_overlap.load(Ordering::Acquire),
        "check_pre_write_conflicts must not hold spacesd-launcher.lock across helper-overlap waits"
    );
}

#[test]
fn invalid_vminit_preserves_completed_handoff() {
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let sessions = ScriptedSessions::always_ready();
    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(717, &paths, &cfg.machine_id);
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
    let orig_token = std::fs::read_to_string(paths.relay_token_file()).unwrap();
    let orig_expires = std::fs::read_to_string(&paths.expires_file).unwrap();

    let bad_err = run_vminit(
        "not-a-valid-envelope",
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
    let st = read_state(&paths.state_file()).unwrap().unwrap();
    assert_eq!(st.phase, BootstrapPhase::HandedOff);
    assert_eq!(st.spacesd_pid, Some(9000));
    assert_eq!(
        std::fs::read_to_string(paths.relay_token_file()).unwrap(),
        orig_token
    );
    assert_eq!(
        std::fs::read_to_string(&paths.expires_file).unwrap(),
        orig_expires
    );
    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert!(
        log.contains("event=rejection_preserved_existing_handoff"),
        "{log}"
    );
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Integration tests for `tscon-recover`, `expire-check`, detached
//! `launch-spacesd` (zero resident wrapper, Session 1 foreground setup UI gate,
//! durable process identity adoption), and CLI fail-closed adapter guardrails.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cua_bootstrap::engine::{
    Clock, Entrypoint, SystemOps, run_expire_check, run_launch_spacesd, run_tscon_recover,
};
use cua_bootstrap::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LiveSpacesdProcess, ProcessIdentity,
    SpacesdInvocation,
};
use cua_bootstrap::session::{
    ForegroundDesktopInfo, SessionProbe, SessionProbeOutcome, SessionProcessInfo, VerifiedSession,
    WtsSessionInfo, WtsSessionState,
};
use cua_bootstrap::state::{
    BootstrapPhase, BootstrapState, read_launcher_record, write_state_atomic,
};

const NOW: u64 = 1_800_000_000;
const USER_SID: &str = "S-1-5-21-1-2-3-1001";

struct FixedClock(u64, Instant);
impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
    fn monotonic_elapsed(&self) -> Duration {
        self.1.elapsed()
    }
}

struct MockProbe {
    disconnected: Vec<WtsSessionInfo>,
    foreground: Option<ForegroundDesktopInfo>,
}

impl SessionProbe for MockProbe {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        SessionProbeOutcome::NotReady("unused".into())
    }
    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        self.disconnected.clone()
    }
    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        self.foreground.clone()
    }
}

struct RecordingSys {
    tscon_sids: Mutex<Vec<u32>>,
    shutdown_called: AtomicBool,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    spawn_calls: AtomicU32,
    last_inv: Mutex<Option<SpacesdInvocation>>,
    pid: AtomicU32,
}

impl RecordingSys {
    fn new() -> Self {
        Self {
            tscon_sids: Mutex::new(Vec::new()),
            shutdown_called: AtomicBool::new(false),
            live_spacesd: Mutex::new(Vec::new()),
            spawn_calls: AtomicU32::new(0),
            last_inv: Mutex::new(None),
            pid: AtomicU32::new(std::process::id()),
        }
    }
}

impl SystemOps for RecordingSys {
    fn current_pid(&self) -> u32 {
        self.pid.load(Ordering::Relaxed)
    }
    fn current_user_sid(&self) -> Result<String, String> {
        Ok(USER_SID.into())
    }
    fn is_pid_alive(&self, _pid: u32) -> bool {
        false
    }
    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        self.live_spacesd.lock().unwrap().clone()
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
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> Result<ProcessIdentity, String> {
        self.spawn_calls.fetch_add(1, Ordering::Relaxed);
        *self.last_inv.lock().unwrap() = Some(inv.clone());
        let id = ProcessIdentity {
            pid: 5555,
            creation_time_100ns: 133_900_000_000_000_000,
            exe_path: inv.program.to_string_lossy().into_owned(),
            session_id,
            owner_sid: owner_sid.to_string(),
        };
        let machine_id = inv
            .args
            .windows(2)
            .find(|w| w[0] == "--machine-id")
            .map(|w| w[1].clone());
        let data_dir = inv
            .args
            .windows(2)
            .find(|w| w[0] == "--data-dir")
            .map(|w| w[1].clone());
        self.live_spacesd.lock().unwrap().push(LiveSpacesdProcess {
            identity: id.clone(),
            join_machine_id: machine_id,
            join_data_dir: data_dir,
        });
        Ok(id)
    }
    fn schedule_ttl_shutdown(&self, _delay_secs: u64) -> Result<(), String> {
        Ok(())
    }
    fn run_tscon(&self, session_id: u32) -> Result<(), String> {
        self.tscon_sids.lock().unwrap().push(session_id);
        Ok(())
    }
    fn shutdown_now(&self) -> Result<(), String> {
        self.shutdown_called.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn tscon_recover_uses_recorded_session_preference_and_ignores_session_0() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    write_state_atomic(
        &paths.state_file(),
        &BootstrapState {
            machine_id: "cloud-1".into(),
            config_sha256: "a".repeat(64),
            expires: NOW + 3600,
            provider: "aliyun-ecs".into(),
            phase: BootstrapPhase::HandedOff,
            owner_entrypoint: Entrypoint::Early,
            owner_pid: 1,
            session_id: Some(2),
            session_user: Some("cua".into()),
            session_sid: Some(USER_SID.into()),
            spacesd_pid: Some(9000),
            spacesd_identity: None,
            ttl_scheduled: true,
            takeover_reason: None,
            rejection_reason: None,
            updated_at: NOW,
        },
    )
    .unwrap();

    let probe = MockProbe {
        disconnected: vec![
            WtsSessionInfo {
                session_id: 0,
                state: WtsSessionState::Disconnected,
                username: "SYSTEM".into(),
                domain: "NT AUTHORITY".into(),
            },
            WtsSessionInfo {
                session_id: 1,
                state: WtsSessionState::Disconnected,
                username: "other".into(),
                domain: "WIN".into(),
            },
            WtsSessionInfo {
                session_id: 2,
                state: WtsSessionState::Disconnected,
                username: "cua".into(),
                domain: "WIN".into(),
            },
        ],
        foreground: None,
    };
    let sys = RecordingSys::new();
    let clock = FixedClock(NOW, Instant::now());

    let recovered = run_tscon_recover(&paths, &probe, &sys, &clock).unwrap();
    assert_eq!(recovered, Some(2));
    assert_eq!(*sys.tscon_sids.lock().unwrap(), vec![2]);
}

#[test]
fn expire_check_triggers_shutdown_only_at_or_past_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(paths.expires_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.expires_file, format!("{}\n", NOW + 60)).unwrap();

    let sys = RecordingSys::new();
    let before = FixedClock(NOW, Instant::now());
    assert!(matches!(
        run_expire_check(&paths, &sys, &before).unwrap(),
        ExpireDecision::NotDue { .. }
    ));
    assert!(!sys.shutdown_called.load(Ordering::Relaxed));

    let at_deadline = FixedClock(NOW + 60, Instant::now());
    assert_eq!(
        run_expire_check(&paths, &sys, &at_deadline).unwrap(),
        ExpireDecision::Expired { expires: NOW + 60 }
    );
    assert!(sys.shutdown_called.load(Ordering::Relaxed));
}

#[test]
fn launch_spacesd_enforces_session1_foreground_gate_detached_spawn_and_adoption() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    std::fs::create_dir_all(&paths.spacesd_data_dir).unwrap();
    let sys = RecordingSys::new();
    let clock = FixedClock(NOW, Instant::now());

    let clean_fg = MockProbe {
        disconnected: Vec::new(),
        foreground: Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: Some(SessionProcessInfo {
                pid: 1000,
                session_id: 1,
                exe_name: "explorer.exe".into(),
                image_path: Some(r"C:\Windows\explorer.exe".into()),
                package_full_name: None,
                command_line: None,
            }),
        }),
    };

    // 1. Session 0 strictly refused.
    let err = run_launch_spacesd(&paths, 0, &clean_fg, &sys, &clock).unwrap_err();
    assert!(err.contains("Session >= 1"), "{err}");

    // Stage LaunchSpec + extra-env.json.
    let spec = LaunchSpec {
        relay_url: "https://relay.example.com".into(),
        machine_id: "cloud-xyz".into(),
        spacesd_exe: paths.spacesd_exe.to_string_lossy().into_owned(),
        expected_session_id: 1,
        owner_sid: USER_SID.into(),
        has_jwks: true,
        has_env_token: true,
        has_extra_env: true,
    };
    std::fs::write(paths.launch_spec_file(), serde_json::to_vec(&spec).unwrap()).unwrap();
    let extra = BTreeMap::from([
        ("APP_MODE", "verified"),
        ("CUA_DRIVER_POLICY_FILE", "blocked"),
    ]);
    std::fs::write(paths.extra_env_file(), serde_json::to_vec(&extra).unwrap()).unwrap();

    // 2. Blocking WWAHost foreground in Session 1 postpones without spawning!
    let blocked_fg = MockProbe {
        disconnected: Vec::new(),
        foreground: Some(ForegroundDesktopInfo {
            input_desktop_name: Some("Default".into()),
            foreground_process: Some(SessionProcessInfo {
                pid: 4500,
                session_id: 1,
                exe_name: "WWAHost.exe".into(),
                image_path: Some(r"C:\Windows\System32\WWAHost.exe".into()),
                package_full_name: Some("Microsoft.Windows.CloudExperienceHost_10.0".into()),
                command_line: None,
            }),
        }),
    };
    let err = run_launch_spacesd(&paths, 1, &blocked_fg, &sys, &clock).unwrap_err();
    assert!(err.contains("blocking_setup_ui"), "{err}");
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 0);

    // 3. Clean desktop -> spawns DETACHED immediately, records durable ProcessIdentity, and exits!
    let id = run_launch_spacesd(&paths, 1, &clean_fg, &sys, &clock).unwrap();
    assert_eq!(id.pid, 5555);
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);
    let rec = read_launcher_record(&paths.launcher_record_file())
        .unwrap()
        .expect("durable spacesd-proc.json written");
    assert_eq!(rec.identity, id);
    assert_eq!(rec.machine_id, "cloud-xyz");

    let inv = sys.last_inv.lock().unwrap().clone().unwrap();
    assert_eq!(inv.args[0], "join");
    assert_eq!(
        inv.set_env.get("APP_MODE").map(String::as_str),
        Some("verified")
    );
    assert!(!inv.set_env.contains_key("CUA_DRIVER_POLICY_FILE"));

    // 4. Second invocation sees exact validated live process -> adopts and exits WITHOUT second spawn!
    let id2 = run_launch_spacesd(&paths, 1, &clean_fg, &sys, &clock).unwrap();
    assert_eq!(id2, id);
    assert_eq!(sys.spawn_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn cli_binary_enforces_explicit_adapter_and_reports_version() {
    let bin = env!("CARGO_BIN_EXE_cua-bootstrap");

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let expected_ver = format!("cua-bootstrap {}", env!("CARGO_PKG_VERSION"));
    assert!(
        String::from_utf8_lossy(&ver.stdout).starts_with(&expected_ver),
        "{}",
        String::from_utf8_lossy(&ver.stdout)
    );

    let missing = Command::new(bin).arg("early").output().unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let qemu = Command::new(bin)
        .args(["early", "--adapter", "qemu"])
        .output()
        .unwrap();
    assert_eq!(qemu.status.code(), Some(2));
    // Error output must NOT echo raw external adapter string either.
    assert!(!String::from_utf8_lossy(&qemu.stderr).contains("qemu"));

    let bad_vminit = Command::new(bin).arg("vminit").output().unwrap();
    assert_eq!(bad_vminit.status.code(), Some(2));
}

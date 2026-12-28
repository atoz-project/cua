// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Hermetic guest fixture for Alibaba Cloud ECS early Windows (`ecs-v1`)
//! IMDSv2 bootstrap integration tests.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::Engine as _;
use cua_bootstrap::engine::{
    BootstrapBudgets, BootstrapError, BootstrapOutcome, LaunchBudgets, SystemClock, SystemOps,
    run_early, run_launch_spacesd_with_budgets, run_vminit,
};
use cua_bootstrap::imds::{Adapter, AliyunImdsClient};
use cua_bootstrap::ops::{BootstrapPaths, LiveSpacesdProcess, ProcessIdentity, SpacesdInvocation};
use cua_bootstrap::session::{
    ExplorerCandidate, ForegroundDesktopInfo, LocalSessionContract, SessionProbe,
    SessionProbeOutcome, SessionProcessInfo, SetupState, VerifiedSession, WinlogonHint,
    WtsSessionInfo, WtsSessionState, select_interactive_session,
};
use cua_byoc::testing::fake_aliyun::FakeAliyun;
use cua_host::testing::FakeRelay;

pub const GUEST_COMPUTER_NAME: &str = "WIN-SANDBOX";
pub const GUEST_SANDBOX_SID: &str = "S-1-5-21-1000-2000-3000-1001";
pub const GUEST_ADMIN_SID: &str = "S-1-5-21-1000-2000-3000-500";
const GUEST_SYSTEM_SID: &str = "S-1-5-18";
const IMDS_TEST_TOKEN: &str = "imds-v2-session-tok-test";
const MAX_HTTP_HEAD_BYTES: usize = 8 * 1024;
const COORDINATOR_PID: u32 = 4100;
pub const EARLY_COORDINATOR_PID: u32 = 4101;
pub const VMINIT_COORDINATOR_PID: u32 = 4102;
const LAUNCHER_TASK_PID: u32 = 4200;

thread_local! {
    static THREAD_COORDINATOR_PID: Cell<u32> = const { Cell::new(COORDINATOR_PID) };
    static THREAD_ACTIVE_TASK_SID: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub enum ImdsMode {
    UserData(Option<String>),
    TokenHttpStatus(u16),
}

pub type EarlyOutcome = std::result::Result<BootstrapOutcome, BootstrapError>;

#[derive(Debug, PartialEq, Eq)]
enum HttpHeadError {
    Incomplete,
    TooLarge,
    InvalidUtf8,
}

/// Reads an HTTP/1.x header block until `\r\n\r\n`, bounded to `max_bytes`
/// total (including the terminator).
fn read_http_head<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
) -> std::result::Result<String, HttpHeadError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Err(HttpHeadError::Incomplete),
            Ok(n) => {
                let overflowed = raw.len().saturating_add(n) > max_bytes;
                let keep = if overflowed {
                    max_bytes.saturating_sub(raw.len())
                } else {
                    n
                };
                raw.extend_from_slice(&chunk[..keep]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    return std::str::from_utf8(&raw[..end])
                        .map(str::to_owned)
                        .map_err(|_| HttpHeadError::InvalidUtf8);
                }
                if overflowed {
                    return Err(HttpHeadError::TooLarge);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(HttpHeadError::Incomplete),
        }
    }
}

fn has_header(head: &str, name: &str, expected: &str) -> bool {
    head.split("\r\n").skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case(name) && v.trim() == expected)
    })
}

fn http_response(code: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub struct LoopbackImdsServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackImdsServer {
    pub fn start(user_data: Option<String>) -> Self {
        Self::start_with_mode(ImdsMode::UserData(user_data), None)
    }

    pub fn start_with_mode(
        mode: ImdsMode,
        on_userdata_served: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback IMDS");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let resp = match read_http_head(&mut stream, MAX_HTTP_HEAD_BYTES) {
                    Err(HttpHeadError::TooLarge) => {
                        http_response(431, "Request Header Fields Too Large", "")
                    }
                    Err(HttpHeadError::Incomplete | HttpHeadError::InvalidUtf8) => {
                        http_response(400, "Bad Request", "")
                    }
                    Ok(head) => {
                        let first = head.split("\r\n").next().unwrap_or("");
                        seen_bg.lock().unwrap().push(first.to_string());
                        if first.starts_with("PUT /latest/api/token HTTP/1.1")
                            && has_header(&head, "X-aliyun-ecs-metadata-token-ttl-seconds", "60")
                        {
                            match mode {
                                ImdsMode::UserData(_) => http_response(200, "OK", IMDS_TEST_TOKEN),
                                ImdsMode::TokenHttpStatus(code) => {
                                    http_response(code, "Unavailable", "")
                                }
                            }
                        } else if first.starts_with("GET /latest/user-data HTTP/1.1") {
                            if !has_header(&head, "X-aliyun-ecs-metadata-token", IMDS_TEST_TOKEN) {
                                http_response(401, "Unauthorized", "")
                            } else if let ImdsMode::UserData(Some(ref body)) = mode {
                                if let Some(cb) = &on_userdata_served {
                                    cb();
                                }
                                http_response(200, "OK", body)
                            } else {
                                http_response(404, "Not Found", "Not Found")
                            }
                        } else {
                            http_response(404, "Not Found", "")
                        }
                    }
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for LoopbackImdsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Dials the `--relay` URL emitted by `cua-bootstrap` against a loopback
/// `FakeRelay`'s `/relay/v1/connect` endpoint with the staged relay token.
fn connect_loopback_relay(
    relay_url: &str,
    machine_id: &str,
    relay_token: &str,
) -> std::result::Result<(), String> {
    if relay_token.contains(['\r', '\n']) || machine_id.contains(['\r', '\n']) {
        return Err("invalid_relay_header_chars".into());
    }
    let parsed = url::Url::parse(relay_url).map_err(|_| "invalid_relay_url")?;
    if parsed.scheme() != "http" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("unsupported_relay_url".into());
    }
    let ip = match parsed.host() {
        Some(url::Host::Ipv4(v4)) if v4.is_loopback() => IpAddr::V4(v4),
        Some(url::Host::Ipv6(v6)) if v6.is_loopback() => IpAddr::V6(v6),
        Some(url::Host::Domain("localhost")) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        _ => return Err("non_loopback_relay_url".into()),
    };
    let port = parsed.port_or_known_default().ok_or("missing_relay_port")?;
    let addr = SocketAddr::new(ip, port);
    let path = format!("{}/relay/v1/connect", parsed.path().trim_end_matches('/'));

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("relay_connect_io:{}", e.kind()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {relay_token}\r\n\
         X-Cua-Machine-Id: {machine_id}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("relay_write_io:{}", e.kind()))?;

    let head = read_http_head(&mut stream, MAX_HTTP_HEAD_BYTES)
        .map_err(|e| format!("relay_response_head:{e:?}"))?;
    let status: u16 = head
        .split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("relay_bad_status_line")?;
    (status == 200)
        .then_some(())
        .ok_or_else(|| format!("relay_connect_http_{status}"))
}

pub fn sample_static_config(
    machine_id: &str,
    relay_url: &str,
    static_tok: &str,
    env_tok: &str,
) -> cua_bootstrap::Config {
    cua_bootstrap::Config {
        version: cua_bootstrap::CONFIG_VERSION,
        machine_id: machine_id.into(),
        relay_url: relay_url.into(),
        machine_token: static_tok.into(),
        jwks_json: String::new(),
        policy_json: r#"{"sharing":true,"trust_relay_allowlist":true}"#.into(),
        env: BTreeMap::from([("CUA_ENV_TOKEN".into(), env_tok.into())]),
        expires: cua_byoc::model::now() + 3600,
        provider: cua_bootstrap::PROVIDER_ALIYUN_ECS.into(),
    }
}

#[derive(Clone, Copy)]
pub enum GuestDesktopMode {
    Ready,
    WrongAccountAdministrator,
    /// `WWAHost.exe` (CloudExperienceHost) running in Session 1, caught by
    /// the Session 0 early probe before task registration.
    BlockingWwaHostInSession1,
    /// Active input desktop is `Winlogon` instead of `Default`, caught by the
    /// Session 1 `launch-spacesd` foreground probe before spawning `cua-spacesd`.
    NonDefaultInputDesktopInSession1,
}

pub struct StaticRelayHook {
    pub relay: Arc<FakeRelay>,
    pub mock_url: String,
    pub env_token_override: Option<String>,
}

fn fast_early_budgets() -> BootstrapBudgets {
    BootstrapBudgets {
        metadata_retry_budget: Duration::from_millis(150),
        metadata_poll_interval: Duration::from_millis(10),
        lock_wait_budget: Duration::from_millis(500),
        lock_poll_interval: Duration::from_millis(10),
        session_wait_budget: Duration::from_millis(80),
        session_poll_interval: Duration::from_millis(10),
        spacesd_spawn_wait_budget: Duration::from_millis(150),
        spacesd_spawn_poll_interval: Duration::from_millis(10),
    }
}

fn fast_launch_budgets() -> LaunchBudgets {
    LaunchBudgets {
        lock_wait_budget: Duration::from_millis(300),
        desktop_wait_budget: Duration::from_millis(80),
        desktop_poll_interval: Duration::from_millis(10),
    }
}

fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find_map(|pair| (pair[0] == flag).then_some(pair[1].as_str()))
}

fn read_flag_file(args: &[String], flag: &str) -> std::result::Result<String, String> {
    let path = arg_value(args, flag).ok_or_else(|| format!("missing_arg:{flag}"))?;
    std::fs::read_to_string(path).map_err(|e| format!("read_arg_file:{flag}:{}", e.kind()))
}

fn ensure_dir_no_reparse(path: &Path) -> std::result::Result<(), String> {
    cua_bootstrap::state::reject_if_reparse_or_symlink(path)
        .map_err(|_| "reparse_point_refused".to_string())?;
    std::fs::create_dir_all(path).map_err(|e| e.kind().to_string())
}

fn session_and_explorer(
    username: &str,
    sid: &str,
) -> (Vec<WtsSessionInfo>, Vec<ExplorerCandidate>) {
    (
        vec![WtsSessionInfo {
            session_id: 1,
            state: WtsSessionState::Active,
            username: username.into(),
            domain: GUEST_COMPUTER_NAME.into(),
        }],
        vec![ExplorerCandidate {
            pid: 2100,
            session_id: 1,
            owner_username: username.into(),
            owner_domain: GUEST_COMPUTER_NAME.into(),
            owner_sid: sid.into(),
            is_local_admin: true,
        }],
    )
}

fn session1_proc(pid: u32, exe: &str, package: Option<&str>) -> SessionProcessInfo {
    SessionProcessInfo {
        pid,
        session_id: 1,
        exe_name: exe.into(),
        image_path: Some(format!(r"C:\Windows\System32\{exe}")),
        package_full_name: package.map(str::to_string),
        command_line: None,
    }
}

fn resolve_local_account_sid(qualified_account: &str) -> Option<&'static str> {
    let (dom, user) = qualified_account.split_once('\\')?;
    if !dom.eq_ignore_ascii_case(GUEST_COMPUTER_NAME) {
        return None;
    }
    match user.to_ascii_lowercase().as_str() {
        "sandbox" => Some(GUEST_SANDBOX_SID),
        "administrator" => Some(GUEST_ADMIN_SID),
        _ => None,
    }
}

#[derive(Clone)]
struct RegisteredSpacesdTask {
    paths: BootstrapPaths,
    session: VerifiedSession,
}

struct ActivePrincipalGuard;

impl ActivePrincipalGuard {
    fn enter(sid: String) -> Self {
        THREAD_ACTIVE_TASK_SID.with(|slot| *slot.borrow_mut() = Some(sid));
        Self
    }
}

impl Drop for ActivePrincipalGuard {
    fn drop(&mut self) {
        THREAD_ACTIVE_TASK_SID.with(|slot| *slot.borrow_mut() = None);
    }
}

struct CoordinatorPidGuard<'a> {
    guest: &'a EarlyGuestHarness,
    pid: u32,
    prev: u32,
}

impl Drop for CoordinatorPidGuard<'_> {
    fn drop(&mut self) {
        THREAD_COORDINATOR_PID.set(self.prev);
        self.guest
            .exited_pids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(self.pid);
    }
}

pub struct EarlyGuestHarness {
    pub paths: BootstrapPaths,
    desktop: GuestDesktopMode,
    relay_hook: Option<StaticRelayHook>,
    register_task_delay: Duration,
    registered_task: Mutex<Option<RegisteredSpacesdTask>>,
    exited_pids: Mutex<BTreeSet<u32>>,
    live_spacesd: Mutex<Vec<LiveSpacesdProcess>>,
    pub spawn_count: AtomicU32,
    pub register_task_calls: AtomicU32,
    pub relay_connect_calls: AtomicU32,
    pub ttl_shutdown_delays: Mutex<Vec<u64>>,
    pub launcher_errors: Mutex<Vec<String>>,
    pub staged_env_token: Mutex<Option<String>>,
    next_pid: AtomicU32,
}

impl EarlyGuestHarness {
    pub fn new(
        root: &Path,
        desktop: GuestDesktopMode,
        relay_hook: Option<StaticRelayHook>,
    ) -> Self {
        let paths = BootstrapPaths::under_root(root);
        std::fs::create_dir_all(paths.spacesd_exe.parent().unwrap()).unwrap();
        std::fs::write(&paths.spacesd_exe, b"fake-spacesd-exe").unwrap();
        Self {
            paths,
            desktop,
            relay_hook,
            register_task_delay: Duration::ZERO,
            registered_task: Mutex::new(None),
            exited_pids: Mutex::new(BTreeSet::new()),
            live_spacesd: Mutex::new(Vec::new()),
            spawn_count: AtomicU32::new(0),
            register_task_calls: AtomicU32::new(0),
            relay_connect_calls: AtomicU32::new(0),
            ttl_shutdown_delays: Mutex::new(Vec::new()),
            launcher_errors: Mutex::new(Vec::new()),
            staged_env_token: Mutex::new(None),
            next_pid: AtomicU32::new(9100),
        }
    }

    pub fn with_register_task_delay(mut self, delay: Duration) -> Self {
        self.register_task_delay = delay;
        self
    }

    pub fn live_spacesd_count(&self) -> usize {
        self.live_spacesd.lock().unwrap().len()
    }

    fn enter_coordinator_pid(&self, pid: u32) -> CoordinatorPidGuard<'_> {
        self.exited_pids.lock().unwrap().remove(&pid);
        let prev = THREAD_COORDINATOR_PID.replace(pid);
        CoordinatorPidGuard {
            guest: self,
            pid,
            prev,
        }
    }
}

impl SessionProbe for EarlyGuestHarness {
    fn probe_interactive(&self) -> SessionProbeOutcome {
        let contract = LocalSessionContract {
            computer_name: GUEST_COMPUTER_NAME.into(),
            sandbox_sid: GUEST_SANDBOX_SID.into(),
            active_console_session_id: Some(1),
        };
        let (sessions, explorers, procs) = match self.desktop {
            GuestDesktopMode::Ready | GuestDesktopMode::NonDefaultInputDesktopInSession1 => {
                let (s, e) = session_and_explorer("sandbox", GUEST_SANDBOX_SID);
                (s, e, vec![session1_proc(2150, "RuntimeBroker.exe", None)])
            }
            GuestDesktopMode::WrongAccountAdministrator => {
                let (s, e) = session_and_explorer("Administrator", GUEST_ADMIN_SID);
                (s, e, vec![])
            }
            GuestDesktopMode::BlockingWwaHostInSession1 => {
                let (s, e) = session_and_explorer("sandbox", GUEST_SANDBOX_SID);
                (
                    s,
                    e,
                    vec![session1_proc(
                        2300,
                        "WWAHost.exe",
                        Some(
                            "Microsoft.Windows.CloudExperienceHost_10.0.26100.1_neutral__cw5n1h2txyewy",
                        ),
                    )],
                )
            }
        };
        select_interactive_session(
            &SetupState::default(),
            &WinlogonHint::default(),
            Some(&contract),
            &sessions,
            &explorers,
            &procs,
            None,
        )
    }

    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo> {
        Vec::new()
    }

    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        let desk = match self.desktop {
            GuestDesktopMode::NonDefaultInputDesktopInSession1 => "Winlogon",
            _ => "Default",
        };
        Some(ForegroundDesktopInfo {
            input_desktop_name: Some(desk.into()),
            foreground_process: None,
        })
    }

    fn local_computer_name(&self) -> Option<String> {
        Some(GUEST_COMPUTER_NAME.into())
    }
}

impl SystemOps for EarlyGuestHarness {
    fn current_pid(&self) -> u32 {
        if THREAD_ACTIVE_TASK_SID.with(|slot| slot.borrow().is_some()) {
            LAUNCHER_TASK_PID
        } else {
            THREAD_COORDINATOR_PID.get()
        }
    }

    fn current_user_sid(&self) -> std::result::Result<String, String> {
        // Session 0 runs as SYSTEM; interactive task launch runs as the registered principal.
        Ok(THREAD_ACTIVE_TASK_SID
            .with(|slot| slot.borrow().clone())
            .unwrap_or_else(|| GUEST_SYSTEM_SID.into()))
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        !self.exited_pids.lock().unwrap().contains(&pid)
    }

    fn list_live_spacesd_processes(&self) -> Vec<LiveSpacesdProcess> {
        self.live_spacesd.lock().unwrap().clone()
    }

    fn ensure_secure_dir_system_only(&self, path: &Path) -> std::result::Result<(), String> {
        ensure_dir_no_reparse(path)
    }

    fn ensure_secure_spacesd_dirs(
        &self,
        spacesd_dir: &Path,
        data_dir: &Path,
        log_dir: &Path,
        _user_sid: &str,
    ) -> std::result::Result<(), String> {
        for p in [spacesd_dir, data_dir, log_dir] {
            ensure_dir_no_reparse(p)?;
        }
        Ok(())
    }

    fn lock_system_only_file(&self, path: &Path) -> std::result::Result<(), String> {
        cua_bootstrap::state::reject_if_reparse_or_symlink(path)
            .map_err(|_| "reparse_point_refused".to_string())
    }

    fn apply_desktop_policy(&self) -> std::result::Result<(), String> {
        Ok(())
    }

    fn register_tasks(
        &self,
        paths: &BootstrapPaths,
        session: &VerifiedSession,
        _now_unix: u64,
    ) -> std::result::Result<(), String> {
        if resolve_local_account_sid(&session.qualified_account())
            != Some(session.user_sid.as_str())
        {
            return Err("task_principal_account_sid_mismatch".into());
        }
        if !self.register_task_delay.is_zero() {
            std::thread::sleep(self.register_task_delay);
        }
        *self.registered_task.lock().unwrap() = Some(RegisteredSpacesdTask {
            paths: paths.clone(),
            session: session.clone(),
        });
        self.register_task_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn start_spacesd_task(&self) -> std::result::Result<(), String> {
        let reg = self
            .registered_task
            .lock()
            .unwrap()
            .clone()
            .ok_or("spacesd_task_not_registered")?;
        let _principal_guard = ActivePrincipalGuard::enter(reg.session.user_sid.clone());

        if let Err(err) = run_launch_spacesd_with_budgets(
            &reg.paths,
            reg.session.session_id,
            self,
            self,
            &SystemClock::new(),
            &fast_launch_budgets(),
        ) {
            self.launcher_errors.lock().unwrap().push(err);
        }
        Ok(())
    }

    fn spawn_spacesd_detached(
        &self,
        inv: &SpacesdInvocation,
        session_id: u32,
        owner_sid: &str,
    ) -> std::result::Result<ProcessIdentity, String> {
        if inv.program != self.paths.spacesd_exe
            || inv.args.first().map(String::as_str) != Some("join")
        {
            return Err("unexpected_spacesd_invocation".into());
        }
        let relay_url = arg_value(&inv.args, "--relay").ok_or("missing_arg:--relay")?;
        let machine_id = arg_value(&inv.args, "--machine-id")
            .ok_or("missing_arg:--machine-id")?
            .to_string();
        let data_dir = arg_value(&inv.args, "--data-dir")
            .ok_or("missing_arg:--data-dir")?
            .to_string();
        let relay_tok = read_flag_file(&inv.args, "--relay-token-file")?;
        let env_tok = read_flag_file(&inv.args, "--token-file")?;
        let policy_raw = read_flag_file(&inv.args, "--host-policy")?;
        if !serde_json::from_str::<serde_json::Value>(&policy_raw)
            .map_err(|_| "invalid_host_policy_json")?
            .is_object()
        {
            return Err("host_policy_not_json_object".into());
        }
        let (relay_tok, env_tok) = (relay_tok.trim(), env_tok.trim());
        if relay_tok.is_empty() || env_tok.is_empty() {
            return Err("empty_staged_token".into());
        }
        if inv
            .args
            .iter()
            .any(|a| a.contains(relay_tok) || a.contains(env_tok))
        {
            return Err("join_args_leaked_secret".into());
        }
        *self.staged_env_token.lock().unwrap() = Some(env_tok.to_string());

        if let Some(hook) = &self.relay_hook {
            self.relay_connect_calls.fetch_add(1, Ordering::Relaxed);
            connect_loopback_relay(relay_url, &machine_id, relay_tok)?;
            if !hook.relay.static_machine_online(&machine_id) {
                return Err("relay_connect_missed_target_relay".into());
            }
            let effective_env_tok = hook.env_token_override.as_deref().unwrap_or(env_tok);
            hook.relay.tunnel(&machine_id, &hook.mock_url);
            hook.relay
                .set_static_online(&machine_id, true, Some(effective_env_tok));
        }

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let identity = ProcessIdentity {
            pid,
            creation_time_100ns: 133_800_000_000_000_000 + u64::from(pid),
            exe_path: inv.program.to_string_lossy().into_owned(),
            session_id,
            owner_sid: owner_sid.to_string(),
        };
        self.live_spacesd.lock().unwrap().push(LiveSpacesdProcess {
            identity: identity.clone(),
            parent_pid: Some(self.current_pid()),
            bare_exe_cmdline: false,
            join_machine_id: Some(machine_id),
            join_data_dir: Some(data_dir),
        });
        self.spawn_count.fetch_add(1, Ordering::Relaxed);
        Ok(identity)
    }

    fn schedule_ttl_shutdown(&self, delay_secs: u64) -> std::result::Result<(), String> {
        self.ttl_shutdown_delays.lock().unwrap().push(delay_secs);
        Ok(())
    }

    fn run_tscon(&self, _session_id: u32) -> std::result::Result<(), String> {
        Ok(())
    }

    fn shutdown_now(&self) -> std::result::Result<(), String> {
        Ok(())
    }
}

pub fn run_early_over_imds_with_mode(
    guest: &EarlyGuestHarness,
    pid: u32,
    mode: ImdsMode,
    on_userdata_served: Option<Arc<dyn Fn() + Send + Sync>>,
) -> (EarlyOutcome, Vec<String>) {
    let _pid_guard = guest.enter_coordinator_pid(pid);
    let imds_server = LoopbackImdsServer::start_with_mode(mode, on_userdata_served);
    let mut imds = AliyunImdsClient::new(imds_server.addr(), Duration::from_secs(2));
    let out = run_early(
        Adapter::AliyunEcs,
        &guest.paths,
        &mut imds,
        guest,
        guest,
        &SystemClock::new(),
        &fast_early_budgets(),
    );
    (out, imds_server.requests())
}

pub fn run_early_over_imds(
    guest: &EarlyGuestHarness,
    user_data: Option<String>,
) -> (EarlyOutcome, Vec<String>) {
    run_early_over_imds_with_mode(guest, COORDINATOR_PID, ImdsMode::UserData(user_data), None)
}

pub fn run_vminit_with_pid(guest: &EarlyGuestHarness, pid: u32, user_data: &str) -> EarlyOutcome {
    let _pid_guard = guest.enter_coordinator_pid(pid);
    run_vminit(
        user_data,
        &guest.paths,
        guest,
        guest,
        &SystemClock::new(),
        &fast_early_budgets(),
    )
}

pub struct ScopedGuestRun<T: Send + 'static> {
    fake: Arc<Mutex<FakeAliyun>>,
    closed: Arc<AtomicBool>,
    handles: Arc<Mutex<Vec<JoinHandle<T>>>>,
    pub guest: Arc<EarlyGuestHarness>,
    _guest_root: tempfile::TempDir,
}

impl<T: Send + 'static> ScopedGuestRun<T> {
    pub fn spawn_on_run_instance<F>(
        fake: &Arc<Mutex<FakeAliyun>>,
        guest_root: tempfile::TempDir,
        guest: Arc<EarlyGuestHarness>,
        runner: F,
    ) -> Self
    where
        F: Fn(Arc<EarlyGuestHarness>, String, BTreeMap<String, String>) -> T
            + Send
            + Sync
            + 'static,
    {
        let closed = Arc::new(AtomicBool::new(false));
        let handles: Arc<Mutex<Vec<JoinHandle<T>>>> = Arc::new(Mutex::new(Vec::new()));
        let runner = Arc::new(runner);
        let (closed_bg, handles_bg, guest_bg) = (
            Arc::clone(&closed),
            Arc::clone(&handles),
            Arc::clone(&guest),
        );

        fake.lock().unwrap().on_run_instance = Some(Arc::new(move |id, params| {
            let mut hs = handles_bg.lock().unwrap();
            if closed_bg.load(Ordering::Acquire) {
                return;
            }
            let id = id.to_owned();
            let params = params.clone();
            let guest_inner = Arc::clone(&guest_bg);
            let runner_inner = Arc::clone(&runner);
            hs.push(std::thread::spawn(move || {
                runner_inner(guest_inner, id, params)
            }));
        }));

        Self {
            fake: Arc::clone(fake),
            closed,
            handles,
            guest,
            _guest_root: guest_root,
        }
    }

    pub fn join_single(&self) -> T {
        let mut hs = std::mem::take(&mut *self.handles.lock().unwrap());
        assert_eq!(hs.len(), 1, "expected exactly one guest run thread");
        hs.pop().unwrap().join().expect("guest thread panicked")
    }
}

impl<T: Send + 'static> Drop for ScopedGuestRun<T> {
    fn drop(&mut self) {
        if let Ok(mut fake) = self.fake.lock() {
            fake.on_run_instance = None;
        }
        self.closed.store(true, Ordering::Release);
        let handles = std::mem::take(&mut *self.handles.lock().unwrap_or_else(|e| e.into_inner()));
        for handle in handles {
            let _ = handle.join();
        }
    }
}

pub async fn run_early_over_imds_blocking(
    guest: Arc<EarlyGuestHarness>,
    user_data: Option<String>,
) -> (EarlyOutcome, Vec<String>) {
    tokio::task::spawn_blocking(move || run_early_over_imds(guest.as_ref(), user_data))
        .await
        .expect("early IMDS blocking task panicked")
}

#[derive(Default, Clone)]
pub struct RunInstanceCapture {
    pub http_endpoint: Option<String>,
    pub http_tokens: Option<String>,
    pub deploy_password: Option<String>,
}

#[derive(Default)]
struct EarlyRunState {
    closed: bool,
    handles: Vec<JoinHandle<()>>,
    result: Option<EarlyOutcome>,
    imds_requests: Vec<String>,
    capture: RunInstanceCapture,
}

pub struct EarlyGuestSummary {
    pub outcome: EarlyOutcome,
    pub imds_requests: Vec<String>,
    pub capture: RunInstanceCapture,
}

/// Owns a guest `TempDir` and RAII-guards background `run_early` threads so
/// every thread is joined before temp files are deleted on success or panic.
pub struct EarlyGuestRun {
    fake: Arc<Mutex<FakeAliyun>>,
    state: Arc<Mutex<EarlyRunState>>,
    pub guest: Arc<EarlyGuestHarness>,
    _guest_root: tempfile::TempDir,
}

impl EarlyGuestRun {
    pub fn spawn_on_run_instance(
        fake: &Arc<Mutex<FakeAliyun>>,
        desktop: GuestDesktopMode,
        relay_hook: Option<StaticRelayHook>,
    ) -> Self {
        let guest_root = tempfile::tempdir().unwrap();
        let guest = Arc::new(EarlyGuestHarness::new(
            guest_root.path(),
            desktop,
            relay_hook,
        ));
        let state = Arc::new(Mutex::new(EarlyRunState::default()));
        let (guest_bg, state_bg) = (Arc::clone(&guest), Arc::clone(&state));

        fake.lock().unwrap().on_run_instance = Some(Arc::new(move |_id, params| {
            let ud = params
                .get("UserData")
                .and_then(|raw| base64::engine::general_purpose::STANDARD.decode(raw).ok())
                .and_then(|bytes| String::from_utf8(bytes).ok());

            let mut st = state_bg.lock().unwrap();
            if st.closed {
                return;
            }
            st.capture = RunInstanceCapture {
                http_endpoint: params.get("HttpEndpoint").cloned(),
                http_tokens: params.get("HttpTokens").cloned(),
                deploy_password: params.get("Password").cloned(),
            };
            let (guest_inner, state_inner) = (Arc::clone(&guest_bg), Arc::clone(&state_bg));
            st.handles.push(std::thread::spawn(move || {
                let (out, reqs) = run_early_over_imds(guest_inner.as_ref(), ud);
                let mut st = state_inner.lock().unwrap();
                st.imds_requests = reqs;
                st.result = Some(out);
            }));
        }));

        Self {
            fake: Arc::clone(fake),
            state,
            guest,
            _guest_root: guest_root,
        }
    }

    pub fn join(&self) -> EarlyGuestSummary {
        let handles = std::mem::take(&mut self.state.lock().unwrap().handles);
        for handle in handles {
            handle.join().expect("early guest thread panicked");
        }
        let mut st = self.state.lock().unwrap();
        EarlyGuestSummary {
            outcome: st
                .result
                .take()
                .expect("early guest thread must record an outcome"),
            imds_requests: st.imds_requests.clone(),
            capture: st.capture.clone(),
        }
    }
}

impl Drop for EarlyGuestRun {
    fn drop(&mut self) {
        if let Ok(mut fake) = self.fake.lock() {
            fake.on_run_instance = None;
        }
        let handles = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            std::mem::take(&mut st.handles)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}

pub fn assert_no_secrets_in_text(context: &str, text: &str, secrets: &[(&str, &str)]) {
    for &(label, secret) in secrets {
        assert!(
            !secret.is_empty() && !text.contains(secret),
            "secret `{label}` leaked into {context}"
        );
    }
}

pub fn assert_no_secrets_in_files(paths: &[&Path], secrets: &[(&str, &str)]) {
    for path in paths {
        let text = std::fs::read_to_string(path).unwrap();
        assert_no_secrets_in_text(&path.display().to_string(), &text, secrets);
    }
}

#[cfg(test)]
mod self_tests {
    use super::*;
    use std::net::Shutdown;

    fn send_raw(addr: SocketAddr, chunks: &[&[u8]], half_close: bool) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        for (i, chunk) in chunks.iter().enumerate() {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            if s.write_all(chunk).is_err() {
                break;
            }
            let _ = s.flush();
        }
        if half_close {
            let _ = s.shutdown(Shutdown::Write);
        }
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn imds_server_handles_fragmented_headers_and_rejects_incomplete_or_oversized() {
        let srv = LoopbackImdsServer::start(Some("ok-body".into()));
        let ok = send_raw(
            srv.addr(),
            &[
                b"PUT /latest/api/token HTTP/1.1\r\n",
                b"X-aliyun-ecs-metadata-token-ttl-seconds: 60\r\n\r\n",
            ],
            false,
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(
            send_raw(
                srv.addr(),
                &[b"GET /latest/user-data HTTP/1.1\r\nHost: 127.0.0.1\r\n"],
                true,
            )
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
        );
        let mut oversized = b"GET /latest/user-data HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.resize(MAX_HTTP_HEAD_BYTES + 256, b'a');
        assert!(send_raw(srv.addr(), &[&oversized], false).starts_with("HTTP/1.1 431 "));
        assert_eq!(srv.requests(), vec!["PUT /latest/api/token HTTP/1.1"]);
    }

    #[test]
    fn registered_task_session_drift_is_rejected_by_launch_gate() {
        let root = tempfile::tempdir().unwrap();
        let ud = sample_static_config(
            "cloud-session-drift1",
            "http://127.0.0.1:9",
            "static-drift-check-tok",
            "env-drift-check-tok",
        )
        .user_data()
        .unwrap();
        let stager = EarlyGuestHarness::new(
            root.path(),
            GuestDesktopMode::NonDefaultInputDesktopInSession1,
            None,
        );
        assert!(run_early_over_imds(&stager, Some(ud)).0.is_err());

        for (session_id, username, user_sid, want_err) in [
            (2, "sandbox", GUEST_SANDBOX_SID, "launch_session_mismatch"),
            (
                1,
                "Administrator",
                GUEST_ADMIN_SID,
                "launch_owner_sid_mismatch",
            ),
        ] {
            let launcher = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
            let drifted = VerifiedSession {
                session_id,
                username: username.into(),
                domain: GUEST_COMPUTER_NAME.into(),
                user_sid: user_sid.into(),
                explorer_pid: 2100,
            };
            launcher
                .register_tasks(&launcher.paths, &drifted, 1)
                .unwrap();
            launcher.start_spacesd_task().unwrap();
            assert_eq!(launcher.spawn_count.load(Ordering::Relaxed), 0);
            assert!(
                launcher
                    .launcher_errors
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| e.contains(want_err))
            );
        }

        let launcher = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
        let mismatched = VerifiedSession {
            session_id: 1,
            username: "Administrator".into(),
            domain: GUEST_COMPUTER_NAME.into(),
            user_sid: GUEST_SANDBOX_SID.into(),
            explorer_pid: 2100,
        };
        assert_eq!(
            launcher.register_tasks(&launcher.paths, &mismatched, 1),
            Err("task_principal_account_sid_mismatch".into())
        );
    }
}

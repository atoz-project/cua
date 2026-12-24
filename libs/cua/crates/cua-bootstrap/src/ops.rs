// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Paths, durable process-identity validation, `launch-spacesd` invocation
//! building, and TTL / `expire-check` helpers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{
    DEFAULT_INSTALL_EXE_PATH, DEFAULT_LOG_FILE, DEFAULT_SPACESD_EXE_PATH, DEFAULT_STATE_DIR,
};

/// Maximum `/t` seconds accepted by Windows `shutdown.exe` (10 years).
pub const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 315_360_000;

/// Environment variables always stripped before invoking `cua-spacesd` so
/// inherited host/image settings (including `cua-spacesd`'s `CUA_SPACESD_*`
/// and `CUA_GUESTD_*` promotion aliases) can never override per-instance files.
pub const STRIPPED_DRIVER_ENV_VARS: &[&str] = &[
    "CUA_DRIVER_POLICY_FILE",
    "CUA_DRIVER_SESSION_POLICY_FILE",
    "CUA_ENV_TOKEN",
    "CUA_SPACESD_TOKEN",
    "CUA_GUESTD_TOKEN",
    "CUA_ENV_TOKEN_FILE",
    "CUA_SPACESD_TOKEN_FILE",
    "CUA_GUESTD_TOKEN_FILE",
    "CUA_RELAY_TOKEN",
    "CUA_RELAY_TOKEN_FILE",
    "CUA_ENV_RELAY_URL",
    "CUA_SPACESD_RELAY_URL",
    "CUA_GUESTD_RELAY_URL",
    "CUA_ENV_MACHINE_ID",
    "CUA_SPACESD_MACHINE_ID",
    "CUA_GUESTD_MACHINE_ID",
    "CUA_ENV_MACHINE_ID_FILE",
    "CUA_SPACESD_MACHINE_ID_FILE",
    "CUA_GUESTD_MACHINE_ID_FILE",
    "CUA_HOST_POLICY",
    "CUA_HOST_POLICY_JSON",
    "CUA_RELAY_JWKS",
    "CUA_RELAY_JWKS_JSON",
];

/// Returns `true` if `key` is a reserved join/driver/token environment variable
/// (including `CUA_SPACESD_*` / `CUA_GUESTD_*` promoted aliases).
pub fn is_reserved_join_env_var(key: &str) -> bool {
    STRIPPED_DRIVER_ENV_VARS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(key))
}

/// Durable identity of a running `cua-spacesd.exe` process (immune to PID reuse
/// and name-only spoofing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// OS process creation timestamp (`FILETIME` 100ns ticks on Windows).
    pub creation_time_100ns: u64,
    /// Full executable image path of the running process.
    pub exe_path: String,
    /// Interactive WTS session ID (`>= 1`).
    pub session_id: u32,
    /// Token user SID (`S-1-5-21-...`) owning the process.
    pub owner_sid: String,
}

impl ProcessIdentity {
    /// Returns `true` when two durable identities refer to the same process:
    /// exact `pid`, `creation_time_100ns`, and `session_id`, normalizing only
    /// `exe_path` (`\\?\` prefix, slash direction, ASCII case) and `owner_sid`
    /// (ASCII case).
    pub fn matches_normalized(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.creation_time_100ns == other.creation_time_100ns
            && self.session_id == other.session_id
            && normalize_exe_path(&self.exe_path) == normalize_exe_path(&other.exe_path)
            && self.owner_sid.eq_ignore_ascii_case(&other.owner_sid)
    }

    /// Returns the durable mismatch reason code for two non-matching identities,
    /// distinguishing recycled PIDs (`pid` equal, `creation_time_100ns` changed)
    /// from general identity drift.
    pub fn mismatch_reason(&self, other: &Self) -> &'static str {
        if self.pid == other.pid && self.creation_time_100ns != other.creation_time_100ns {
            "recorded_creation_time_mismatch"
        } else {
            "recorded_identity_mismatch"
        }
    }
}

/// Durable launcher record written atomically by `launch-spacesd` while holding
/// `spacesd-launcher.lock`, before exiting immediately after detached spawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchedSpacesdRecord {
    pub identity: ProcessIdentity,
    pub machine_id: String,
}

/// One live `cua-spacesd.exe` candidate observed in the OS process table with
/// full identity, parent-process provenance, and parsed `join` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSpacesdProcess {
    pub identity: ProcessIdentity,
    /// Parent process ID from the OS process snapshot (`th32ParentProcessID` on
    /// Windows). Used solely to prove whether a short-lived helper child was
    /// spawned by the validated `cua-spacesd join` target PID.
    pub parent_pid: Option<u32>,
    /// `true` only when the live command line was readable and contained solely
    /// `argv[0]` matching `identity.exe_path` (no subcommand or arguments,
    /// matching `cua-spacesd`'s `Isolation::current_exe` encoder probe child).
    pub bare_exe_cmdline: bool,
    /// Parsed `join --machine-id <id>` from the live process command line.
    pub join_machine_id: Option<String>,
    /// Parsed `join --data-dir <dir>` from the live process command line.
    pub join_data_dir: Option<String>,
}

/// Result of validating observed live `cua-spacesd` processes against durable
/// executable, session, owner SID, creation time, and actual `join` machine identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpacesdMatchOutcome {
    /// No `cua-spacesd` process is currently running in interactive sessions.
    None,
    /// Exactly one live process matching recorded PID, creation time, exe, session,
    /// owner SID, and actual `join --machine-id`.
    ExactMatch(LiveSpacesdProcess),
    /// Exactly one live process matching exe, session, owner SID, `join --machine-id`,
    /// and `data-dir` (adoptable when a pre-marker crash left no recorded PID yet).
    AdoptedValid(LiveSpacesdProcess),
    /// Exactly one validated `cua-spacesd join` target is running, overlapped
    /// solely by bare-executable child helper process(es) spawned by that target
    /// PID (e.g., `cua-spacesd`'s startup hardware encoder probe child).
    ///
    /// Callers must NOT adopt, mutate state, or relaunch on this snapshot; they
    /// may wait boundedly for the helper child(ren) to exit and confirm a clean
    /// single-process snapshot, failing closed if the overlap persists.
    TransientHelperOverlap {
        target: LiveSpacesdProcess,
        helper_pids: Vec<u32>,
    },
    /// A live `cua-spacesd` exists with mismatched exe, session, owner, mode, or machine ID.
    WrongIdentity { pid: u32, reason: &'static str },
    /// More than one `cua-spacesd` process is running (fail closed).
    MultipleInstances(Vec<u32>),
}

/// File-system layout used by all `cua-bootstrap` entrypoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPaths {
    pub state_dir: PathBuf,
    pub spacesd_dir: PathBuf,
    pub spacesd_data_dir: PathBuf,
    pub expires_file: PathBuf,
    pub log_file: PathBuf,
    pub bootstrap_exe: PathBuf,
    pub spacesd_exe: PathBuf,
}

impl BootstrapPaths {
    /// Canonical Windows paths for accelerated first-boot state, secrets, logs, and binaries.
    pub fn default_windows() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            spacesd_dir: PathBuf::from(r"C:\ProgramData\cua\spacesd"),
            spacesd_data_dir: PathBuf::from(r"C:\ProgramData\cua\spacesd\data"),
            expires_file: PathBuf::from(r"C:\ProgramData\cua\expires"),
            log_file: PathBuf::from(DEFAULT_LOG_FILE),
            bootstrap_exe: PathBuf::from(DEFAULT_INSTALL_EXE_PATH),
            spacesd_exe: PathBuf::from(DEFAULT_SPACESD_EXE_PATH),
        }
    }

    /// Hermetic root layout for tests (no host state touched).
    pub fn under_root(root: &Path) -> Self {
        let program_data = root.join("ProgramData").join("cua");
        let program_files = root.join("Program Files").join("Cua");
        Self {
            state_dir: program_data.join("bootstrap"),
            spacesd_dir: program_data.join("spacesd"),
            spacesd_data_dir: program_data.join("spacesd").join("data"),
            expires_file: program_data.join("expires"),
            log_file: program_data.join("logs").join("bootstrap.log"),
            bootstrap_exe: program_files.join("bootstrap").join("cua-bootstrap.exe"),
            spacesd_exe: program_files.join("spacesd").join("cua-spacesd.exe"),
        }
    }

    /// Top-level `ProgramData\cua` directory whose ACL must be locked before
    /// creating children so unprivileged users cannot stage junctions.
    pub fn cua_data_root(&self) -> Option<&Path> {
        self.state_dir.parent()
    }

    pub fn lock_file(&self) -> PathBuf {
        self.state_dir.join("bootstrap.lock")
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    pub fn launcher_lock_file(&self) -> PathBuf {
        self.spacesd_data_dir.join("spacesd-launcher.lock")
    }

    pub fn launcher_record_file(&self) -> PathBuf {
        self.spacesd_data_dir.join("spacesd-proc.json")
    }

    pub fn relay_token_file(&self) -> PathBuf {
        self.spacesd_dir.join("relay-token")
    }

    pub fn machine_id_file(&self) -> PathBuf {
        self.spacesd_dir.join("machine-id")
    }

    pub fn host_policy_file(&self) -> PathBuf {
        self.spacesd_dir.join("host-policy.json")
    }

    pub fn jwks_file(&self) -> PathBuf {
        self.spacesd_dir.join("jwks.json")
    }

    pub fn env_token_file(&self) -> PathBuf {
        self.spacesd_dir.join("env-token")
    }

    pub fn extra_env_file(&self) -> PathBuf {
        self.spacesd_dir.join("extra-env.json")
    }

    pub fn launch_spec_file(&self) -> PathBuf {
        self.spacesd_dir.join("launch.json")
    }
}

/// Non-secret metadata written to `spacesd_dir/launch.json` for `launch-spacesd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub relay_url: String,
    pub machine_id: String,
    pub config_sha256: String,
    pub expires: u64,
    pub spacesd_exe: String,
    pub expected_session_id: u32,
    pub owner_sid: String,
    pub has_jwks: bool,
    pub has_env_token: bool,
    pub has_extra_env: bool,
}

/// Sanitized process invocation for `cua-spacesd.exe join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpacesdInvocation {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub remove_env: Vec<&'static str>,
    pub set_env: BTreeMap<String, String>,
}

/// Builds the exact command line and environment changes for `cua-spacesd join`.
///
/// Secrets (`relay-token`, `env-token`, `jwks.json`, `host-policy.json`) are
/// passed only by file path inside the ACL-protected `spacesd` directory —
/// never on the command line.
pub fn build_spacesd_invocation(
    paths: &BootstrapPaths,
    spec: &LaunchSpec,
    extra_env: &BTreeMap<String, String>,
) -> SpacesdInvocation {
    let mut args = vec![
        "join".to_string(),
        "--relay".to_string(),
        spec.relay_url.clone(),
        "--relay-token-file".to_string(),
        paths.relay_token_file().to_string_lossy().into_owned(),
        "--machine-id".to_string(),
        spec.machine_id.clone(),
        "--host-policy".to_string(),
        paths.host_policy_file().to_string_lossy().into_owned(),
        "--data-dir".to_string(),
        paths.spacesd_data_dir.to_string_lossy().into_owned(),
    ];
    if spec.has_jwks {
        args.push("--relay-jwks".to_string());
        args.push(paths.jwks_file().to_string_lossy().into_owned());
    }
    if spec.has_env_token {
        args.push("--token-file".to_string());
        args.push(paths.env_token_file().to_string_lossy().into_owned());
    }

    let mut set_env = BTreeMap::new();
    for (k, v) in extra_env {
        if is_reserved_join_env_var(k) {
            continue;
        }
        set_env.insert(k.clone(), v.clone());
    }

    SpacesdInvocation {
        program: PathBuf::from(&spec.spacesd_exe),
        args,
        remove_env: STRIPPED_DRIVER_ENV_VARS.to_vec(),
        set_env,
    }
}

/// Parses a Windows command line string according to `CommandLineToArgvW` rules.
pub fn parse_windows_cmdline(cmdline: &str) -> Vec<String> {
    let chars: Vec<char> = cmdline.chars().collect();
    let mut args = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while i < chars.len() {
            if !in_quotes && (chars[i] == ' ' || chars[i] == '\t') {
                break;
            }
            if chars[i] == '\\' {
                let mut slashes = 0;
                while i < chars.len() && chars[i] == '\\' {
                    slashes += 1;
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    for _ in 0..(slashes / 2) {
                        arg.push('\\');
                    }
                    if slashes % 2 == 1 {
                        arg.push('"');
                        i += 1;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    for _ in 0..slashes {
                        arg.push('\\');
                    }
                }
            } else if chars[i] == '"' {
                if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                    arg.push('"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                }
            } else {
                arg.push(chars[i]);
                i += 1;
            }
        }
        args.push(arg);
    }
    args
}

/// Extracts `(machine_id, data_dir)` from a live `cua-spacesd.exe join ...`
/// command line. Returns `None` if the process is not running the `join`
/// subcommand or lacks `--machine-id`.
pub fn extract_spacesd_join_args(cmdline: &str) -> Option<(String, Option<String>)> {
    let args = parse_windows_cmdline(cmdline);
    // argv[0] is the executable path; argv[1] must be `join`.
    if args.get(1).map(String::as_str) != Some("join") {
        return None;
    }
    let mut machine_id: Option<String> = None;
    let mut data_dir: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--machine-id" {
            if let Some(v) = args.get(i + 1) {
                machine_id = Some(v.clone());
                i += 2;
                continue;
            }
        } else if let Some(v) = a.strip_prefix("--machine-id=") {
            machine_id = Some(v.to_string());
        } else if a == "--data-dir" {
            if let Some(v) = args.get(i + 1) {
                data_dir = Some(v.clone());
                i += 2;
                continue;
            }
        } else if let Some(v) = a.strip_prefix("--data-dir=") {
            data_dir = Some(v.to_string());
        }
        i += 1;
    }
    machine_id.filter(|m| !m.is_empty()).map(|m| (m, data_dir))
}

/// Returns `true` when `cmdline` invokes solely `exe_path` with no subcommand
/// or flags (matching `cua-spacesd`'s `Isolation::current_exe` hardware encoder
/// probe child, which spawns `std::env::current_exe()` with empty arguments).
pub fn is_bare_exe_cmdline(cmdline: &str, exe_path: &str) -> bool {
    let want = normalize_exe_path(exe_path);
    if want.is_empty() {
        return false;
    }
    let args = parse_windows_cmdline(cmdline);
    args.len() == 1 && normalize_exe_path(&args[0]) == want
}

/// Normalizes Windows/Unix paths for case-insensitive identity comparison.
pub fn normalize_exe_path(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

fn validate_single_spacesd(
    cand: &LiveSpacesdProcess,
    want_exe: &str,
    expected_session_id: Option<u32>,
    expected_owner_sid: Option<&str>,
    expected_machine_id: &str,
    want_data_dir: &str,
    recorded_identity: Option<&ProcessIdentity>,
) -> SpacesdMatchOutcome {
    if normalize_exe_path(&cand.identity.exe_path) != want_exe {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "exe_path_mismatch",
        };
    }
    if cand.identity.session_id < 1 {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "session_0_process",
        };
    }
    if let Some(want_sid) = expected_session_id
        && cand.identity.session_id != want_sid
    {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "session_id_mismatch",
        };
    }
    if cand.identity.creation_time_100ns == 0 {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "missing_creation_time",
        };
    }
    if !crate::session::is_valid_user_sid(&cand.identity.owner_sid) {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "invalid_owner_sid",
        };
    }
    if let Some(want_owner) = expected_owner_sid
        && !cand.identity.owner_sid.eq_ignore_ascii_case(want_owner)
    {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "owner_sid_mismatch",
        };
    }
    if !crate::session::is_valid_local_sandbox_sid(&cand.identity.owner_sid) {
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: "invalid_owner_sid",
        };
    }
    match cand.join_machine_id.as_deref() {
        Some(actual) if actual == expected_machine_id => {}
        Some(_) => {
            return SpacesdMatchOutcome::WrongIdentity {
                pid: cand.identity.pid,
                reason: "join_machine_id_mismatch",
            };
        }
        None => {
            return SpacesdMatchOutcome::WrongIdentity {
                pid: cand.identity.pid,
                reason: "missing_join_machine_id",
            };
        }
    }
    match cand.join_data_dir.as_deref() {
        Some(actual_data) => {
            if normalize_exe_path(actual_data) != want_data_dir {
                return SpacesdMatchOutcome::WrongIdentity {
                    pid: cand.identity.pid,
                    reason: "data_dir_mismatch",
                };
            }
        }
        None => {
            return SpacesdMatchOutcome::WrongIdentity {
                pid: cand.identity.pid,
                reason: "missing_join_data_dir",
            };
        }
    }

    if let Some(rec) = recorded_identity {
        if cand.identity.matches_normalized(rec) {
            return SpacesdMatchOutcome::ExactMatch(cand.clone());
        }
        return SpacesdMatchOutcome::WrongIdentity {
            pid: cand.identity.pid,
            reason: cand.identity.mismatch_reason(rec),
        };
    }

    SpacesdMatchOutcome::AdoptedValid(cand.clone())
}

fn is_verified_child_helper(
    helper: &LiveSpacesdProcess,
    parent: &LiveSpacesdProcess,
    want_exe: &str,
) -> bool {
    parent.identity.pid != 0
        && helper.identity.pid != 0
        && helper.identity.pid != parent.identity.pid
        && normalize_exe_path(&helper.identity.exe_path) == want_exe
        && helper.identity.session_id >= 1
        && helper.identity.session_id == parent.identity.session_id
        && helper
            .identity
            .owner_sid
            .eq_ignore_ascii_case(&parent.identity.owner_sid)
        && helper.identity.creation_time_100ns != 0
        && helper.identity.creation_time_100ns >= parent.identity.creation_time_100ns
        && helper.parent_pid == Some(parent.identity.pid)
        && helper.bare_exe_cmdline
        && helper.join_machine_id.is_none()
        && helper.join_data_dir.is_none()
}

/// Validates observed live `cua-spacesd` processes against full executable path,
/// session ID, owner SID, actual `join --machine-id` + `--data-dir`, and optional
/// recorded durable `ProcessIdentity` (`pid` + `creation_time_100ns`).
///
/// Never treats matching process name alone as proof; fails closed on wrong
/// identity or multiple instances. Only distinguishes a single validated target
/// overlapped strictly by its own bare-executable child helper(s) as
/// [`SpacesdMatchOutcome::TransientHelperOverlap`] so callers can wait boundedly
/// for a clean single-process snapshot without adopting on an ambiguous view.
pub fn validate_live_spacesd(
    candidates: &[LiveSpacesdProcess],
    expected_exe: &Path,
    expected_session_id: Option<u32>,
    expected_owner_sid: Option<&str>,
    expected_machine_id: &str,
    expected_data_dir: &Path,
    recorded_identity: Option<&ProcessIdentity>,
) -> SpacesdMatchOutcome {
    if candidates.is_empty() {
        return SpacesdMatchOutcome::None;
    }

    let want_exe = normalize_exe_path(&expected_exe.to_string_lossy());
    let want_data_dir = normalize_exe_path(&expected_data_dir.to_string_lossy());

    if candidates.len() == 1 {
        return validate_single_spacesd(
            &candidates[0],
            &want_exe,
            expected_session_id,
            expected_owner_sid,
            expected_machine_id,
            &want_data_dir,
            recorded_identity,
        );
    }

    let mut all_pids: Vec<u32> = candidates.iter().map(|c| c.identity.pid).collect();
    all_pids.sort_unstable();

    let mut target_idx: Option<usize> = None;
    for (idx, cand) in candidates.iter().enumerate() {
        if matches!(
            validate_single_spacesd(
                cand,
                &want_exe,
                expected_session_id,
                expected_owner_sid,
                expected_machine_id,
                &want_data_dir,
                recorded_identity,
            ),
            SpacesdMatchOutcome::ExactMatch(_) | SpacesdMatchOutcome::AdoptedValid(_)
        ) {
            if target_idx.is_some() {
                return SpacesdMatchOutcome::MultipleInstances(all_pids);
            }
            target_idx = Some(idx);
        }
    }

    let Some(target_idx) = target_idx else {
        return SpacesdMatchOutcome::MultipleInstances(all_pids);
    };
    let target = &candidates[target_idx];

    let mut helper_pids = Vec::with_capacity(candidates.len() - 1);
    for (idx, other) in candidates.iter().enumerate() {
        if idx == target_idx {
            continue;
        }
        if !is_verified_child_helper(other, target, &want_exe) {
            return SpacesdMatchOutcome::MultipleInstances(all_pids);
        }
        helper_pids.push(other.identity.pid);
    }
    helper_pids.sort_unstable();
    if helper_pids.windows(2).any(|w| w[0] == w[1]) {
        return SpacesdMatchOutcome::MultipleInstances(all_pids);
    }

    SpacesdMatchOutcome::TransientHelperOverlap {
        target: target.clone(),
        helper_pids,
    }
}

/// Outcome of evaluating `C:\ProgramData\cua\expires`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpireDecision {
    NoFile,
    NotDue { expires: u64, remaining_secs: u64 },
    Expired { expires: u64 },
    Malformed,
}

/// Evaluates whether the persisted expiry timestamp has been reached.
pub fn evaluate_expire_check(expires_path: &Path, now_unix: u64) -> ExpireDecision {
    if crate::state::reject_if_reparse_or_symlink(expires_path).is_err() {
        return ExpireDecision::Malformed;
    }
    let raw = match std::fs::read_to_string(expires_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ExpireDecision::NoFile,
        Err(_) => return ExpireDecision::Malformed,
    };
    let Ok(expires) = raw.trim().parse::<u64>() else {
        return ExpireDecision::Malformed;
    };
    if expires == 0 {
        return ExpireDecision::Malformed;
    }
    if now_unix >= expires {
        ExpireDecision::Expired { expires }
    } else {
        ExpireDecision::NotDue {
            expires,
            remaining_secs: expires - now_unix,
        }
    }
}

/// Computes the `shutdown.exe /t` delay for an immutable absolute `expires`
/// timestamp, never extending the deadline.
pub fn compute_shutdown_delay_secs(expires: u64, now_unix: u64) -> u64 {
    expires
        .saturating_sub(now_unix)
        .clamp(1, MAX_SHUTDOWN_TIMEOUT_SECS)
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Interactive Windows desktop session eligibility and blocking setup/OOBE UI gate.
//!
//! Pure cross-platform evaluation over snapshots produced by the native Windows
//! WTS + process-token + desktop probe (`platform::win`).
//!
//! Notes on Session 0 vs Session 1 observability:
//! - Session 0 (`early` / `vminit` running as `SYSTEM`) cannot observe interactive
//!   window focus (`GetForegroundWindow`) on Session 1's `WinSta0\Default`. It
//!   relies on setup registry flags plus per-session process / AppX package /
//!   command-line inspection (`CloudExperienceHost`, setup `WWAHost.exe`,
//!   `LogonUI.exe`, `UserOOBE*`, `msoobe.exe`, etc.) while ignoring ordinary
//!   background hosts (`RuntimeBroker.exe`, `ShellExperienceHost.exe`, etc.).
//! - Session >= 1 (`launch-spacesd` running on the interactive desktop) ALSO
//!   performs an authoritative `OpenInputDesktop` + `GetForegroundWindow` +
//!   `GetWindowThreadProcessId` check before spawning `cua-spacesd.exe`.
//! - Never modifies Windows privacy/consent registry state and never injects
//!   UI interaction with dialogs.

/// Well-known locale-free SID for `BUILTIN\Administrators`.
pub const LOCAL_ADMIN_SID: &str = "S-1-5-32-544";

/// Expected local interactive session account name (local SAM account only).
pub const EXPECTED_SESSION_ACCOUNT: &str = "sandbox";

/// Native local host and console contract required to authorize a Session Account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSessionContract {
    /// Local NetBIOS/computer name (`GetComputerNameW`).
    pub computer_name: String,
    /// Exact local SAM SID of `<computer_name>\sandbox` (`LookupAccountNameW`).
    pub sandbox_sid: String,
    /// Active physical console session ID (`WTSGetActiveConsoleSessionId()`).
    pub active_console_session_id: Option<u32>,
}

/// Registry snapshot of `Winlogon` auto-logon configuration (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WinlogonHint {
    pub auto_admin_logon: bool,
    pub default_user_name: Option<String>,
    pub default_domain_name: Option<String>,
}

/// Registry snapshot of Windows Setup / OOBE state (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupState {
    pub oobe_in_progress: bool,
    pub system_setup_in_progress: bool,
}

/// Numeric WTS session state mapped from `WTS_CONNECTSTATE_CLASS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WtsSessionState {
    /// `WTSActive` (0).
    Active,
    /// `WTSDisconnected` (4).
    Disconnected,
    Other(i32),
}

impl WtsSessionState {
    pub const fn from_raw(raw: i32) -> Self {
        match raw {
            0 => Self::Active,
            4 => Self::Disconnected,
            other => Self::Other(other),
        }
    }
}

/// One WTS session returned by `WTSEnumerateSessionsW` + `WTSQuerySessionInformationW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WtsSessionInfo {
    pub session_id: u32,
    pub state: WtsSessionState,
    pub username: String,
    pub domain: String,
}

/// One running `explorer.exe` process inspected via `OpenProcessToken` + `GetTokenInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerCandidate {
    pub pid: u32,
    pub session_id: u32,
    pub owner_username: String,
    pub owner_domain: String,
    pub owner_sid: String,
    pub is_local_admin: bool,
}

/// Process metadata inside an interactive session used to detect blocking
/// setup/OOBE/logon UIs without false positives on ordinary background hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcessInfo {
    pub pid: u32,
    pub session_id: u32,
    pub exe_name: String,
    pub image_path: Option<String>,
    pub package_full_name: Option<String>,
    pub command_line: Option<String>,
}

/// Interactive desktop focus snapshot observable only from within Session >= 1
/// (returns `None` when probed from Session 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundDesktopInfo {
    /// Active input desktop name (e.g. `"Default"` vs `"Winlogon"`).
    pub input_desktop_name: Option<String>,
    /// Process owning `GetForegroundWindow()`, when present.
    pub foreground_process: Option<SessionProcessInfo>,
}

/// Verified interactive desktop session eligible to host `cua-spacesd join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSession {
    pub session_id: u32,
    pub username: String,
    pub domain: String,
    pub user_sid: String,
    pub explorer_pid: u32,
}

impl VerifiedSession {
    /// Returns `DOMAIN\User` when a domain is known, else `User`.
    pub fn qualified_account(&self) -> String {
        if self.domain.trim().is_empty() {
            self.username.clone()
        } else {
            format!("{}\\{}", self.domain, self.username)
        }
    }
}

/// Outcome of probing for a ready interactive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionProbeOutcome {
    Ready(VerifiedSession),
    OobeInProgress,
    /// Blocking Windows setup / OOBE / privacy / logon UI detected in candidate session.
    BlockingSetupUi(String),
    NotReady(String),
}

/// System boundary trait for discovering Windows sessions and desktop readiness.
pub trait SessionProbe {
    fn probe_interactive(&self) -> SessionProbeOutcome;
    fn disconnected_sessions(&self) -> Vec<WtsSessionInfo>;
    /// Authoritative Session >= 1 desktop focus probe (`None` in Session 0).
    fn probe_foreground_desktop(&self) -> Option<ForegroundDesktopInfo> {
        None
    }
    /// Local machine computer name used to reject domain accounts during recovery.
    fn local_computer_name(&self) -> Option<String> {
        None
    }
}

/// Returns `true` if `user` is an OOBE, temporary, system, or machine account
/// that must never host a Cua sandbox session.
pub fn is_excluded_account(user: &str) -> bool {
    let u = normalize_account_name(user);
    if u.is_empty() {
        return true;
    }
    let lower = u.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "defaultuser0"
            | "defaultuser1"
            | "system"
            | "local service"
            | "network service"
            | "anonymous logon"
    ) || lower.starts_with("dwm-")
        || lower.starts_with("umfd-")
        || lower.ends_with('$')
}

/// Strips optional `DOMAIN\` or `.\` prefix from a Windows account name.
pub fn normalize_account_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    match trimmed.rsplit_once('\\') {
        Some((_, user)) => user.trim(),
        None => trimmed,
    }
}

/// Returns `true` when `sid` is a real local/domain user SID (`S-1-5-21-...`)
/// rather than a built-in service SID (`S-1-5-18`, `S-1-5-19`, `S-1-5-20`).
pub fn is_valid_user_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-")
        && sid.len() <= 184
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
}

/// Returns `true` when `sid` is a valid non-well-known local user SID
/// (`S-1-5-21-<d1>-<d2>-<d3>-<rid>` with `rid >= 1000`, excluding built-in
/// Deploy Account Administrator RID `500` and Guest RID `501`).
pub fn is_valid_local_sandbox_sid(sid: &str) -> bool {
    if !is_valid_user_sid(sid) {
        return false;
    }
    let parts: Vec<&str> = sid.split('-').collect();
    // S-1-5-21-<a1>-<a2>-<a3>-<rid> => 8 dash-separated components.
    if parts.len() != 8 {
        return false;
    }
    parts[7].parse::<u32>().is_ok_and(|rid| rid >= 1000)
}

fn split_domain_user(raw: &str) -> (Option<&str>, &str) {
    let trimmed = raw.trim();
    match trimmed.split_once('\\') {
        Some((dom, user)) => (Some(dom.trim()), user.trim()),
        None => (None, trimmed),
    }
}

fn is_local_domain(domain: &str, computer_name: &str) -> bool {
    let d = domain.trim();
    let host = computer_name.trim();
    !host.is_empty() && (d == "." || d.eq_ignore_ascii_case(host))
}

fn matches_local_sandbox_account(raw_user: &str, domain: &str, computer_name: &str) -> bool {
    let (inline_dom, user) = split_domain_user(raw_user);
    if !user.eq_ignore_ascii_case(EXPECTED_SESSION_ACCOUNT) {
        return false;
    }
    if let Some(d) = inline_dom
        && !d.is_empty()
        && !is_local_domain(d, computer_name)
    {
        return false;
    }
    is_local_domain(domain, computer_name)
}

/// Single source of truth for process executable names inspected from Session 0
/// and Session >= 1 to detect blocking Windows setup/OOBE/logon UIs.
pub fn is_setup_check_exe(exe_name: &str) -> bool {
    matches!(
        exe_name.trim().to_ascii_lowercase().as_str(),
        "wwahost.exe"
            | "logonui.exe"
            | "msoobe.exe"
            | "firstlogonanim.exe"
            | "oobe-ldr.exe"
            | "setuphost.exe"
            | "windeploy.exe"
            | "useroobe.exe"
            | "useroobebroker.exe"
            | "cloudexperiencehost.exe"
    )
}

/// Returns `Some(reason_code)` if a blocking Windows setup / OOBE / privacy /
/// logon UI is active in `session_id`, or if the input desktop cannot be confirmed
/// as `"Default"` from within Session >= 1.
///
/// Ordinary background Windows hosts (`RuntimeBroker.exe`, `ShellExperienceHost.exe`,
/// `StartMenuExperienceHost.exe`, `SearchHost.exe`, `ApplicationFrameHost.exe`,
/// `LockApp.exe`, non-setup UWP apps) are never flagged.
pub fn detect_blocking_setup_ui(
    session_id: u32,
    processes: &[SessionProcessInfo],
    foreground: Option<&ForegroundDesktopInfo>,
) -> Option<String> {
    if let Some(fg) = foreground {
        match fg.input_desktop_name.as_deref().map(str::trim) {
            Some(desk) if desk.eq_ignore_ascii_case("Default") => {}
            Some("") | None => return Some("unknown_input_desktop".into()),
            Some(_) => return Some("non_default_input_desktop".into()),
        }
        if let Some(proc_info) = &fg.foreground_process
            && let Some(reason) = classify_blocking_process(proc_info, true)
        {
            return Some(reason);
        }
    }

    for proc_info in processes {
        if proc_info.session_id != session_id {
            continue;
        }
        if let Some(reason) = classify_blocking_process(proc_info, false) {
            return Some(reason);
        }
    }
    None
}

fn classify_blocking_process(
    proc_info: &SessionProcessInfo,
    is_foreground: bool,
) -> Option<String> {
    let exe = proc_info.exe_name.trim().to_ascii_lowercase();
    match exe.as_str() {
        "logonui.exe" => return Some("logonui".into()),
        "msoobe.exe" => return Some("msoobe".into()),
        "firstlogonanim.exe" => return Some("first_logon_anim".into()),
        "oobe-ldr.exe" => return Some("oobe_ldr".into()),
        "setuphost.exe" => return Some("setup_host".into()),
        "windeploy.exe" => return Some("windeploy".into()),
        "useroobe.exe" | "useroobebroker.exe" => return Some("user_oobe".into()),
        "cloudexperiencehost.exe" => return Some("cloud_experience_host".into()),
        "wwahost.exe" => {
            if is_setup_wwahost_identity(proc_info) {
                return Some("wwahost_setup_host".into());
            }
            // If WWAHost is literally the foreground window on Default desktop and no
            // non-setup AppX package name could be resolved, treat conservatively as blocking.
            if is_foreground && proc_info.package_full_name.is_none() {
                return Some("wwahost_foreground".into());
            }
        }
        _ => {}
    }

    // Catch a foreground process belonging to the CloudExperienceHost/OOBE package
    // even if hosted under another executable name (never background RuntimeBroker).
    if is_foreground
        && exe != "runtimebroker.exe"
        && let Some(pkg) = &proc_info.package_full_name
        && is_setup_package_name(pkg)
    {
        return Some("foreground_setup_package".into());
    }

    None
}

fn is_setup_wwahost_identity(proc_info: &SessionProcessInfo) -> bool {
    if let Some(pkg) = &proc_info.package_full_name {
        return is_setup_package_name(pkg);
    }
    if let Some(cmd) = &proc_info.command_line {
        let lower = cmd.to_ascii_lowercase();
        if lower.contains("cloudexperiencehost")
            || lower.contains("useroobe")
            || lower.contains("scoobe")
            || lower.contains("oobeldr")
            || lower.contains("oobe")
        {
            return true;
        }
    }
    false
}

fn is_setup_package_name(pkg: &str) -> bool {
    let lower = pkg.to_ascii_lowercase();
    lower.contains("cloudexperiencehost")
        || lower.contains("oobeflow")
        || lower.contains("oobenetwork")
        || lower.contains("useroobe")
        || lower.contains("scoobe")
        || lower.contains(".oobe")
}

/// Evaluates WTS sessions, Explorer process tokens, local `sandbox` SAM SID,
/// active console target, and blocking setup UI indicators to select the
/// verified Layer 2 Session Account (`<computer_name>\sandbox`).
///
/// Never falls back to `Administrator`, Deploy Account, domain accounts, or an
/// arbitrary user when `Winlogon` auto-logon hints are absent.
pub fn select_interactive_session(
    setup: &SetupState,
    winlogon: &WinlogonHint,
    contract: Option<&LocalSessionContract>,
    sessions: &[WtsSessionInfo],
    explorers: &[ExplorerCandidate],
    session_processes: &[SessionProcessInfo],
    foreground: Option<&ForegroundDesktopInfo>,
) -> SessionProbeOutcome {
    if setup.oobe_in_progress || setup.system_setup_in_progress {
        return SessionProbeOutcome::OobeInProgress;
    }

    let Some(contract) = contract else {
        return SessionProbeOutcome::NotReady("local_sandbox_account_unavailable".into());
    };
    let host = contract.computer_name.trim();
    if host.is_empty() || !is_valid_local_sandbox_sid(&contract.sandbox_sid) {
        return SessionProbeOutcome::NotReady("invalid_local_sandbox_contract".into());
    }
    let Some(console_sid) = contract
        .active_console_session_id
        .filter(|&id| id >= 1 && id != u32::MAX)
    else {
        return SessionProbeOutcome::NotReady("no_active_console_session".into());
    };

    // If Winlogon auto-logon is configured, verify it does not point at a
    // mismatched or domain account (never mutate Winlogon registry state).
    if winlogon.auto_admin_logon {
        if let Some(dom) = winlogon
            .default_domain_name
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            && !is_local_domain(dom, host)
        {
            return SessionProbeOutcome::NotReady("winlogon_domain_mismatch".into());
        }
        if let Some(raw_user) = winlogon.default_user_name.as_deref() {
            let (inline_dom, user) = split_domain_user(raw_user);
            if !user.eq_ignore_ascii_case(EXPECTED_SESSION_ACCOUNT)
                || inline_dom.is_some_and(|d| !d.is_empty() && !is_local_domain(d, host))
            {
                return SessionProbeOutcome::NotReady("winlogon_session_account_mismatch".into());
            }
        }
    }

    let console_sessions: Vec<&WtsSessionInfo> = sessions
        .iter()
        .filter(|s| s.session_id == console_sid && s.state == WtsSessionState::Active)
        .collect();

    if console_sessions.is_empty() {
        return SessionProbeOutcome::NotReady("no_active_console_session".into());
    }

    let mut last_reason = "no_qualified_explorer_in_console_session";
    let mut blocked_reason: Option<String> = None;
    for session in console_sessions {
        if is_excluded_account(&session.username) {
            last_reason = "excluded_session_account";
            continue;
        }
        if !matches_local_sandbox_account(&session.username, &session.domain, host) {
            last_reason = "session_account_not_local_sandbox";
            continue;
        }

        let mut candidates: Vec<&ExplorerCandidate> = explorers
            .iter()
            .filter(|e| e.session_id == session.session_id)
            .collect();
        candidates.sort_by_key(|e| e.pid);

        if candidates.is_empty() {
            last_reason = "explorer_not_running";
            continue;
        }

        for exp in candidates {
            if is_excluded_account(&exp.owner_username) {
                last_reason = "explorer_owner_excluded";
                continue;
            }
            if !matches_local_sandbox_account(&exp.owner_username, &exp.owner_domain, host) {
                last_reason = "explorer_owner_not_local_sandbox";
                continue;
            }
            if !is_valid_local_sandbox_sid(&exp.owner_sid)
                || !exp.owner_sid.eq_ignore_ascii_case(&contract.sandbox_sid)
            {
                last_reason = "explorer_owner_sid_mismatch";
                continue;
            }
            if !exp.is_local_admin {
                last_reason = "explorer_owner_not_local_admin";
                continue;
            }

            if let Some(reason) =
                detect_blocking_setup_ui(session.session_id, session_processes, foreground)
            {
                blocked_reason = Some(reason);
                break;
            }

            return SessionProbeOutcome::Ready(VerifiedSession {
                session_id: session.session_id,
                username: EXPECTED_SESSION_ACCOUNT.to_string(),
                domain: host.to_string(),
                user_sid: exp.owner_sid.clone(),
                explorer_pid: exp.pid,
            });
        }
    }

    if let Some(reason) = blocked_reason {
        SessionProbeOutcome::BlockingSetupUi(reason)
    } else {
        SessionProbeOutcome::NotReady(last_reason.into())
    }
}

/// Picks the recorded disconnected local `sandbox` session to reconnect to
/// console via `tscon.exe`. Never falls back to an unrelated account or session
/// when the recorded session cannot be found.
pub fn select_disconnected_session(
    sessions: &[WtsSessionInfo],
    local_computer_name: Option<&str>,
    preferred_sid: Option<u32>,
    preferred_user: Option<&str>,
) -> Option<u32> {
    let pref_sid = preferred_sid.filter(|&id| id >= 1)?;
    let pref_user = preferred_user?;
    let (_, pref_name) = split_domain_user(pref_user);
    if !pref_name.eq_ignore_ascii_case(EXPECTED_SESSION_ACCOUNT) {
        return None;
    }

    sessions
        .iter()
        .find(|s| {
            if s.session_id != pref_sid || s.state != WtsSessionState::Disconnected {
                return false;
            }
            if is_excluded_account(&s.username) {
                return false;
            }
            match local_computer_name.map(str::trim).filter(|h| !h.is_empty()) {
                Some(host) => matches_local_sandbox_account(&s.username, &s.domain, host),
                None => {
                    let (inline_dom, user) = split_domain_user(&s.username);
                    user.eq_ignore_ascii_case(EXPECTED_SESSION_ACCOUNT)
                        && inline_dom.is_none_or(|d| d.is_empty() || d == ".")
                }
            }
        })
        .map(|s| s.session_id)
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! First-boot PowerShell `UserData` generator for Windows Direct VM
//! Sandboxes (`--runtime native` on `aliyun-ecs`).
//!
//! Runs under 64-bit PowerShell via Alibaba Cloud `vminit` (`[powershell]`),
//! with a WOW64 -> `Sysnative` 64-bit self-relaunch guard, and:
//! 1. Probes the guest for an already-active local-admin interactive desktop
//!    session (`WTSActive`, `SessionId >= 1`, `explorer.exe`, process owner in
//!    `S-1-5-32-544`, never `defaultuser0`) through a locale-free Unicode
//!    `wtsapi32` P/Invoke. When one exists, that user is reused as-is: no
//!    password reset, no `Winlogon` writes, and no reboot. Otherwise it
//!    resolves the local Administrator account (matching `desktop_user` or
//!    falling back to built-in SID `S-1-5-21-*-500`), activates it, sets its
//!    password with `/Y`, stages relay/environment credentials into a
//!    SID-ACL-restricted directory (`SYSTEM`, `Administrators`, desktop user
//!    only), and removes temporary staging artifacts.
//! 2. Detects pre-installed `cua-spacesd.exe` first; otherwise downloads from
//!    the connection's custom mirror URL (or GitHub Releases by default) and
//!    verifies SHA-256 before execution.
//! 3. Configures unattended Windows AutoLogon (only when no session was
//!    discovered) and disables auto-lock, screensaver, and sleep timeouts.
//! 4. Registers an `AtLogOn` interactive scheduled task (`LogonType
//!    Interactive`, `RunLevel Highest`) running `cua-spacesd.exe join` in
//!    `SessionId >= 1` (never Session 0).
//! 5. Registers a `SYSTEM` scheduled task triggered by
//!    `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`
//!    Event ID `24` to run `tscon.exe <SessionId> /dest:console`.
//! 6. Schedules an in-guest TTL shutdown backstop when `ttl_secs > 0`, and
//!    detaches the AutoLogon reboot until `vminit` archives `POST_Main`.

use std::collections::BTreeMap;

use super::b64;
use crate::relay::Join;

/// Windows x86_64 release asset filename appended to trailing-slash mirror URLs.
const WINDOWS_SPACESD_ASSET: &str = "cua-spacesd-x86_64-pc-windows-msvc.exe";

/// Default `cua-spacesd` release version derived from `cua-host::driver`.
pub fn default_spacesd_version() -> &'static str {
    cua_host::driver::SPACESD_VERSION.trim()
}

/// Default GitHub Releases URL for Windows x86_64 `cua-spacesd.exe`, derived
/// from `cua-host::driver`.
pub fn default_windows_spacesd_url() -> String {
    format!(
        "https://github.com/{}/releases/download/cua-spacesd-v{}/{WINDOWS_SPACESD_ASSET}",
        cua_host::driver::RELEASE_REPOSITORY,
        default_spacesd_version(),
    )
}

/// Cross-cloud regression ceiling for generated first-boot `UserData` (16 KiB),
/// kept well under the per-provider API limits.
pub const MAX_USER_DATA_BYTES: usize = 16 * 1024;

/// Line-1 header required by Alibaba Cloud `vminit` (`Plugin_Main_CloudinitUserData`).
pub const ALIYUN_VMINIT_HEADER: &str = "[powershell]";

/// Compact 64-bit WOW64 -> `Sysnative` self-relaunch guard for `vminit`.
const WOW64_SYSNATIVE_GUARD: &str = r#"if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) { & "$env:SystemRoot\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath; exit $LASTEXITCODE }"#;

/// Maximum `/t` seconds accepted by `shutdown.exe` (10 years).
const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 315_360_000;

/// The `wts.cs` source, kept formatted and commented for review and stripped
/// to a single line at render time ([`wts_cs`]).
const WTS_CS_SRC: &str = include_str!("wts.cs");

/// Renders [`WTS_CS_SRC`] as the `Add-Type` payload `UserData` ships.
///
/// Drops `//` and `/* */` comments and every run of whitespace outside string
/// literals, keeping at most one space and only where two C# tokens would
/// otherwise merge. String literals are copied through verbatim, so a `//` or a
/// double space inside one survives.
fn wts_cs() -> String {
    let src: Vec<char> = WTS_CS_SRC.chars().collect();
    let mut out = String::with_capacity(WTS_CS_SRC.len());
    let mut space = false;
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        let next = src.get(i + 1).copied();
        if c == '"' {
            push_cs_gap(&mut out, &mut space, c);
            out.push(c);
            i += 1;
            while i < src.len() {
                let d = src[i];
                out.push(d);
                i += 1;
                if d == '\\' && i < src.len() {
                    out.push(src[i]);
                    i += 1;
                } else if d == '"' {
                    break;
                }
            }
        } else if c == '/' && next == Some('/') {
            while i < src.len() && src[i] != '\n' {
                i += 1;
            }
            space = true;
        } else if c == '/' && next == Some('*') {
            i += 2;
            while i + 1 < src.len() && !(src[i] == '*' && src[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(src.len());
            space = true;
        } else if c.is_whitespace() {
            space = true;
            i += 1;
        } else {
            push_cs_gap(&mut out, &mut space, c);
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Emits the single space separating the previous token from `next`, unless the
/// two cannot merge into one C# token either way.
fn push_cs_gap(out: &mut String, space: &mut bool, next: char) {
    if !*space {
        return;
    }
    *space = false;
    let Some(prev) = out.chars().next_back() else {
        return;
    };
    const AFTER: &str = "{([;,})]";
    const BEFORE: &str = "})];,.{(";
    const OPERATORS: &str = "=!<>&|*/%+-^?:";
    let word = |c: char| c.is_alphanumeric() || c == '_';
    if AFTER.contains(prev) || BEFORE.contains(next) {
        return;
    }
    // Two adjacent operator characters may spell one token (`==`, `=>`, `++`,
    // `??`) or open a comment (`//`, `/*`), so they stay apart; so do two word
    // characters, which would otherwise fuse into one identifier or keyword.
    if (OPERATORS.contains(prev) && OPERATORS.contains(next)) || (word(prev) && word(next)) {
        out.push(' ');
    }
}

/// What one Windows Direct VM's first boot needs.
#[derive(Clone)]
pub struct WindowsVmBoot<'a> {
    /// The relay machine the sandbox joins as.
    pub join: &'a Join,
    /// The guest environment (`CUA_ENV_TOKEN` in Static Relay Mode, etc.).
    pub env: &'a BTreeMap<String, String>,
    /// Unix seconds after which the VM shuts itself down (0: never).
    pub expires: u64,
    /// Seconds from boot for the `shutdown.exe` backstop (0: none).
    pub ttl_secs: u64,
    /// The cloud (`aliyun-ecs`).
    pub provider: &'a str,
    /// Optional custom `cua-spacesd` binary mirror URL (optionally with
    /// `#sha256=<64 hex>`).
    pub spacesd_download_url: Option<&'a str>,
    /// Windows desktop user for AutoLogon and the interactive task.
    pub desktop_user: &'a str,
    /// Windows desktop user password (secret; never logged or echoed).
    pub desktop_password: &'a str,
}

impl WindowsVmBoot<'_> {
    pub(crate) fn render(
        &self,
        mode: crate::model::WindowsBootstrapMode,
        created: u64,
    ) -> crate::api::Result<String> {
        if !mode.is_accelerated() {
            return Ok(windows_user_data(self));
        }
        let cfg = cua_bootstrap::Config {
            version: cua_bootstrap::CONFIG_VERSION,
            machine_id: self.join.machine_id.clone(),
            relay_url: self.join.relay_url.clone(),
            machine_token: self.join.machine_token.clone(),
            jwks_json: self.join.jwks_json.clone(),
            policy_json: self.join.policy_json(),
            env: self.env.clone(),
            expires: self.expires,
            provider: self.provider.to_string(),
        };
        cfg.validate_at(created)
            .and_then(|()| cfg.user_data())
            .map_err(|e| {
                cua_sandbox_core::Error::InvalidArgument(format!(
                    "{}: invalid accelerated Windows bootstrap config: {e}",
                    self.provider
                ))
            })
    }
}

impl std::fmt::Debug for WindowsVmBoot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsVmBoot")
            .field("join", self.join)
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("expires", &self.expires)
            .field("ttl_secs", &self.ttl_secs)
            .field("provider", &self.provider)
            .field(
                "spacesd_download_url",
                &self
                    .spacesd_download_url
                    .map(cua_sandbox_core::byoc::redact_url),
            )
            .field("desktop_user", &self.desktop_user)
            .field("desktop_password", &"<redacted>")
            .finish()
    }
}

/// Generates a strong random password satisfying ECS Windows complexity rules
/// (8-30 chars, uppercase + lowercase + digit + symbol, no shell-quoting hazards).
pub fn generate_desktop_password() -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#%_-";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%_-";
    let mut out = Vec::with_capacity(20);
    out.push(UPPER[rand::random::<u32>() as usize % UPPER.len()]);
    out.push(LOWER[rand::random::<u32>() as usize % LOWER.len()]);
    out.push(DIGIT[rand::random::<u32>() as usize % DIGIT.len()]);
    out.push(SYM[rand::random::<u32>() as usize % SYM.len()]);
    for _ in 0..16 {
        out.push(ALL[rand::random::<u32>() as usize % ALL.len()]);
    }
    for i in (1..out.len()).rev() {
        let j = rand::random::<u32>() as usize % (i + 1);
        out.swap(i, j);
    }
    String::from_utf8(out).expect("ASCII password")
}

/// Resolves an optional mirror URL into `(resolved_url_without_fragment, optional_sha256_hex)`.
///
/// Expands `{version}` -> [`default_spacesd_version()`] and `{arch}` -> `"x86_64"`.
/// When the URL path (before `?`/`#`) ends with `/`, appends
/// `cua-spacesd-x86_64-pc-windows-msvc.exe` while preserving any query string.
pub fn split_download_url(raw: Option<&str>) -> (String, Option<&str>) {
    match super::resolve_spacesd_download(
        raw,
        default_spacesd_version(),
        Some("x86_64"),
        WINDOWS_SPACESD_ASSET,
    ) {
        Some(res) => res,
        None => (default_windows_spacesd_url(), None),
    }
}

fn ps_single_quote(s: &str) -> String {
    if s.is_ascii() && !s.chars().any(|c| c.is_control()) {
        format!("'{}'", s.replace('\'', "''"))
    } else {
        // Non-ASCII (e.g., Unicode curly single quotes U+2018..U+201B) and
        // control characters bypass PowerShell's tokenizer via base64.
        format!(
            "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))",
            b64(s)
        )
    }
}

struct UserDataPayloads {
    desktop_user: String,
    dl_url: String,
    expected_sha: Option<String>,
    relay_token_b64: String,
    machine_id_b64: String,
    policy_b64: String,
    jwks_b64: Option<String>,
    env_token_b64: Option<String>,
    extra_env_b64: Option<String>,
    pass_b64: String,
    launcher_b64: String,
    has_expire: bool,
}

fn build_payloads(boot: &WindowsVmBoot<'_>) -> UserDataPayloads {
    let (dl_url, expected_sha) = split_download_url(boot.spacesd_download_url);
    let desktop_user = match boot.desktop_user.trim() {
        "" => "Administrator".to_string(),
        u => u.to_string(),
    };
    let has_jwks = !boot.join.jwks_json.trim().is_empty();
    let jwks_b64 = has_jwks.then(|| b64(&boot.join.jwks_json));
    let env_token = boot
        .env
        .get("CUA_ENV_TOKEN")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let env_token_b64 = env_token.map(b64);
    let extra_env: BTreeMap<&str, &str> = boot
        .env
        .iter()
        .filter(|(k, _)| k.as_str() != "CUA_ENV_TOKEN")
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let extra_env_b64 = (!extra_env.is_empty())
        .then(|| b64(&serde_json::to_string(&extra_env).unwrap_or_else(|_| "{}".into())));
    let has_extra_env = extra_env_b64.is_some();

    UserDataPayloads {
        desktop_user,
        dl_url,
        expected_sha: expected_sha.map(str::to_ascii_lowercase),
        relay_token_b64: b64(&boot.join.machine_token),
        machine_id_b64: b64(&boot.join.machine_id),
        policy_b64: b64(&boot.join.policy_json()),
        jwks_b64,
        env_token_b64,
        extra_env_b64,
        pass_b64: b64(boot.desktop_password),
        launcher_b64: b64(&build_launcher_ps(
            &boot.join.relay_url,
            &boot.join.machine_id,
            has_jwks,
            env_token.is_some(),
            has_extra_env,
        )),
        has_expire: boot.ttl_secs > 0,
    }
}

fn push_preamble(s: &mut String, boot: &WindowsVmBoot<'_>, p: &UserDataPayloads) {
    s.push_str(&format!(
        "$bw = [Diagnostics.Stopwatch]::StartNew()\n\
         $provider = {prov}\n\
         $u = {user}\n\
         $sd = 'C:\\ProgramData\\cua\\spacesd'\n\
         $sys = \"$sd\\sys\"\n\
         $dd = \"$sd\\data\"\n\
         $ld = 'C:\\ProgramData\\cua\\logs'\n\
         $bd = \"$env:ProgramFiles\\Cua\\spacesd\"\n\
         $stg = \"$env:TEMP\\cua-stg-$([Guid]::NewGuid().ToString('N'))\"\n\
         New-Item -ItemType Directory -Force -Path $sd,$sys,$dd,$ld,$bd,$stg >$null\n\
         function Log([string]$m) {{\n\
         \x20 $ln = \"[cua-win-boot] $((Get-Date).ToUniversalTime().ToString('o')) +$($bw.ElapsedMilliseconds)ms $m\"\n\
         \x20 try {{ Add-Content \"$ld\\boot.log\" $ln -Encoding UTF8 }} catch {{}}\n\
         \x20 Write-Output $ln\n\
         }}\n\
         Log 'userdata start'\n\
         function Dec($b) {{ [Convert]::FromBase64String($b) }}\n\
         function Put($p,$b) {{ [IO.File]::WriteAllBytes($p,(Dec $b)) }}\n\
         function PutT($p,$t) {{ [IO.File]::WriteAllText($p,$t) }}\n\
         function Act($f) {{ New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \"-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `\"$f`\"\" }}\n\
         function ExpPids([int]$s) {{ $eps = [Diagnostics.Process]::GetProcessesByName('explorer'); try {{ return @($eps | Where-Object {{ $_.SessionId -eq $s }} | ForEach-Object {{ $_.Id }}) }} finally {{ $eps | ForEach-Object {{ $_.Dispose() }} }} }}\n\
         function Chk {{ if ($LASTEXITCODE -ne 0) {{ throw \"icacls failed: $LASTEXITCODE\" }} }}\n\
         function Lock($t) {{ & icacls.exe $t /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T >$null; Chk }}\n\
         function Fetch($u,$o) {{ for ($i=1; $i -le 5; $i++) {{ try {{ Invoke-WebRequest -UseBasicParsing -Uri $u -OutFile $o; return }} catch {{ if ($i -eq 5) {{ throw }}; Start-Sleep ($i*5) }} }} }}\n\
         $pwPlain = [Text.Encoding]::UTF8.GetString((Dec {pw}))\n",
        prov = ps_single_quote(boot.provider),
        user = ps_single_quote(&p.desktop_user),
        pw = ps_single_quote(&p.pass_b64),
    ));
}

/// Locks `$sd` (and everything already under it) to `SYSTEM` + `Administrators`
/// before anything is written there and before `Add-Type` compiles `wts.cs` as
/// `SYSTEM`. Default `C:\ProgramData` lets `BUILTIN\Users` create directories it
/// owns, so an image that pre-created `C:\ProgramData\cua` would otherwise
/// leave a `SYSTEM`-compiled file writable by a medium-integrity process.
fn push_stage_lockdown(s: &mut String) {
    s.push_str("Lock $sd\n");
}

/// Grants the resolved desktop user Modify on `$sd` (the relay files, `data`,
/// and `launch-spacesd.ps1` its `cua-spacesd` task reads), then strips that
/// grant back out of `$sys`.
///
/// `icacls /T` walks into `$sys` and writes an *explicit* `$u` ACE there, and
/// `Lock $sys` only replaces the two well-known SIDs — it never drops a third
/// explicit ACE. Without the `/remove:g` pass, `$u` keeps Modify on the
/// `SYSTEM`-only scripts and on `wts.cs`, which the `cua-tscon-recover` task
/// compiles as `SYSTEM`.
fn push_user_grant(s: &mut String) {
    s.push_str(
        "& icacls.exe $sd /grant:r \"$u`:(OI)(CI)M\" /T >$null\n\
         Chk\n\
         & icacls.exe $sys /remove:g \"$u\" /T >$null\n\
         Chk\n\
         Lock $sys\n",
    );
}

/// Probes the guest for an already-active local-admin interactive desktop
/// session and sets `$reuseUser` when one is found. [`windows_user_data`] owns
/// the branches that read it.
///
/// Alibaba Cloud `vminit` runs `UserData` in Session 0 while a pre-warmed
/// image's Session 1 Winlogon AutoLogon is still launching `userinit.exe` ->
/// `explorer.exe`, so one probe loses that race and the fallback would
/// overwrite the pre-warmed `Winlogon` contract and force a reboot. Both
/// pre-warmed and bare images probe immediately; only images whose `Winlogon`
/// contract already auto-logs on a real user retry inside a `Stopwatch`-bounded
/// 42 s settle window with sleeps capped at 500 ms (and bounded by remaining
/// time so one last probe runs at the boundary, exiting immediately on
/// success). Bare images probe once and pay no extra delay. Each attempt has
/// its own `try/catch`, so one transient failure costs one attempt instead of
/// the whole poll, and `explorer.exe` is enumerated through .NET rather than
/// WMI, which is often still starting when `vminit` runs.
///
/// See `libs/cua/crates/cua-byoc/docs/windows-launch-timing.md` for reading the
/// `boot.log` timing markers alongside client tracing output.
fn push_session_discovery(s: &mut String) {
    s.push_str(&format!(
        "PutT (Join-Path $sys 'wts.cs') @'\n{wts}\n'@\n\
         $reuseUser = $null\n\
         try {{\n\
         \x20 $t0 = $bw.ElapsedMilliseconds\n\
         \x20 Add-Type -Path (Join-Path $sys 'wts.cs') -ErrorAction Stop\n\
         \x20 Log \"wts compiled elapsed_ms=$($bw.ElapsedMilliseconds-$t0)\"\n\
         \x20 $wln = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -EA SilentlyContinue\n\
         \x20 $dun = $wln.DefaultUserName\n\
         \x20 $settleMs = 0\n\
         \x20 if ($wln.AutoAdminLogon -eq '1' -and $dun -and $dun -ine 'defaultuser0') {{ $settleMs = 42000 }}\n\
         \x20 $sw = [Diagnostics.Stopwatch]::StartNew()\n\
         \x20 $tries = 0\n\
         \x20 Log \"session probe start settle_ms=$settleMs\"\n\
         \x20 while ($true) {{\n\
         \x20   $tries++\n\
         \x20   try {{\n\
         \x20     foreach ($s in [CuaWts]::Ids(0)) {{\n\
         \x20       $un = [CuaWts]::User([int]$s)\n\
         \x20       if (-not $un -or $un -ieq 'defaultuser0') {{ continue }}\n\
         \x20       $ep = ExpPids $s | Select-Object -First 1\n\
         \x20       if ($ep -and [CuaWts]::HasGroup($ep,'S-1-5-32-544')) {{ $reuseUser = $un; break }}\n\
         \x20     }}\n\
         \x20   }} catch {{ Log 'session probe attempt failed' }}\n\
         \x20   if ($reuseUser -or $settleMs -le 0) {{ break }}\n\
         \x20   $rem = $settleMs - $sw.ElapsedMilliseconds\n\
         \x20   if ($rem -le 0) {{ break }}\n\
         \x20   Start-Sleep -Milliseconds ([Math]::Min(500,[int]$rem))\n\
         \x20 }}\n\
         \x20 Log \"session probe done outcome=$(if($reuseUser){{'reuse'}}else{{'fallback'}}) attempts=$tries elapsed_ms=$($sw.ElapsedMilliseconds)\"\n\
         }} catch {{ Log 'WTS probe failed' }}\n",
        wts = wts_cs(),
    ));
}

/// The `Administrator` fallback: resolve the account, activate it, and reset
/// its password. [`windows_user_data`] wraps this body in its
/// `if (-not $reuseUser)` block.
fn push_admin_account_setup(s: &mut String) {
    s.push_str(
        "$ma = $null\n\
         for ($attempt = 1; $attempt -le 30 -and -not $ma; $attempt++) {\n\
         \x20 $la = @(Get-LocalUser -ErrorAction SilentlyContinue)\n\
         \x20 $ma = $la | Where-Object { $_.Name -eq $u } | Select-Object -First 1\n\
         \x20 if (-not $ma) { $ma = $la | Where-Object { $_.SID -like 'S-1-5-21-*-500' } | Select-Object -First 1 }\n\
         \x20 if (-not $ma -and $attempt -lt 30) { Start-Sleep -Seconds 2 }\n\
         }\n\
         if (-not $ma) { throw \"local administrator account not found after 30 attempts\" }\n\
         if ($ma) {\n\
         \x20 $u = [string]$ma.Name\n\
         \x20 Log \"ensuring active local admin account $u\"\n\
         \x20 if ($pwPlain) { & net.exe user $u $pwPlain /active:yes /Y | Out-Null } else { & net.exe user $u /active:yes | Out-Null }\n\
         \x20 if ($LASTEXITCODE -ne 0) { throw \"net user failed: $LASTEXITCODE\" }\n\
         }\n",
    );
}

fn push_secret_staging(s: &mut String, p: &UserDataPayloads) {
    s.push_str(&format!(
        "  Put (Join-Path $sd 'relay-token') {relay_tok}\n\
         \x20 Put (Join-Path $sd 'machine-id') {mach_id}\n\
         \x20 Put (Join-Path $sd 'host-policy.json') {policy}\n",
        relay_tok = ps_single_quote(&p.relay_token_b64),
        mach_id = ps_single_quote(&p.machine_id_b64),
        policy = ps_single_quote(&p.policy_b64),
    ));
    if let Some(jwks) = &p.jwks_b64 {
        s.push_str(&format!(
            "  Put (Join-Path $sd 'jwks.json') {}\n",
            ps_single_quote(jwks)
        ));
    }
    if let Some(et) = &p.env_token_b64 {
        s.push_str(&format!(
            "  Put (Join-Path $sd 'env-token') {}\n",
            ps_single_quote(et)
        ));
    }
    if let Some(ee) = &p.extra_env_b64 {
        s.push_str(&format!(
            "  Put (Join-Path $sd 'extra-env.json') {}\n",
            ps_single_quote(ee)
        ));
    }
    s.push_str(&format!(
        "  Put (Join-Path $sd 'launch-spacesd.ps1') {launcher}\n",
        launcher = ps_single_quote(&p.launcher_b64),
    ));
    s.push_str(&format!(
        "  PutT (Join-Path $sys 'tscon-recover.ps1') @'\n{tscon}'@\n\
         \x20 PutT (Join-Path $sys 'reboot-wait.ps1') @'\n{reboot_wait}'@\n",
        tscon = build_tscon_ps(),
        reboot_wait = build_reboot_wait_ps(),
    ));
}

fn push_spacesd_install(s: &mut String, p: &UserDataPayloads) {
    let expected_sha_ps = match &p.expected_sha {
        Some(hex) => ps_single_quote(hex),
        None => "$null".into(),
    };
    let dl_url_b64 = b64(&p.dl_url);
    let dl_url_redacted = cua_sandbox_core::byoc::redact_url(&p.dl_url);
    s.push_str(&format!(
        "  $exe = $null\n\
         \x20 foreach ($cand in \"$bd\\cua-spacesd.exe\",\"$env:LOCALAPPDATA\\cua\\spacesd\\cua-spacesd.exe\") {{\n\
         \x20   if (Test-Path -LiteralPath $cand) {{ $exe = $cand; break }}\n\
         \x20 }}\n\
         \x20 if (-not $exe) {{\n\
         \x20   $cmd = Get-Command cua-spacesd.exe -EA SilentlyContinue | Select-Object -First 1\n\
         \x20   if ($cmd) {{ $exe = $cmd.Source }}\n\
         \x20 }}\n\
         \x20 if (-not $exe) {{\n\
         \x20   $dlUrl = [Text.Encoding]::UTF8.GetString((Dec {dl_url_b64}))\n\
         \x20   $wantSha = {want_sha}\n\
         \x20   Log ('downloading cua-spacesd.exe from ' + {dl_url_redacted})\n\
         \x20   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12\n\
         \x20   $dlTmp = \"$stg\\cua-spacesd.exe\"\n\
         \x20   Fetch $dlUrl $dlTmp\n\
         \x20   if (-not $wantSha) {{\n\
         \x20     $sumTmp = \"$stg\\cua-spacesd.exe.sha256\"\n\
         \x20     Fetch \"$dlUrl.sha256\" $sumTmp\n\
         \x20     $wantSha = (([IO.File]::ReadAllText($sumTmp).Trim() -split '\\s+')[0]).ToLowerInvariant()\n\
         \x20   }}\n\
         \x20   if ($wantSha -notmatch '^[0-9a-f]{{64}}$') {{ throw 'invalid sha256 checksum format' }}\n\
         \x20   $gotSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $dlTmp).Hash.ToLowerInvariant()\n\
         \x20   if ($gotSha -ne $wantSha) {{ throw \"SHA-256 mismatch: expected $wantSha got $gotSha\" }}\n\
         \x20   $exe = \"$bd\\cua-spacesd.exe\"\n\
         \x20   Move-Item -LiteralPath $dlTmp $exe -Force\n\
         \x20 }} else {{ Log \"using pre-installed $exe\" }}\n\
         \x20 [IO.File]::WriteAllBytes((Join-Path $sd 'bin-path'), [Text.Encoding]::UTF8.GetBytes($exe))\n",
        dl_url_b64 = ps_single_quote(&dl_url_b64),
        dl_url_redacted = ps_single_quote(&dl_url_redacted),
        want_sha = expected_sha_ps,
    ));
}

fn push_autologon_and_desktop_policy(s: &mut String) {
    s.push_str(
        "  if (-not $reuseUser) {\n\
         \x20 $wl = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'\n\
         \x20 foreach ($kv in @(@('AutoAdminLogon','1'),@('DefaultUserName',$u),@('DefaultDomainName',$env:COMPUTERNAME),@('DefaultPassword',$pwPlain),@('ForceAutoLogon','1'))) { Set-ItemProperty $wl $kv[0] $kv[1] -Type String }\n\
         \x20 Set-ItemProperty -Path $wl -Name 'AutoLogonCount' -Value 1 -Type DWord\n\
         \x20 }\n\
         \x20 $sp = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'\n\
         \x20 if (-not (Test-Path -LiteralPath $sp)) { New-Item -Path $sp -Force | Out-Null }\n\
         \x20 Set-ItemProperty $sp DisableLockWorkstation 1 -Type DWord\n\
         \x20 $pp = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization'\n\
         \x20 if (-not (Test-Path -LiteralPath $pp)) { New-Item -Path $pp -Force | Out-Null }\n\
         \x20 Set-ItemProperty $pp NoLockScreen 1 -Type DWord\n\
         \x20 Set-ItemProperty 'HKCU:\\Control Panel\\Desktop' ScreenSaveActive '0' -Type String -EA SilentlyContinue\n\
         \x20 & reg.exe add 'HKU\\.DEFAULT\\Control Panel\\Desktop' /v ScreenSaveActive /t REG_SZ /d 0 /f >$null\n\
         \x20 & powercfg.exe /change standby-timeout-ac 0 >$null\n\
         \x20 & powercfg.exe /change monitor-timeout-ac 0 >$null\n\
         \x20 & powercfg.exe /change hibernate-timeout-ac 0 >$null\n",
    );
}

fn push_scheduled_tasks_and_handoff(
    s: &mut String,
    boot: &WindowsVmBoot<'_>,
    p: &UserDataPayloads,
) {
    s.push_str(
        "  $act = Act \"$sd\\launch-spacesd.ps1\"\n\
         \x20 $trg = New-ScheduledTaskTrigger -AtLogOn -User $u\n\
         \x20 $prn = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest\n\
         \x20 $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew\n\
         \x20 Register-ScheduledTask -TaskName 'cua-spacesd' -Action $act -Trigger $trg -Principal $prn -Settings $set -Force >$null\n\
         \x20 $lsm = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'\n\
         \x20 $tc = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace 'Root/Microsoft/Windows/TaskScheduler'\n\
         \x20 $et = New-CimInstance -CimClass $tc -ClientOnly\n\
         \x20 $et.Enabled = $true\n\
         \x20 $et.Subscription = \"<QueryList><Query Id='0' Path='$lsm'><Select Path='$lsm'>*[System[(EventID=24)]]</Select></Query></QueryList>\"\n\
         \x20 $tAct = Act \"$sys\\tscon-recover.ps1\"\n\
         \x20 $tPrn = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n\
         \x20 $tSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances Queue\n\
         \x20 Register-ScheduledTask -TaskName 'cua-tscon-recover' -Action $tAct -Trigger $et -Principal $tPrn -Settings $tSet -Force >$null\n",
    );
    if p.has_expire {
        s.push_str(&format!(
            "  PutT 'C:\\ProgramData\\cua\\expires' '{expires}'\n\
             \x20 PutT (Join-Path $sys 'expire-check.ps1') @'\n{exp_script}'@\n\
             \x20 $eAct = Act \"$sys\\expire-check.ps1\"\n\
             \x20 $eTrg = New-ScheduledTaskTrigger -AtStartup\n\
             \x20 $eTrg.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 3650)).Repetition\n\
             \x20 Register-ScheduledTask -TaskName 'cua-expire' -Action $eAct -Trigger $eTrg -Principal $tPrn -Settings $set -Force >$null\n",
            expires = boot.expires,
            exp_script = build_expire_ps(),
        ));
    }
    let session_ttl_shutdown = if boot.ttl_secs > 0 {
        let clamped = boot.ttl_secs.clamp(1, MAX_SHUTDOWN_TIMEOUT_SECS);
        format!("    & shutdown.exe /s /t {clamped} /f /c 'cua: sandbox TTL reached' >$null\n")
    } else {
        String::new()
    };
    s.push_str(&format!(
        "  $hasSession = [bool]$reuseUser\n\
         \x20 if (-not $hasSession) {{\n\
         \x20   try {{\n\
         \x20     foreach ($s in [CuaWts]::Ids(0)) {{\n\
         \x20       if ([CuaWts]::User([int]$s) -ine $u) {{ continue }}\n\
         \x20       if (@(ExpPids $s).Count -gt 0) {{ $hasSession = $true; break }}\n\
         \x20     }}\n\
         \x20   }} catch {{ Log 'target session probe failed' }}\n\
         \x20 }}\n\
         \x20 if ($hasSession) {{\n\
         \x20   Log 'starting cua-spacesd in the active desktop session'\n\
         {ttl}\
         \x20   Start-ScheduledTask -TaskName 'cua-spacesd'\n\
         \x20 }} else {{\n\
         \x20   Log 'scheduling detached reboot after vminit POST_Main archival'\n\
         \x20   Start-Process -FilePath \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',\"$sys\\reboot-wait.ps1\" -WindowStyle Hidden >$null\n\
         \x20 }}\n",
        ttl = session_ttl_shutdown,
    ));
}

/// Builds the compact `[powershell]` PowerShell `UserData` script for Alibaba
/// Cloud `vminit` with a 64-bit WOW64 -> `Sysnative` self-relaunch guard.
///
/// Secrets are base64-encoded inside the script and written directly to
/// SID-ACL-protected files (`SYSTEM`, `Administrators`, `desktop_user`),
/// never echoed to stdout/logs.
pub fn windows_user_data(boot: &WindowsVmBoot<'_>) -> String {
    let payloads = build_payloads(boot);
    let mut s = format!(
        "{ALIYUN_VMINIT_HEADER}\n\
         {WOW64_SYSNATIVE_GUARD}\n\
         $ErrorActionPreference = 'Stop'\n\
         $ProgressPreference = 'SilentlyContinue'\n"
    );
    push_preamble(&mut s, boot, &payloads);
    push_stage_lockdown(&mut s);
    push_session_discovery(&mut s);
    s.push_str(
        "if ($reuseUser) {\n\
         \x20 $u = $reuseUser\n\
         \x20 Log \"reusing active local-admin desktop session $u\"\n\
         } else {\n",
    );
    push_admin_account_setup(&mut s);
    s.push_str("}\n");
    s.push_str("Log \"staging secrets for $provider\"\n");
    push_user_grant(&mut s);
    s.push_str("try {\n");
    push_secret_staging(&mut s, &payloads);
    push_spacesd_install(&mut s, &payloads);
    push_autologon_and_desktop_policy(&mut s);
    push_scheduled_tasks_and_handoff(&mut s, boot, &payloads);
    s.push_str(
        "} finally {\n\
         \x20 if ($dlTmp) { Remove-Item -LiteralPath $dlTmp -Force -ErrorAction SilentlyContinue }\n\
         \x20 if ($sumTmp) { Remove-Item -LiteralPath $sumTmp -Force -ErrorAction SilentlyContinue }\n\
         \x20 if ($stg) { Remove-Item -LiteralPath $stg -Recurse -Force -ErrorAction SilentlyContinue }\n\
         }\n",
    );
    s
}

fn build_launcher_ps(
    relay_url: &str,
    machine_id: &str,
    has_jwks: bool,
    has_env_token: bool,
    has_extra_env: bool,
) -> String {
    let mut ps = "$ErrorActionPreference='Stop'\n\
         $sd='C:\\ProgramData\\cua\\spacesd'\n\
         Remove-Item Env:CUA_DRIVER_POLICY_FILE,Env:CUA_DRIVER_SESSION_POLICY_FILE -EA SilentlyContinue\n\
         $sid=(Get-Process -Id $PID).SessionId\n\
         if ($sid -lt 1) { throw \"cua-spacesd must run in interactive Session >= 1, got $sid\" }\n\
         $exe=[IO.File]::ReadAllText((Join-Path $sd 'bin-path'), [Text.Encoding]::UTF8).Trim()\n"
        .to_string();
    if has_extra_env {
        ps.push_str(
            "$extra=[IO.File]::ReadAllText((Join-Path $sd 'extra-env.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json\n\
             foreach ($p in $extra.PSObject.Properties) { [Environment]::SetEnvironmentVariable($p.Name,[string]$p.Value,'Process') }\n",
        );
    }
    ps.push_str(&format!(
        "$cuaArgs=@('join','--relay',{relay},'--relay-token-file',\"$sd\\relay-token\",'--machine-id',{mid},'--host-policy',\"$sd\\host-policy.json\",'--data-dir',\"$sd\\data\")\n",
        relay = ps_single_quote(relay_url),
        mid = ps_single_quote(machine_id),
    ));
    if has_jwks {
        ps.push_str("$cuaArgs+=@('--relay-jwks',\"$sd\\jwks.json\")\n");
    }
    if has_env_token {
        ps.push_str("$cuaArgs+=@('--token-file',\"$sd\\env-token\")\n");
    }
    ps.push_str(
        "try{Add-Content 'C:\\ProgramData\\cua\\logs\\boot.log' \"[cua-win-boot] $((Get-Date).ToUniversalTime().ToString('o')) task start sid=$sid\" -Encoding UTF8}catch{}\n\
         & $exe @cuaArgs\n",
    );
    ps
}

/// The three `SYSTEM`-only helper scripts are emitted verbatim into
/// single-quoted PowerShell here-strings, so each stays ASCII and must never
/// contain a line starting with `'@`.
fn build_tscon_ps() -> String {
    "$ErrorActionPreference = 'Stop'\n\
     $sid = $null\n\
     $ev = Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -FilterXPath '*[System[(EventID=24)]]' -MaxEvents 1 -EA SilentlyContinue\n\
     if ($ev) { $sid = ([xml]$ev.ToXml()).Event.UserData.EventXML.SessionID }\n\
     if (-not $sid -or [int]$sid -lt 1) {\n\
     \x20 try {\n\
     \x20   Add-Type -Path (Join-Path $PSScriptRoot 'wts.cs') -ErrorAction Stop\n\
     \x20   $d = @([CuaWts]::Ids(4))\n\
     \x20   if ($d.Count -gt 0) { $sid = $d[0] }\n\
     \x20 } catch {}\n\
     }\n\
     if ($sid -and [int]$sid -ge 1) {\n\
     \x20 & \"$env:SystemRoot\\System32\\tscon.exe\" $sid /dest:console\n\
     }\n"
    .into()
}

fn build_reboot_wait_ps() -> String {
    "$ErrorActionPreference = 'SilentlyContinue'\n\
     for ($i = 0; $i -lt 120 -and (Test-Path -LiteralPath 'C:\\ProgramData\\aliyun\\vminit\\POST_Main'); $i++) {\n\
     \x20 Start-Sleep -Milliseconds 500\n\
     }\n\
     & \"$env:SystemRoot\\System32\\shutdown.exe\" /r /t 0 /f /c 'cua: reboot for AutoLogon' >$null\n"
    .into()
}

fn build_expire_ps() -> String {
    "$ErrorActionPreference = 'Stop'\n\
     $f = 'C:\\ProgramData\\cua\\expires'\n\
     if (-not (Test-Path -LiteralPath $f)) { exit 0 }\n\
     $exp = [long]([IO.File]::ReadAllText($f).Trim())\n\
     if ($exp -gt 0 -and [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge $exp) {\n\
     \x20 & shutdown.exe /s /t 0 /f /c 'cua: sandbox TTL reached'\n\
     }\n"
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_spacesd_version_pins_to_cua_host_driver_and_version_file() {
        let ver = default_spacesd_version();
        assert_eq!(ver, cua_host::driver::SPACESD_VERSION.trim());
        let p =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../cua-spacesd/VERSION");
        if p.is_file() {
            assert_eq!(ver, std::fs::read_to_string(p).unwrap().trim());
        }
        let expected = format!(
            "https://github.com/{}/releases/download/cua-spacesd-v{ver}/{WINDOWS_SPACESD_ASSET}",
            cua_host::driver::RELEASE_REPOSITORY,
        );
        assert_eq!(default_windows_spacesd_url(), expected);
        assert_eq!(split_download_url(None), (expected, None));
    }

    #[test]
    fn split_download_url_handles_directory_and_query_preservation() {
        let (dir_url, dir_sha) =
            split_download_url(Some("https://mirror.example.com/cua-spacesd/"));
        assert_eq!(
            dir_url,
            format!("https://mirror.example.com/cua-spacesd/{WINDOWS_SPACESD_ASSET}")
        );
        assert_eq!(dir_sha, None);

        let ver = default_spacesd_version();
        let (q_url, q_sha) = split_download_url(Some(
            "https://mirror.example.com/v{version}/{arch}/?sig=SecretToken99",
        ));
        assert_eq!(
            q_url,
            format!(
                "https://mirror.example.com/v{ver}/x86_64/{WINDOWS_SPACESD_ASSET}?sig=SecretToken99"
            )
        );
        assert_eq!(q_sha, None);
    }

    #[test]
    fn wts_cs_strips_comments_and_whitespace_without_fusing_tokens() {
        let cs = wts_cs();
        assert!(!cs.contains('\n'), "rendered C# must be one line");
        assert!(!cs.contains("  "), "no double spaces survive");
        assert!(
            !cs.contains("//") && !cs.contains("/*"),
            "comments are dropped"
        );
        assert!(
            !cs.contains('\''),
            "zero single quotes: the payload sits in a PowerShell here-string"
        );
        // Keyword and identifier boundaries must survive compaction.
        for token in [
            "using System;",
            "using System.Security.Principal;",
            "public static class CuaWts{",
            "static extern bool WTSEnumerateSessionsW(IntPtr h,int r,int v,out IntPtr p,out int n);",
            "public static List<int>Ids(int state){",
            "public static bool HasGroup(int processId,string groupSid){",
            "int len=0;",
            "IntPtr b=Marshal.AllocHGlobal(len);",
        ] {
            assert!(cs.contains(token), "missing {token:?} in {cs}");
        }
        assert!(!cs.contains("usingSystem"), "identifier fusion regression");
        assert!(!cs.contains("publicstatic"), "keyword fusion regression");
        // String literals survive verbatim, including their inner double spaces.
        assert!(cs.contains("\"wtsapi32.dll\""));
        assert!(cs.contains("\"advapi32.dll\""));
    }
}

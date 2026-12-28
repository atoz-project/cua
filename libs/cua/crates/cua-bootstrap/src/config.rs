// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Versioned v1 bootstrap configuration contract and strict UserData envelope.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Current wire version of [`Config`] and its UserData envelope.
pub const CONFIG_VERSION: u32 = 1;

/// Supported Alibaba Cloud ECS provider identifier.
pub const PROVIDER_ALIYUN_ECS: &str = "aliyun-ecs";

/// Line-1 header required by Alibaba Cloud `vminit` (`Plugin_Main_CloudinitUserData`).
pub const ALIYUN_VMINIT_HEADER: &str = "[powershell]";

/// Cross-cloud ceiling for rendered `UserData` (16 KiB).
pub const MAX_USER_DATA_BYTES: usize = 16 * 1024;

/// Maximum envelope JSON payload accepted by the guest parser (64 KiB).
pub const MAX_ENVELOPE_JSON_BYTES: usize = 64 * 1024;

/// Fixed sentinel opening the strict v1 data envelope.
pub const ENVELOPE_BEGIN: &str = "-----BEGIN CUA BOOTSTRAP V1-----";

/// Fixed sentinel closing the strict v1 data envelope.
pub const ENVELOPE_END: &str = "-----END CUA BOOTSTRAP V1-----";

const ENVELOPE_BEGIN_MARKER: &str = "-----BEGIN CUA BOOTSTRAP";
const ENVELOPE_END_MARKER: &str = "-----END CUA BOOTSTRAP";
const ENVELOPE_BEGIN_VER_PREFIX: &str = "-----BEGIN CUA BOOTSTRAP V";
const ENVELOPE_END_VER_PREFIX: &str = "-----END CUA BOOTSTRAP V";
const ENVELOPE_SENTINEL_SUFFIX: &str = "-----";

/// All environment variable spellings accepted/promoted by `cua-spacesd` for
/// the per-instance access token (`CUA_ENV_TOKEN`, `CUA_SPACESD_TOKEN`, `CUA_GUESTD_TOKEN`).
pub const ENV_TOKEN_ALIASES: &[&str] = &["CUA_ENV_TOKEN", "CUA_SPACESD_TOKEN", "CUA_GUESTD_TOKEN"];

/// Returns `true` when `key` matches any `cua-spacesd` token env alias (case-insensitively).
pub fn is_env_token_alias(key: &str) -> bool {
    ENV_TOKEN_ALIASES
        .iter()
        .any(|alias| alias.eq_ignore_ascii_case(key))
}

/// Resolve Windows token aliases before rendering or accepting an envelope.
pub fn resolve_env_token(env: &BTreeMap<String, String>) -> Result<Option<&str>, ConfigError> {
    let mut resolved: Option<&str> = None;
    for (k, v) in env {
        if !is_env_token_alias(k) {
            continue;
        }
        let trimmed = v.trim();
        match resolved {
            None => resolved = Some(trimmed),
            Some(prev) if prev == trimmed => {}
            Some(_) => {
                return Err(ConfigError::InvalidEnv(
                    "conflicting token environment aliases",
                ));
            }
        }
    }
    Ok(resolved.filter(|s| !s.is_empty()))
}

/// Canonical Windows install path of `cua-bootstrap.exe`.
pub const DEFAULT_INSTALL_EXE_PATH: &str = r"C:\Program Files\Cua\bootstrap\cua-bootstrap.exe";

/// Canonical Windows install path of `cua-spacesd.exe`.
pub const DEFAULT_SPACESD_EXE_PATH: &str = r"C:\Program Files\Cua\spacesd\cua-spacesd.exe";

/// Canonical Windows dynamic bootstrap state directory (SYSTEM + Administrators only).
pub const DEFAULT_STATE_DIR: &str = r"C:\ProgramData\cua\bootstrap";

/// Canonical Windows redacted milestone log path.
pub const DEFAULT_LOG_FILE: &str = r"C:\ProgramData\cua\logs\bootstrap.log";

/// Canonical Windows SYSTEM boot scheduled task name.
pub const DEFAULT_BOOT_TASK_NAME: &str = "cua-bootstrap";

const DIGEST_PREFIX: &str = "sha256:";

/// Errors produced while validating, rendering, or parsing [`Config`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("unsupported bootstrap config version: {0} (expected {CONFIG_VERSION})")]
    UnsupportedVersion(u32),

    #[error("unsupported bootstrap provider (expected {PROVIDER_ALIYUN_ECS})")]
    UnsupportedProvider,

    #[error("invalid machine_id: {0}")]
    InvalidMachineId(&'static str),

    #[error("invalid relay_url: {0}")]
    InvalidRelayUrl(&'static str),

    #[error("invalid machine_token: {0}")]
    InvalidMachineToken(&'static str),

    #[error("invalid jwks_json: {0}")]
    InvalidJwksJson(&'static str),

    #[error("invalid policy_json: {0}")]
    InvalidPolicyJson(&'static str),

    #[error("invalid environment entry: {0}")]
    InvalidEnv(&'static str),

    #[error("invalid expires timestamp: {0}")]
    InvalidExpires(&'static str),

    #[error("bootstrap config expired (expires={expires}, now={now})")]
    Expired { expires: u64, now: u64 },

    #[error("rendered UserData size {size} exceeds limit {limit} bytes")]
    UserDataTooLarge { size: usize, limit: usize },

    #[error("malformed v1 bootstrap envelope: {0}")]
    MalformedEnvelope(&'static str),

    #[error("v1 bootstrap envelope digest mismatch")]
    EnvelopeDigestMismatch,

    #[error("invalid v1 bootstrap envelope JSON: {0}")]
    InvalidEnvelopeJson(&'static str),
}

/// Per-instance accelerated Windows bootstrap configuration shared between
/// `cua-byoc` (producer) and `cua-bootstrap.exe` (guest consumer).
///
/// This type intentionally omits any deploy password and implements a custom
/// [`fmt::Debug`] that redacts all secret material (`machine_token`,
/// `jwks_json`, `policy_json`, `env` values, and URL query/userinfo).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub machine_id: String,
    pub relay_url: String,
    pub machine_token: String,
    pub jwks_json: String,
    pub policy_json: String,
    pub env: BTreeMap<String, String>,
    pub expires: u64,
    pub provider: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("version", &self.version)
            .field("machine_id", &self.machine_id)
            .field("relay_url", &redact_url(&self.relay_url))
            .field("machine_token", &"<redacted>")
            .field("jwks_present", &!self.jwks_json.trim().is_empty())
            .field("policy_present", &!self.policy_json.trim().is_empty())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("expires", &self.expires)
            .field("provider", &self.provider)
            .finish()
    }
}

/// Strips userinfo, query parameters, and fragments from a URL for safe logging.
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

impl Config {
    /// Validates structural contract invariants (without checking wall clock).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion(self.version));
        }
        if self.provider != PROVIDER_ALIYUN_ECS {
            return Err(ConfigError::UnsupportedProvider);
        }
        validate_machine_id(&self.machine_id)?;
        validate_relay_url(&self.relay_url)?;
        validate_machine_token(&self.machine_token)?;
        validate_optional_json_object(&self.jwks_json).map_err(ConfigError::InvalidJwksJson)?;
        validate_required_json_object(&self.policy_json).map_err(ConfigError::InvalidPolicyJson)?;
        let mut seen_ci_keys: BTreeMap<String, &str> = BTreeMap::new();
        for (k, v) in &self.env {
            validate_env_entry(k, v)?;
            let lower = k.to_ascii_lowercase();
            if let Some(prev) = seen_ci_keys.insert(lower, v.as_str())
                && prev != v.as_str()
            {
                return Err(ConfigError::InvalidEnv(
                    "conflicting case-insensitive environment variable entries",
                ));
            }
        }
        let _ = self.resolved_env_token()?;
        if self.expires == 0 {
            return Err(ConfigError::InvalidExpires(
                "expires must be a finite non-zero unix timestamp",
            ));
        }
        Ok(())
    }

    /// Resolves the per-instance access token across `CUA_ENV_TOKEN`,
    /// `CUA_SPACESD_TOKEN`, and `CUA_GUESTD_TOKEN` (case-insensitively),
    /// rejecting conflicting values across aliases.
    pub fn resolved_env_token(&self) -> Result<Option<&str>, ConfigError> {
        resolve_env_token(&self.env)
    }

    /// Returns `true` if `secret` appears in any field of this config in either
    /// raw form or standard Base64 encoding.
    pub fn contains_secret(&self, secret: &str) -> bool {
        if secret.is_empty() {
            return false;
        }
        let secret_b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let has = |field: &str| field.contains(secret) || field.contains(&secret_b64);
        has(&self.machine_id)
            || has(&self.relay_url)
            || has(&self.machine_token)
            || has(&self.jwks_json)
            || has(&self.policy_json)
            || has(&self.provider)
            || self.env.iter().any(|(k, v)| has(k) || has(v))
    }

    /// Returns `true` when `now_unix` is at or past `self.expires`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires == 0 || now_unix >= self.expires
    }

    /// Validates structural contract invariants AND enforces expiry against `now_unix`.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), ConfigError> {
        self.validate()?;
        if now_unix >= self.expires {
            return Err(ConfigError::Expired {
                expires: self.expires,
                now: now_unix,
            });
        }
        Ok(())
    }

    /// Canonical SHA-256 hex digest of this immutable configuration.
    ///
    /// Used to compare durable identity and immutable config across early and
    /// `vminit` recovery runs without storing secrets in state or logs.
    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_vec(self).expect("Config serialization is infallible");
        let digest = Sha256::digest(&json);
        hex::encode(digest)
    }

    /// Renders compact `[powershell]` UserData carrying a single strict v1 data
    /// envelope consumed by both guest entrypoints (`early` via IMDSv2 and
    /// `vminit` via PowerShell stdin pipe).
    pub fn user_data(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let json = serde_json::to_vec(self).expect("Config serialization is infallible");
        let digest = hex::encode(Sha256::digest(&json));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&json);

        let rendered = format!(
            "{ALIYUN_VMINIT_HEADER}\n\
             $ErrorActionPreference = 'Stop'\n\
             $cuaEnvelope = @'\n\
             {ENVELOPE_BEGIN}\n\
             {DIGEST_PREFIX}{digest}\n\
             {b64}\n\
             {ENVELOPE_END}\n\
             '@\n\
             $cuaExe = '{DEFAULT_INSTALL_EXE_PATH}'\n\
             if (-not (Test-Path -LiteralPath $cuaExe)) {{ throw \"cua-bootstrap.exe not found at $cuaExe\" }}\n\
             $ErrorActionPreference = 'Continue'\n\
             $cuaEnvelope | & $cuaExe vminit --stdin\n\
             exit $LASTEXITCODE\n"
        );
        if rendered.len() > MAX_USER_DATA_BYTES {
            return Err(ConfigError::UserDataTooLarge {
                size: rendered.len(),
                limit: MAX_USER_DATA_BYTES,
            });
        }
        Ok(rendered)
    }

    /// Strictly extracts and validates a single v1 data envelope from raw UserData
    /// or stdin without executing any script.
    ///
    /// Returns:
    /// - `Ok(None)` when neither envelope sentinel appears (ordinary unconfigured guest).
    /// - `Ok(Some(cfg))` when exactly one valid v1 envelope is present.
    /// - `Err(_)` when any sentinel is present but malformed, duplicated,
    ///   corrupted, or fails validation.
    pub fn parse_user_data(raw: &str) -> Result<Option<Config>, ConfigError> {
        let lines = normalized_lines(raw);
        let Some(body) = extract_strict_v1_envelope_body(raw, &lines)? else {
            return Ok(None);
        };
        let digest_line = body
            .first()
            .and_then(|l| l.strip_prefix(DIGEST_PREFIX))
            .ok_or(ConfigError::MalformedEnvelope(
                "missing sha256 digest header line",
            ))?;
        if digest_line.len() != 64
            || !digest_line
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ConfigError::MalformedEnvelope(
                "invalid sha256 digest format",
            ));
        }

        let b64_lines = &body[1..];
        if b64_lines.is_empty() {
            return Err(ConfigError::MalformedEnvelope(
                "missing base64 payload inside envelope",
            ));
        }
        let mut b64_joined = String::new();
        for line in b64_lines {
            if line.is_empty()
                || !line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(ConfigError::MalformedEnvelope(
                    "invalid characters in base64 payload",
                ));
            }
            b64_joined.push_str(line);
        }

        let json_bytes = base64::engine::general_purpose::STANDARD
            .decode(&b64_joined)
            .map_err(|_| ConfigError::MalformedEnvelope("base64 decode failed"))?;
        if json_bytes.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(ConfigError::MalformedEnvelope(
                "decoded envelope exceeds maximum JSON size",
            ));
        }

        let actual_digest = hex::encode(Sha256::digest(&json_bytes));
        if actual_digest != digest_line {
            return Err(ConfigError::EnvelopeDigestMismatch);
        }

        let cfg: Config = serde_json::from_slice(&json_bytes).map_err(|e| {
            let kind = match e.classify() {
                serde_json::error::Category::Io => "io",
                serde_json::error::Category::Syntax => "syntax",
                serde_json::error::Category::Data => "schema_or_type",
                serde_json::error::Category::Eof => "unexpected_eof",
            };
            ConfigError::InvalidEnvelopeJson(kind)
        })?;
        cfg.validate()?;
        Ok(Some(cfg))
    }

    /// Same as [`Config::parse_user_data`] plus wall-clock expiry validation.
    pub fn parse_user_data_at(raw: &str, now_unix: u64) -> Result<Option<Config>, ConfigError> {
        match Self::parse_user_data(raw)? {
            None => Ok(None),
            Some(cfg) => {
                cfg.validate_at(now_unix)?;
                Ok(Some(cfg))
            }
        }
    }
}

/// Truncation-tolerant extraction of the body lines inside a Cua bootstrap
/// envelope (for secret scrubbing in serial/boot logs).
///
/// Unlike [`Config::parse_user_data`], this tolerates missing closing sentinels
/// and non-v1 headers so partial or truncated envelopes are still scrubbed.
pub fn extract_envelope_body_lossy(raw: &str) -> Vec<&str> {
    let lines = normalized_lines(raw);
    let Some(begin_idx) = lines
        .iter()
        .position(|&l| l.starts_with(ENVELOPE_BEGIN_MARKER))
    else {
        return Vec::new();
    };
    let end_idx = lines[begin_idx + 1..]
        .iter()
        .position(|&l| l.starts_with(ENVELOPE_END_MARKER))
        .map(|rel| begin_idx + 1 + rel)
        .unwrap_or(lines.len());
    if end_idx <= begin_idx + 1 {
        return Vec::new();
    }
    lines[begin_idx + 1..end_idx].to_vec()
}

fn normalized_lines(raw: &str) -> Vec<&str> {
    raw.lines().map(|l| l.trim_end_matches('\r')).collect()
}

fn parse_sentinel_version(line: &str, prefix: &str) -> Option<u32> {
    let inner = line
        .strip_prefix(prefix)?
        .strip_suffix(ENVELOPE_SENTINEL_SUFFIX)?;
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse::<u32>().ok()
}

fn extract_strict_v1_envelope_body<'a>(
    raw: &str,
    lines: &'a [&'a str],
) -> Result<Option<&'a [&'a str]>, ConfigError> {
    let begin_count = raw.matches(ENVELOPE_BEGIN_MARKER).count();
    let end_count = raw.matches(ENVELOPE_END_MARKER).count();
    if begin_count == 0 && end_count == 0 {
        return Ok(None);
    }
    if begin_count != 1 || end_count != 1 {
        return Err(ConfigError::MalformedEnvelope(
            "expected exactly one begin and end sentinel",
        ));
    }

    let begin_idx = lines
        .iter()
        .position(|&l| l.starts_with(ENVELOPE_BEGIN_MARKER))
        .ok_or(ConfigError::MalformedEnvelope(
            "begin sentinel must occupy its own line",
        ))?;
    let end_idx = lines
        .iter()
        .position(|&l| l.starts_with(ENVELOPE_END_MARKER))
        .ok_or(ConfigError::MalformedEnvelope(
            "end sentinel must occupy its own line",
        ))?;

    let begin_ver = parse_sentinel_version(lines[begin_idx], ENVELOPE_BEGIN_VER_PREFIX).ok_or(
        ConfigError::MalformedEnvelope("invalid bootstrap envelope version sentinel"),
    )?;
    let end_ver = parse_sentinel_version(lines[end_idx], ENVELOPE_END_VER_PREFIX).ok_or(
        ConfigError::MalformedEnvelope("invalid bootstrap envelope version sentinel"),
    )?;
    if begin_ver != end_ver {
        return Err(ConfigError::MalformedEnvelope(
            "mismatched bootstrap envelope begin and end versions",
        ));
    }
    if begin_ver != CONFIG_VERSION {
        return Err(ConfigError::UnsupportedVersion(begin_ver));
    }
    if end_idx <= begin_idx + 1 {
        return Err(ConfigError::MalformedEnvelope(
            "envelope delimiters out of order or empty",
        ));
    }
    Ok(Some(&lines[begin_idx + 1..end_idx]))
}

fn validate_machine_id(id: &str) -> Result<(), ConfigError> {
    if !(8..=64).contains(&id.len()) {
        return Err(ConfigError::InvalidMachineId("must be 8..=64 characters"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || id.starts_with('-')
        || id.ends_with('-')
    {
        return Err(ConfigError::InvalidMachineId(
            "must contain only lowercase ASCII letters, digits, or interior hyphens",
        ));
    }
    Ok(())
}

fn validate_relay_url(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(|c| c.is_control()) {
        return Err(ConfigError::InvalidRelayUrl(
            "must be non-empty without surrounding whitespace or control chars",
        ));
    }
    let parsed = url::Url::parse(raw).map_err(|_| ConfigError::InvalidRelayUrl("malformed URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidRelayUrl(
            "relay_url must not contain userinfo",
        ));
    }
    if parsed.query().is_some() {
        return Err(ConfigError::InvalidRelayUrl(
            "relay_url must not contain query parameters",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ConfigError::InvalidRelayUrl(
            "relay_url must not contain a fragment",
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(ConfigError::InvalidRelayUrl("URL must include a host"));
    };
    let is_loopback = match host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
    };
    match parsed.scheme() {
        "https" | "wss" => {}
        "http" | "ws" if is_loopback => {}
        "http" | "ws" => {
            return Err(ConfigError::InvalidRelayUrl(
                "non-loopback relay_url must use TLS (https or wss)",
            ));
        }
        _ => {
            return Err(ConfigError::InvalidRelayUrl("scheme must be https or wss"));
        }
    }
    Ok(())
}

fn validate_machine_token(tok: &str) -> Result<(), ConfigError> {
    if tok.trim().is_empty() {
        return Err(ConfigError::InvalidMachineToken("must be non-empty"));
    }
    if tok.chars().any(|c| c.is_control()) {
        return Err(ConfigError::InvalidMachineToken(
            "must not contain control characters",
        ));
    }
    Ok(())
}

fn validate_optional_json_object(raw: &str) -> Result<(), &'static str> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    validate_required_json_object(raw)
}

fn validate_required_json_object(raw: &str) -> Result<(), &'static str> {
    if raw.trim().is_empty() {
        return Err("must be a non-empty JSON object");
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(_)) => Ok(()),
        Ok(_) => Err("must be a JSON object"),
        Err(_) => Err("must be valid JSON"),
    }
}

fn validate_env_entry(key: &str, val: &str) -> Result<(), ConfigError> {
    if key.is_empty()
        || key.starts_with('#')
        || key.contains(['=', '\n', '\r', '\0'])
        || key.chars().any(|c| c.is_control())
    {
        return Err(ConfigError::InvalidEnv("invalid environment variable name"));
    }
    if val.contains('\0') {
        return Err(ConfigError::InvalidEnv("value must not contain NUL bytes"));
    }
    Ok(())
}

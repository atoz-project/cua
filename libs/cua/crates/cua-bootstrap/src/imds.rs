// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Explicit metadata adapter selection and strict Aliyun ECS IMDSv2 client.
//!
//! No metadata endpoint is ever contacted unless [`Adapter::AliyunEcs`] is
//! explicitly selected by the caller (`--adapter aliyun-ecs`). Requests go
//! directly over TCP to `100.100.100.200:80` (ignoring any proxy environment
//! variables), enforce IMDSv2 session tokens without downgrading to IMDSv1,
//! forbid redirects, and bound response sizes.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::config::{MAX_ENVELOPE_JSON_BYTES, PROVIDER_ALIYUN_ECS};

/// Alibaba Cloud ECS link-local metadata IPv4 address.
pub const ALIYUN_IMDS_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200));

/// Alibaba Cloud ECS metadata TCP port.
pub const ALIYUN_IMDS_PORT: u16 = 80;

/// Default IMDSv2 token TTL requested for a short-lived bootstrap run.
const IMDS_TOKEN_TTL_SECS: u32 = 60;

/// Fixed non-secret `User-Agent` sent on every IMDSv2 request (PUT and GET).
/// Contains only package name and version — no machine IDs or other identifiers.
pub const IMDS_USER_AGENT: &str = concat!("cua-bootstrap/", env!("CARGO_PKG_VERSION"));

/// Hard upper bound on HTTP response headers (8 KiB).
const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Hard upper bound on UserData response body (64 KiB).
pub const MAX_IMDS_BODY_BYTES: usize = MAX_ENVELOPE_JSON_BYTES;

/// Hard upper bound on an IMDSv2 token body (4 KiB).
const MAX_TOKEN_BYTES: usize = 4 * 1024;

/// Explicitly selected platform metadata adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    AliyunEcs,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported or missing metadata adapter (expected {PROVIDER_ALIYUN_ECS})")]
pub struct AdapterError;

impl Adapter {
    /// Parses an explicit `--adapter` CLI value. Never auto-detects or defaults.
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        match raw.trim() {
            PROVIDER_ALIYUN_ECS => Ok(Self::AliyunEcs),
            _ => Err(AdapterError),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AliyunEcs => PROVIDER_ALIYUN_ECS,
        }
    }
}

/// Outcome of one metadata UserData fetch attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataFetch {
    /// Non-empty UserData payload received completely.
    Present(String),
    /// Metadata endpoint confirmed no UserData is configured (HTTP 404 or empty 200).
    Absent,
    /// Network, timeout, 5xx, 429, or truncated-read failure safe to retry within budget.
    TransientError(String),
    /// IMDSv2 delivery channel is unavailable or unsupported on this endpoint
    /// (e.g., HTTP 403/404/405 on token PUT, redirect, or framed empty/invalid token).
    /// Stops early IMDS retries without downgrading to IMDSv1 and without poisoning
    /// independent delivery channels such as Vminit stdin.
    ChannelUnavailable(String),
    /// Non-retryable invalid payload from the endpoint (e.g. oversized or non-UTF-8 body).
    PermanentError(String),
}

/// System boundary trait for retrieving instance UserData.
pub trait MetadataSource {
    fn fetch_user_data(&mut self) -> MetadataFetch;
}

/// Direct TCP HTTP/1.1 client for Alibaba Cloud ECS IMDSv2.
pub struct AliyunImdsClient {
    addr: SocketAddr,
    host_header: String,
    timeout: Duration,
    cached_token: Option<String>,
}

impl fmt::Debug for AliyunImdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AliyunImdsClient")
            .field("addr", &self.addr)
            .field("timeout", &self.timeout)
            .field("has_token", &self.cached_token.is_some())
            .finish()
    }
}

impl AliyunImdsClient {
    /// Connects to the canonical Alibaba Cloud ECS IMDSv2 endpoint (`100.100.100.200:80`).
    pub fn default_aliyun() -> Self {
        Self::new(
            SocketAddr::new(ALIYUN_IMDS_IP, ALIYUN_IMDS_PORT),
            Duration::from_secs(2),
        )
    }

    /// Connects to an explicit socket address (used for loopback contract tests).
    pub fn new(addr: SocketAddr, timeout: Duration) -> Self {
        let host_header = if addr.port() == 80 {
            addr.ip().to_string()
        } else {
            addr.to_string()
        };
        Self {
            addr,
            host_header,
            timeout,
            cached_token: None,
        }
    }

    fn ensure_token(&mut self) -> Result<String, MetadataFetch> {
        if let Some(tok) = &self.cached_token {
            return Ok(tok.clone());
        }
        let req = format!(
            "PUT /latest/api/token HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: {IMDS_USER_AGENT}\r\n\
             X-aliyun-ecs-metadata-token-ttl-seconds: {IMDS_TOKEN_TTL_SECS}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\
             \r\n",
            self.host_header
        );
        let resp = match self.send_request(&req, MAX_TOKEN_BYTES) {
            Ok(r) => r,
            Err(HttpErr::Transient(msg)) => return Err(MetadataFetch::TransientError(msg)),
            Err(HttpErr::TooLarge) => {
                return Err(MetadataFetch::ChannelUnavailable(
                    "imds_token_too_large".into(),
                ));
            }
        };
        match resp.status {
            200 => {
                let body_was_empty = resp.body.is_empty();
                let tok = String::from_utf8(resp.body).map_err(|_| {
                    if resp.body_framed {
                        MetadataFetch::ChannelUnavailable("imds_token_non_utf8".into())
                    } else {
                        MetadataFetch::TransientError("imds_token_non_utf8".into())
                    }
                })?;
                let tok = tok.trim().to_string();
                if tok.is_empty() {
                    if !resp.body_framed && body_was_empty {
                        return Err(MetadataFetch::TransientError("imds_token_empty".into()));
                    }
                    return Err(MetadataFetch::ChannelUnavailable("imds_token_empty".into()));
                }
                if tok.chars().any(|c| c.is_control()) {
                    return Err(MetadataFetch::ChannelUnavailable(
                        "imds_token_invalid".into(),
                    ));
                }
                self.cached_token = Some(tok.clone());
                Ok(tok)
            }
            300..=399 => Err(MetadataFetch::ChannelUnavailable(format!(
                "imds_redirect_forbidden_http_{}",
                resp.status
            ))),
            429 | 500..=599 => Err(MetadataFetch::TransientError(format!(
                "imds_token_http_{}",
                resp.status
            ))),
            403..=405 => Err(MetadataFetch::ChannelUnavailable(format!(
                "imds_token_unavailable_http_{}",
                resp.status
            ))),
            status => Err(MetadataFetch::TransientError(format!(
                "imds_token_unexpected_http_{status}"
            ))),
        }
    }

    fn fetch_with_token(&self, token: &str) -> Result<HttpResponse, HttpErr> {
        let req = format!(
            "GET /latest/user-data HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: {IMDS_USER_AGENT}\r\n\
             X-aliyun-ecs-metadata-token: {token}\r\n\
             Connection: close\r\n\
             \r\n",
            self.host_header
        );
        self.send_request(&req, MAX_IMDS_BODY_BYTES)
    }

    fn send_request(&self, req: &str, max_body: usize) -> Result<HttpResponse, HttpErr> {
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| HttpErr::Transient(format!("imds_connect_error:{}", e.kind())))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| HttpErr::Transient(format!("imds_timeout_cfg:{}", e.kind())))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| HttpErr::Transient(format!("imds_timeout_cfg:{}", e.kind())))?;

        stream
            .write_all(req.as_bytes())
            .map_err(|e| HttpErr::Transient(format!("imds_write_error:{}", e.kind())))?;
        stream
            .flush()
            .map_err(|e| HttpErr::Transient(format!("imds_flush_error:{}", e.kind())))?;

        read_http_response(&mut stream, max_body)
    }
}

impl MetadataSource for AliyunImdsClient {
    fn fetch_user_data(&mut self) -> MetadataFetch {
        for attempt in 0..2 {
            let token = match self.ensure_token() {
                Ok(t) => t,
                Err(fetch) => return fetch,
            };
            let resp = match self.fetch_with_token(&token) {
                Ok(r) => r,
                Err(HttpErr::Transient(msg)) => return MetadataFetch::TransientError(msg),
                Err(HttpErr::TooLarge) => {
                    return MetadataFetch::PermanentError("imds_userdata_too_large".into());
                }
            };
            match resp.status {
                200 => {
                    let body = match String::from_utf8(resp.body) {
                        Ok(s) => s,
                        Err(_) => {
                            return MetadataFetch::PermanentError("imds_userdata_non_utf8".into());
                        }
                    };
                    if body.trim().is_empty() {
                        return MetadataFetch::Absent;
                    }
                    return MetadataFetch::Present(body);
                }
                404 => return MetadataFetch::Absent,
                401 if attempt == 0 => {
                    // Cached token expired or was invalidated; refresh once.
                    self.cached_token = None;
                    continue;
                }
                401 => return MetadataFetch::TransientError("imds_userdata_http_401".into()),
                403 => {
                    return MetadataFetch::ChannelUnavailable("imds_userdata_forbidden".into());
                }
                300..=399 => {
                    return MetadataFetch::ChannelUnavailable(format!(
                        "imds_redirect_forbidden_http_{}",
                        resp.status
                    ));
                }
                429 | 500..=599 => {
                    return MetadataFetch::TransientError(format!(
                        "imds_userdata_http_{}",
                        resp.status
                    ));
                }
                status => {
                    return MetadataFetch::TransientError(format!(
                        "imds_userdata_unexpected_http_{status}"
                    ));
                }
            }
        }
        MetadataFetch::TransientError("imds_retry_exhausted".into())
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    body_framed: bool,
}

enum HttpErr {
    Transient(String),
    TooLarge,
}

fn read_http_response<R: Read>(reader: &mut R, max_body: usize) -> Result<HttpResponse, HttpErr> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| HttpErr::Transient(format!("imds_read_error:{}", e.kind())))?;
        if n == 0 {
            return Err(HttpErr::Transient("imds_eof_in_headers".into()));
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_header_end(&raw) {
            if pos > MAX_HEADER_BYTES {
                return Err(HttpErr::Transient("imds_headers_too_large".into()));
            }
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpErr::Transient("imds_headers_too_large".into()));
        }
    }

    let header_bytes = &raw[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| HttpErr::Transient("imds_headers_non_utf8".into()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| HttpErr::Transient("imds_empty_status_line".into()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(HttpErr::Transient("imds_bad_http_version".into()));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HttpErr::Transient("imds_bad_status_code".into()))?;

    // Only a 200 carries a token or UserData. Error pages can be arbitrarily
    // large or truncated. Their framing must never turn a retryable response
    // into a sticky rejection of the independent Vminit handoff.
    if status != 200 {
        return Ok(HttpResponse {
            status,
            body: Vec::new(),
            body_framed: false,
        });
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| HttpErr::Transient("imds_bad_content_length".into()))?;
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err(HttpErr::Transient("imds_conflicting_content_length".into()));
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }

    let mut rest = raw[header_end + 4..].to_vec();

    if chunked {
        let body = read_chunked_body(reader, &mut rest, max_body)?;
        return Ok(HttpResponse {
            status,
            body,
            body_framed: true,
        });
    }

    if let Some(len) = content_length {
        if len > max_body {
            return Err(HttpErr::TooLarge);
        }
        while rest.len() < len {
            let n = reader
                .read(&mut buf)
                .map_err(|e| HttpErr::Transient(format!("imds_read_body_error:{}", e.kind())))?;
            if n == 0 {
                return Err(HttpErr::Transient("imds_truncated_body".into()));
            }
            rest.extend_from_slice(&buf[..n]);
        }
        rest.truncate(len);
        return Ok(HttpResponse {
            status,
            body: rest,
            body_framed: true,
        });
    }

    // No Content-Length and not chunked: read until EOF (Connection: close), bounded.
    loop {
        if rest.len() > max_body {
            return Err(HttpErr::TooLarge);
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| HttpErr::Transient(format!("imds_read_body_error:{}", e.kind())))?;
        if n == 0 {
            break;
        }
        rest.extend_from_slice(&buf[..n]);
    }
    Ok(HttpResponse {
        status,
        body: rest,
        body_framed: false,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_chunked_body<R: Read>(
    reader: &mut R,
    buffered: &mut Vec<u8>,
    max_body: usize,
) -> Result<Vec<u8>, HttpErr> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut tmp = [0u8; 4096];

    let fill = |reader: &mut R, buffered: &mut Vec<u8>, tmp: &mut [u8]| -> Result<usize, HttpErr> {
        let n = reader
            .read(tmp)
            .map_err(|e| HttpErr::Transient(format!("imds_chunk_read_error:{}", e.kind())))?;
        buffered.extend_from_slice(&tmp[..n]);
        Ok(n)
    };

    loop {
        // Find CRLF terminating the chunk size line.
        let line_end = loop {
            if let Some(rel) = buffered[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if buffered.len() - cursor > 1024 {
                return Err(HttpErr::Transient("imds_chunk_header_too_long".into()));
            }
            if fill(reader, buffered, &mut tmp)? == 0 {
                return Err(HttpErr::Transient("imds_truncated_chunk_header".into()));
            }
        };

        let size_line = std::str::from_utf8(&buffered[cursor..line_end])
            .map_err(|_| HttpErr::Transient("imds_chunk_size_non_utf8".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpErr::Transient("imds_chunk_size_invalid".into()))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            // Read optional trailer + terminating CRLF (best-effort, we already got full payload).
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_body {
            return Err(HttpErr::TooLarge);
        }

        while buffered.len() - cursor < chunk_len + 2 {
            if fill(reader, buffered, &mut tmp)? == 0 {
                return Err(HttpErr::Transient("imds_truncated_chunk_body".into()));
            }
        }
        out.extend_from_slice(&buffered[cursor..cursor + chunk_len]);
        if &buffered[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(HttpErr::Transient("imds_chunk_missing_crlf".into()));
        }
        cursor += chunk_len + 2;

        // Compact already-consumed bytes to keep memory bounded.
        if cursor > 4096 {
            buffered.drain(..cursor);
            cursor = 0;
        }
    }
}

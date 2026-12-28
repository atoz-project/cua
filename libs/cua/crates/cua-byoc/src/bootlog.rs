// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! The evidence of a machine that never came online: its console or serial
//! log, fetched before the failed create deletes the machine, filtered of
//! anything secret, kept under `<cua home>/cloud/boot-logs/<id>.log` (0600),
//! and summarized in the error the person sees.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::Connection;

fn extract_bootstrap_envelope_secrets(user_data: &str) -> Vec<String> {
    let body = cua_bootstrap::extract_envelope_body_lossy(user_data);
    if body.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(digest_line) = body.first()
        && digest_line.starts_with("sha256:")
    {
        out.push((*digest_line).to_string());
    }
    let b64_payload: String = body.iter().skip(1).copied().collect();
    if !b64_payload.is_empty() {
        out.push(b64_payload.clone());
        if b64_payload.is_ascii() {
            let bytes = b64_payload.as_bytes();
            // Overlapping 16-char windows (step 8) ensure any >= 23-char wrapped or
            // truncated serial-console line containing the base64 envelope is dropped.
            const WIN: usize = 16;
            const STEP: usize = 8;
            let mut i = 0;
            while i + WIN <= bytes.len() {
                out.push(b64_payload[i..i + WIN].to_string());
                i += STEP;
            }
            if bytes.len() >= 10 {
                out.push(b64_payload[bytes.len() - 10..].to_string());
            }
        }
    }
    out
}

pub(crate) fn collect_boot_log_secrets(
    conn: &Connection,
    join: &crate::relay::Join,
    desktop_password: Option<&str>,
    guest_env: &BTreeMap<String, String>,
    user_data: &str,
) -> Vec<String> {
    use base64::Engine as _;

    let mut out = Vec::new();
    let mut push_secret_and_b64 = |val: &str| {
        if val.is_empty() {
            return;
        }
        out.push(val.to_string());
        out.push(base64::engine::general_purpose::STANDARD.encode(val.as_bytes()));
    };
    push_secret_and_b64(&join.machine_token);
    if !join.jwks_json.is_empty() {
        push_secret_and_b64(&join.jwks_json);
    }
    if let Some(pw) = desktop_password {
        push_secret_and_b64(pw);
    }
    for v in guest_env.values() {
        push_secret_and_b64(v);
    }
    if let Some(url) = conn.spacesd_download_url.as_deref() {
        out.extend(extract_url_secrets(url));
    }
    out.extend(extract_bootstrap_envelope_secrets(user_data));
    out
}

fn extract_url_secrets(raw_url: &str) -> Vec<String> {
    let mut out = Vec::new();
    let no_frag = raw_url.split('#').next().unwrap_or(raw_url);
    if let Ok(u) = url::Url::parse(no_frag)
        && (!u.username().is_empty() || u.password().is_some() || u.query().is_some())
    {
        out.push(raw_url.to_string());
        out.push(no_frag.to_string());
        if !u.username().is_empty() {
            out.push(u.username().to_string());
        }
        if let Some(pw) = u.password() {
            out.push(pw.to_string());
        }
        if let Some(q) = u.query() {
            out.push(q.to_string());
            for (_, v) in u.query_pairs() {
                out.push(v.into_owned());
            }
        }
    }
    out
}

/// How long the cloud gets to hand over the log. The rollback never waits
/// longer, whatever the cloud does.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Lines kept in the saved file (the end of the log: the failure is there).
pub const KEEP_LINES: usize = 200;

/// Lines quoted in the error.
pub const SHOW_LINES: usize = 10;

/// Words that make a line secret: the relay token (`cmt_...`), env tokens
/// (`env_...`), any token, secret, password, key or credential, and the guest
/// environment file. The guest's own log filter (`bootstrap`) hides `token`
/// and `cmt_`; this adds the rest, because a console log also carries the
/// kernel and cloud-init.
const SECRET_WORDS: &[&str] = &[
    "token",
    "cmt_",
    "env_",
    "secret",
    "password",
    "passwd",
    "bearer",
    "authorization",
    "api_key",
    "apikey",
    "access_key",
    "private key",
    "credential",
    "sandbox.env",
    "spacesd.env",
    "jwks",
    "cuaenvelope",
];

/// A secret value shorter than this is not matched as a value (it would
/// hide ordinary words).
const MIN_SECRET_LEN: usize = 8;

/// URL query parameters that commonly carry pre-signed credentials or tokens.
const URL_QUERY_SECRET_PARAMS: &[&str] = &[
    "?sig=",
    "&sig=",
    "?signature=",
    "&signature=",
    "x-amz-signature=",
    "x-amz-credential=",
    "x-amz-security-token=",
    "x-goog-signature=",
    "x-goog-credential=",
    "x-goog-algorithm=",
    "googleaccessid=",
    "ossaccesskeyid=",
    "x-oss-signature=",
    "x-oss-security-token=",
    "x-oss-credential=",
    "awsaccesskeyid=",
    "?sas=",
    "&sas=",
    "?auth=",
    "&auth=",
    "?key=",
    "&key=",
    "?hmac=",
    "&hmac=",
];

fn contains_url_secret(low: &str) -> bool {
    URL_QUERY_SECRET_PARAMS.iter().any(|p| low.contains(p))
}

fn strip_escapes(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

fn next_url_scheme_start(after_token: &str) -> Option<usize> {
    let sep = after_token.find("://")?;
    let bytes = after_token.as_bytes();
    let mut start = sep;
    while start > 0 {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            start -= 1;
        } else {
            break;
        }
    }
    Some(start)
}

/// Scrubs URL tokens in a log line by delegating HTTP(S) URL redaction to
/// [`cua_sandbox_core::byoc::redact_url`], while rejecting lines with
/// split-authority `@` fragments after whitespace.
fn scrub_line_urls(line: &str) -> Option<String> {
    use cua_sandbox_core::byoc::{is_qualified_host, redact_url};

    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(idx) = rest.find("://") {
        let before_sep = &rest[..idx];
        let scheme_start = before_sep
            .char_indices()
            .rfind(|&(_, c)| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '-' | '.'))
            .map_or(0, |(p, c)| p + c.len_utf8());
        let scheme = &before_sep[scheme_start..];
        let after_scheme = &rest[idx + 3..];
        let token_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>'))
            .unwrap_or(after_scheme.len());
        let mut body_end = token_end;
        while body_end > 0 {
            let b = after_scheme.as_bytes()[body_end - 1];
            let slice = &after_scheme[..body_end];
            if matches!(b, b',' | b')' | b';')
                || (b == b']' && (!slice.starts_with('[') || slice.contains(['/', '?', '#'])))
            {
                body_end -= 1;
            } else {
                break;
            }
        }
        let url_body = &after_scheme[..body_end];
        let full_token = &rest[scheme_start..idx + 3 + body_end];
        let after_token = &after_scheme[body_end..];
        let auth_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let raw_auth = &url_body[..auth_end];
        let rest_of_token = &url_body[auth_end..];

        let gap = match next_url_scheme_start(after_token) {
            Some(n) => &after_token[..n],
            None => after_token,
        };
        for w in gap.split_whitespace() {
            let wt = w.trim_matches(|c: char| {
                matches!(
                    c,
                    '\'' | '"' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
                )
            });
            if wt.starts_with('@')
                || wt.contains("/@")
                || wt
                    .split_once('@')
                    .is_some_and(|(_, tail)| tail.contains(['/', '?', '#']))
                || (!rest_of_token.starts_with('/')
                    && !is_qualified_host(raw_auth)
                    && wt.contains('@'))
            {
                return None;
            }
        }

        out.push_str(&rest[..scheme_start]);
        if url_body.is_empty()
            || (matches!(scheme.to_ascii_lowercase().as_str(), "file" | "unix")
                && raw_auth.is_empty()
                && rest_of_token.starts_with('/')
                && !rest_of_token.contains(['@', '?', '#']))
        {
            out.push_str(full_token);
        } else {
            out.push_str(&redact_url(full_token));
        }
        rest = after_token;
    }
    out.push_str(rest);
    Some(out)
}

/// The last [`KEEP_LINES`] lines of `raw` without any line that mentions a
/// secret word or one of the `secrets` values themselves, with URL userinfo
/// credentials scrubbed.
pub fn filter(raw: &str, secrets: &[&str]) -> Vec<String> {
    let secrets: Vec<&str> = secrets
        .iter()
        .copied()
        .filter(|s| s.len() >= MIN_SECRET_LEN)
        .collect();
    let mut in_bootstrap_envelope = false;
    let mut lines: Vec<String> = raw
        .lines()
        .map(strip_escapes)
        .filter(|l| !l.trim().is_empty())
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            if low.contains("begin cua bootstrap") {
                in_bootstrap_envelope = true;
                return false;
            }
            if low.contains("end cua bootstrap") {
                in_bootstrap_envelope = false;
                return false;
            }
            if in_bootstrap_envelope {
                return false;
            }
            !SECRET_WORDS.iter().any(|w| low.contains(w))
                && !contains_url_secret(&low)
                && !secrets.iter().any(|s| l.contains(s))
        })
        .filter_map(|l| scrub_line_urls(&l))
        .collect();
    let drop = lines.len().saturating_sub(KEEP_LINES);
    lines.drain(..drop);
    lines
}

/// `id` as a file name.
fn file_name(id: &str) -> String {
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{}.log", safe.trim_start_matches('.'))
}

/// Where `id`'s boot log is kept under `home`.
pub fn path_of(home: &Path, id: &str) -> PathBuf {
    home.join("cloud").join("boot-logs").join(file_name(id))
}

/// Writes `lines` to the boot log of `id` (0600) and returns its path.
pub fn save(home: &Path, id: &str, lines: &[String]) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    let path = path_of(home, id);
    let dir = path.parent().expect("boot log dir");
    std::fs::create_dir_all(dir)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    for l in lines {
        writeln!(f, "{l}")?;
    }
    Ok(path)
}

/// What the error adds: where the log is and its last [`SHOW_LINES`] lines.
pub fn summary(path: Option<&Path>, lines: &[String]) -> String {
    let mut s = String::new();
    match path {
        Some(p) => s.push_str(&format!("boot log saved to {}", p.display())),
        None => s.push_str("boot log (could not be saved)"),
    }
    let from = lines.len().saturating_sub(SHOW_LINES);
    s.push_str(", last lines:");
    for l in &lines[from..] {
        s.push_str("\n  ");
        s.push_str(l);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_noise_are_dropped_and_the_end_is_kept() {
        let mut raw = String::new();
        for i in 0..300 {
            raw.push_str(&format!("\u{1b}[0;32mline {i}\u{1b}[0m\r\n"));
        }
        raw.push_str("relay token cmt_abcdef0123 joined\n");
        raw.push_str("env_abcdef0123\n");
        raw.push_str("Authorization: Bearer abc\n");
        raw.push_str("value hunter2hunter2 leaked\n");
        raw.push_str("downloading https://u:p@mirror.example.com/cua.exe\n");
        raw.push_str("GET https://bucket.example.com/cua.exe?sig=Short1&other=1\n");
        raw.push_str("last ok line\n\n");
        let out = filter(&raw, &["hunter2hunter2", "x"]);
        assert_eq!(out.len(), KEEP_LINES);
        assert_eq!(out.last().unwrap(), "last ok line");
        assert!(out.iter().all(|l| !l.contains("cmt_")
            && !l.contains("env_")
            && !l.contains("Bearer")
            && !l.contains("hunter2")
            && !l.contains("u:p@")
            && !l.contains("sig=Short1")
            && !l.contains('\u{1b}')));
        assert!(out.contains(&"line 299".to_string()));
    }

    #[test]
    fn saved_privately_and_summarized() {
        let dir = tempfile::tempdir().unwrap();
        let lines: Vec<String> = (0..30).map(|i| format!("l{i}")).collect();
        let p = save(dir.path(), "../i-0abc", &lines).unwrap();
        assert!(p.starts_with(dir.path().join("cloud/boot-logs")));
        assert_eq!(p.file_name().unwrap(), "_i-0abc.log");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let s = summary(Some(&p), &lines);
        assert!(
            s.contains("l29") && s.contains("l20") && !s.contains("l19"),
            "{s}"
        );
        assert!(s.contains(&p.display().to_string()));
    }

    #[test]
    fn spacesd_env_and_url_userinfo_are_redacted() {
        let raw = "\
boot step 1 ok\n\
chmod 0600 /etc/cua/spacesd.env\n\
downloading cua-spacesd from https://user:s3cr3t@mirror.example.com/cua-spacesd.tar.gz\n\
also https://user:secret@mirror.example.com/cua-spacesd.tar.gz\n\
fallback http://tok:p4ssw0rd@127.0.0.1:8080/cua-spacesd failed\n\
mirror https://mirror.example.com/@cua/cua-spacesd.tar.gz ok\n\
owner ada@example.com done\n";
        let out = filter(raw, &[]);
        assert!(
            out.iter().all(|l| !l.contains("spacesd.env")),
            "spacesd.env line leaked: {out:?}"
        );
        assert!(
            out.iter()
                .all(|l| !l.contains("s3cr3t") && !l.contains("p4ssw0rd") && !l.contains("secret")),
            "URL password leaked: {out:?}"
        );
        assert!(
            out.iter()
                .all(|l| !l.contains("user:") && !l.contains("tok:")),
            "URL username leaked: {out:?}"
        );
        assert!(
            out.iter()
                .any(|l| l.contains("https://mirror.example.com/cua-spacesd.tar.gz")),
            "expected redacted https URL in {out:?}"
        );
        assert!(
            out.iter()
                .any(|l| l.contains("http://127.0.0.1:8080/cua-spacesd")),
            "expected redacted http URL in {out:?}"
        );
        assert!(
            out.iter()
                .any(|l| l.contains("https://mirror.example.com/@cua/cua-spacesd.tar.gz")),
            "valid @ path corrupted: {out:?}"
        );
        assert!(
            out.iter().any(|l| l.contains("ada@example.com")),
            "plain email corrupted: {out:?}"
        );
    }

    #[test]
    fn url_userinfo_with_backslash_before_at_is_redacted() {
        let raw = "\
downloading from https://user:8443\\@mirror.example.com/bin failed\n\
downloading from https://s3cr3t\\@mirror.example.com/bin failed\n\
mirror https://mirror.example.com/@cua/cua-spacesd.tar.gz ok\n";
        let out = filter(raw, &[]);
        assert_eq!(out.len(), 3, "{out:?}");
        assert!(
            out.iter()
                .all(|l| !l.contains("8443") && !l.contains("user:") && !l.contains("s3cr3t")),
            "URL credentials leaked with backslash before @: {out:?}"
        );
        assert_eq!(out[0], "downloading from <redacted> failed");
        assert_eq!(out[1], "downloading from <redacted> failed");
        assert_eq!(
            out[2],
            "mirror https://mirror.example.com/@cua/cua-spacesd.tar.gz ok"
        );
    }

    #[test]
    fn structural_url_scrubbing_blocks_bypasses_and_preserves_legitimate_lines() {
        for (line, forbidden) in [
            (
                "downloading https://user:p4ssw0rd?@evil.com/bin",
                &["user", "p4ssw0rd"][..],
            ),
            (
                "downloading https://user:p4ssw0rd#@evil.com/bin",
                &["user", "p4ssw0rd"][..],
            ),
            (
                "downloading https://user:p4ssw0rd foo/@evil.com/bin",
                &["user", "p4ssw0rd", "foo/"][..],
            ),
            (
                "downloading https://user:p4ssw0rd @evil.com/bin",
                &["user", "p4ssw0rd"][..],
            ),
            (
                "downloading https://user:8080?x=@evil.com/bin",
                &["user", "8080"][..],
            ),
            (
                "downloading https://user:8080#@evil.com/bin",
                &["user", "8080"][..],
            ),
            (
                "downloading https://user:8080 foo/@evil.com/bin",
                &["user", "8080", "foo/"][..],
            ),
            (
                "downloading https://user:123456#@evil.com/bin",
                &["user", "123456"][..],
            ),
            (
                "downloading https://user:123456?x=@evil.com/bin",
                &["user", "123456"][..],
            ),
            (
                "downloading https://user:p4ssw0rd%40evil.com/bin",
                &["user", "p4ssw0rd"][..],
            ),
            (
                "downloading https://ada@org:p4ssw0rd/@evil.com/bin",
                &["ada", "org", "p4ssw0rd"][..],
            ),
            (
                "downloading https://ada@org:8080/@evil.com/bin",
                &["ada", "org", "8080"][..],
            ),
            (
                "downloading https://mirror.example.com/bin?X-Goog-Signature=GOOG9988",
                &["GOOG9988"][..],
            ),
            (
                "GET /bin?X-Goog-Signature=GOOG9988 HTTP/1.1",
                &["GOOG9988"][..],
            ),
            (
                "GET /bin?AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE HTTP/1.1",
                &["AKIAIOSFODNN7EXAMPLE"][..],
            ),
            (
                "downloading https://mirror.example.com/bin?X-Custom-Auth=CUST9988",
                &["CUST9988"][..],
            ),
        ] {
            let out = filter(line, &[]);
            for bad in forbidden {
                assert!(
                    out.iter().all(|l| !l.contains(bad)),
                    "leaked {bad:?} for {line:?}: {out:?}"
                );
            }
        }

        assert_eq!(
            filter("downloading https://ada@org:p4ssw0rd@evil.com/bin", &[]),
            vec!["downloading <redacted>"]
        );

        let sha = "0123456789abcdef".repeat(4);
        for ok in [
            "downloading https://example.com/@org/cua-spacesd".to_string(),
            "downloading https://mirror.example.com/bin".to_string(),
            "fallback http://localhost:8080/@cua/cua-spacesd ok".to_string(),
            "owner ops@example.com done".to_string(),
            "downloading https://mirror.example.com/bin contact ops@example.com".to_string(),
            "socket unix:///var/run/docker.sock ready".to_string(),
            format!("downloading https://mirror.example.com/bin#sha256={sha}"),
        ] {
            assert_eq!(filter(&ok, &[]), vec![ok.clone()], "corrupted {ok:?}");
        }

        assert_eq!(
            filter(
                "first https://u:p@a.com/bin second https://b.com/@org/bin",
                &[]
            ),
            vec!["first https://a.com/bin second https://b.com/@org/bin"]
        );
    }

    #[test]
    fn v1_bootstrap_envelope_and_truncated_blocks_are_stripped() {
        let raw = format!(
            "[cua-bootstrap] early boot start\n\
             $cuaEnvelope = @'\n\
             {}\n\
             sha256:{}\n\
             eyJ2ZXJzaW9uIjoxLCJtYWNoaW5lX3Rva2VuIjoic2VjcmV0In0=\n\
             {}\n\
             [cua-bootstrap] after complete envelope\n\
             {}\n\
             sha256:{}\n\
             dHJ1bmNhdGVkLXNlY3JldC1wYXlsb2FkLWxpbmU=\n",
            cua_bootstrap::ENVELOPE_BEGIN,
            "a".repeat(64),
            cua_bootstrap::ENVELOPE_END,
            cua_bootstrap::ENVELOPE_BEGIN,
            "b".repeat(64),
        );
        let out = filter(&raw, &[]);
        assert_eq!(
            out,
            vec![
                "[cua-bootstrap] early boot start",
                "[cua-bootstrap] after complete envelope",
            ]
        );
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Append-only redacted milestone logger (`C:\ProgramData\cua\logs\bootstrap.log`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use crate::state::reject_if_reparse_or_symlink;
use crate::tasks::format_utc_iso8601;

/// Writes single-line redacted milestone records for bootstrap observability.
///
/// Logging is always best-effort so a log I/O fault never aborts a valid
/// desktop handoff. Callers must only pass non-secret fields (machine_id,
/// redacted relay URL, session ID/account, PIDs, error codes, elapsed times).
pub struct MilestoneLogger {
    path: PathBuf,
    entry: &'static str,
    echo_stdout: bool,
}

impl MilestoneLogger {
    pub fn new(path: PathBuf, entry: &'static str, echo_stdout: bool) -> Self {
        Self {
            path,
            entry,
            echo_stdout,
        }
    }

    pub fn log(&self, now_unix: u64, elapsed: Duration, event: &str, fields: &[(&str, &str)]) {
        let ts = format_utc_iso8601(now_unix);
        let mut line = format!(
            "[cua-bootstrap] {ts} +{}ms entry={} event={}",
            elapsed.as_millis(),
            sanitize_token(self.entry),
            sanitize_token(event),
        );
        for (k, v) in fields {
            line.push(' ');
            line.push_str(&sanitize_token(k));
            line.push('=');
            line.push_str(&sanitize_value(v));
        }

        if let Some(parent) = self.path.parent() {
            if reject_if_reparse_or_symlink(parent).is_err() {
                return;
            }
            let _ = fs::create_dir_all(parent);
        }
        if reject_if_reparse_or_symlink(&self.path).is_err() {
            return;
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
        if self.echo_stdout {
            println!("{line}");
        }
    }
}

fn sanitize_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn sanitize_value(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                '_'
            } else {
                c
            }
        })
        .collect();
    if clean.is_empty() {
        "-".to_string()
    } else {
        clean
    }
}

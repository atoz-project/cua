// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! `cua-bootstrap.exe` — native Windows first-boot coordinator and task helper.
//!
//! All subcommands are short-lived and exit after handoff (never resident):
//! - `early --adapter aliyun-ecs`: SYSTEM boot task path (IMDSv2 UserData -> handoff).
//! - `vminit --stdin`: Vminit UserData recovery/primary path (stdin envelope -> handoff).
//! - `launch-spacesd`: Interactive session detached launcher (`SessionId >= 1`, exits after spawn).
//! - `tscon-recover`: SYSTEM Event-ID-24 RDP disconnect console recovery.
//! - `expire-check`: SYSTEM periodic TTL enforcement.
//! - `--version`: Print version metadata.

use std::io::Read;
use std::process::ExitCode;

use cua_bootstrap::config::MAX_ENVELOPE_JSON_BYTES;
use cua_bootstrap::engine::{
    BootstrapBudgets, BootstrapError, BootstrapOutcome, SystemClock, run_early, run_expire_check,
    run_launch_spacesd, run_tscon_recover, run_vminit,
};
use cua_bootstrap::imds::{Adapter, AliyunImdsClient};
use cua_bootstrap::ops::BootstrapPaths;

const EXIT_OK: u8 = 0;
const EXIT_RUNTIME_ERR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_PERMANENT_REJECTION: u8 = 3;
const EXIT_TRANSIENT: u8 = 4;

const MAX_STDIN_BYTES: u64 = (MAX_ENVELOPE_JSON_BYTES as u64) * 2;

#[cfg(windows)]
fn native_platform() -> cua_bootstrap::platform::win::WindowsPlatform {
    cua_bootstrap::platform::win::WindowsPlatform
}

#[cfg(windows)]
fn current_session_id() -> Result<u32, String> {
    cua_bootstrap::platform::win::current_session_id()
}

#[cfg(not(windows))]
fn native_platform() -> cua_bootstrap::platform::stub::UnsupportedPlatform {
    cua_bootstrap::platform::stub::UnsupportedPlatform
}

#[cfg(not(windows))]
fn current_session_id() -> Result<u32, String> {
    cua_bootstrap::platform::stub::current_session_id()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => ExitCode::from(code),
        Err((code, msg)) => {
            eprintln!("cua-bootstrap: {msg}");
            ExitCode::from(code)
        }
    }
}

fn dispatch(args: &[String]) -> Result<u8, (u8, String)> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err((EXIT_USAGE, usage()));
    };

    match cmd {
        "--version" | "-V" | "version" => {
            println!("cua-bootstrap {}", env!("CARGO_PKG_VERSION"));
            Ok(EXIT_OK)
        }
        "early" => {
            let adapter = parse_early_args(&args[1..])?;
            let paths = BootstrapPaths::default_windows();
            let platform = native_platform();
            let clock = SystemClock::new();
            let budgets = BootstrapBudgets::default_early();
            let mut imds = match adapter {
                Adapter::AliyunEcs => AliyunImdsClient::default_aliyun(),
            };
            match run_early(
                adapter, &paths, &mut imds, &platform, &platform, &clock, &budgets,
            ) {
                Ok(BootstrapOutcome::NoConfig)
                | Ok(BootstrapOutcome::HandedOff { .. })
                | Ok(BootstrapOutcome::Reused { .. }) => Ok(EXIT_OK),
                Err(BootstrapError::PermanentRejection(reason)) => {
                    Err((EXIT_PERMANENT_REJECTION, format!("rejected: {reason}")))
                }
                Err(BootstrapError::Transient(reason)) => {
                    Err((EXIT_TRANSIENT, format!("transient failure: {reason}")))
                }
            }
        }
        "vminit" => {
            parse_vminit_args(&args[1..])?;
            let raw = read_bounded_stdin()?;
            let paths = BootstrapPaths::default_windows();
            let platform = native_platform();
            let clock = SystemClock::new();
            let budgets = BootstrapBudgets::default_vminit();
            match run_vminit(&raw, &paths, &platform, &platform, &clock, &budgets) {
                Ok(BootstrapOutcome::NoConfig)
                | Ok(BootstrapOutcome::HandedOff { .. })
                | Ok(BootstrapOutcome::Reused { .. }) => Ok(EXIT_OK),
                Err(BootstrapError::PermanentRejection(reason)) => {
                    Err((EXIT_PERMANENT_REJECTION, format!("rejected: {reason}")))
                }
                Err(BootstrapError::Transient(reason)) => {
                    Err((EXIT_TRANSIENT, format!("transient failure: {reason}")))
                }
            }
        }
        "launch-spacesd" => {
            if args.len() != 1 {
                return Err((
                    EXIT_USAGE,
                    "launch-spacesd accepts no extra arguments".into(),
                ));
            }
            let paths = BootstrapPaths::default_windows();
            let platform = native_platform();
            let clock = SystemClock::new();
            let sid = current_session_id().map_err(|e| (EXIT_RUNTIME_ERR, e))?;
            run_launch_spacesd(&paths, sid, &platform, &platform, &clock)
                .map_err(|e| (EXIT_RUNTIME_ERR, e))?;
            Ok(EXIT_OK)
        }
        "tscon-recover" => {
            if args.len() != 1 {
                return Err((
                    EXIT_USAGE,
                    "tscon-recover accepts no extra arguments".into(),
                ));
            }
            let paths = BootstrapPaths::default_windows();
            let platform = native_platform();
            let clock = SystemClock::new();
            run_tscon_recover(&paths, &platform, &platform, &clock)
                .map_err(|e| (EXIT_RUNTIME_ERR, e))?;
            Ok(EXIT_OK)
        }
        "expire-check" => {
            if args.len() != 1 {
                return Err((EXIT_USAGE, "expire-check accepts no extra arguments".into()));
            }
            let paths = BootstrapPaths::default_windows();
            let platform = native_platform();
            let clock = SystemClock::new();
            run_expire_check(&paths, &platform, &clock).map_err(|e| (EXIT_RUNTIME_ERR, e))?;
            Ok(EXIT_OK)
        }
        _ => Err((EXIT_USAGE, format!("unknown subcommand\n{}", usage()))),
    }
}

fn parse_early_args(rest: &[String]) -> Result<Adapter, (u8, String)> {
    match rest {
        [flag, val] if flag == "--adapter" => {
            Adapter::parse(val).map_err(|e| (EXIT_USAGE, e.to_string()))
        }
        [single] if single.starts_with("--adapter=") => {
            let val = &single["--adapter=".len()..];
            Adapter::parse(val).map_err(|e| (EXIT_USAGE, e.to_string()))
        }
        _ => Err((
            EXIT_USAGE,
            "early requires explicit --adapter aliyun-ecs".into(),
        )),
    }
}

fn parse_vminit_args(rest: &[String]) -> Result<(), (u8, String)> {
    match rest {
        [flag] if flag == "--stdin" => Ok(()),
        _ => Err((EXIT_USAGE, "vminit requires --stdin".into())),
    }
}

fn read_bounded_stdin() -> Result<String, (u8, String)> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| (EXIT_RUNTIME_ERR, format!("stdin read failed: {}", e.kind())))?;
    if (buf.len() as u64) > MAX_STDIN_BYTES {
        return Err((
            EXIT_PERMANENT_REJECTION,
            "stdin envelope exceeds maximum allowed size".into(),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        (
            EXIT_PERMANENT_REJECTION,
            "stdin envelope is not valid UTF-8".into(),
        )
    })
}

fn usage() -> String {
    "usage: cua-bootstrap <early --adapter aliyun-ecs | vminit --stdin | launch-spacesd | tscon-recover | expire-check | --version>"
        .to_string()
}

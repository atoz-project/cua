// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Hermetic contract tests for accelerated Alibaba Cloud ECS Windows
//! bootstrap selection, generation, validation, redaction, and rollback.
#![cfg(feature = "aliyun-ecs")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use cua_byoc::RelayAccess;
use cua_byoc::aliyun_ecs::{AliyunEcs, TokenStore};
use cua_byoc::api::{CloudApi, Target};
use cua_byoc::model::{
    self, Connection, ProvisionSpec, ROLE_HOST, WindowsBootstrapMode, WindowsDiskMode,
};
use cua_byoc::testing::fake_aliyun::{
    FakeDiskDeviceMapping, FakeImage, FakeVSwitch, FakeVpc, start_fake,
};
use cua_host::testing::FakeRelay;
use cua_sandbox_core::byoc::{ConnectRequest, DETAIL_RELAY_MACHINE, RelayMode};
use cua_sandbox_core::placement::{Kind, Runtime};
use cua_sandbox_core::{CreateOptions, Error, ProviderKind, Sandboxes, Status};
use cua_spacesd_client::testing::{MockAuth, MockServer};
use tracing::instrument::WithSubscriber as _;

fn conn(api: &AliyunEcs) -> Connection {
    api.resolve(&Target {
        provider: "aliyun-ecs".into(),
        region: Some("cn-hangzhou".into()),
        ..Default::default()
    })
    .unwrap()
}

fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn system_only_mapping() -> Vec<FakeDiskDeviceMapping> {
    vec![FakeDiskDeviceMapping {
        device: "/dev/xvda".into(),
        size_gb: 60,
        disk_type: "system".into(),
    }]
}

fn private_win_image(id: &str, image_tags: BTreeMap<String, String>) -> FakeImage {
    FakeImage {
        image_id: id.into(),
        image_name: id.into(),
        os_type: "windows".into(),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "self".into(),
        creation_time: "2026-12-22T00:00:00Z".into(),
        size_gb: 60,
        is_public: Some(false),
        tags: image_tags,
        ..Default::default()
    }
}

fn accepted_ecs_v1_tags(disk: Option<&str>) -> BTreeMap<String, String> {
    let mut t = tags(&[
        ("cr-cua-bootstrap", "ecs-v1"),
        ("cr-scenario", "cua"),
        ("cr-session-mode", "prewarmed-autologon"),
        ("cr-status", "accepted"),
        ("cr-cold-boot-verified", "true"),
    ]);
    if let Some(d) = disk {
        t.insert("cr-cua-disk".into(), d.into());
    }
    t
}

fn read_dir_text(dir: &std::path::Path) -> String {
    let mut out = String::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                out.push_str(&text);
                out.push('\n');
            }
        }
    }
    out
}

fn assert_password_absent_from_envelope(pw: &str, ud: &str, cfg: &cua_bootstrap::Config) {
    let pw_b64 = base64::engine::general_purpose::STANDARD.encode(pw.as_bytes());
    let cfg_json = serde_json::to_string(cfg).unwrap();
    assert!(
        !ud.contains(pw) && !ud.contains(&pw_b64),
        "deploy password must never appear in accelerated UserData"
    );
    assert!(
        !cfg_json.contains(pw) && !cfg_json.contains(&pw_b64),
        "deploy password must never appear in accelerated Config"
    );
}

fn decode_b64(s: &str) -> String {
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .expect("valid base64 UserData"),
    )
    .expect("valid UTF-8 UserData")
}

fn run_instance_tags(params: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    (1..=16)
        .filter_map(|i| {
            let k = params.get(&format!("Tag.{i}.Key"))?;
            let v = params.get(&format!("Tag.{i}.Value"))?;
            Some((k.clone(), v.clone()))
        })
        .collect()
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl LogBuf {
    fn read(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn trace_capture() -> (LogBuf, impl tracing::Subscriber + Send + Sync) {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(std::io::sink)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
    });
    let buf = LogBuf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .finish();
    (buf, sub)
}

fn extract_envelope_b64(user_data: &str) -> String {
    let lines: Vec<&str> = user_data
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let begin = lines
        .iter()
        .position(|&l| l == cua_bootstrap::ENVELOPE_BEGIN)
        .expect("begin sentinel");
    let end = lines
        .iter()
        .position(|&l| l == cua_bootstrap::ENVELOPE_END)
        .expect("end sentinel");
    lines[begin + 2..end].concat()
}

fn wrap_columns(s: &str, width: usize) -> String {
    s.as_bytes()
        .chunks(width)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[path = "../support/aliyun_early_guest.rs"]
mod early_guest;

mod create;
mod early_windows_bootstrap;
mod policy;
mod provision;
mod readiness;

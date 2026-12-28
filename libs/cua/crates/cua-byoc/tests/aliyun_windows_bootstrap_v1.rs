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
        ("cr-status", "accepted"),
        ("cr-cold-boot-verified", "true"),
    ]);
    if let Some(d) = disk {
        t.insert("cr-cua-disk".into(), d.into());
    }
    t
}

#[tokio::test]
async fn image_selection_classifies_ordinary_accepted_ecs_v1_and_fails_closed_on_invalid_tags() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();

    {
        let mut f = s.lock().unwrap();
        // 1. Ordinary custom Windows image without cr-cua-bootstrap (even with other cr-* tags).
        f.add_image(private_win_image("m-ordinary-plain", BTreeMap::new()));
        f.add_image(private_win_image(
            "m-ordinary-accepted-no-cap",
            tags(&[("cr-status", "accepted"), ("cr-cold-boot-verified", "true")]),
        ));

        // 2. Valid accepted private ECS v1 accelerated images.
        f.add_image(private_win_image(
            "m-accel-default-disk",
            accepted_ecs_v1_tags(None),
        ));
        f.add_image(private_win_image(
            "m-accel-standard-disk",
            accepted_ecs_v1_tags(Some("standard")),
        ));
        let mut sys_only = private_win_image(
            "m-accel-system-only-disk",
            accepted_ecs_v1_tags(Some("system-only")),
        );
        sys_only.disk_device_mappings = Some(system_only_mapping());
        f.add_image(sys_only);

        // system-only with missing, empty, unknown, or attached-disk DiskDeviceMappings must fail closed.
        for (id, mappings) in [
            ("m-sysonly-missing-layout", None),
            ("m-sysonly-empty-layout", Some(vec![])),
            (
                "m-sysonly-attached-data-disk",
                Some(vec![
                    FakeDiskDeviceMapping {
                        device: "/dev/xvda".into(),
                        size_gb: 60,
                        disk_type: "system".into(),
                    },
                    FakeDiskDeviceMapping {
                        device: "/dev/xvdb".into(),
                        size_gb: 40,
                        disk_type: "data".into(),
                    },
                ]),
            ),
            (
                "m-sysonly-data-only",
                Some(vec![FakeDiskDeviceMapping {
                    device: "/dev/xvdb".into(),
                    size_gb: 40,
                    disk_type: "data".into(),
                }]),
            ),
            (
                "m-sysonly-missing-type",
                Some(vec![FakeDiskDeviceMapping {
                    device: "/dev/xvda".into(),
                    size_gb: 60,
                    disk_type: String::new(),
                }]),
            ),
            (
                "m-sysonly-unknown-type",
                Some(vec![FakeDiskDeviceMapping {
                    device: "/dev/xvda".into(),
                    size_gb: 60,
                    disk_type: "ephemeral".into(),
                }]),
            ),
            (
                "m-sysonly-two-system-disks",
                Some(vec![
                    FakeDiskDeviceMapping {
                        device: "/dev/xvda".into(),
                        size_gb: 60,
                        disk_type: "system".into(),
                    },
                    FakeDiskDeviceMapping {
                        device: "/dev/xvdb".into(),
                        size_gb: 60,
                        disk_type: "system".into(),
                    },
                ]),
            ),
        ] {
            let mut img = private_win_image(id, accepted_ecs_v1_tags(Some("system-only")));
            img.disk_device_mappings = mappings;
            f.add_image(img);
        }

        // 3. Invalid / fail-closed tagged images.
        for (id, t) in [
            (
                "m-bad-cap-v2",
                tags(&[
                    ("cr-cua-bootstrap", "ecs-v2"),
                    ("cr-status", "accepted"),
                    ("cr-cold-boot-verified", "true"),
                ]),
            ),
            (
                "m-bad-cap-empty",
                tags(&[
                    ("cr-cua-bootstrap", ""),
                    ("cr-status", "accepted"),
                    ("cr-cold-boot-verified", "true"),
                ]),
            ),
            (
                "m-bad-status-missing",
                tags(&[
                    ("cr-cua-bootstrap", "ecs-v1"),
                    ("cr-cold-boot-verified", "true"),
                ]),
            ),
            (
                "m-bad-status-candidate",
                tags(&[
                    ("cr-cua-bootstrap", "ecs-v1"),
                    ("cr-status", "candidate"),
                    ("cr-cold-boot-verified", "true"),
                ]),
            ),
            (
                "m-bad-cold-boot-missing",
                tags(&[("cr-cua-bootstrap", "ecs-v1"), ("cr-status", "accepted")]),
            ),
            (
                "m-bad-cold-boot-false",
                tags(&[
                    ("cr-cua-bootstrap", "ecs-v1"),
                    ("cr-status", "accepted"),
                    ("cr-cold-boot-verified", "false"),
                ]),
            ),
            (
                "m-bad-disk-unknown",
                accepted_ecs_v1_tags(Some("data-disk")),
            ),
        ] {
            f.add_image(private_win_image(id, t));
        }

        // Non-private owners or IsPublic=true with valid tags must fail closed.
        for (id, owner, is_public) in [
            ("m-shared-others", "others", Some(false)),
            ("m-marketplace", "marketplace", Some(false)),
            ("m-system-tagged", "system", Some(true)),
            ("m-owner-empty", "", Some(false)),
            ("m-self-but-public", "self", Some(true)),
        ] {
            let mut img = private_win_image(id, accepted_ecs_v1_tags(None));
            img.owner_alias = owner.into();
            img.is_public = is_public;
            f.add_image(img);
        }

        // Non-Windows image carrying cr-cua-bootstrap must fail closed.
        f.add_image(FakeImage {
            image_id: "m-linux-tagged".into(),
            image_name: "m-linux-tagged".into(),
            os_type: "linux".into(),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "self".into(),
            size_gb: 40,
            is_public: Some(false),
            tags: accepted_ecs_v1_tags(None),
            ..Default::default()
        });
    }

    let c = conn(&api);

    // Ordinary images (without cr-cua-bootstrap) resolve to Standard.
    for id in ["m-ordinary-plain", "m-ordinary-accepted-no-cap"] {
        let img = api.validate_image_id(&c, id, "windows").await.unwrap();
        assert_eq!(img.bootstrap, WindowsBootstrapMode::Standard, "{id}");
    }

    // Official fallback always resolves to Standard.
    let official = api
        .resolve_image_id(
            &c,
            &ProvisionSpec {
                family: "windows".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(official.source, "official-fallback");
    assert_eq!(official.bootstrap, WindowsBootstrapMode::Standard);

    // Explicitly requested accepted private images select AliyunEcsV1 via per-create and connection default.
    let img_default = api
        .resolve_image_id(
            &c,
            &ProvisionSpec {
                family: "windows".into(),
                cloud_image_id: Some("m-accel-default-disk".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(img_default.source, "per-create");
    assert_eq!(
        img_default.bootstrap,
        WindowsBootstrapMode::AliyunEcsV1 {
            disk_mode: WindowsDiskMode::Standard
        }
    );

    let mut conn_def = c.clone();
    conn_def.windows_image_id = Some("m-accel-standard-disk".into());
    let img_std = api
        .resolve_image_id(
            &conn_def,
            &ProvisionSpec {
                family: "windows".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(img_std.source, "connection-default");
    assert_eq!(
        img_std.bootstrap,
        WindowsBootstrapMode::AliyunEcsV1 {
            disk_mode: WindowsDiskMode::Standard
        }
    );

    let img_sys = api
        .resolve_image_id(
            &c,
            &ProvisionSpec {
                family: "windows".into(),
                cloud_image_id: Some("m-accel-system-only-disk".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        img_sys.bootstrap,
        WindowsBootstrapMode::AliyunEcsV1 {
            disk_mode: WindowsDiskMode::SystemOnly
        }
    );

    // Every invalid / unaccepted / non-private tagged image must fail closed with InvalidArgument.
    for (id, want_substr) in [
        ("m-bad-cap-v2", "cr-cua-bootstrap"),
        ("m-bad-cap-empty", "cr-cua-bootstrap"),
        ("m-bad-status-missing", "cr-status"),
        ("m-bad-status-candidate", "cr-status"),
        ("m-bad-cold-boot-missing", "cr-cold-boot-verified"),
        ("m-bad-cold-boot-false", "cr-cold-boot-verified"),
        ("m-bad-disk-unknown", "cr-cua-disk"),
        ("m-sysonly-missing-layout", "diskdevicemappings"),
        ("m-sysonly-empty-layout", "diskdevicemappings"),
        ("m-sysonly-attached-data-disk", "diskdevicemappings"),
        ("m-sysonly-data-only", "diskdevicemappings"),
        ("m-sysonly-missing-type", "type"),
        ("m-sysonly-unknown-type", "diskdevicemappings"),
        ("m-sysonly-two-system-disks", "diskdevicemappings"),
        ("m-shared-others", "private"),
        ("m-marketplace", "private"),
        ("m-system-tagged", "private"),
        ("m-owner-empty", "private"),
        ("m-self-but-public", "private"),
    ] {
        let err = api
            .validate_image_id(&c, id, "windows")
            .await
            .expect_err(&format!("{id} must fail closed"));
        assert!(
            matches!(err, Error::InvalidArgument(_)),
            "{id}: expected InvalidArgument, got {err:?}"
        );
        assert!(
            err.to_string().to_ascii_lowercase().contains(want_substr),
            "{id}: error {err:?} should mention {want_substr:?}"
        );
    }

    let linux_err = api
        .validate_image_id(&c, "m-linux-tagged", "linux")
        .await
        .expect_err("Linux image with cr-cua-bootstrap must fail closed");
    assert!(
        matches!(linux_err, Error::InvalidArgument(_)),
        "expected InvalidArgument, got {linux_err:?}"
    );
}

#[tokio::test]
async fn preflight_and_create_reject_non_private_non_isolated_or_infinite_ttl_accelerated_contracts()
 {
    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "static-validate-secret-001";
    relay.add_static_token(static_tok);
    relay.set_account_auth(false);

    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.add_image(private_win_image(
            "m-accel-ok",
            accepted_ecs_v1_tags(Some("standard")),
        ));
        f.add_image(private_win_image(
            "m-accel-unaccepted",
            tags(&[
                ("cr-cua-bootstrap", "ecs-v1"),
                ("cr-status", "candidate"),
                ("cr-cold-boot-verified", "true"),
            ]),
        ));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api.clone()],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    let clouds = sandboxes.clouds().unwrap();

    // 1. Preflight test rejects unaccepted accelerated windows_image_id.
    let report_unacc = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            no_public_ip: true,
            windows_image_id: Some("m-accel-unaccepted".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!report_unacc.ok, "{:?}", report_unacc.checks);
    assert!(
        report_unacc
            .checks
            .iter()
            .any(|c| c.name == "windows_image" && !c.ok && c.detail.contains("cr-status")),
        "{:?}",
        report_unacc.checks
    );

    // 2. Preflight test rejects accepted accelerated windows_image_id when public IP is enabled.
    let report_pub = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            no_public_ip: false,
            windows_image_id: Some("m-accel-ok".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!report_pub.ok, "{:?}", report_pub.checks);
    assert!(
        report_pub
            .checks
            .iter()
            .any(|c| c.name == "windows_image" && !c.ok && c.detail.contains("--no-public-ip")),
        "{:?}",
        report_pub.checks
    );

    // 3. Connect WITHOUT --no-public-ip (no default windows_image_id), then pass per-create
    //    --cloud-image-id m-accel-ok: create must fail closed BEFORE any cloud or relay mutations.
    clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                no_public_ip: false,
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    s.lock().unwrap().calls.clear();

    let mut o_pub = CreateOptions::new(ProviderKind::Contrib, "windows");
    o_pub.contrib = Some("aliyun-ecs".into());
    o_pub.name = Some("accel-public-refused".into());
    o_pub.os = "windows".into();
    o_pub.cloud_image_id = Some("m-accel-ok".into());
    let err_pub = sandboxes.create(o_pub).await.unwrap_err();
    assert!(matches!(err_pub, Error::InvalidArgument(_)), "{err_pub:?}");
    assert!(err_pub.to_string().contains("--no-public-ip"), "{err_pub}");
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    assert!(s.lock().unwrap().vpcs.is_empty());
    assert!(
        cua_byoc::Store::new(home.path())
            .resources()
            .unwrap()
            .is_empty()
    );

    // 4. Connect WITH --no-public-ip + --windows-image-id m-accel-ok and ttl_hours=0:
    //    connect passes (per-create --ttl may supply a finite TTL), but create with no TTL
    //    or explicit ttl=0 MUST fail closed before provisioning.
    clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-ok".into()),
                ..Default::default()
            },
            ttl_hours: Some(0),
            ..Default::default()
        })
        .await
        .unwrap();
    s.lock().unwrap().calls.clear();

    let mut o_conn_zero_ttl = CreateOptions::new(ProviderKind::Contrib, "windows");
    o_conn_zero_ttl.contrib = Some("aliyun-ecs".into());
    o_conn_zero_ttl.name = Some("accel-zero-ttl-conn".into());
    o_conn_zero_ttl.os = "windows".into();
    let err_ttl_conn = sandboxes.create(o_conn_zero_ttl).await.unwrap_err();
    assert!(
        matches!(err_ttl_conn, Error::InvalidArgument(_)),
        "{err_ttl_conn:?}"
    );
    assert!(
        err_ttl_conn
            .to_string()
            .to_ascii_lowercase()
            .contains("ttl"),
        "{err_ttl_conn}"
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);

    let mut o_explicit_zero_ttl = CreateOptions::new(ProviderKind::Contrib, "windows");
    o_explicit_zero_ttl.contrib = Some("aliyun-ecs".into());
    o_explicit_zero_ttl.name = Some("accel-zero-ttl-explicit".into());
    o_explicit_zero_ttl.os = "windows".into();
    o_explicit_zero_ttl.ttl = Some(Duration::ZERO);
    let err_ttl_exp = sandboxes.create(o_explicit_zero_ttl).await.unwrap_err();
    assert!(
        matches!(err_ttl_exp, Error::InvalidArgument(_)),
        "{err_ttl_exp:?}"
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);

    // 5. Direct CloudApi::prepare_provision and provision enforce isolation (no pool host,
    //    no peer_ports), require a fresh deploy password, and never leak secrets/UserData in errors.
    let mut c_priv = conn(&api);
    c_priv.no_public_ip = true;

    let host_spec = ProvisionSpec {
        name: "cua-aliyun-ecs-host1".into(),
        family: "windows".into(),
        runtime: "native".into(),
        role: ROLE_HOST.into(),
        ttl_secs: 3600,
        cloud_image_id: Some("m-accel-ok".into()),
        ..Default::default()
    };
    let err_host = api
        .prepare_provision(&c_priv, &host_spec)
        .await
        .unwrap_err();
    assert!(
        matches!(err_host, Error::InvalidArgument(_)),
        "{err_host:?}"
    );

    let peer_spec = ProvisionSpec {
        name: "cua-aliyun-ecs-peer1".into(),
        family: "windows".into(),
        runtime: "native".into(),
        peer_ports: Some((10000, 10010)),
        ttl_secs: 3600,
        cloud_image_id: Some("m-accel-ok".into()),
        ..Default::default()
    };
    let err_peer = api
        .prepare_provision(&c_priv, &peer_spec)
        .await
        .unwrap_err();
    assert!(
        matches!(err_peer, Error::InvalidArgument(_)),
        "{err_peer:?}"
    );

    let raw_secret_ud = "RAW_SECRET_PAYLOAD_SHOULD_NEVER_LEAK_999";
    let mut pw_spec = ProvisionSpec {
        name: "cua-aliyun-ecs-pw1".into(),
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 3600,
        cloud_image_id: Some("m-accel-ok".into()),
        desktop_password: None,
        user_data: raw_secret_ud.into(),
        tags: model::tags("owner-1", "sb", "cloud-1", model::now() + 3600),
        ..Default::default()
    };
    let err_missing_pw = api.provision(&c_priv, &pw_spec).await.unwrap_err();
    assert!(
        matches!(err_missing_pw, Error::InvalidArgument(_)),
        "{err_missing_pw:?}"
    );
    assert!(
        !err_missing_pw.to_string().contains(raw_secret_ud),
        "error must not leak raw UserData: {err_missing_pw}"
    );

    pw_spec.desktop_password = Some("FreshDeployPass!1234".into());
    let err_bad_ud = api.provision(&c_priv, &pw_spec).await.unwrap_err();
    assert!(
        matches!(err_bad_ud, Error::InvalidArgument(_)),
        "{err_bad_ud:?}"
    );
    assert!(
        !err_bad_ud.to_string().contains("FreshDeployPass!1234")
            && !err_bad_ud.to_string().contains(raw_secret_ud),
        "error must not leak deploy password or raw UserData: {err_bad_ud}"
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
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

#[tokio::test]
async fn accelerated_static_and_account_create_emit_v1_envelope_with_fresh_deploy_password_only_on_provider_call()
 {
    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "static-accel-secret-token-4242";
    relay.add_static_token(static_tok);
    relay.set_account_auth(false);
    let mock_spacesd = MockServer::start(MockAuth::default()).await;

    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-snat-1".into(),
            region_id: "cn-hangzhou".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/16".into(),
            vpc_name: "snat-vpc".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-snat-1".into(),
            vpc_id: "vpc-snat-1".into(),
            region_id: "cn-hangzhou".into(),
            zone_id: "cn-hangzhou-h".into(),
            status: "Available".into(),
            cidr_block: "10.30.1.0/24".into(),
            available_ip_address_count: Some(128),
            ..Default::default()
        });
        f.add_image(private_win_image(
            "m-accel-static",
            accepted_ecs_v1_tags(Some("standard")),
        ));
        f.add_image(private_win_image(
            "m-ordinary-stock",
            tags(&[("cr-status", "accepted"), ("cr-cold-boot-verified", "true")]),
        ));

        let relay_hook = relay.clone();
        let mock_url = mock_spacesd.url();
        f.on_run_instance = Some(Arc::new(move |_id, params| {
            let ud = decode_b64(params.get("UserData").unwrap());
            let run_tags = run_instance_tags(params);
            let mid = run_tags.get(model::tag::MACHINE).unwrap();
            let env_tok = if let Ok(Some(cfg)) = cua_bootstrap::Config::parse_user_data(&ud) {
                cfg.env.get("CUA_ENV_TOKEN").cloned()
            } else {
                cua_byoc::testing::fake_aliyun::decode_ps_puts(&ud)
                    .get("env-token")
                    .cloned()
            };
            relay_hook.tunnel(mid, &mock_url);
            relay_hook.set_static_online(mid, true, env_tok.as_deref());
        }));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api.clone()],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    let clouds = sandboxes.clouds().unwrap();

    clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                vpc_id: Some("vpc-snat-1".into()),
                vswitch_id: Some("vsw-snat-1".into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-static".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    s.lock().unwrap().calls.clear();

    let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts.contrib = Some("aliyun-ecs".into());
    opts.name = Some("win-accel-1".into());
    opts.os = "windows".into();
    opts.ttl = Some(Duration::from_secs(3600));
    opts.env.insert("APP_MODE".into(), "bench".into());

    let sb = sandboxes.create(opts).await.unwrap();
    assert_eq!(sb.placement(), (Kind::Vm, Runtime::Other("native".into())));

    let (run_call, describe_images_count) = {
        let f = s.lock().unwrap();
        let run = f
            .calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .clone();
        (run, f.count_calls("DescribeImages"))
    };
    assert_eq!(
        describe_images_count, 1,
        "single-pass prepare_provision must call DescribeImages once"
    );
    assert_eq!(
        run_call.params.get("ImageId").map(String::as_str),
        Some("m-accel-static")
    );
    assert_eq!(
        run_call
            .params
            .get("InternetMaxBandwidthOut")
            .map(String::as_str),
        Some("0")
    );
    assert!(
        !run_call.params.contains_key("InternetChargeType"),
        "private instance must not request public traffic billing"
    );
    let deploy_pw_1 = run_call
        .params
        .get("Password")
        .expect("accelerated ECS RunInstances must preserve fresh Deploy Account Password");
    assert!(
        deploy_pw_1.len() >= 16,
        "fresh deploy password must be strong: len={}",
        deploy_pw_1.len()
    );
    assert!(
        run_call.params.contains_key("AutoReleaseTime"),
        "accelerated instance must carry finite AutoReleaseTime"
    );
    assert!(
        !run_call.params.keys().any(|k| k.starts_with("DataDisk")),
        "direct RunInstances must remain system disk only: {:?}",
        run_call.params.keys().collect::<Vec<_>>()
    );

    let ud = decode_b64(run_call.params.get("UserData").unwrap());
    assert!(ud.starts_with("[powershell]\n"), "{ud}");
    assert!(
        ud.len() <= cua_bootstrap::MAX_USER_DATA_BYTES,
        "rendered UserData {} exceeds {} byte ceiling",
        ud.len(),
        cua_bootstrap::MAX_USER_DATA_BYTES
    );
    assert!(
        !ud.contains(static_tok),
        "raw machine_token must not appear in plaintext UserData"
    );
    assert!(
        !ud.contains("AutoAdminLogon") && !ud.contains("net.exe user") && !ud.contains("wts.cs"),
        "accelerated image must not receive stock PowerShell script"
    );

    let parsed = cua_bootstrap::Config::parse_user_data_at(&ud, model::now())
        .expect("v1 envelope must parse cleanly")
        .expect("v1 envelope must be present");
    assert_password_absent_from_envelope(deploy_pw_1, &ud, &parsed);
    let persisted = read_dir_text(home.path());
    assert!(
        !persisted.contains(deploy_pw_1),
        "deploy password must never be persisted to Cua home records or logs"
    );

    // Second accelerated create gets a distinct fresh per-run random Deploy Account Password.
    let mut opts_2 = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_2.contrib = Some("aliyun-ecs".into());
    opts_2.name = Some("win-accel-2".into());
    opts_2.os = "windows".into();
    opts_2.ttl = Some(Duration::from_secs(3600));
    sandboxes.create(opts_2).await.unwrap();
    let run_call_2 = {
        let f = s.lock().unwrap();
        f.calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .clone()
    };
    let deploy_pw_2 = run_call_2
        .params
        .get("Password")
        .expect("second accelerated create must also send fresh Deploy Account Password");
    assert!(deploy_pw_2.len() >= 16);
    assert_ne!(
        deploy_pw_1, deploy_pw_2,
        "each accelerated instance must receive a distinct random Deploy Account Password"
    );
    let ud_2 = decode_b64(run_call_2.params.get("UserData").unwrap());
    let parsed_2 = cua_bootstrap::Config::parse_user_data_at(&ud_2, model::now())
        .unwrap()
        .unwrap();
    assert_password_absent_from_envelope(deploy_pw_2, &ud_2, &parsed_2);
    assert!(
        !read_dir_text(home.path()).contains(deploy_pw_2),
        "second deploy password must never be persisted"
    );
    sandboxes.delete("win-accel-2").await.unwrap();
    let run_tags = run_instance_tags(&run_call.params);
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.provider, "aliyun-ecs");
    assert_eq!(parsed.machine_id, run_tags[model::tag::MACHINE]);
    assert_eq!(
        parsed.machine_id,
        sb.provider_details()[DETAIL_RELAY_MACHINE]
    );
    assert_eq!(parsed.relay_url, relay.url);
    assert_eq!(parsed.machine_token, static_tok);
    assert!(parsed.jwks_json.is_empty());
    let policy: serde_json::Value = serde_json::from_str(&parsed.policy_json).unwrap();
    assert!(policy.get("owner").is_none());
    assert_eq!(
        parsed.env.get("APP_MODE").map(String::as_str),
        Some("bench")
    );
    let env_tok = parsed
        .env
        .get("CUA_ENV_TOKEN")
        .expect("Static Relay CUA_ENV_TOKEN must be in Config.env");
    assert!(!env_tok.is_empty() && !ud.contains(env_tok));
    assert!(parsed.expires > 0);
    assert_eq!(parsed.expires, model::tag_expires(&run_tags));

    // Client connects through Static Relay and lifecycle operations work.
    sb.spacesd().await.unwrap().health().await.unwrap();
    sandboxes.suspend("win-accel-1").await.unwrap();
    sandboxes.resume("win-accel-1").await.unwrap();
    assert_eq!(
        sandboxes.get("win-accel-1").await.unwrap().status,
        Status::Running
    );
    sandboxes.delete("win-accel-1").await.unwrap();
    assert!(s.lock().unwrap().instances.is_empty());

    // Stock ordinary Windows image on the same connection keeps existing PowerShell path & Password.
    let mut opts_stock = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_stock.contrib = Some("aliyun-ecs".into());
    opts_stock.name = Some("win-stock-1".into());
    opts_stock.os = "windows".into();
    opts_stock.cloud_image_id = Some("m-ordinary-stock".into());
    opts_stock.ttl = Some(Duration::ZERO);
    sandboxes.create(opts_stock).await.unwrap();
    let stock_run = {
        let f = s.lock().unwrap();
        f.calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .clone()
    };
    assert!(
        stock_run.params.contains_key("Password"),
        "ordinary Windows image keeps stock Password behavior"
    );
    assert!(
        !stock_run.params.contains_key("AutoReleaseTime"),
        "ordinary Windows image keeps ttl=0 behavior"
    );
    let stock_ud = decode_b64(stock_run.params.get("UserData").unwrap());
    assert!(
        cua_bootstrap::Config::parse_user_data(&stock_ud)
            .unwrap()
            .is_none(),
        "ordinary Windows image must not emit v1 bootstrap envelope"
    );
    assert!(stock_ud.contains("wts.cs") && stock_ud.contains("AutoAdminLogon"));
    sandboxes.delete("win-stock-1").await.unwrap();

    // Oversized Config (env > 16 KiB) fails closed BEFORE provisioning & cleans up Static Relay env_token.
    s.lock().unwrap().calls.clear();
    let mut opts_big = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_big.contrib = Some("aliyun-ecs".into());
    opts_big.name = Some("win-accel-oversize".into());
    opts_big.os = "windows".into();
    opts_big.ttl = Some(Duration::from_secs(3600));
    let secret_blob = "SECRET_OVERSIZE_ENV_VALUE_".repeat(800);
    opts_big
        .env
        .insert("HUGE_SECRET".into(), secret_blob.clone());
    let err_big = sandboxes.create(opts_big).await.unwrap_err();
    assert!(matches!(err_big, Error::InvalidArgument(_)), "{err_big:?}");
    assert!(
        !err_big.to_string().contains("SECRET_OVERSIZE_ENV_VALUE_")
            && !err_big.to_string().contains(static_tok),
        "oversized config error must not leak secrets or raw UserData: {err_big}"
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    assert!(
        cua_byoc::Store::new(home.path())
            .resources()
            .unwrap()
            .into_iter()
            .all(|r| r.resource_type != "instance" && r.sandbox != "aliyun-ecs:win-accel-oversize"),
        "failed UserData generation must not leave pending instance records"
    );
    let env_tokens_secret = cua_auth::Store::File(home.path().join("credentials.json"))
        .load_secret("byoc-env-tokens-aliyun-ecs")
        .unwrap();
    assert!(
        env_tokens_secret.is_none(),
        "failed UserData generation must remove minted Static Relay env_token"
    );

    // Account Relay Mode + cr-cua-disk=system-only + Cua isolated VPC (--no-public-ip).
    let home_acct = tempfile::tempdir().unwrap();
    let relay_acct = Arc::new(FakeRelay::start().await);
    relay_acct.add_account("acct-tok", "user-accel", Some("accel@example.com"));
    let (api_acct, s_acct, _) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s_acct.lock().unwrap();
        let mut sys_img =
            private_win_image("m-accel-sysonly", accepted_ecs_v1_tags(Some("system-only")));
        sys_img.disk_device_mappings = Some(system_only_mapping());
        f.add_image(sys_img);
        let relay_hook = relay_acct.clone();
        let mock_url = mock_spacesd.url();
        f.on_run_instance = Some(Arc::new(move |_id, params| {
            let ud = decode_b64(params.get("UserData").unwrap());
            let cfg = cua_bootstrap::Config::parse_user_data(&ud)
                .unwrap()
                .expect("expected v1 bootstrap envelope");
            relay_hook.tunnel(&cfg.machine_id, &mock_url);
            relay_hook.set_online(&cfg.machine_id, true, "0.16.5");
        }));
    }
    let sbxs_acct = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home_acct.path().join("sandboxes")),
        home_acct.path(),
        vec![api_acct],
        RelayAccess::new(
            relay_acct.url.clone(),
            Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
        ),
    )
    .build();
    sbxs_acct
        .clouds()
        .unwrap()
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-sysonly".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();

    let mut opts_acct = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_acct.contrib = Some("aliyun-ecs".into());
    opts_acct.name = Some("win-accel-acct".into());
    opts_acct.os = "windows".into();
    let sb_acct = sbxs_acct.create(opts_acct).await.unwrap();
    let acct_run = {
        let f = s_acct.lock().unwrap();
        f.calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .clone()
    };
    let acct_pw = acct_run
        .params
        .get("Password")
        .expect("Account Relay accelerated create must preserve fresh Deploy Account Password");
    assert!(acct_pw.len() >= 16);
    assert!(!acct_run.params.keys().any(|k| k.starts_with("DataDisk")));
    let acct_ud = decode_b64(acct_run.params.get("UserData").unwrap());
    let acct_cfg = cua_bootstrap::Config::parse_user_data_at(&acct_ud, model::now())
        .unwrap()
        .unwrap();
    assert_password_absent_from_envelope(acct_pw, &acct_ud, &acct_cfg);
    assert!(
        !read_dir_text(home_acct.path()).contains(acct_pw),
        "Account Relay deploy password must never be persisted"
    );
    assert!(!acct_cfg.jwks_json.trim().is_empty());
    assert!(
        !acct_ud.contains(&acct_cfg.machine_token) && !acct_ud.contains(&acct_cfg.jwks_json),
        "Account Relay secrets must not appear in plaintext UserData"
    );
    if let Some(tok) = acct_cfg.env.get("CUA_ENV_TOKEN") {
        assert!(
            !acct_ud.contains(tok),
            "CUA_ENV_TOKEN must not appear in plaintext UserData"
        );
    }
    let acct_policy: serde_json::Value = serde_json::from_str(&acct_cfg.policy_json).unwrap();
    assert_eq!(acct_policy["owner"], "user-accel");
    assert_eq!(
        acct_cfg.machine_id,
        sb_acct.provider_details()[DETAIL_RELAY_MACHINE]
    );
    sbxs_acct.delete("win-accel-acct").await.unwrap();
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

#[tokio::test]
async fn accelerated_static_transient_stopped_recovers_and_persistent_stopped_redacts_wrapped_userdata()
 {
    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "static-accel-redaction-secret-9001";
    relay.add_static_token(static_tok);
    relay.set_account_auth(false);
    let mock_spacesd = MockServer::start(MockAuth::default()).await;

    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.add_image(private_win_image(
            "m-accel-redact",
            accepted_ecs_v1_tags(Some("standard")),
        ));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api.clone()],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    sandboxes
        .clouds()
        .unwrap()
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-redact".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();

    // 1. Transient first Stopped report on accelerated Windows Static Relay launch must recover.
    let captured_ud: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_env_tok: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_pw: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let relay = relay.clone();
        let mock_url = mock_spacesd.url();
        let cloud = Arc::downgrade(&s);
        let cap_ud = captured_ud.clone();
        let cap_env = captured_env_tok.clone();
        let cap_pw = captured_pw.clone();
        let mut f = s.lock().unwrap();
        f.on_run_instance = Some(Arc::new(move |id, params| {
            let ud = decode_b64(params.get("UserData").unwrap());
            let cfg = cua_bootstrap::Config::parse_user_data(&ud)
                .unwrap()
                .unwrap();
            let env_tok = cfg.env.get("CUA_ENV_TOKEN").cloned().unwrap();
            let pw = params.get("Password").cloned().unwrap_or_default();
            *cap_ud.lock().unwrap() = Some(ud);
            *cap_env.lock().unwrap() = Some(env_tok.clone());
            *cap_pw.lock().unwrap() = Some(pw);

            let cloud = cloud.upgrade().unwrap();
            let id = id.to_owned();
            let start = {
                let mut f = cloud.lock().unwrap();
                f.instances.get_mut(&id).unwrap().status = "Stopped".into();
                f.calls.len()
            };
            let relay = relay.clone();
            let mock_url = mock_url.clone();
            let mid = cfg.machine_id;
            tokio::spawn(async move {
                loop {
                    {
                        let mut f = cloud.lock().unwrap();
                        if f.calls[start..]
                            .iter()
                            .filter(|c| c.action == "DescribeInstances")
                            .count()
                            >= 2
                        {
                            f.instances.get_mut(&id).unwrap().status = "Running".into();
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                relay.tunnel(&mid, &mock_url);
                relay.set_static_online(&mid, true, Some(&env_tok));
            });
        }));
    }

    let (trace_buf, trace_sub) = trace_capture();
    let mut o_ok = CreateOptions::new(ProviderKind::Contrib, "windows");
    o_ok.contrib = Some("aliyun-ecs".into());
    o_ok.name = Some("win-accel-transient-stop".into());
    o_ok.os = "windows".into();
    o_ok.ttl = Some(Duration::from_secs(3600));
    let _sb = tokio::time::timeout(
        Duration::from_secs(15),
        async {
            tracing::callsite::rebuild_interest_cache();
            sandboxes.create(o_ok).await
        }
        .with_subscriber(trace_sub),
    )
    .await
    .expect("transient Stopped on accelerated Windows Static Relay must recover")
    .unwrap();

    let trace_logs = trace_buf.read();
    let ok_ud = captured_ud.lock().unwrap().take().unwrap();
    let ok_env_tok = captured_env_tok.lock().unwrap().take().unwrap();
    let ok_pw = captured_pw.lock().unwrap().take().unwrap();
    let ok_b64 = extract_envelope_b64(&ok_ud);
    assert!(
        ok_pw.len() >= 16,
        "accelerated launch must pass fresh Deploy Account Password to RunInstances"
    );
    assert!(
        trace_logs.contains("bootstrap_mode=\"ecs-v1\""),
        "expected bootstrap_mode milestone in logs:\n{trace_logs}"
    );
    assert!(
        trace_logs.contains("alive_deferred"),
        "expected transient Stopped deferral milestone in logs:\n{trace_logs}"
    );
    for secret in [
        static_tok,
        ok_env_tok.as_str(),
        ok_pw.as_str(),
        cua_bootstrap::ENVELOPE_BEGIN,
        &ok_b64[..32],
    ] {
        assert!(
            !trace_logs.contains(secret),
            "tracing logs leaked {secret:?}:\n{trace_logs}"
        );
    }
    assert!(
        !read_dir_text(home.path()).contains(&ok_pw),
        "deploy password must never be written into Cua home state or audit"
    );
    sandboxes.delete("win-accel-transient-stop").await.unwrap();

    // 2. Persistent Stopped must roll back and redact raw + 80-col wrapped UserData, deploy password, and b64 secrets.
    let fail_ud: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fail_env_tok: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fail_pw: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let cloud = Arc::downgrade(&s);
        let cap_ud = fail_ud.clone();
        let cap_env = fail_env_tok.clone();
        let cap_pw = fail_pw.clone();
        let mut f = s.lock().unwrap();
        f.on_run_instance = Some(Arc::new(move |id, params| {
            let ud = decode_b64(params.get("UserData").unwrap());
            let cfg = cua_bootstrap::Config::parse_user_data(&ud)
                .unwrap()
                .unwrap();
            let env_tok = cfg.env.get("CUA_ENV_TOKEN").cloned().unwrap();
            let pw = params.get("Password").cloned().unwrap_or_default();
            let env_b64 = base64::engine::general_purpose::STANDARD.encode(env_tok.as_bytes());
            let tok_b64 = base64::engine::general_purpose::STANDARD.encode(static_tok.as_bytes());
            let pw_b64 = base64::engine::general_purpose::STANDARD.encode(pw.as_bytes());
            let wrapped_b64 = wrap_columns(&extract_envelope_b64(&ud), 80);
            *cap_ud.lock().unwrap() = Some(ud.clone());
            *cap_env.lock().unwrap() = Some(env_tok.clone());
            *cap_pw.lock().unwrap() = Some(pw.clone());

            let id = id.to_owned();
            let cloud = cloud.upgrade().unwrap();
            tokio::spawn(async move {
                let mut f = cloud.lock().unwrap();
                f.console_outputs.insert(
                    id.clone(),
                    format!(
                        "[cua-bootstrap] early boot: desktop session unavailable\n\
                         echoed full userdata:\n{ud}\n\
                         wrapped serial fragment:\n{wrapped_b64}\n\
                         plain_machine={static_tok}\n\
                         b64_machine={tok_b64}\n\
                         plain_env={env_tok}\n\
                         b64_env={env_b64}\n\
                         plain_deploy={pw}\n\
                         b64_deploy={pw_b64}\n\
                         [cua-bootstrap] final milestone: handoff aborted\n"
                    ),
                );
                if let Some(inst) = f.instances.get_mut(&id) {
                    inst.status = "Stopped".into();
                }
            });
        }));
    }

    let mut o_fail = CreateOptions::new(ProviderKind::Contrib, "windows");
    o_fail.contrib = Some("aliyun-ecs".into());
    o_fail.name = Some("win-accel-persistent-stop".into());
    o_fail.os = "windows".into();
    o_fail.ttl = Some(Duration::from_secs(3600));
    let err = tokio::time::timeout(Duration::from_secs(30), sandboxes.create(o_fail))
        .await
        .expect("persistent Stopped must fail and roll back")
        .unwrap_err();

    let ud = fail_ud.lock().unwrap().take().unwrap();
    let env_tok = fail_env_tok.lock().unwrap().take().unwrap();
    let deploy_pw = fail_pw.lock().unwrap().take().unwrap();
    assert!(deploy_pw.len() >= 16);
    let env_b64 = base64::engine::general_purpose::STANDARD.encode(env_tok.as_bytes());
    let tok_b64 = base64::engine::general_purpose::STANDARD.encode(static_tok.as_bytes());
    let pw_b64 = base64::engine::general_purpose::STANDARD.encode(deploy_pw.as_bytes());
    let b64_payload = extract_envelope_b64(&ud);
    let err_msg = err.to_string();

    assert!(
        err_msg.contains("stopped before its sandbox came online"),
        "{err_msg}"
    );
    assert!(
        err_msg.contains("[cua-bootstrap] final milestone: handoff aborted"),
        "safe tail diagnostic must survive boot-log summary: {err_msg}"
    );

    let boot_logs: Vec<String> = std::fs::read_dir(home.path().join("cloud/boot-logs"))
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(!boot_logs.is_empty());
    assert!(
        boot_logs.iter().any(|log| {
            log.contains("[cua-bootstrap] early boot: desktop session unavailable")
                && log.contains("[cua-bootstrap] final milestone: handoff aborted")
        }),
        "safe diagnostics must survive in saved boot log: {boot_logs:?}"
    );

    let mut forbidden: Vec<&str> = vec![
        static_tok,
        env_tok.as_str(),
        deploy_pw.as_str(),
        tok_b64.as_str(),
        env_b64.as_str(),
        pw_b64.as_str(),
        cua_bootstrap::ENVELOPE_BEGIN,
        cua_bootstrap::ENVELOPE_END,
        "$cuaEnvelope",
    ];
    let chunks: Vec<&str> = b64_payload
        .as_bytes()
        .chunks(40)
        .filter(|c| c.len() >= 24)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    forbidden.extend(chunks);

    for surface in std::iter::once(err_msg.as_str()).chain(boot_logs.iter().map(String::as_str)) {
        for bad in &forbidden {
            assert!(
                !surface.contains(bad),
                "leaked forbidden secret/envelope fragment {bad:?} in:\n{surface}"
            );
        }
    }
    assert!(
        s.lock().unwrap().instances.is_empty(),
        "persistent Stopped must delete instance on rollback"
    );
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_none(),
        "rollback must remove Static Relay env_token"
    );
}

#[tokio::test]
async fn accelerated_static_auth_rejection_fails_fast_redacts_and_rolls_back() {
    assert_eq!(
        cua_byoc::provider::ONLINE_WAIT,
        Duration::from_secs(20 * 60)
    );

    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "static-accel-auth-reject-secret-7777";
    relay.add_static_token(static_tok);
    relay.set_account_auth(false);
    let mock_spacesd = MockServer::start(MockAuth::default()).await;

    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    let fail_ud: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fail_env_tok: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let mut f = s.lock().unwrap();
        f.add_image(private_win_image(
            "m-accel-auth-reject",
            accepted_ecs_v1_tags(Some("standard")),
        ));
        let relay = relay.clone();
        let mock_url = mock_spacesd.url();
        let cloud = Arc::downgrade(&s);
        let cap_ud = fail_ud.clone();
        let cap_env = fail_env_tok.clone();
        f.on_run_instance = Some(Arc::new(move |id, params| {
            let ud = decode_b64(params.get("UserData").unwrap());
            let cfg = cua_bootstrap::Config::parse_user_data(&ud)
                .unwrap()
                .unwrap();
            let env_tok = cfg.env.get("CUA_ENV_TOKEN").cloned().unwrap();
            let wrapped_b64 = wrap_columns(&extract_envelope_b64(&ud), 64);
            *cap_ud.lock().unwrap() = Some(ud.clone());
            *cap_env.lock().unwrap() = Some(env_tok);

            let id = id.to_owned();
            let cloud = cloud.upgrade().unwrap();
            let relay = relay.clone();
            let mock_url = mock_url.clone();
            let mid = cfg.machine_id;
            tokio::spawn(async move {
                {
                    let mut f = cloud.lock().unwrap();
                    f.console_outputs.insert(
                        id,
                        format!(
                            "[cua-bootstrap] early boot joined with stale key\n{wrapped_b64}\n"
                        ),
                    );
                }
                // Register machine online with a DIFFERENT token so GetCapabilities returns Unauthenticated.
                relay.tunnel(&mid, &mock_url);
                relay.set_static_online(&mid, true, Some("wrong-env-token-on-guest"));
            });
        }));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    sandboxes
        .clouds()
        .unwrap()
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-auth-reject".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();

    let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts.contrib = Some("aliyun-ecs".into());
    opts.name = Some("win-accel-unauth".into());
    opts.os = "windows".into();
    opts.ttl = Some(Duration::from_secs(3600));
    let err = tokio::time::timeout(Duration::from_secs(10), sandboxes.create(opts))
        .await
        .expect("Unauthenticated must fail fast without waiting for ONLINE_WAIT")
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("rejected environment token"),
        "expected fast auth rejection error, got: {msg}"
    );
    assert!(
        msg.contains("[cua-bootstrap] early boot joined with stale key"),
        "{msg}"
    );

    let ud = fail_ud.lock().unwrap().take().unwrap();
    let env_tok = fail_env_tok.lock().unwrap().take().unwrap();
    let b64_payload = extract_envelope_b64(&ud);
    assert!(!msg.contains(static_tok) && !msg.contains(&env_tok));
    assert!(!msg.contains(&b64_payload[..32]));
    assert!(
        s.lock().unwrap().instances.is_empty(),
        "auth rejection must roll back ECS instance"
    );
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_none(),
        "auth rejection rollback must delete Static Relay env_token"
    );
}

#[tokio::test]
async fn direct_provision_rejects_expired_tampered_and_mismatched_v1_envelopes_without_leaking() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    s.lock().unwrap().add_image(private_win_image(
        "m-accel-direct",
        accepted_ecs_v1_tags(Some("standard")),
    ));

    let mut c_priv = conn(&api);
    c_priv.no_public_ip = true;

    let secret_tok = "direct-provision-secret-token-8888";
    let secret_env = "direct-provision-env-secret-9999";
    let now = model::now();

    let make_valid_cfg = |machine_id: &str, expires: u64| cua_bootstrap::Config {
        version: 1,
        machine_id: machine_id.into(),
        relay_url: "https://relay.example.com".into(),
        machine_token: secret_tok.into(),
        jwks_json: String::new(),
        policy_json: r#"{"sharing":true,"trust_relay_allowlist":true}"#.into(),
        env: BTreeMap::from([("CUA_ENV_TOKEN".into(), secret_env.into())]),
        expires,
        provider: "aliyun-ecs".into(),
    };

    // 1. Expired envelope (expires in the past).
    let expired_ud = make_valid_cfg("cloud-expired1", now.saturating_sub(60))
        .user_data()
        .unwrap();
    // 2. Tampered digest envelope.
    let valid_ud = make_valid_cfg("cloud-tampered1", now + 3600)
        .user_data()
        .unwrap();
    let tampered_ud = valid_ud.replacen("sha256:", "sha256:0000", 1);
    // 3. Mismatched machine_id vs cua-machine tag.
    let mismatch_mid_ud = make_valid_cfg("cloud-other-mid", now + 3600)
        .user_data()
        .unwrap();
    // 4. Mismatched expires vs cua-expires tag.
    let mismatch_exp_ud = make_valid_cfg("cloud-exp-mismatch", now + 7200)
        .user_data()
        .unwrap();
    // 5. Stock [powershell] script without v1 envelope.
    let stock_no_env_ud = format!("[powershell]\nWrite-Output '{secret_tok}'\n");

    let deploy_pw = "FreshDeployAccountPass!7788";
    // 6. Valid v1 envelope but missing deploy password -> must fail closed.
    let valid_for_missing_pw = make_valid_cfg("cloud-no-pw", now + 3600)
        .user_data()
        .unwrap();
    // 7. v1 envelope carrying raw deploy password in env -> must fail closed without leaking password.
    let mut leaked_pw_cfg = make_valid_cfg("cloud-pw-in-env", now + 3600);
    leaked_pw_cfg
        .env
        .insert("DEPLOY_PW".into(), deploy_pw.into());
    let leaked_pw_ud = leaked_pw_cfg.user_data().unwrap();
    // 8. v1 envelope carrying Base64-encoded deploy password in env (double-encoded in outer UserData)
    //    -> must also fail closed without leaking raw or Base64 password!
    let deploy_pw_b64 = base64::engine::general_purpose::STANDARD.encode(deploy_pw.as_bytes());
    let mut leaked_b64_cfg = make_valid_cfg("cloud-pw-b64-env", now + 3600);
    leaked_b64_cfg
        .env
        .insert("DEPLOY_PW_B64".into(), deploy_pw_b64.clone());
    let leaked_b64_ud = leaked_b64_cfg.user_data().unwrap();

    let cases: [(&str, &str, u64, Option<&str>, String); 8] = [
        (
            "expired",
            "cloud-expired1",
            now.saturating_sub(60),
            Some(deploy_pw),
            expired_ud,
        ),
        (
            "tampered",
            "cloud-tampered1",
            now + 3600,
            Some(deploy_pw),
            tampered_ud,
        ),
        (
            "mismatch_mid",
            "cloud-expected-mid",
            now + 3600,
            Some(deploy_pw),
            mismatch_mid_ud,
        ),
        (
            "mismatch_exp",
            "cloud-exp-mismatch",
            now + 3600,
            Some(deploy_pw),
            mismatch_exp_ud,
        ),
        (
            "no_envelope",
            "cloud-no-env",
            now + 3600,
            Some(deploy_pw),
            stock_no_env_ud,
        ),
        (
            "missing_deploy_password",
            "cloud-no-pw",
            now + 3600,
            None,
            valid_for_missing_pw,
        ),
        (
            "deploy_password_in_envelope",
            "cloud-pw-in-env",
            now + 3600,
            Some(deploy_pw),
            leaked_pw_ud,
        ),
        (
            "deploy_password_b64_in_envelope",
            "cloud-pw-b64-env",
            now + 3600,
            Some(deploy_pw),
            leaked_b64_ud,
        ),
    ];

    for (label, mid, tag_exp, pw, ud) in cases {
        let spec = ProvisionSpec {
            name: format!("cua-aliyun-ecs-{label}"),
            family: "windows".into(),
            runtime: "native".into(),
            ttl_secs: 3600,
            cloud_image_id: Some("m-accel-direct".into()),
            desktop_password: pw.map(str::to_string),
            user_data: ud.clone(),
            tags: model::tags("owner-1", "sb", mid, tag_exp),
            ..Default::default()
        };
        let err = api
            .provision(&c_priv, &spec)
            .await
            .expect_err(&format!("{label} must fail closed"));
        assert!(
            matches!(err, Error::InvalidArgument(_)),
            "{label}: expected InvalidArgument, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains(secret_tok)
                && !msg.contains(secret_env)
                && !msg.contains(deploy_pw)
                && !msg.contains(&deploy_pw_b64)
                && !msg.contains(cua_bootstrap::ENVELOPE_BEGIN),
            "{label}: error leaked secrets or raw UserData: {msg}"
        );
    }
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
}

#[tokio::test]
async fn accelerated_static_deadline_timeout_and_termination_decommission_rollbacks() {
    use cua_byoc::testing::fake_aliyun::BootFailMode;

    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "static-accel-timeout-secret-5555";
    relay.add_static_token(static_tok);
    relay.set_account_auth(false);

    // 1. ConnectionRelay::wait_online enforces a finite deadline and returns Error::Timeout
    //    when an accelerated instance stays Running without an authenticated GetCapabilities reply.
    let conn_static = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-hangzhou".into(),
        extras: cua_byoc::ConnectionExtras {
            relay_url: Some(relay.url.clone()),
            relay_mode: Some(RelayMode::Static),
            no_public_ip: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let conn_relay = cua_byoc::ConnectionRelay::for_connection(
        &conn_static,
        &RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .unwrap();
    let mut alive_calls = 0u32;
    let timeout_err = conn_relay
        .wait_online(
            Some(home.path()),
            "aliyun-ecs",
            "cloud-deadline-test",
            Some("env-tok-deadline-secret"),
            Duration::from_millis(1200),
            || {
                alive_calls += 1;
                async { Ok(()) }
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(timeout_err, Error::Timeout(_)),
        "expected Error::Timeout, got {timeout_err:?}"
    );
    assert!(
        alive_calls >= 1,
        "expected at least one cloud liveness check"
    );
    assert!(
        !timeout_err.to_string().contains("env-tok-deadline-secret"),
        "timeout error must not leak env token: {timeout_err}"
    );

    // 2. Accelerated instance disappearing before readiness (TerminateImmediately) rolls back
    //    Store record and Static Relay env_token cleanly.
    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.add_image(private_win_image(
            "m-accel-rollback",
            accepted_ecs_v1_tags(Some("standard")),
        ));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    sandboxes
        .clouds()
        .unwrap()
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some(static_tok.into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-rollback".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();

    s.lock().unwrap().boot_fail = Some(BootFailMode::TerminateImmediately);
    let mut opts_gone = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_gone.contrib = Some("aliyun-ecs".into());
    opts_gone.name = Some("win-accel-gone".into());
    opts_gone.os = "windows".into();
    opts_gone.ttl = Some(Duration::from_secs(3600));
    let err_gone = tokio::time::timeout(Duration::from_secs(15), sandboxes.create(opts_gone))
        .await
        .expect("gone instance must fail fast and roll back")
        .unwrap_err();
    assert!(
        err_gone
            .to_string()
            .contains("gone before its sandbox came online"),
        "{err_gone}"
    );
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_none(),
        "rollback must delete Static Relay env_token when instance disappears"
    );
    assert!(
        cua_byoc::Store::new(home.path())
            .resources()
            .unwrap()
            .into_iter()
            .all(|r| r.resource_type != "instance"),
        "gone instance rollback must not leave an instance record"
    );

    // 3. When DeleteInstance is denied by RAM SCP during accelerated rollback, existing ECS
    //    decommission fallback stops with StopCharging, keeps finite AutoReleaseTime, tags
    //    cua-decommissioned=true, retains the failed record for sweep, and removes env_token.
    {
        let mut f = s.lock().unwrap();
        f.boot_fail = Some(BootFailMode::StopImmediately);
        f.forbidden_actions.insert("ecs:DeleteInstance".into());
    }
    let mut opts_scp = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_scp.contrib = Some("aliyun-ecs".into());
    opts_scp.name = Some("win-accel-scp-rollback".into());
    opts_scp.os = "windows".into();
    opts_scp.ttl = Some(Duration::from_secs(3600));
    let err_scp = tokio::time::timeout(Duration::from_secs(20), sandboxes.create(opts_scp))
        .await
        .expect("SCP-constrained rollback must finish cleanly")
        .unwrap_err();
    assert!(
        err_scp
            .to_string()
            .contains("stopped before its sandbox came online"),
        "{err_scp}"
    );
    {
        let f = s.lock().unwrap();
        assert_eq!(f.instances.len(), 1);
        let inst = f.instances.values().next().unwrap();
        assert_eq!(inst.status, "Stopped");
        assert_eq!(inst.stopped_mode, "StopCharging");
        assert!(inst.auto_release_time.is_some());
        assert_eq!(
            inst.tags.get("cua-decommissioned").map(String::as_str),
            Some("true")
        );
    }
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_none(),
        "SCP-constrained rollback must still remove Static Relay env_token"
    );
}

#[tokio::test]
async fn describe_images_mismatched_id_and_malformed_tags_fail_closed_before_run_instances() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_describe_images(body: serde_json::Value) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut body = body;
        body["AccountId"] = serde_json::json!("123456789012");
        let payload = body.to_string();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    struct MemTokenStore(String);
    impl TokenStore for MemTokenStore {
        fn load(&self) -> Option<String> {
            Some(self.0.clone())
        }
        fn save(&self, _: &str) -> std::io::Result<()> {
            Ok(())
        }
        fn clear(&self) -> bool {
            false
        }
    }

    // 1. Request image A ("m-requested-a"), server returns ONLY image B ("m-other-b") with valid ecs-v1 tags.
    let mismatch_url = serve_describe_images(serde_json::json!({
        "Images": {
            "Image": [{
                "ImageId": "m-other-b",
                "ImageName": "m-other-b",
                "OSType": "windows",
                "Status": "Available",
                "ImageOwnerAlias": "self",
                "IsPublic": false,
                "Size": 60,
                "Tags": { "Tag": [
                    { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                    { "TagKey": "cr-status", "TagValue": "accepted" },
                    { "TagKey": "cr-cold-boot-verified", "TagValue": "true" }
                ]}
            }]
        },
        "TotalCount": 1
    }))
    .await;
    let api_mismatch = AliyunEcs::with_endpoints(
        &mismatch_url,
        &mismatch_url,
        &mismatch_url,
        Arc::new(MemTokenStore("LTAI_TEST_AK:secret123".into())),
        None,
    );
    let mut c_priv = conn(&api_mismatch);
    c_priv.no_public_ip = true;
    let spec_a = ProvisionSpec {
        name: "win-mismatch".into(),
        family: "windows".into(),
        runtime: "native".into(),
        machine_type: "ecs.g7.large".into(),
        machine_type_explicit: true,
        disk_gb: 60,
        ttl_secs: 3600,
        cloud_image_id: Some("m-requested-a".into()),
        ..Default::default()
    };
    let err = api_mismatch
        .prepare_provision(&c_priv, &spec_a)
        .await
        .expect_err("mismatched ImageId from DescribeImages must fail closed");
    assert!(
        matches!(err, Error::Cloud(_)) && err.to_string().contains("m-requested-a"),
        "expected Cloud error naming m-requested-a, got {err:?}"
    );

    // 2. Request image with null cr-cua-bootstrap TagValue -> must fail closed, NOT degrade to standard!
    let null_tag_url = serve_describe_images(serde_json::json!({
        "Images": {
            "Image": [{
                "ImageId": "m-null-cap",
                "ImageName": "m-null-cap",
                "OSType": "windows",
                "Status": "Available",
                "ImageOwnerAlias": "self",
                "IsPublic": false,
                "Size": 60,
                "Tags": { "Tag": [
                    { "TagKey": "cr-cua-bootstrap", "TagValue": null }
                ]}
            }]
        },
        "TotalCount": 1
    }))
    .await;
    let api_null = AliyunEcs::with_endpoints(
        &null_tag_url,
        &null_tag_url,
        &null_tag_url,
        Arc::new(MemTokenStore("LTAI_TEST_AK:secret123".into())),
        None,
    );
    let mut spec_null = spec_a.clone();
    spec_null.cloud_image_id = Some("m-null-cap".into());
    let err_null = api_null
        .prepare_provision(&c_priv, &spec_null)
        .await
        .expect_err("null cr-cua-bootstrap TagValue must fail closed");
    assert!(
        matches!(err_null, Error::InvalidArgument(_)),
        "expected InvalidArgument, got {err_null:?}"
    );
}

#[tokio::test]
async fn accelerated_auto_release_time_tracks_immutable_config_expires_across_prep_delay() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    {
        let mut f = s.lock().unwrap();
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-rel-1".into(),
            region_id: "cn-hangzhou".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/16".into(),
            vpc_name: "rel-vpc".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-rel-1".into(),
            vpc_id: "vpc-rel-1".into(),
            region_id: "cn-hangzhou".into(),
            zone_id: "cn-hangzhou-h".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/24".into(),
            vswitch_name: "rel-vsw".into(),
            ..Default::default()
        });
        f.add_image(private_win_image(
            "m-accel-release",
            accepted_ecs_v1_tags(None),
        ));
    }

    let mut c_priv = conn(&api);
    c_priv.no_public_ip = true;
    c_priv.vpc_id = Some("vpc-rel-1".into());
    c_priv.vswitch_id = Some("vsw-rel-1".into());

    // Simulate a 3600s TTL where 180 seconds of creation/network preparation already elapsed:
    // cfg.expires is now + 3420 (NOT now + 3600!). AutoReleaseTime must derive from cfg.expires!
    let now = model::now();
    let cfg_expires = now + 3420;
    let mid = "cloud-release-exp1";
    let cfg = cua_bootstrap::Config {
        version: 1,
        machine_id: mid.into(),
        relay_url: "https://relay.example.com".into(),
        machine_token: "tok-release-test-123".into(),
        jwks_json: String::new(),
        policy_json: r#"{"sharing":true,"trust_relay_allowlist":true}"#.into(),
        env: BTreeMap::from([("CUA_ENV_TOKEN".into(), "env-tok-release".into())]),
        expires: cfg_expires,
        provider: "aliyun-ecs".into(),
    };
    let ud = cfg.user_data().unwrap();
    let spec = ProvisionSpec {
        name: "cua-aliyun-ecs-release-1".into(),
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 3600,
        cloud_image_id: Some("m-accel-release".into()),
        desktop_password: Some("FreshDeployPass!9988".into()),
        user_data: ud,
        tags: model::tags("owner-1", "sb-rel", mid, cfg_expires),
        ..Default::default()
    };
    let res = api.provision(&c_priv, &spec).await.unwrap();
    assert!(
        res.iter().any(|r| r.resource_type == "instance"),
        "expected provisioned instance resource, got {res:?}"
    );

    let run_params = {
        let f = s.lock().unwrap();
        f.calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .params
            .clone()
    };
    let expected_release = model::rfc3339(cfg_expires.div_ceil(60) * 60);
    assert_eq!(
        run_params.get("AutoReleaseTime").map(String::as_str),
        Some(expected_release.as_str()),
        "AutoReleaseTime must derive from absolute Config.expires ({expected_release}), not now + full TTL"
    );

    // Short TTL below cloud 31-minute minimum still respects ECS minimum AutoReleaseTime lead time.
    s.lock().unwrap().calls.clear();
    let short_now = model::now();
    let short_expires = short_now + 600;
    let short_mid = "cloud-release-short";
    let short_cfg = cua_bootstrap::Config {
        version: 1,
        machine_id: short_mid.into(),
        relay_url: "https://relay.example.com".into(),
        machine_token: "tok-release-short-123".into(),
        jwks_json: String::new(),
        policy_json: r#"{"sharing":true,"trust_relay_allowlist":true}"#.into(),
        env: BTreeMap::from([("CUA_ENV_TOKEN".into(), "env-tok-short".into())]),
        expires: short_expires,
        provider: "aliyun-ecs".into(),
    };
    let short_spec = ProvisionSpec {
        name: "cua-aliyun-ecs-release-short".into(),
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 600,
        cloud_image_id: Some("m-accel-release".into()),
        desktop_password: Some("FreshDeployPass!9989".into()),
        user_data: short_cfg.user_data().unwrap(),
        tags: model::tags("owner-1", "sb-rel-short", short_mid, short_expires),
        ..Default::default()
    };
    api.provision(&c_priv, &short_spec).await.unwrap();
    let after_short = model::now();
    let short_release = {
        let f = s.lock().unwrap();
        f.calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap()
            .params
            .get("AutoReleaseTime")
            .cloned()
            .unwrap()
    };
    let min_expected = model::rfc3339((short_now + 1860).div_ceil(60) * 60);
    let max_expected = model::rfc3339((after_short + 1860).div_ceil(60) * 60);
    assert!(
        short_release >= min_expected && short_release <= max_expected,
        "short TTL AutoReleaseTime {short_release} must stay within ECS minimum window [{min_expected}, {max_expected}]"
    );
}

#[tokio::test]
async fn provider_create_rejects_conflicting_token_env_aliases_and_normalizes_single_alias() {
    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    relay.add_static_token("static-alias-test-token");
    relay.set_account_auth(false);
    let mock_spacesd = MockServer::start(MockAuth::default()).await;

    let (api, s, _store) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-alias-1".into(),
            region_id: "cn-hangzhou".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/16".into(),
            vpc_name: "alias-vpc".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-alias-1".into(),
            vpc_id: "vpc-alias-1".into(),
            region_id: "cn-hangzhou".into(),
            zone_id: "cn-hangzhou-h".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/24".into(),
            vswitch_name: "alias-vsw".into(),
            ..Default::default()
        });
        f.add_image(private_win_image(
            "m-accel-alias",
            accepted_ecs_v1_tags(None),
        ));
    }

    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api.clone()],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("unused".into())),
        ),
    )
    .build();
    let clouds = sandboxes.clouds().unwrap();
    clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                relay_token: Some("static-alias-test-token".into()),
                vpc_id: Some("vpc-alias-1".into()),
                vswitch_id: Some("vsw-alias-1".into()),
                no_public_ip: true,
                windows_image_id: Some("m-accel-alias".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    s.lock().unwrap().calls.clear();

    // 1. Conflicting CUA_ENV_TOKEN and CUA_SPACESD_TOKEN fails closed before RunInstances!
    let mut bad_opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    bad_opts.contrib = Some("aliyun-ecs".into());
    bad_opts.name = Some("win-alias-conflict".into());
    bad_opts.os = "windows".into();
    bad_opts.ttl = Some(Duration::from_secs(3600));
    bad_opts.env.insert("CUA_ENV_TOKEN".into(), "tok-a".into());
    bad_opts
        .env
        .insert("CUA_SPACESD_TOKEN".into(), "tok-b".into());
    let err = sandboxes.create(bad_opts).await.unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);

    // 2. Single CUA_SPACESD_TOKEN alias is normalized to CUA_ENV_TOKEN (no alias left behind).
    let relay_hook = Arc::clone(&relay);
    let mock_url = mock_spacesd.url();
    s.lock().unwrap().on_run_instance = Some(Arc::new(move |_id, params| {
        let ud = decode_b64(params.get("UserData").unwrap());
        let run_tags = run_instance_tags(params);
        let mid = run_tags.get(model::tag::MACHINE).unwrap();
        let env_tok = cua_bootstrap::Config::parse_user_data(&ud)
            .ok()
            .flatten()
            .and_then(|cfg| cfg.env.get("CUA_ENV_TOKEN").cloned());
        relay_hook.tunnel(mid, &mock_url);
        relay_hook.set_static_online(mid, true, env_tok.as_deref());
    }));

    let mut ok_opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    ok_opts.contrib = Some("aliyun-ecs".into());
    ok_opts.name = Some("win-alias-single".into());
    ok_opts.os = "windows".into();
    ok_opts.ttl = Some(Duration::from_secs(3600));
    ok_opts
        .env
        .insert("CUA_SPACESD_TOKEN".into(), "single-alias-tok-777".into());
    sandboxes.create(ok_opts).await.unwrap();

    let run_ud = {
        let f = s.lock().unwrap();
        let call = f
            .calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap();
        decode_b64(call.params.get("UserData").unwrap())
    };
    let parsed = cua_bootstrap::Config::parse_user_data(&run_ud)
        .unwrap()
        .unwrap();
    assert_eq!(
        parsed.env.get("CUA_ENV_TOKEN").map(String::as_str),
        Some("single-alias-tok-777")
    );
    assert!(!parsed.env.contains_key("CUA_SPACESD_TOKEN"));
    assert!(!parsed.env.contains_key("CUA_GUESTD_TOKEN"));
}

#[path = "support/aliyun_early_guest.rs"]
mod early_guest;

mod early_windows_bootstrap {
    use super::*;
    use cua_bootstrap::engine::{BootstrapError, BootstrapOutcome, Entrypoint};
    use cua_bootstrap::state::{BootstrapPhase, read_launcher_record, read_state};
    use early_guest::{
        EARLY_COORDINATOR_PID, EarlyGuestHarness, EarlyGuestRun, GUEST_SANDBOX_SID,
        GuestDesktopMode, ImdsMode, ScopedGuestRun, StaticRelayHook, VMINIT_COORDINATOR_PID,
        assert_no_secrets_in_files, assert_no_secrets_in_text, run_early_over_imds,
        run_early_over_imds_blocking, run_early_over_imds_with_mode, run_vminit_with_pid,
        sample_static_config,
    };
    use std::sync::atomic::Ordering;

    async fn start_static_relay(static_tok: &str) -> Arc<FakeRelay> {
        let relay = Arc::new(FakeRelay::start().await);
        relay.add_static_token(static_tok);
        relay.set_account_auth(false);
        relay
    }

    struct StaticEarlyRig {
        home: tempfile::TempDir,
        relay: Arc<FakeRelay>,
        mock_spacesd: MockServer,
        api: Arc<AliyunEcs>,
        state: Arc<Mutex<cua_byoc::testing::fake_aliyun::FakeAliyun>>,
        static_tok: String,
    }

    impl StaticEarlyRig {
        async fn start(static_tok: &str) -> Self {
            let (api, state, _store) = start_fake(Duration::from_millis(5)).await;
            Self {
                home: tempfile::tempdir().unwrap(),
                relay: start_static_relay(static_tok).await,
                mock_spacesd: MockServer::start(MockAuth::default()).await,
                api,
                state,
                static_tok: static_tok.into(),
            }
        }

        async fn connect(&self, windows_image_id: &str) -> Sandboxes {
            let sandboxes = cua_byoc::install_with(
                Sandboxes::builder().state_dir(self.home.path().join("sandboxes")),
                self.home.path(),
                vec![Arc::clone(&self.api) as Arc<dyn CloudApi>],
                RelayAccess::new(
                    self.relay.url.clone(),
                    Arc::new(cua_host::relay::StaticToken("unused".into())),
                ),
            )
            .build();
            sandboxes
                .clouds()
                .unwrap()
                .connect_with(&ConnectRequest {
                    target: Target {
                        provider: "aliyun-ecs".into(),
                        region: Some("cn-hangzhou".into()),
                        token: Some("LTAI_TEST_AK:secret123".into()),
                        relay_url: Some(self.relay.url.clone()),
                        relay_mode: Some(RelayMode::Static),
                        relay_token: Some(self.static_tok.clone()),
                        no_public_ip: true,
                        windows_image_id: Some(windows_image_id.into()),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await
                .unwrap();
            sandboxes
        }

        fn relay_hook(&self, env_token_override: Option<&str>) -> StaticRelayHook {
            StaticRelayHook {
                relay: Arc::clone(&self.relay),
                mock_url: self.mock_spacesd.url(),
                env_token_override: env_token_override.map(str::to_string),
            }
        }
    }

    fn win_create_opts(name: &str, ttl: Duration, cloud_image_id: Option<&str>) -> CreateOptions {
        let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
        opts.contrib = Some("aliyun-ecs".into());
        opts.name = Some(name.into());
        opts.os = "windows".into();
        opts.ttl = Some(ttl);
        opts.cloud_image_id = cloud_image_id.map(str::to_string);
        opts
    }

    #[tokio::test]
    async fn early_entrypoint_and_byoc_complete_authenticated_handoff_without_vminit() {
        let static_tok = "static-early-decoupled-secret-1010";
        let rig = StaticEarlyRig::start(static_tok).await;
        rig.state.lock().unwrap().add_image(private_win_image(
            "m-accel-early-e2e",
            accepted_ecs_v1_tags(Some("standard")),
        ));

        // Run ONLY the early IMDSv2 entrypoint; Vminit UserData never executes.
        let early_run = EarlyGuestRun::spawn_on_run_instance(
            &rig.state,
            GuestDesktopMode::Ready,
            Some(rig.relay_hook(None)),
        );
        let sandboxes = rig.connect("m-accel-early-e2e").await;

        let sb = tokio::time::timeout(
            Duration::from_secs(15),
            sandboxes.create(win_create_opts(
                "win-early-no-vminit",
                Duration::from_secs(3600),
                None,
            )),
        )
        .await
        .expect("early path must complete BYOC create without waiting for Vminit")
        .unwrap();
        assert_eq!(sb.status().await.unwrap(), Status::Running);
        sb.spacesd().await.unwrap().health().await.unwrap();

        let summary = early_run.join();
        let spacesd_pid = match summary.outcome.expect("early entrypoint must succeed") {
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid,
            } => spacesd_pid,
            other => panic!("expected HandedOff in Session 1, got {other:?}"),
        };
        assert_eq!(summary.capture.http_endpoint.as_deref(), Some("enabled"));
        assert_eq!(summary.capture.http_tokens.as_deref(), Some("optional"));
        assert_eq!(
            summary.imds_requests,
            vec![
                "PUT /latest/api/token HTTP/1.1",
                "GET /latest/user-data HTTP/1.1"
            ]
        );

        let guest = &early_run.guest;
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 1);
        assert_eq!(guest.register_task_calls.load(Ordering::Relaxed), 1);

        let state = read_state(&guest.paths.state_file())
            .unwrap()
            .expect("state.json must be written");
        assert_eq!(state.phase, BootstrapPhase::HandedOff);
        assert_eq!(state.owner_entrypoint, Entrypoint::Early);
        assert_eq!(state.session_id, Some(1));
        assert_eq!(state.session_user.as_deref(), Some("sandbox"));
        assert_eq!(state.session_sid.as_deref(), Some(GUEST_SANDBOX_SID));
        assert_eq!(state.spacesd_pid, Some(spacesd_pid));
        assert!(state.ttl_scheduled);
        assert_eq!(
            state.machine_id,
            sb.provider_details()[DETAIL_RELAY_MACHINE]
        );

        let launcher_rec = read_launcher_record(&guest.paths.launcher_record_file())
            .unwrap()
            .expect("spacesd-proc.json must be written by launch-spacesd");
        assert_eq!(launcher_rec.machine_id, state.machine_id);
        assert_eq!(Some(launcher_rec.identity), state.spacesd_identity);

        let staged_env_tok = guest.staged_env_token.lock().unwrap().clone().unwrap();
        let deploy_pw = summary.capture.deploy_password.unwrap();
        assert_no_secrets_in_files(
            &[
                guest.paths.log_file.as_path(),
                guest.paths.state_file().as_path(),
                guest.paths.launch_spec_file().as_path(),
                guest.paths.launcher_record_file().as_path(),
            ],
            &[
                ("relay_token", static_tok),
                ("env_token", staged_env_tok.as_str()),
                ("deploy_password", deploy_pw.as_str()),
            ],
        );

        sandboxes.delete("win-early-no-vminit").await.unwrap();
        assert!(rig.state.lock().unwrap().instances.is_empty());
    }

    #[tokio::test]
    async fn early_entrypoint_wrong_relay_target_does_not_bring_expected_relay_online() {
        let static_tok = "static-early-wrong-relay-tok-1515";
        let expected_relay = start_static_relay(static_tok).await;
        let decoy_relay = start_static_relay(static_tok).await;
        let mock_spacesd = MockServer::start(MockAuth::default()).await;

        let mid = "cloud-early-wrongrelay1";
        let ud = sample_static_config(mid, &decoy_relay.url, static_tok, "env-tok-wrong-relay-1")
            .user_data()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let guest = Arc::new(EarlyGuestHarness::new(
            root.path(),
            GuestDesktopMode::Ready,
            Some(StaticRelayHook {
                relay: Arc::clone(&expected_relay),
                mock_url: mock_spacesd.url(),
                env_token_override: None,
            }),
        ));
        let (out, reqs) = run_early_over_imds_blocking(Arc::clone(&guest), Some(ud)).await;
        assert_eq!(reqs.len(), 2);
        assert!(matches!(
            out,
            Err(BootstrapError::Transient(ref m)) if m.contains("spacesd_process_did_not_start")
        ));
        assert!(
            guest
                .launcher_errors
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.contains("relay_connect_missed_target_relay"))
        );
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 0);
        assert!(!expected_relay.static_machine_online(mid));
        assert!(decoy_relay.static_machine_online(mid));
    }

    #[tokio::test]
    async fn early_entrypoint_blocks_unready_desktop_and_keeps_byoc_wait_offline() {
        let home = tempfile::tempdir().unwrap();
        let static_tok = "static-early-guard-secret-2020";
        let relay = start_static_relay(static_tok).await;
        let mock_spacesd = MockServer::start(MockAuth::default()).await;
        let mid = "cloud-early-unready1";
        let env_tok = "env-tok-unready-guard-3333";
        let ud = sample_static_config(mid, &relay.url, static_tok, env_tok)
            .user_data()
            .unwrap();

        for (label, mode, want_err, want_phase) in [
            (
                "wrong_account_admin",
                GuestDesktopMode::WrongAccountAdministrator,
                "session_account_not_local_sandbox",
                BootstrapPhase::Claimed,
            ),
            (
                "blocking_wwahost_in_session1",
                GuestDesktopMode::BlockingWwaHostInSession1,
                "blocking_setup_ui:wwahost_setup_host",
                BootstrapPhase::Claimed,
            ),
            (
                "non_default_input_desktop_in_session1",
                GuestDesktopMode::NonDefaultInputDesktopInSession1,
                "spacesd_process_did_not_start",
                BootstrapPhase::Staged,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let guest = Arc::new(EarlyGuestHarness::new(
                root.path(),
                mode,
                Some(StaticRelayHook {
                    relay: Arc::clone(&relay),
                    mock_url: mock_spacesd.url(),
                    env_token_override: None,
                }),
            ));
            let (out, reqs) =
                run_early_over_imds_blocking(Arc::clone(&guest), Some(ud.clone())).await;
            let err = out.expect_err(&format!("{label} must refuse handoff"));
            assert_eq!(reqs.len(), 2, "{label}: expected IMDSv2 PUT + GET");
            assert!(
                matches!(err, BootstrapError::Transient(ref m) if m.contains(want_err)),
                "{label}: expected Transient({want_err:?}), got {err:?}"
            );
            assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 0);
            let st = read_state(&guest.paths.state_file())
                .unwrap()
                .expect("state.json exists");
            assert_eq!(st.phase, want_phase, "{label}: must never reach HandedOff");
            assert!(st.spacesd_pid.is_none());
            if matches!(mode, GuestDesktopMode::NonDefaultInputDesktopInSession1) {
                assert!(
                    guest
                        .launcher_errors
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|e| e.contains("blocking_setup_ui:non_default_input_desktop"))
                );
            }
        }

        let conn_static = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            extras: cua_byoc::ConnectionExtras {
                relay_url: Some(relay.url.clone()),
                relay_mode: Some(RelayMode::Static),
                no_public_ip: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let conn_relay = cua_byoc::ConnectionRelay::for_connection(
            &conn_static,
            &RelayAccess::new(
                relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("unused".into())),
            ),
        )
        .unwrap();
        let wait_err = conn_relay
            .wait_online(
                Some(home.path()),
                "aliyun-ecs",
                mid,
                Some(env_tok),
                Duration::from_millis(1200),
                || async { Ok(()) },
            )
            .await
            .expect_err("BYOC wait_online must not succeed while desktop is unready");
        assert!(matches!(wait_err, Error::Timeout(_)));
    }

    #[tokio::test]
    async fn early_entrypoint_auth_rejection_fails_fast_and_rolls_back() {
        let static_tok = "static-early-auth-guard-secret-2121";
        let rig = StaticEarlyRig::start(static_tok).await;
        rig.state.lock().unwrap().add_image(private_win_image(
            "m-accel-auth-guard",
            accepted_ecs_v1_tags(Some("standard")),
        ));

        let early_run = EarlyGuestRun::spawn_on_run_instance(
            &rig.state,
            GuestDesktopMode::Ready,
            Some(rig.relay_hook(Some("rejected-mismatched-env-token"))),
        );
        let sandboxes = rig.connect("m-accel-auth-guard").await;

        let auth_err = tokio::time::timeout(
            Duration::from_secs(10),
            sandboxes.create(win_create_opts(
                "win-early-auth-fail",
                Duration::from_secs(3600),
                None,
            )),
        )
        .await
        .expect("auth failure must fail fast without waiting for ONLINE_WAIT")
        .unwrap_err();

        assert!(matches!(
            early_run.join().outcome,
            Ok(BootstrapOutcome::HandedOff { session_id: 1, .. })
        ));
        assert_eq!(early_run.guest.spawn_count.load(Ordering::Relaxed), 1);

        let auth_msg = auth_err.to_string();
        let staged_env_tok = early_run
            .guest
            .staged_env_token
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_no_secrets_in_text(
            "auth rejection error",
            &auth_msg,
            &[
                ("relay_token", static_tok),
                ("env_token", staged_env_tok.as_str()),
            ],
        );
        assert!(
            auth_msg.contains("rejected environment token"),
            "expected fast Unauthenticated rejection, got: {auth_msg}"
        );
        assert!(rig.state.lock().unwrap().instances.is_empty());
        assert!(
            cua_auth::Store::File(rig.home.path().join("credentials.json"))
                .load_secret("byoc-env-tokens-aliyun-ecs")
                .unwrap()
                .is_none(),
            "auth failure rollback must remove Static Relay env_token"
        );
    }

    #[tokio::test]
    async fn early_entrypoint_exits_noconfig_on_imds_404() {
        let root = tempfile::tempdir().unwrap();
        let guest = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
        let (out, reqs) = run_early_over_imds(&guest, None);
        assert_eq!(out.unwrap(), BootstrapOutcome::NoConfig);
        assert_eq!(reqs.len(), 2);
        assert!(!guest.paths.state_file().exists());
        assert!(!guest.paths.expires_file.exists());
        assert_eq!(guest.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn ordinary_windows_image_keeps_stock_entrypoint_and_early_stays_quiet() {
        let rig = StaticEarlyRig::start("static-early-stock-guard-2222").await;
        let stock_ud_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        {
            let mut f = rig.state.lock().unwrap();
            f.add_image(private_win_image(
                "m-ordinary-default-guard",
                tags(&[("cr-status", "accepted"), ("cr-cold-boot-verified", "true")]),
            ));
            let relay_hook = Arc::clone(&rig.relay);
            let mock_url = rig.mock_spacesd.url();
            let ud_slot = Arc::clone(&stock_ud_slot);
            f.on_run_instance = Some(Arc::new(move |_id, params| {
                let ud = decode_b64(params.get("UserData").unwrap());
                *ud_slot.lock().unwrap() = Some(ud.clone());
                let mid = run_instance_tags(params)
                    .get(model::tag::MACHINE)
                    .unwrap()
                    .clone();
                let env_tok = cua_byoc::testing::fake_aliyun::decode_ps_puts(&ud)
                    .get("env-token")
                    .cloned();
                relay_hook.tunnel(&mid, &mock_url);
                relay_hook.set_static_online(&mid, true, env_tok.as_deref());
            }));
        }

        let sandboxes = rig.connect("m-ordinary-default-guard").await;
        sandboxes
            .create(win_create_opts(
                "win-stock-default-path",
                Duration::ZERO,
                Some("m-ordinary-default-guard"),
            ))
            .await
            .unwrap();

        let stock_ud = stock_ud_slot
            .lock()
            .unwrap()
            .take()
            .expect("stock RunInstances must emit UserData");
        assert!(
            cua_bootstrap::Config::parse_user_data(&stock_ud)
                .unwrap()
                .is_none()
        );
        assert!(stock_ud.contains("wts.cs") && stock_ud.contains("AutoAdminLogon"));

        let root = tempfile::tempdir().unwrap();
        let guest = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
        let (out, reqs) = run_early_over_imds(&guest, Some(stock_ud));
        assert_eq!(out.unwrap(), BootstrapOutcome::NoConfig);
        assert_eq!(reqs.len(), 2);
        assert!(!guest.paths.state_file().exists());
        assert_eq!(guest.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 0);

        sandboxes.delete("win-stock-default-path").await.unwrap();
    }

    struct HandoffExpectation<'a> {
        owner: Entrypoint,
        owner_pid: u32,
        spacesd_pid: u32,
        machine_id: &'a str,
        expires_tag: u64,
        static_tok: &'a str,
        deploy_pw: &'a str,
    }

    fn assert_single_handoff_state(guest: &EarlyGuestHarness, exp: &HandoffExpectation<'_>) {
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 1);
        assert_eq!(guest.live_spacesd_count(), 1);
        assert_eq!(guest.register_task_calls.load(Ordering::Relaxed), 1);
        assert_eq!(guest.relay_connect_calls.load(Ordering::Relaxed), 1);
        let ttl_delays = guest.ttl_shutdown_delays.lock().unwrap().clone();
        assert_eq!(ttl_delays.len(), 1);
        assert!(ttl_delays[0] > 0 && ttl_delays[0] <= 3600, "{ttl_delays:?}");

        let state = read_state(&guest.paths.state_file())
            .unwrap()
            .expect("state.json must be written");
        assert_eq!(state.phase, BootstrapPhase::HandedOff);
        assert_eq!(state.owner_entrypoint, exp.owner);
        assert_eq!(state.owner_pid, exp.owner_pid);
        assert_eq!(state.session_id, Some(1));
        assert_eq!(state.session_user.as_deref(), Some("sandbox"));
        assert_eq!(state.session_sid.as_deref(), Some(GUEST_SANDBOX_SID));
        assert_eq!(state.spacesd_pid, Some(exp.spacesd_pid));
        assert_eq!(state.takeover_reason, None);
        assert!(state.ttl_scheduled);
        assert_eq!(state.expires, exp.expires_tag);
        assert_eq!(state.machine_id, exp.machine_id);
        assert_eq!(
            std::fs::read_to_string(&guest.paths.expires_file)
                .unwrap()
                .trim(),
            exp.expires_tag.to_string()
        );

        let launcher_rec = read_launcher_record(&guest.paths.launcher_record_file())
            .unwrap()
            .expect("spacesd-proc.json must be written");
        assert_eq!(launcher_rec.machine_id, state.machine_id);
        assert_eq!(Some(launcher_rec.identity), state.spacesd_identity);

        let staged_env_tok = guest.staged_env_token.lock().unwrap().clone().unwrap();
        assert_no_secrets_in_files(
            &[
                guest.paths.log_file.as_path(),
                guest.paths.state_file().as_path(),
                guest.paths.launch_spec_file().as_path(),
                guest.paths.launcher_record_file().as_path(),
            ],
            &[
                ("relay_token", exp.static_tok),
                ("env_token", staged_env_tok.as_str()),
                ("deploy_password", exp.deploy_pw),
            ],
        );
    }

    #[tokio::test]
    async fn vminit_single_path_takes_over_after_early_imds_failure_and_completes_byoc_handoff() {
        let static_tok = "static-vminit-single-secret-3030";
        let rig = StaticEarlyRig::start(static_tok).await;
        rig.state.lock().unwrap().add_image(private_win_image(
            "m-accel-vminit-only",
            accepted_ecs_v1_tags(Some("standard")),
        ));

        let guest_root = tempfile::tempdir().unwrap();
        let guest = Arc::new(EarlyGuestHarness::new(
            guest_root.path(),
            GuestDesktopMode::Ready,
            Some(rig.relay_hook(None)),
        ));
        let guest_run = ScopedGuestRun::spawn_on_run_instance(
            &rig.state,
            guest_root,
            guest,
            |guest, _id, params| {
                let ud = decode_b64(params.get("UserData").unwrap());
                let deploy_pw = params.get("Password").cloned().unwrap();
                let expires_tag = model::tag_expires(&run_instance_tags(&params));

                // Early entrypoint hits IMDSv2 token 503 until retry budget exhausts.
                let (early_out, imds_reqs) = run_early_over_imds_with_mode(
                    guest.as_ref(),
                    EARLY_COORDINATOR_PID,
                    ImdsMode::TokenHttpStatus(503),
                    None,
                );
                let clean_after_early = !guest.paths.state_file().exists()
                    && !guest.paths.expires_file.exists()
                    && guest.spawn_count.load(Ordering::Relaxed) == 0
                    && guest.register_task_calls.load(Ordering::Relaxed) == 0
                    && guest.relay_connect_calls.load(Ordering::Relaxed) == 0
                    && guest.ttl_shutdown_delays.lock().unwrap().is_empty();

                // Vminit delivers UserData alone and completes normal handoff.
                let vminit_out = run_vminit_with_pid(guest.as_ref(), VMINIT_COORDINATOR_PID, &ud);
                (
                    early_out,
                    imds_reqs,
                    clean_after_early,
                    vminit_out,
                    deploy_pw,
                    expires_tag,
                )
            },
        );

        let sandboxes = rig.connect("m-accel-vminit-only").await;
        let sb = tokio::time::timeout(
            Duration::from_secs(15),
            sandboxes.create(win_create_opts(
                "win-vminit-single",
                Duration::from_secs(3600),
                None,
            )),
        )
        .await
        .expect("Vminit single path must complete BYOC create after early IMDS failure")
        .unwrap();
        assert_eq!(sb.status().await.unwrap(), Status::Running);
        sb.spacesd().await.unwrap().health().await.unwrap();

        let (early_out, imds_reqs, clean_after_early, vminit_out, deploy_pw, expires_tag) =
            guest_run.join_single();
        assert!(
            matches!(
                early_out,
                Err(BootstrapError::Transient(ref m)) if m == "metadata_retry_exhausted:imds_token_http_503"
            ),
            "expected early IMDS retry exhaustion, got {early_out:?}"
        );
        assert!(
            imds_reqs.len() >= 2
                && imds_reqs
                    .iter()
                    .all(|r| r == "PUT /latest/api/token HTTP/1.1"),
            "early path must retry token PUT without IMDSv1 downgrade: {imds_reqs:?}"
        );
        assert!(
            clean_after_early,
            "failed early IMDS fetch must leave state, tasks, TTL, and spacesd untouched"
        );

        let spacesd_pid = match vminit_out.expect("vminit handoff must succeed") {
            BootstrapOutcome::HandedOff {
                session_id: 1,
                spacesd_pid,
            } => spacesd_pid,
            other => panic!("expected HandedOff in Session 1, got {other:?}"),
        };
        assert_single_handoff_state(
            guest_run.guest.as_ref(),
            &HandoffExpectation {
                owner: Entrypoint::Vminit,
                owner_pid: VMINIT_COORDINATOR_PID,
                spacesd_pid,
                machine_id: &sb.provider_details()[DETAIL_RELAY_MACHINE],
                expires_tag,
                static_tok,
                deploy_pw: &deploy_pw,
            },
        );

        sandboxes.delete("win-vminit-single").await.unwrap();
        assert!(rig.state.lock().unwrap().instances.is_empty());
    }

    #[tokio::test]
    async fn concurrent_early_and_vminit_handoff_registers_single_desktop_service() {
        let static_tok = "static-dual-race-secret-4040";
        let rig = StaticEarlyRig::start(static_tok).await;
        rig.state.lock().unwrap().add_image(private_win_image(
            "m-accel-dual-race",
            accepted_ecs_v1_tags(Some("standard")),
        ));

        let guest_root = tempfile::tempdir().unwrap();
        let guest = Arc::new(
            EarlyGuestHarness::new(
                guest_root.path(),
                GuestDesktopMode::Ready,
                Some(rig.relay_hook(None)),
            )
            .with_register_task_delay(Duration::from_millis(40)),
        );
        let guest_run = ScopedGuestRun::spawn_on_run_instance(
            &rig.state,
            guest_root,
            guest,
            |guest, _id, params| {
                let ud = decode_b64(params.get("UserData").unwrap());
                let deploy_pw = params.get("Password").cloned().unwrap();
                let expires_tag = model::tag_expires(&run_instance_tags(&params));

                // Launch Vminit at the instant IMDS serves UserData so both entrypoints
                // race on bootstrap.lock while the winner holds it across task registration.
                let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
                let guest_vminit = Arc::clone(&guest);
                let ud_vminit = ud.clone();
                let vminit_handle = std::thread::spawn(move || {
                    let _ = rx.recv();
                    run_vminit_with_pid(guest_vminit.as_ref(), VMINIT_COORDINATOR_PID, &ud_vminit)
                });

                let (early_out, imds_reqs) = run_early_over_imds_with_mode(
                    guest.as_ref(),
                    EARLY_COORDINATOR_PID,
                    ImdsMode::UserData(Some(ud)),
                    Some(Arc::new(move || {
                        let _ = tx.try_send(());
                    })),
                );
                let vminit_out = vminit_handle.join().expect("vminit race thread panicked");
                (early_out, imds_reqs, vminit_out, deploy_pw, expires_tag)
            },
        );

        let sandboxes = rig.connect("m-accel-dual-race").await;
        let sb = tokio::time::timeout(
            Duration::from_secs(15),
            sandboxes.create(win_create_opts(
                "win-dual-race",
                Duration::from_secs(3600),
                None,
            )),
        )
        .await
        .expect("concurrent early + vminit race must complete BYOC create")
        .unwrap();
        assert_eq!(sb.status().await.unwrap(), Status::Running);
        sb.spacesd().await.unwrap().health().await.unwrap();

        let (early_out, imds_reqs, vminit_out, deploy_pw, expires_tag) = guest_run.join_single();
        assert_eq!(
            imds_reqs,
            vec![
                "PUT /latest/api/token HTTP/1.1",
                "GET /latest/user-data HTTP/1.1"
            ]
        );
        let (winner_entry, winner_pid, spacesd_pid) = match (
            early_out.expect("early entrypoint must succeed"),
            vminit_out.expect("vminit entrypoint must succeed"),
        ) {
            (
                BootstrapOutcome::HandedOff {
                    session_id: 1,
                    spacesd_pid: a,
                },
                BootstrapOutcome::Reused {
                    session_id: 1,
                    spacesd_pid: b,
                },
            ) => {
                assert_eq!(a, b, "reused PID must match handed-off spacesd PID");
                (Entrypoint::Early, EARLY_COORDINATOR_PID, a)
            }
            (
                BootstrapOutcome::Reused {
                    session_id: 1,
                    spacesd_pid: a,
                },
                BootstrapOutcome::HandedOff {
                    session_id: 1,
                    spacesd_pid: b,
                },
            ) => {
                assert_eq!(a, b, "reused PID must match handed-off spacesd PID");
                (Entrypoint::Vminit, VMINIT_COORDINATOR_PID, b)
            }
            other => {
                panic!("expected exactly one HandedOff and one Reused in Session 1, got {other:?}")
            }
        };
        assert_single_handoff_state(
            guest_run.guest.as_ref(),
            &HandoffExpectation {
                owner: winner_entry,
                owner_pid: winner_pid,
                spacesd_pid,
                machine_id: &sb.provider_details()[DETAIL_RELAY_MACHINE],
                expires_tag,
                static_tok,
                deploy_pw: &deploy_pw,
            },
        );

        sandboxes.delete("win-dual-race").await.unwrap();
        assert!(rig.state.lock().unwrap().instances.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn both_entrypoints_failing_times_out_byoc_create_cleans_up_and_redacts_logs() {
        let static_tok = "static-both-fail-timeout-secret-5050";
        let rig = StaticEarlyRig::start(static_tok).await;
        rig.state.lock().unwrap().add_image(private_win_image(
            "m-accel-both-fail",
            accepted_ecs_v1_tags(Some("standard")),
        ));

        let guest_root = tempfile::tempdir().unwrap();
        let guest = Arc::new(EarlyGuestHarness::new(
            guest_root.path(),
            GuestDesktopMode::BlockingWwaHostInSession1,
            Some(rig.relay_hook(None)),
        ));
        let both_failed = Arc::new(tokio::sync::Notify::new());
        let both_failed_bg = Arc::clone(&both_failed);
        let cloud_weak = Arc::downgrade(&rig.state);
        let guest_run = ScopedGuestRun::spawn_on_run_instance(
            &rig.state,
            guest_root,
            guest,
            move |guest, id, params| {
                let ud = decode_b64(params.get("UserData").unwrap());
                let cfg = cua_bootstrap::Config::parse_user_data(&ud)
                    .unwrap()
                    .unwrap();
                let env_tok = cfg.env.get("CUA_ENV_TOKEN").cloned().unwrap();
                let deploy_pw = params.get("Password").cloned().unwrap();

                // Early fails on unready desktop and exits; Vminit attempts takeover and also fails.
                let (early_out, imds_reqs) = run_early_over_imds_with_mode(
                    guest.as_ref(),
                    EARLY_COORDINATOR_PID,
                    ImdsMode::UserData(Some(ud.clone())),
                    None,
                );
                let vminit_out = run_vminit_with_pid(guest.as_ref(), VMINIT_COORDINATOR_PID, &ud);

                let tok_b64 = base64::engine::general_purpose::STANDARD.encode(static_tok);
                let env_b64 = base64::engine::general_purpose::STANDARD.encode(&env_tok);
                let pw_b64 = base64::engine::general_purpose::STANDARD.encode(&deploy_pw);
                let wrapped_b64 = wrap_columns(&extract_envelope_b64(&ud), 76);
                if let Some(cloud) = cloud_weak.upgrade() {
                    cloud.lock().unwrap().console_outputs.insert(
                        id,
                        format!(
                            "[cua-bootstrap] early boot: desktop blocked by setup UI\n\
                             echoed full userdata:\n{ud}\n\
                             wrapped serial fragment:\n{wrapped_b64}\n\
                             plain_machine={static_tok}\n\
                             b64_machine={tok_b64}\n\
                             plain_env={env_tok}\n\
                             b64_env={env_b64}\n\
                             plain_deploy={deploy_pw}\n\
                             b64_deploy={pw_b64}\n\
                             [cua-bootstrap] final milestone: both entrypoints failed\n"
                        ),
                    );
                }
                both_failed_bg.notify_one();
                (
                    early_out,
                    imds_reqs,
                    vminit_out,
                    ud,
                    cfg.machine_id,
                    env_tok,
                    deploy_pw,
                )
            },
        );

        let sandboxes = rig.connect("m-accel-both-fail").await;
        let relay_reqs_before = rig.relay.requests();
        let (trace_buf, trace_sub) = trace_capture();

        let err = {
            let mut create_fut = std::pin::pin!(
                async {
                    tracing::callsite::rebuild_interest_cache();
                    sandboxes
                        .create(win_create_opts(
                            "win-both-fail-timeout",
                            Duration::from_secs(3600),
                            None,
                        ))
                        .await
                }
                .with_subscriber(trace_sub)
            );

            // Phase 1 (real time): wait until both entrypoints have failed, console output is
            // seeded, and BYOC wait_online has started polling FakeRelay.
            let wait_ready = async {
                both_failed.notified().await;
                while rig.relay.requests() <= relay_reqs_before {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                res = &mut create_fut => {
                    panic!("create finished before both entrypoints failed and wait_online began: {res:?}");
                }
                () = wait_ready => {}
            }

            // Phase 2 (paused virtual clock): advance through ONLINE_WAIT without real waiting.
            rig.relay.set_latency_ms(4_000);
            tokio::time::pause();
            let timed_out = tokio::select! {
                res = &mut create_fut => Some(res),
                () = tokio::time::sleep(
                    cua_byoc::provider::ONLINE_WAIT + Duration::from_millis(500),
                ) => None,
            };
            tokio::time::resume();
            rig.relay.set_latency_ms(0);

            // Phase 3 (real time): finish boot-log fetch and DeleteInstance rollback cleanly.
            match timed_out {
                Some(res) => res.expect_err("both entrypoints failed; create must time out"),
                None => tokio::time::timeout(Duration::from_secs(15), create_fut)
                    .await
                    .expect("create must time out and roll back after ONLINE_WAIT")
                    .expect_err("both entrypoints failed; create must time out"),
            }
        };

        let (early_out, imds_reqs, vminit_out, ud, mid, env_tok, deploy_pw) =
            guest_run.join_single();
        assert_eq!(
            imds_reqs,
            vec![
                "PUT /latest/api/token HTTP/1.1",
                "GET /latest/user-data HTTP/1.1"
            ]
        );
        for (label, out) in [("early", early_out), ("vminit", vminit_out)] {
            assert!(
                matches!(
                    out,
                    Err(BootstrapError::Transient(ref m))
                        if m == "session_wait_timeout:blocking_setup_ui:wwahost_setup_host"
                ),
                "{label}: expected session_wait_timeout:blocking_setup_ui:wwahost_setup_host, got {out:?}"
            );
        }

        let guest = &guest_run.guest;
        assert_eq!(guest.spawn_count.load(Ordering::Relaxed), 0);
        assert_eq!(guest.live_spacesd_count(), 0);
        assert_eq!(guest.register_task_calls.load(Ordering::Relaxed), 0);
        assert_eq!(guest.relay_connect_calls.load(Ordering::Relaxed), 0);
        assert!(guest.ttl_shutdown_delays.lock().unwrap().is_empty());
        assert!(!rig.relay.static_machine_online(&mid));

        let state = read_state(&guest.paths.state_file())
            .unwrap()
            .expect("state.json must record failed Claimed state");
        assert_eq!(state.phase, BootstrapPhase::Claimed);
        assert_eq!(state.owner_entrypoint, Entrypoint::Vminit);
        assert_eq!(state.owner_pid, VMINIT_COORDINATOR_PID);
        assert_eq!(
            state.takeover_reason.as_deref(),
            Some("takeover_after_claimed")
        );
        assert!(state.spacesd_pid.is_none());

        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Error::Timeout after both entrypoints failed, got {err:?}"
        );
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("did not become reachable over the static relay"),
            "{err_msg}"
        );
        assert!(
            err_msg.contains("[cua-bootstrap] final milestone: both entrypoints failed"),
            "safe console milestone must survive timeout error summary: {err_msg}"
        );

        {
            let f = rig.state.lock().unwrap();
            assert!(
                f.instances.is_empty(),
                "timeout rollback must delete ECS instance"
            );
            assert!(f.count_calls("GetInstanceConsoleOutput") >= 1);
            assert!(f.count_calls("DeleteInstance") >= 1);
        }
        assert!(
            cua_byoc::Store::new(rig.home.path())
                .resources()
                .unwrap()
                .into_iter()
                .all(|r| r.resource_type != "instance"),
            "timeout rollback must remove instance record from Store"
        );
        assert!(
            cua_auth::Store::File(rig.home.path().join("credentials.json"))
                .load_secret("byoc-env-tokens-aliyun-ecs")
                .unwrap()
                .is_none(),
            "timeout rollback must delete Static Relay env_token"
        );

        let boot_logs: Vec<String> = std::fs::read_dir(rig.home.path().join("cloud/boot-logs"))
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect();
        assert!(!boot_logs.is_empty());
        assert!(
            boot_logs.iter().any(|log| {
                log.contains("[cua-bootstrap] early boot: desktop blocked by setup UI")
                    && log.contains("[cua-bootstrap] final milestone: both entrypoints failed")
            }),
            "safe diagnostics must survive in saved boot log: {boot_logs:?}"
        );

        let trace_logs = trace_buf.read();
        assert!(
            trace_logs.contains("bootstrap_mode=\"ecs-v1\""),
            "expected bootstrap_mode milestone in tracing logs:\n{trace_logs}"
        );
        assert!(
            trace_logs.contains("outcome=\"timeout\""),
            "expected timeout outcome milestone in tracing logs:\n{trace_logs}"
        );

        let tok_b64 = base64::engine::general_purpose::STANDARD.encode(static_tok);
        let env_b64 = base64::engine::general_purpose::STANDARD.encode(&env_tok);
        let pw_b64 = base64::engine::general_purpose::STANDARD.encode(&deploy_pw);
        let b64_payload = extract_envelope_b64(&ud);
        let mut forbidden: Vec<(&str, &str)> = vec![
            ("relay_token", static_tok),
            ("env_token", env_tok.as_str()),
            ("deploy_password", deploy_pw.as_str()),
            ("relay_token_b64", tok_b64.as_str()),
            ("env_token_b64", env_b64.as_str()),
            ("deploy_password_b64", pw_b64.as_str()),
            ("envelope_begin", cua_bootstrap::ENVELOPE_BEGIN),
            ("envelope_end", cua_bootstrap::ENVELOPE_END),
            ("envelope_var", "$cuaEnvelope"),
        ];
        let chunks: Vec<&str> = b64_payload
            .as_bytes()
            .chunks(40)
            .filter(|c| c.len() >= 24)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        for chunk in &chunks {
            forbidden.push(("envelope_b64_chunk", chunk));
        }

        assert_no_secrets_in_text("timeout error", &err_msg, &forbidden);
        assert_no_secrets_in_text("tracing logs", &trace_logs, &forbidden);
        for log in &boot_logs {
            assert_no_secrets_in_text("saved boot log", log, &forbidden);
        }
        assert_no_secrets_in_files(
            &[
                guest.paths.log_file.as_path(),
                guest.paths.state_file().as_path(),
            ],
            &forbidden,
        );
        let home_text = read_dir_text(rig.home.path());
        assert_no_secrets_in_text(
            "persisted Cua home",
            &home_text,
            &[
                ("env_token", env_tok.as_str()),
                ("deploy_password", deploy_pw.as_str()),
                ("env_token_b64", env_b64.as_str()),
                ("deploy_password_b64", pw_b64.as_str()),
            ],
        );
    }
}

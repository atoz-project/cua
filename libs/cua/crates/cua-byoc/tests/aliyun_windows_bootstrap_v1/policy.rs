// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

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
async fn requested_windows_mode_is_checked_before_dry_run_and_create() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    {
        let mut f = s.lock().unwrap();
        f.add_image(private_win_image("m-import", BTreeMap::new()));
        f.add_image(private_win_image("m-ready", accepted_ecs_v1_tags(None)));
        for (id, key, value) in [
            ("m-other-scenario", "cr-scenario", Some("another")),
            ("m-other-session", "cr-session-mode", Some("interactive")),
            ("m-no-session", "cr-session-mode", None),
            ("m-no-scenario", "cr-scenario", None),
            ("m-wrong-adapter", "cr-bootstrap-adapter", Some("another")),
        ] {
            let mut metadata = accepted_ecs_v1_tags(None);
            if let Some(value) = value {
                metadata.insert(key.into(), value.into());
            } else {
                metadata.remove(key);
            }
            f.add_image(private_win_image(id, metadata));
        }
        for (id, status) in [("m-a", "accepted"), ("m-uncertified", "candidate")] {
            f.add_image(private_win_image(
                id,
                tags(&[
                    ("cr-scenario", "cua"),
                    ("cr-cua-disk", "standard"),
                    ("cr-session-mode", "prewarmed-autologon"),
                    ("cr-status", status),
                    ("cr-cold-boot-verified", "true"),
                ]),
            ));
        }
        for (id, key, value) in [
            ("m-partial", "cr-bootstrap-version", "1.0"),
            ("m-adapter", "cr-bootstrap-adapter", "aliyun-ecs"),
            ("m-disk", "cr-cua-disk", "system-only"),
            ("m-standard-only", "cr-cua-disk", "standard"),
            ("m-version-alone", "cr-spacesd-version", "1.2.3"),
        ] {
            f.add_image(private_win_image(id, tags(&[(key, value)])));
        }
    }
    let mut c = conn(&api);
    c.no_public_ip = true;
    for (selector, reason) in [
        ("ecs-v1:m-import", "requires ecs-v1"),
        ("prewarmed:m-import", "requires prewarmed"),
        ("prewarmed:m-ready", "requires prewarmed"),
        ("standard:m-a", "requires standard"),
        ("standard:m-ready", "requires standard"),
        ("m-partial", "missing cr-cua-bootstrap"),
        ("m-adapter", "missing cr-cua-bootstrap"),
        ("m-disk", "missing cr-cua-bootstrap"),
        ("m-standard-only", "cr-status"),
        ("m-version-alone", "cr-status"),
        ("m-uncertified", "cr-status"),
        ("ecs-v1:m-other-scenario", "cr-scenario"),
        ("m-other-session", "cr-session-mode"),
        ("ecs-v1:m-no-session", "cr-session-mode"),
        ("m-no-scenario", "cr-scenario"),
        ("ecs-v1:m-wrong-adapter", "cr-bootstrap-adapter"),
        ("ecs-v1:", "invalid Windows image selector"),
        ("ecs-v1:ecs-v1:m-ready", "invalid Windows image selector"),
    ] {
        let spec = ProvisionSpec {
            family: "windows".into(),
            runtime: "native".into(),
            ttl_secs: 3600,
            cloud_image_id: Some(selector.into()),
            ..Default::default()
        };
        let err = api.prepare_provision(&c, &spec).await.unwrap_err();
        assert!(
            matches!(&err, Error::InvalidArgument(msg) if msg.contains(reason)),
            "{selector}: {err}"
        );
        let report = api.preflight_provision(&c, &spec).await;
        assert!(!report.ok(), "{selector}: {:?}", report.checks);
    }
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    let unresolved = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        prepared: true,
        disk_gb: 60,
        tags: model::tags("owner-1", "sb", "test-unresolved", 0),
        cloud_image_id: Some("ecs-v1:m-ready".into()),
        ..Default::default()
    };
    let err = api.provision(&c, &unresolved).await.unwrap_err();
    assert!(
        matches!(&err, Error::InvalidArgument(msg) if msg.contains("unresolved image selector")),
        "{err}"
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    let plain = api
        .validate_image_id(&c, "standard:m-import", "windows")
        .await
        .unwrap();
    assert_eq!(plain.image_id, "m-import");
    assert_eq!(plain.bootstrap, WindowsBootstrapMode::Standard);
    assert_eq!(
        api.validate_image_id(&c, "prewarmed:m-a", "windows")
            .await
            .unwrap()
            .bootstrap,
        WindowsBootstrapMode::AliyunPrewarmed
    );
}

#[tokio::test]
async fn vm_capture_requires_matching_hardware_before_dry_run_or_create() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    let mut c = conn(&api);
    c.no_public_ip = true;
    let mut metadata = accepted_ecs_v1_tags(None);
    metadata.insert("cr-vm-profile".into(), "ecs.hfc6.xlarge".into());
    let mut image = private_win_image("m-vm", metadata);
    image.size_gb = 60;
    {
        let mut fake = s.lock().unwrap();
        fake.add_image(image);
        fake.add_instance_type("ecs.hfc6.xlarge", 4, 8.0);
        fake.add_instance_type("ecs.c6.xlarge", 4, 8.0);
    }
    let mut spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        machine_type: "ecs.c6.xlarge".into(),
        machine_type_explicit: true,
        ttl_secs: 3600,
        cloud_image_id: Some("ecs-v1:m-vm".into()),
        ..Default::default()
    };
    let err = api.prepare_provision(&c, &spec).await.unwrap_err();
    assert!(
        err.to_string().contains("--instance-type ecs.hfc6.xlarge"),
        "{err}"
    );
    assert!(!api.preflight_provision(&c, &spec).await.ok());
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    c.windows_image_id = Some("ecs-v1:m-vm".into());
    c.instance_type = Some("ecs.c6.xlarge".into());
    let report = api.test(&c).await;
    assert!(
        report
            .checks
            .iter()
            .any(|x| x.detail.contains("--instance-type ecs.hfc6.xlarge")),
        "{:?}",
        report.checks
    );
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    spec.machine_type = "ecs.hfc6.xlarge".into();
    api.prepare_provision(&c, &spec).await.unwrap();
    c.instance_type = Some("ecs.hfc6.xlarge".into());
    spec.machine_type = "ecs.c7.xlarge".into();
    spec.machine_type_explicit = false;
    api.resolve_image_id(&c, &spec).await.unwrap();
    let prepared = api.prepare_provision(&c, &spec).await.unwrap();
    assert_eq!(
        prepared.sizing.unwrap().machine_type.as_deref(),
        Some("ecs.hfc6.xlarge")
    );
    spec.machine_type_explicit = true;
    assert!(api.resolve_image_id(&c, &spec).await.is_err());
    let mut partial = accepted_ecs_v1_tags(None);
    partial.insert("cr-deployment".into(), "imds-v1".into());
    s.lock()
        .unwrap()
        .add_image(private_win_image("m-incomplete", partial));
    let err = api
        .validate_image_id(&c, "m-incomplete", "windows")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("cr-vm-profile"));
}

#[tokio::test]
async fn baked_desktops_preserve_capacity_in_preflight_pricing_and_launch() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    let mut c = conn(&api);
    c.no_public_ip = true;
    for (id, size, metadata) in [
        (
            "m-small",
            40,
            tags(&[
                ("cr-scenario", "cua"),
                ("cr-session-mode", "prewarmed-autologon"),
                ("cr-status", "accepted"),
                ("cr-cold-boot-verified", "true"),
            ]),
        ),
        ("m-typical", 60, accepted_ecs_v1_tags(None)),
        ("m-large", 80, accepted_ecs_v1_tags(None)),
        ("m-unknown", 0, accepted_ecs_v1_tags(None)),
    ] {
        let mut image = private_win_image(id, metadata);
        image.size_gb = size;
        s.lock().unwrap().add_image(image);
        let mut spec = ProvisionSpec {
            family: "windows".into(),
            runtime: "native".into(),
            ttl_secs: 3600,
            cloud_image_id: Some(id.into()),
            ..Default::default()
        };
        for wrong in [size + 40, size.saturating_sub(10)] {
            spec.disk_gb = wrong;
            let before = s.lock().unwrap().count_calls("RunInstances");
            let err = api.prepare_provision(&c, &spec).await.unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
            assert!(!api.preflight_provision(&c, &spec).await.ok());
            assert_eq!(s.lock().unwrap().count_calls("RunInstances"), before);
        }
        if size == 0 {
            continue;
        }
        c.max_size = model::MaxSize::parse(&format!("8x32x{}", size - 1));
        spec.disk_gb = 0;
        let before = s.lock().unwrap().count_calls("RunInstances");
        let err = api.prepare_provision(&c, &spec).await.unwrap_err();
        assert!(err.to_string().contains("--max-size"), "{err}");
        assert!(!api.preflight_provision(&c, &spec).await.ok());
        assert_eq!(s.lock().unwrap().count_calls("RunInstances"), before);
        c.max_size = model::MaxSize::parse(&format!("8x32x{size}"));
        for requested in [0, size] {
            spec.disk_gb = requested;
            let prep = api.prepare_provision(&c, &spec).await.unwrap();
            assert_eq!(prep.sizing.as_ref().unwrap().disk_gb, Some(size));
            let mut prepared = spec.clone();
            prep.apply_to(&mut prepared);
            assert_eq!(cua_byoc::aliyun::system_disk_for(&prepared).0, size);
            let report = api.preflight_provision(&c, &spec).await;
            assert!(report.ok(), "{:?}", report.checks);
            assert!(
                report.checks.iter().any(|check| {
                    check.detail.contains(prep.windows_bootstrap.as_str())
                        && check.detail.contains(&format!("{size} GiB"))
                }),
                "{:?}",
                report.checks
            );
            let run = s.lock().unwrap().calls_for("RunInstances").pop().unwrap();
            assert_eq!(run.params["DryRun"], "true");
            assert_eq!(run.params["SystemDisk.Size"], size.to_string());
        }
        c.max_size = None;
    }
}

#[tokio::test]
async fn ordinary_custom_image_dry_run_and_preparation_share_the_family_disk_floor() {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    let mut c = conn(&api);
    let mut image = private_win_image("m-ordinary", BTreeMap::new());
    image.size_gb = 30;
    s.lock().unwrap().add_image(image);
    let spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 3600,
        cloud_image_id: Some("standard:m-ordinary".into()),
        disk_gb: 40,
        ..Default::default()
    };
    c.max_size = model::MaxSize::parse("8x32x40");
    let err = api.prepare_provision(&c, &spec).await.unwrap_err();
    assert!(err.to_string().contains("--max-size"), "{err}");
    assert!(!api.preflight_provision(&c, &spec).await.ok());
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    c.max_size = None;
    let prep = api.prepare_provision(&c, &spec).await.unwrap();
    assert_eq!(prep.sizing.unwrap().disk_gb, Some(60));
    let report = api.preflight_provision(&c, &spec).await;
    assert!(report.ok(), "{:?}", report.checks);
    let run = s.lock().unwrap().calls_for("RunInstances").pop().unwrap();
    assert_eq!(run.params["SystemDisk.Size"], "60");
}

#[tokio::test]
async fn desktop_launch_constraints_apply_to_both_baked_modes_before_dry_run() {
    for (mode, metadata) in [
        ("ecs-v1", accepted_ecs_v1_tags(None)),
        (
            "prewarmed",
            tags(&[
                ("cr-scenario", "cua"),
                ("cr-session-mode", "prewarmed-autologon"),
                ("cr-status", "accepted"),
                ("cr-cold-boot-verified", "true"),
            ]),
        ),
    ] {
        assert_baked_desktop_constraints(mode, metadata).await;
    }
}

async fn assert_baked_desktop_constraints(mode: &str, metadata: BTreeMap<String, String>) {
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    s.lock()
        .unwrap()
        .add_image(private_win_image("m-preflight-v1", metadata));
    let mut c = conn(&api);
    let valid = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 3600,
        cloud_image_id: Some(format!("{mode}:m-preflight-v1")),
        ..Default::default()
    };
    c.no_public_ip = false;
    assert!(!api.preflight_provision(&c, &valid).await.ok());
    let err = api.prepare_provision(&c, &valid).await.unwrap_err();
    assert!(err.to_string().contains("--no-public-ip"), "{mode}: {err}");
    c.no_public_ip = true;
    for (spec, reason) in [
        (
            ProvisionSpec {
                ttl_secs: 0,
                ..valid.clone()
            },
            "finite TTL",
        ),
        (
            ProvisionSpec {
                role: ROLE_HOST.into(),
                ..valid.clone()
            },
            "isolated",
        ),
        (
            ProvisionSpec {
                peer_ports: Some((8010, 8011)),
                ..valid.clone()
            },
            "isolated",
        ),
    ] {
        let err = api.prepare_provision(&c, &spec).await.unwrap_err();
        assert!(err.to_string().contains(reason), "{mode}: {err}");
        let report = api.preflight_provision(&c, &spec).await;
        assert!(
            report.checks.iter().any(|check| {
                !check.ok && check.name == "windows_image" && check.detail.contains(reason)
            }),
            "{:?}",
            report.checks
        );
    }
    assert_eq!(s.lock().unwrap().count_calls("RunInstances"), 0);
    let report = api.preflight_provision(&c, &valid).await;
    assert!(report.ok(), "{:?}", report.checks);
    let state = s.lock().unwrap();
    assert_eq!(state.count_calls("RunInstances"), 1);
    let run = state
        .calls
        .iter()
        .find(|call| call.action == "RunInstances")
        .unwrap();
    assert_eq!(run.params["DryRun"], "true");
    assert_eq!(run.params["ImageId"], "m-preflight-v1");
    assert_eq!(run.params["InternetMaxBandwidthOut"], "0");
    assert!(!run.params.contains_key("SystemDisk.Category"));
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

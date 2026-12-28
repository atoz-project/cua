// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Focused offline regression tests for Alibaba Cloud ECS preflight DryRun
//! image/instance selection and per-create override routing (atoz-project/cua#47).
#![cfg(feature = "aliyun-ecs")]

use std::sync::Arc;
use std::time::Duration;

use cua_byoc::RelayAccess;
use cua_byoc::aliyun_ecs::TokenStore;
use cua_byoc::api::{CloudApi, Target};
use cua_byoc::model::{Connection, ProvisionSpec};
use cua_byoc::testing::fake_aliyun::{FakeImage, FakeVSwitch, FakeVpc, S, start_fake};
use cua_host::testing::FakeRelay;
use cua_sandbox_core::byoc::{CloudManager, ConnectRequest};
use serde_json::json;

fn seed_cn_beijing_hfc6(s: &S) {
    let mut f = s.lock().unwrap();
    f.add_instance_type("ecs.hfc6.xlarge", 4, 8.0);
    f.add_instance_type("ecs.gn7i.xlarge", 4, 16.0);
    f.add_instance_type("ecs.other.xlarge", 4, 8.0);
}

fn gpu_ubuntu_image() -> FakeImage {
    FakeImage {
        image_id: "ubuntu_24_04_x64_100G_with_gpu_driver_and_cuda_alibase_20261113.vhd".into(),
        image_name: "ubuntu_24_04_x64_100G_with_gpu_driver_and_cuda_alibase_20261113.vhd".into(),
        os_type: "linux".into(),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "system".into(),
        region_id: "cn-beijing".into(),
        creation_time: "2026-11-13T00:00:00Z".into(),
        size_gb: 100,
        supported_instance_types: Some(vec!["ecs.gn7i.xlarge".into()]),
        ..Default::default()
    }
}

fn generic_incompatible_ubuntu_image() -> FakeImage {
    FakeImage {
        image_id: "ubuntu_24_04_x64_20G_alibase_20261201.vhd".into(),
        image_name: "ubuntu_24_04_x64_20G_alibase_20261201.vhd".into(),
        os_type: "linux".into(),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "system".into(),
        region_id: "cn-beijing".into(),
        creation_time: "2026-12-01T00:00:00Z".into(),
        size_gb: 20,
        supported_instance_types: Some(vec!["ecs.other.xlarge".into()]),
        ..Default::default()
    }
}

fn custom_windows_image(id: &str, supported: &[&str]) -> FakeImage {
    FakeImage {
        image_id: id.into(),
        image_name: format!("custom-{id}"),
        os_type: "windows".into(),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "self".into(),
        region_id: "cn-beijing".into(),
        creation_time: "2026-11-01T00:00:00Z".into(),
        size_gb: 100,
        supported_instance_types: Some(supported.iter().map(|s| (*s).to_string()).collect()),
        ..Default::default()
    }
}

fn custom_linux_image(id: &str, supported: &[&str]) -> FakeImage {
    FakeImage {
        image_id: id.into(),
        image_name: format!("custom-{id}"),
        os_type: "linux".into(),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "self".into(),
        region_id: "cn-beijing".into(),
        creation_time: "2026-11-01T00:00:00Z".into(),
        size_gb: 40,
        supported_instance_types: Some(supported.iter().map(|s| (*s).to_string()).collect()),
        ..Default::default()
    }
}

#[tokio::test]
async fn windows_connect_and_test_dry_run_requested_windows_image_despite_unsupported_newest_ubuntu()
 {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
    );
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    seed_cn_beijing_hfc6(&s);
    {
        let mut f = s.lock().unwrap();
        // Make every official Ubuntu image in cn-beijing incompatible with ecs.hfc6.xlarge,
        // including both the real GPU/CUDA image and an arbitrary non-GPU-named newer image.
        f.images.retain(|img| img.os_type != "linux");
        f.add_image(gpu_ubuntu_image());
        f.add_image(generic_incompatible_ubuntu_image());
        f.add_image(custom_windows_image(
            "m-2zebnczun01u2c5zzd0q",
            &["ecs.hfc6.xlarge"],
        ));
        f.add_image(custom_windows_image(
            "m-2zeeqpoalo73r1psdqjb",
            &["ecs.hfc6.xlarge"],
        ));
    }

    let (_, clouds) = cua_byoc::clouds(dir.path(), vec![api], access);

    let target = Target {
        provider: "aliyun-ecs".into(),
        region: Some("cn-beijing".into()),
        token: Some("LTAI_TEST_AK:secret123".into()),
        windows_image_id: Some("m-2zebnczun01u2c5zzd0q".into()),
        instance_type: Some("ecs.hfc6.xlarge".into()),
        ..Default::default()
    };

    let report = clouds.test(&target).await.unwrap();
    assert!(report.ok, "{:?}", report.checks);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "windows_image" && c.ok),
        "{:?}",
        report.checks
    );
    assert!(
        store.load().is_none(),
        "test must not persist credentials into TokenStore"
    );

    {
        let f = s.lock().unwrap();
        assert!(f.instances.is_empty(), "preflight must allocate zero VMs");
        assert!(f.vpcs.is_empty() && f.vswitches.is_empty() && f.security_groups.is_empty());
        assert!(
            !f.calls.iter().any(|c| c.action == "CreateSecurityGroup"),
            "preflight must never call CreateSecurityGroup"
        );
        let run_calls = f.calls_for("RunInstances");
        assert_eq!(run_calls.len(), 1, "expected 1 DryRun RunInstances call");
        assert_eq!(
            run_calls[0].params.get("DryRun").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            run_calls[0].params.get("ImageId").map(String::as_str),
            Some("m-2zebnczun01u2c5zzd0q")
        );
        assert_eq!(
            run_calls[0].params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
        assert_eq!(
            run_calls[0].params.get("Tag.1.Key").map(String::as_str),
            Some("cua-managed")
        );
        assert_eq!(
            run_calls[0].params.get("Tag.1.Value").map(String::as_str),
            Some("true")
        );
        let create_vpc = f.calls_for("CreateVpc");
        assert_eq!(create_vpc.len(), 1);
        assert_eq!(
            create_vpc[0].params.get("DryRun").map(String::as_str),
            Some("true")
        );
    }

    s.lock().unwrap().calls.clear();
    let connected = clouds
        .connect_with(&ConnectRequest {
            target,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(connected.provider.status, "connected");
    assert_eq!(
        connected.provider.windows_image_id.as_deref(),
        Some("m-2zebnczun01u2c5zzd0q")
    );
    assert_eq!(
        connected.provider.instance_type.as_deref(),
        Some("ecs.hfc6.xlarge")
    );
    assert!(s.lock().unwrap().instances.is_empty());

    // Testing with a different Windows image overrides the saved connection default for DryRun
    // without mutating the saved connection.
    s.lock().unwrap().calls.clear();
    let second = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            windows_image_id: Some("m-2zeeqpoalo73r1psdqjb".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(second.ok, "{:?}", second.checks);
    {
        let f = s.lock().unwrap();
        let run_calls = f.calls_for("RunInstances");
        assert_eq!(run_calls.len(), 1);
        assert_eq!(
            run_calls[0].params.get("ImageId").map(String::as_str),
            Some("m-2zeeqpoalo73r1psdqjb")
        );
        assert_eq!(
            run_calls[0].params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
        assert!(f.instances.is_empty());
    }
    let saved = cua_byoc::Store::new(dir.path())
        .connection("aliyun-ecs")
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.windows_image_id.as_deref(),
        Some("m-2zebnczun01u2c5zzd0q")
    );
}

#[tokio::test]
async fn dry_run_fails_closed_on_not_match_for_requested_windows_and_dual_configured_images() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
    );
    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    seed_cn_beijing_hfc6(&s);
    {
        let mut f = s.lock().unwrap();
        f.add_image(custom_windows_image(
            "m-win-unsupported",
            &["ecs.g7.xlarge"],
        ));
        f.add_image(custom_windows_image(
            "m-2zebnczun01u2c5zzd0q",
            &["ecs.hfc6.xlarge"],
        ));
        f.add_image(custom_linux_image("m-lin-ok", &["ecs.hfc6.xlarge"]));
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-existing-1".into(),
            region_id: "cn-beijing".into(),
            status: "Available".into(),
            cidr_block: "10.30.0.0/16".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-existing-1".into(),
            vpc_id: "vpc-existing-1".into(),
            region_id: "cn-beijing".into(),
            zone_id: "cn-beijing-h".into(),
            status: "Available".into(),
            cidr_block: "10.30.1.0/24".into(),
            available_ip_address_count: Some(128),
            ..Default::default()
        });
    }

    let (_, clouds) = cua_byoc::clouds(dir.path(), vec![api], access);

    // 1. Unsupported requested Windows image must fail closed with InvalidParameter.NotMatch
    //    even though compatible Ubuntu images exist.
    let bad_win = Target {
        provider: "aliyun-ecs".into(),
        region: Some("cn-beijing".into()),
        token: Some("LTAI_TEST_AK:secret123".into()),
        windows_image_id: Some("m-win-unsupported".into()),
        instance_type: Some("ecs.hfc6.xlarge".into()),
        ..Default::default()
    };
    let rep = clouds.test(&bad_win).await.unwrap();
    assert!(!rep.ok, "{:?}", rep.checks);
    let perm = rep.checks.iter().find(|c| c.name == "permissions").unwrap();
    assert!(!perm.ok);
    assert!(
        perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("m-win-unsupported"),
        "{perm:?}"
    );

    let err = clouds
        .connect_with(&ConnectRequest {
            target: bad_win,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("InvalidParameter.NotMatch"),
        "{err}"
    );
    assert!(store.load().is_none(), "failed connect must not save creds");
    assert!(
        cua_byoc::Store::new(dir.path())
            .connection("aliyun-ecs")
            .unwrap()
            .is_none()
    );

    // 2. When both windows_image_id and linux_image_id are configured, an incompatible
    //    windows_image_id must still fail closed even when linux_image_id is compatible.
    let dual_bad = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            windows_image_id: Some("m-win-unsupported".into()),
            linux_image_id: Some("m-lin-ok".into()),
            instance_type: Some("ecs.hfc6.xlarge".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!dual_bad.ok, "{:?}", dual_bad.checks);
    let perm = dual_bad
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok && perm.detail.contains("InvalidParameter.NotMatch"),
        "{perm:?}"
    );

    // 3. When both configured images are supported, DryRun validates both with DryRun=true.
    s.lock().unwrap().calls.clear();
    let dual_ok = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            windows_image_id: Some("m-2zebnczun01u2c5zzd0q".into()),
            linux_image_id: Some("m-lin-ok".into()),
            instance_type: Some("ecs.hfc6.xlarge".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(dual_ok.ok, "{:?}", dual_ok.checks);
    {
        let f = s.lock().unwrap();
        let run_images: Vec<String> = f
            .calls_for("RunInstances")
            .into_iter()
            .map(|c| {
                assert_eq!(c.params.get("DryRun").map(String::as_str), Some("true"));
                c.params.get("ImageId").cloned().unwrap_or_default()
            })
            .collect();
        assert_eq!(run_images, vec!["m-2zebnczun01u2c5zzd0q", "m-lin-ok"]);
        assert!(f.instances.is_empty());
    }

    // 4. Existing VPC + --no-public-ip + RAM permission denial remain preserved and fail-closed.
    s.lock().unwrap().calls.clear();
    let vpc_target = Target {
        provider: "aliyun-ecs".into(),
        region: Some("cn-beijing".into()),
        token: Some("LTAI_TEST_AK:secret123".into()),
        vpc_id: Some("vpc-existing-1".into()),
        vswitch_id: Some("vsw-existing-1".into()),
        no_public_ip: true,
        windows_image_id: Some("m-2zebnczun01u2c5zzd0q".into()),
        instance_type: Some("ecs.hfc6.xlarge".into()),
        ..Default::default()
    };
    let vpc_ok = clouds.test(&vpc_target).await.unwrap();
    assert!(vpc_ok.ok, "{:?}", vpc_ok.checks);
    {
        let f = s.lock().unwrap();
        assert_eq!(f.count_calls("CreateVpc"), 0);
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-2zebnczun01u2c5zzd0q")
        );
        assert_eq!(
            run.params.get("VSwitchId").map(String::as_str),
            Some("vsw-existing-1")
        );
        assert_eq!(
            run.params
                .get("InternetMaxBandwidthOut")
                .map(String::as_str),
            Some("0")
        );
    }

    s.lock()
        .unwrap()
        .forbidden_actions
        .insert("ecs:RunInstances".into());
    let forbidden = clouds.test(&vpc_target).await.unwrap();
    assert!(!forbidden.ok, "{:?}", forbidden.checks);
    let perm = forbidden
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok && perm.detail.contains("Forbidden.RAM"),
        "{perm:?}"
    );
}

#[tokio::test]
async fn linux_default_preflight_filters_by_instance_type_and_fails_closed_when_incompatible() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
    );
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    seed_cn_beijing_hfc6(&s);
    {
        let mut f = s.lock().unwrap();
        f.add_image(gpu_ubuntu_image());
        f.add_image(generic_incompatible_ubuntu_image());
    }

    let (_, clouds) = cua_byoc::clouds(dir.path(), vec![api.clone()], access);

    // 1. Default Linux preflight with explicit instance_type queries DescribeImages with
    //    InstanceType + ActionType=CreateEcs and DryRuns the compatible Ubuntu image.
    let rep = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            instance_type: Some("ecs.hfc6.xlarge".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(rep.ok, "{:?}", rep.checks);
    let names: Vec<&str> = rep.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        ["credentials", "region", "machine", "image", "permissions"]
    );
    {
        let f = s.lock().unwrap();
        let desc = f
            .calls_for("DescribeImages")
            .into_iter()
            .find(|c| c.params.get("ImageName").map(String::as_str) == Some("ubuntu_24_04_x64*"))
            .expect("DescribeImages for official ubuntu_24_04_x64*");
        assert_eq!(
            desc.params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
        assert_eq!(
            desc.params.get("ActionType").map(String::as_str),
            Some("CreateEcs")
        );
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("ubuntu_24_04_x64_20G_alibase_20250101.vhd")
        );
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
        assert!(f.instances.is_empty());
    }

    // 2. Default Linux without instance_type preserves default Linux baseline selection.
    s.lock().unwrap().calls.clear();
    let baseline = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(baseline.ok, "{:?}", baseline.checks);
    {
        let f = s.lock().unwrap();
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("ubuntu_24_04_x64_20G_alibase_20250101.vhd")
        );
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.e-c1m2.large")
        );
    }

    // 3. prepare_provision for Linux default also filters official images by resolved InstanceType.
    s.lock().unwrap().calls.clear();
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let conn = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    let prep = api
        .prepare_provision(
            &conn,
            &ProvisionSpec {
                family: "linux".into(),
                machine_type: "ecs.hfc6.xlarge".into(),
                machine_type_explicit: true,
                disk_gb: 40,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        prep.cloud_image_id.as_deref(),
        Some("ubuntu_24_04_x64_20G_alibase_20250101.vhd")
    );

    // 4. If DescribeImages still returns only an incompatible image, DryRun fails closed on NotMatch.
    {
        let mut f = s.lock().unwrap();
        f.images.retain(|img| img.os_type != "linux");
        f.add_image(generic_incompatible_ubuntu_image());
        f.ignore_describe_images_instance_type = true;
    }
    let failed = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            instance_type: Some("ecs.hfc6.xlarge".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!failed.ok, "{:?}", failed.checks);
    let perm = failed
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok && perm.detail.contains("InvalidParameter.NotMatch"),
        "{perm:?}"
    );
}

#[tokio::test]
async fn per_create_override_routing_validates_requested_spec_image_and_instance_in_dry_run() {
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    seed_cn_beijing_hfc6(&s);
    {
        let mut f = s.lock().unwrap();
        // Make all official Ubuntu images incompatible with ecs.hfc6.xlarge.
        f.images.retain(|img| img.os_type != "linux");
        f.add_image(gpu_ubuntu_image());
        f.add_image(generic_incompatible_ubuntu_image());
        f.add_image(custom_windows_image(
            "m-2zebnczun01u2c5zzd0q",
            &["ecs.hfc6.xlarge"],
        ));
        f.add_image(custom_windows_image("m-conn-old-win", &["ecs.c7.xlarge"]));
        f.add_image(custom_windows_image(
            "m-bad-override-win",
            &["ecs.c7.xlarge"],
        ));
        f.add_image(custom_linux_image("m-lin-override", &["ecs.hfc6.xlarge"]));
        f.add_image(FakeImage {
            image_id: "win2025_24H2_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
            image_name: "win2025_24H2_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
            os_type: "windows".into(),
            os_name_en: Some("Windows Server 2025 DataCenter Edition 64bit English Edition".into()),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "system".into(),
            region_id: "cn-beijing".into(),
            creation_time: "2026-10-14T00:00:00Z".into(),
            size_gb: 40,
            supported_instance_types: Some(vec!["ecs.hfc6.xlarge".into()]),
            ..Default::default()
        });
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-user-bj".into(),
            region_id: "cn-beijing".into(),
            status: "Available".into(),
            cidr_block: "10.40.0.0/16".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-user-bj".into(),
            vpc_id: "vpc-user-bj".into(),
            region_id: "cn-beijing".into(),
            zone_id: "cn-beijing-h".into(),
            status: "Available".into(),
            cidr_block: "10.40.1.0/24".into(),
            available_ip_address_count: Some(64),
            ..Default::default()
        });
    }
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });

    // 1. Per-create Windows cloud_image_id overrides both absent defaults and an incompatible
    //    connection default (m-conn-old-win), and never DryRuns Ubuntu.
    let mut conn = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    conn.windows_image_id = Some("m-conn-old-win".into());
    conn.instance_type = Some("ecs.c7.xlarge".into());

    let win_override_spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        machine_type: "ecs.hfc6.xlarge".into(),
        machine_type_explicit: true,
        disk_gb: 100,
        cloud_image_id: Some("m-2zebnczun01u2c5zzd0q".into()),
        ..Default::default()
    };

    let preflight = api.preflight_provision(&conn, &win_override_spec).await;
    assert!(preflight.ok(), "{:?}", preflight.checks);
    {
        let f = s.lock().unwrap();
        let runs = f.calls_for("RunInstances");
        assert_eq!(runs.len(), 1);
        assert_eq!(
            runs[0].params.get("DryRun").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            runs[0].params.get("ImageId").map(String::as_str),
            Some("m-2zebnczun01u2c5zzd0q")
        );
        assert_eq!(
            runs[0].params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
        assert!(f.instances.is_empty());
    }

    // Confirm prepare_provision routes to the exact same image/instance pair.
    let prep = api
        .prepare_provision(&conn, &win_override_spec)
        .await
        .unwrap();
    assert_eq!(
        prep.cloud_image_id.as_deref(),
        Some("m-2zebnczun01u2c5zzd0q")
    );
    assert_eq!(
        prep.sizing.as_ref().and_then(|s| s.machine_type.as_deref()),
        Some("ecs.hfc6.xlarge")
    );

    // 2. Incompatible per-create Windows cloud_image_id fails closed on NotMatch even when
    //    conn.windows_image_id is compatible.
    conn.windows_image_id = Some("m-2zebnczun01u2c5zzd0q".into());
    conn.instance_type = Some("ecs.hfc6.xlarge".into());
    let bad_override_spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        disk_gb: 100,
        cloud_image_id: Some("m-bad-override-win".into()),
        ..Default::default()
    };
    let bad_res = api.preflight_provision(&conn, &bad_override_spec).await;
    assert!(!bad_res.ok(), "{:?}", bad_res.checks);
    let perm = bad_res
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok
            && perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("m-bad-override-win"),
        "{perm:?}"
    );

    // 3. Per-create Linux cloud_image_id routes DryRun to the Linux override.
    s.lock().unwrap().calls.clear();
    let lin_override_spec = ProvisionSpec {
        family: "linux".into(),
        disk_gb: 40,
        cloud_image_id: Some("m-lin-override".into()),
        ..Default::default()
    };
    let lin_res = api.preflight_provision(&conn, &lin_override_spec).await;
    assert!(lin_res.ok(), "{:?}", lin_res.checks);
    {
        let f = s.lock().unwrap();
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-lin-override")
        );
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.hfc6.xlarge")
        );
    }

    // 4. Windows spec without per-create or connection default resolves official Windows Server
    //    (not Ubuntu) and DryRuns it cleanly, preserving existing VPC and --no-public-ip flags.
    s.lock().unwrap().calls.clear();
    let mut vpc_conn = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    vpc_conn.instance_type = Some("ecs.hfc6.xlarge".into());
    vpc_conn.vpc_id = Some("vpc-user-bj".into());
    vpc_conn.vswitch_id = Some("vsw-user-bj".into());
    vpc_conn.no_public_ip = true;

    let official_win_spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        disk_gb: 60,
        ..Default::default()
    };
    let official_win_res = api.preflight_provision(&vpc_conn, &official_win_spec).await;
    assert!(official_win_res.ok(), "{:?}", official_win_res.checks);
    {
        let f = s.lock().unwrap();
        assert_eq!(f.count_calls("CreateVpc"), 0);
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("win2025_24H2_x64_dtc_en-us_40G_alibase_20261014.vhd")
        );
        assert_eq!(
            run.params.get("VSwitchId").map(String::as_str),
            Some("vsw-user-bj")
        );
        assert_eq!(
            run.params
                .get("InternetMaxBandwidthOut")
                .map(String::as_str),
            Some("0")
        );
        assert!(f.instances.is_empty());
    }
}

#[tokio::test]
async fn existing_vswitch_preflight_uses_vswitch_zone_stock_matching_prepare_provision() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
    );
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.images.retain(|img| img.os_type != "linux");
        f.add_image(gpu_ubuntu_image());
        f.add_image(custom_windows_image("m-win-g7-only", &["ecs.g7.xlarge"]));
        f.add_image(custom_windows_image("m-win-c7-only", &["ecs.c7.xlarge"]));
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-zonal-bj".into(),
            region_id: "cn-beijing".into(),
            status: "Available".into(),
            cidr_block: "10.50.0.0/16".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-zonal-h".into(),
            vpc_id: "vpc-zonal-bj".into(),
            region_id: "cn-beijing".into(),
            zone_id: "cn-beijing-h".into(),
            status: "Available".into(),
            cidr_block: "10.50.1.0/24".into(),
            available_ip_address_count: Some(64),
            ..Default::default()
        });
        // VSwitch zone `cn-beijing-h` only has `ecs.g7.xlarge` in stock, while another zone
        // `cn-beijing-i` has `ecs.c7.xlarge` in stock. Global stock would pick `ecs.c7.xlarge`,
        // whereas real create pinned to `vsw-zonal-h` picks `ecs.g7.xlarge`.
        f.available_zones_override = Some(vec![
            json!({
                "RegionId": "cn-beijing",
                "ZoneId": "cn-beijing-h",
                "Status": "Available",
                "AvailableResources": {
                    "AvailableResource": [{
                        "Type": "InstanceType",
                        "SupportedResources": {
                            "SupportedResource": [
                                { "Value": "ecs.c7.xlarge", "Status": "Available", "StatusCategory": "WithoutStock" },
                                { "Value": "ecs.g7.xlarge", "Status": "Available", "StatusCategory": "WithStock" }
                            ]
                        }
                    }]
                }
            }),
            json!({
                "RegionId": "cn-beijing",
                "ZoneId": "cn-beijing-i",
                "Status": "Available",
                "AvailableResources": {
                    "AvailableResource": [{
                        "Type": "InstanceType",
                        "SupportedResources": {
                            "SupportedResource": [
                                { "Value": "ecs.c7.xlarge", "Status": "Available", "StatusCategory": "WithStock" }
                            ]
                        }
                    }]
                }
            }),
        ]);
    }

    let (_, clouds) = cua_byoc::clouds(dir.path(), vec![api.clone()], access);

    // 1. Per-create preflight_provision matches prepare_provision's zone-aware selection.
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let mut conn = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    conn.vpc_id = Some("vpc-zonal-bj".into());
    conn.vswitch_id = Some("vsw-zonal-h".into());

    let g7_spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        disk_gb: 100,
        cloud_image_id: Some("m-win-g7-only".into()),
        ..Default::default()
    };
    let prep = api.prepare_provision(&conn, &g7_spec).await.unwrap();
    assert_eq!(
        prep.sizing.as_ref().and_then(|s| s.machine_type.as_deref()),
        Some("ecs.g7.xlarge"),
        "real prepare_provision must select the VSwitch zone's WithStock SKU"
    );

    s.lock().unwrap().calls.clear();
    let preflight_ok = api.preflight_provision(&conn, &g7_spec).await;
    assert!(preflight_ok.ok(), "{:?}", preflight_ok.checks);
    {
        let f = s.lock().unwrap();
        let avail_calls = f.calls_for("DescribeAvailableResource");
        assert!(
            !avail_calls.is_empty()
                && avail_calls
                    .iter()
                    .all(|c| c.params.get("ZoneId").map(String::as_str) == Some("cn-beijing-h")),
            "per-create preflight must filter DescribeAvailableResource by VSwitch ZoneId: {avail_calls:?}"
        );
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-win-g7-only")
        );
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.g7.xlarge")
        );
        assert_eq!(
            run.params.get("VSwitchId").map(String::as_str),
            Some("vsw-zonal-h")
        );
        assert!(f.instances.is_empty());
    }

    // An image that only supports the OTHER zone's `ecs.c7.xlarge` must fail closed against
    // the VSwitch zone's `ecs.g7.xlarge`.
    let c7_spec = ProvisionSpec {
        cloud_image_id: Some("m-win-c7-only".into()),
        ..g7_spec
    };
    let preflight_bad = api.preflight_provision(&conn, &c7_spec).await;
    assert!(!preflight_bad.ok(), "{:?}", preflight_bad.checks);
    let perm = preflight_bad
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok
            && perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("ecs.g7.xlarge"),
        "{perm:?}"
    );

    // 2. Connection-level `clouds.test` with existing VPC/VSwitch also uses VSwitch ZoneId.
    s.lock().unwrap().calls.clear();
    let test_ok = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            vpc_id: Some("vpc-zonal-bj".into()),
            vswitch_id: Some("vsw-zonal-h".into()),
            windows_image_id: Some("m-win-g7-only".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(test_ok.ok, "{:?}", test_ok.checks);
    {
        let f = s.lock().unwrap();
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.g7.xlarge")
        );
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-win-g7-only")
        );
        assert!(f.instances.is_empty());
    }

    let test_bad = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            vpc_id: Some("vpc-zonal-bj".into()),
            vswitch_id: Some("vsw-zonal-h".into()),
            windows_image_id: Some("m-win-c7-only".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!test_bad.ok, "{:?}", test_bad.checks);
    let perm = test_bad
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok
            && perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("ecs.g7.xlarge"),
        "{perm:?}"
    );
}

#[tokio::test]
async fn windows_baseline_exhaustion_falls_back_to_windows_default_not_linux_type() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    let access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
    );
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    {
        let mut f = s.lock().unwrap();
        f.images.retain(|img| img.os_type != "linux");
        f.add_image(gpu_ubuntu_image());
        // Only Linux 2 vCPU / 4 GiB is in stock; all 4 vCPU / 8 GiB Windows baselines are exhausted.
        f.available_instance_types = Some(vec!["ecs.e-c1m2.large".into()]);
        f.add_image(custom_windows_image("m-win-c7-only", &["ecs.c7.xlarge"]));
        f.add_image(custom_windows_image(
            "m-win-linux-sku-only",
            &["ecs.e-c1m2.large"],
        ));
    }

    let (_, clouds) = cua_byoc::clouds(dir.path(), vec![api.clone()], access);

    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let conn = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };

    let c7_spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        disk_gb: 100,
        cloud_image_id: Some("m-win-c7-only".into()),
        ..Default::default()
    };

    // Real create falls back to `ecs.c7.xlarge` (`WINDOWS_INSTANCE_TYPE`), never `ecs.e-c1m2.large`.
    let prep = api.prepare_provision(&conn, &c7_spec).await.unwrap();
    assert_eq!(
        prep.sizing.as_ref().and_then(|s| s.machine_type.as_deref()),
        Some("ecs.c7.xlarge")
    );

    // 1. Per-create preflight_provision mirrors the Windows `ecs.c7.xlarge` fallback.
    s.lock().unwrap().calls.clear();
    let preflight_ok = api.preflight_provision(&conn, &c7_spec).await;
    assert!(preflight_ok.ok(), "{:?}", preflight_ok.checks);
    {
        let f = s.lock().unwrap();
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(run.params.get("DryRun").map(String::as_str), Some("true"));
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-win-c7-only")
        );
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.c7.xlarge")
        );
        assert!(f.instances.is_empty());
    }

    // An image supporting only the Linux 2c4g type must fail closed against `ecs.c7.xlarge`.
    let bad_spec = ProvisionSpec {
        cloud_image_id: Some("m-win-linux-sku-only".into()),
        ..c7_spec
    };
    let preflight_bad = api.preflight_provision(&conn, &bad_spec).await;
    assert!(!preflight_bad.ok(), "{:?}", preflight_bad.checks);
    let perm = preflight_bad
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok
            && perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("ecs.c7.xlarge"),
        "{perm:?}"
    );

    // 2. Connection-level `clouds.test` with `windows_image_id` also falls back to `ecs.c7.xlarge`
    //    rather than substituting Linux 2vCPU/4GiB (`ecs.e-c1m2.large`).
    s.lock().unwrap().calls.clear();
    let test_ok = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            windows_image_id: Some("m-win-c7-only".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(test_ok.ok, "{:?}", test_ok.checks);
    {
        let f = s.lock().unwrap();
        let run = f.calls_for("RunInstances").pop().unwrap();
        assert_eq!(
            run.params.get("InstanceType").map(String::as_str),
            Some("ecs.c7.xlarge")
        );
        assert_eq!(
            run.params.get("ImageId").map(String::as_str),
            Some("m-win-c7-only")
        );
        assert!(f.instances.is_empty());
    }

    let test_bad = clouds
        .test(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-beijing".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            windows_image_id: Some("m-win-linux-sku-only".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!test_bad.ok, "{:?}", test_bad.checks);
    let perm = test_bad
        .checks
        .iter()
        .find(|c| c.name == "permissions")
        .unwrap();
    assert!(
        !perm.ok
            && perm.detail.contains("InvalidParameter.NotMatch")
            && perm.detail.contains("ecs.c7.xlarge"),
        "{perm:?}"
    );
}

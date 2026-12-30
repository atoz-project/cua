// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Regression tests for Aliyun ECS single-pass `prepare_provision`,
//! SKU-exact budget enforcement, `[powershell]` header emission, cross-region
//! resolution, and fast `has_active_blocker` rollback.
#![cfg(feature = "aliyun-ecs")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use cua_byoc::RelayAccess;
use cua_byoc::api::{CloudApi, Target};
use cua_byoc::model::{self, ProvisionSpec, Resource};
use cua_byoc::testing::fake_aliyun::{
    FakeImage, FakeInstance, FakeSg, FakeVSwitch, FakeVpc, S, start_fake,
};
use cua_host::testing::FakeRelay;
use cua_sandbox_core::byoc::ConnectRequest;
use cua_sandbox_core::{CreateOptions, ProviderKind, Sandboxes};
use cua_spacesd_client::testing::{MockAuth, MockServer};

fn decode_b64(s: &str) -> String {
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(s).unwrap()).unwrap()
}

fn count_action(s: &S, action: &str) -> usize {
    s.lock()
        .unwrap()
        .calls
        .iter()
        .filter(|c| c.action == action)
        .count()
}

async fn build_connected_aliyun(
    budget_usd_month: Option<f64>,
    ttl_hours: Option<u32>,
    windows_image_id: Option<&str>,
    extra_images: Vec<FakeImage>,
    poll: Duration,
) -> (tempfile::TempDir, Sandboxes, S, Arc<FakeRelay>, MockServer) {
    let home = tempfile::tempdir().unwrap();
    let relay = Arc::new(FakeRelay::start().await);
    relay.add_account("acct-tok", "user-1", Some("ada@example.com"));
    let mock_spacesd = MockServer::start(MockAuth::default()).await;
    let (api, s, _) = start_fake(poll).await;
    if !extra_images.is_empty() {
        s.lock().unwrap().images.extend(extra_images);
    }
    let sandboxes = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api],
        RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
        ),
    )
    .build();
    let clouds = sandboxes.clouds().unwrap();
    let connected = clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                windows_image_id: windows_image_id.map(str::to_string),
                ..Default::default()
            },
            budget_usd_month,
            ttl_hours,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(connected.provider.status, "connected", "{connected:?}");
    s.lock().unwrap().calls.clear();
    (home, sandboxes, s, relay, mock_spacesd)
}

fn install_online_hook(s: &S, relay: &Arc<FakeRelay>, mock_url: String) {
    let relay = relay.clone();
    s.lock().unwrap().on_run_instance = Some(Arc::new(move |_id, params| {
        for i in 1..=12 {
            if params.get(&format!("Tag.{i}.Key")).map(String::as_str) == Some(model::tag::MACHINE)
                && let Some(mid) = params.get(&format!("Tag.{i}.Value"))
            {
                relay.tunnel(mid, &mock_url);
                relay.set_online(mid, true, "0.29.0");
            }
        }
    }));
}

fn win2025_system_image() -> FakeImage {
    FakeImage {
        image_id: "win2025_24H2_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
        image_name: "win2025_24H2_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
        os_type: "windows".into(),
        os_name_en: Some("Windows Server 2025 DataCenter Edition 64bit English Edition".into()),
        arch: "x86_64".into(),
        status: "Available".into(),
        owner_alias: "system".into(),
        creation_time: "2026-10-14T00:00:00Z".into(),
        size_gb: 40,
        ..Default::default()
    }
}

#[tokio::test]
async fn create_runs_single_pass_prepare_provision_without_duplicate_api_calls() {
    let (_home, sandboxes, s, relay, mock_spacesd) =
        build_connected_aliyun(None, None, None, vec![], Duration::from_millis(5)).await;
    install_online_hook(&s, &relay, mock_spacesd.url());

    let mut linux =
        CreateOptions::new(ProviderKind::Contrib, "registry.invalid/trycua/linux:24.04");
    linux.contrib = Some("aliyun-ecs".into());
    linux.name = Some("single-pass-linux".into());
    sandboxes.create(linux).await.unwrap();

    assert_eq!(
        count_action(&s, "DescribeAvailableResource"),
        1,
        "expected single DescribeAvailableResource call during create"
    );
    assert_eq!(
        count_action(&s, "DescribeInstanceTypes"),
        1,
        "expected single DescribeInstanceTypes call during create"
    );
    assert_eq!(
        count_action(&s, "DescribeImages"),
        1,
        "expected single DescribeImages call during create"
    );

    {
        let mut f = s.lock().unwrap();
        f.add_image(win2025_system_image());
        f.calls.clear();
    }
    let mut win_official = CreateOptions::new(ProviderKind::Contrib, "windows");
    win_official.contrib = Some("aliyun-ecs".into());
    win_official.name = Some("single-pass-win-official".into());
    win_official.os = "windows".into();
    sandboxes.create(win_official).await.unwrap();

    assert_eq!(count_action(&s, "DescribeAvailableResource"), 1);
    assert_eq!(count_action(&s, "DescribeInstanceTypes"), 1);
    assert_eq!(count_action(&s, "DescribeImages"), 1);
    let official_ud = {
        let f = s.lock().unwrap();
        let run = f
            .calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap();
        decode_b64(run.params.get("UserData").unwrap())
    };
    assert!(
        official_ud.starts_with("[powershell]\r\n") || official_ud.starts_with("[powershell]\n"),
        "official Windows fallback must use Aliyun vminit [powershell] header, got: {:?}",
        &official_ud[..official_ud.len().min(80)]
    );

    let (_home2, sandboxes2, s2, relay2, mock_spacesd2) = build_connected_aliyun(
        None,
        None,
        Some("m-customwin202501"),
        vec![FakeImage {
            image_id: "m-customwin202501".into(),
            image_name: "custom-windows-golden".into(),
            owner_alias: "self".into(),
            os_type: "windows".into(),
            arch: "x86_64".into(),
            status: "Available".into(),
            creation_time: "2025-03-01T00:00:00Z".into(),
            size_gb: 60,
            ..Default::default()
        }],
        Duration::from_millis(5),
    )
    .await;
    install_online_hook(&s2, &relay2, mock_spacesd2.url());

    let mut win_custom = CreateOptions::new(ProviderKind::Contrib, "windows");
    win_custom.contrib = Some("aliyun-ecs".into());
    win_custom.name = Some("single-pass-win-custom".into());
    win_custom.os = "windows".into();
    sandboxes2.create(win_custom).await.unwrap();

    assert_eq!(count_action(&s2, "DescribeAvailableResource"), 1);
    assert_eq!(count_action(&s2, "DescribeInstanceTypes"), 1);
    assert_eq!(count_action(&s2, "DescribeImages"), 1);
    let custom_ud = {
        let f = s2.lock().unwrap();
        let run = f
            .calls
            .iter()
            .rfind(|c| c.action == "RunInstances" && !c.params.contains_key("DryRun"))
            .unwrap();
        decode_b64(run.params.get("UserData").unwrap())
    };
    assert!(
        custom_ud.starts_with("[powershell]\r\n") || custom_ud.starts_with("[powershell]\n"),
        "custom Windows image must use Aliyun Vminit [powershell] header, got: {:?}",
        &custom_ud[..custom_ud.len().min(80)]
    );
}

#[tokio::test]
async fn budget_checked_against_exact_resolved_sku_and_blocks_pricier_fallback() {
    let (_home, sandboxes, s, relay, mock_spacesd) =
        build_connected_aliyun(Some(0.25), None, None, vec![], Duration::from_millis(5)).await;
    install_online_hook(&s, &relay, mock_spacesd.url());
    {
        let mut f = s.lock().unwrap();
        f.available_instance_types = Some(vec!["ecs.g7.4xlarge".into()]);
    }

    let mut o = CreateOptions::new(ProviderKind::Contrib, "registry.invalid/trycua/linux:24.04");
    o.contrib = Some("aliyun-ecs".into());
    o.name = Some("budget-guard-box".into());
    let err = sandboxes.create(o).await.unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("budget") || msg.contains("limit") || msg.contains("month"),
        "expected budget refusal for pricier dynamic SKU, got: {err}"
    );
    assert_eq!(
        count_action(&s, "RunInstances"),
        0,
        "RunInstances must not be called when resolved SKU exceeds budget"
    );
}

#[tokio::test]
async fn prepare_provision_uses_spec_region_and_preserves_sku_and_header() {
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    s.lock().unwrap().add_image(win2025_system_image());
    let mut conn = api
        .resolve(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            token: Some("LTAI_TEST_AK:secret123".into()),
            ..Default::default()
        })
        .unwrap();
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    conn.region = "cn-hangzhou".into();

    let mut spec = ProvisionSpec {
        name: "cross-region-win".into(),
        family: "windows".into(),
        image: "windows".into(),
        kind: "vm".into(),
        region: "cn-shanghai".into(),
        cpus: Some(4),
        memory_mb: Some(8 * 1024),
        disk_gb: 60,
        user_data: "[powershell]\r\nWrite-Host 'hi'\r\n".into(),
        tags: model::tags("owner1", "cross-region-win", "cloud-cr1", 1_900_000_000),
        ttl_secs: 3600,
        arch: "amd64".into(),
        ..Default::default()
    };

    let prep = api.prepare_provision(&conn, &spec).await.unwrap();
    let sizing = prep.sizing.as_ref().expect("resolved sizing");
    let resolved_sku = sizing
        .machine_type
        .as_deref()
        .expect("resolved machine_type");
    assert_eq!(resolved_sku, "ecs.c7.xlarge");

    prep.apply_to(&mut spec);
    api.provision(&conn, &spec).await.unwrap();

    let f = s.lock().unwrap();
    for action in [
        "DescribeAvailableResource",
        "DescribeImages",
        "RunInstances",
    ] {
        let matching: Vec<_> = f.calls.iter().filter(|c| c.action == action).collect();
        assert_eq!(matching.len(), 1, "expected 1 {action} call");
        assert_eq!(
            matching[0].params.get("RegionId").map(String::as_str),
            Some("cn-shanghai"),
            "{action} must target spec.region (cn-shanghai), not conn.region"
        );
    }
    let run = f.calls.iter().find(|c| c.action == "RunInstances").unwrap();
    assert_eq!(
        run.params.get("InstanceType").map(String::as_str),
        Some(resolved_sku),
        "launched SKU must exactly match the prepared SKU"
    );
}

#[tokio::test]
async fn fast_rollback_short_circuits_immediately_when_cua_owned_peer_uses_network() {
    let (api, s, _) = start_fake(Duration::from_secs(5)).await;
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let conn = api
        .resolve(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            ..Default::default()
        })
        .unwrap();

    let owner = "owner-peer";
    let owner_tags = std::collections::BTreeMap::from([
        (model::tag::MANAGED.into(), "true".into()),
        (model::tag::OWNER.into(), owner.into()),
    ]);
    {
        let mut f = s.lock().unwrap();
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-peer-1".into(),
            vpc_name: "cua-vpc-peer".into(),
            cidr_block: "10.0.0.0/16".into(),
            tags: owner_tags.clone(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-peer-1".into(),
            vpc_id: "vpc-peer-1".into(),
            zone_id: "cn-hangzhou-h".into(),
            cidr_block: "10.0.1.0/24".into(),
            tags: owner_tags.clone(),
            ..Default::default()
        });
        f.seed_sg(FakeSg {
            sg_id: "sg-peer-1".into(),
            vpc_id: "vpc-peer-1".into(),
            sg_name: "cua-sg-peer".into(),
            tags: owner_tags.clone(),
            ..Default::default()
        });
        f.seed_instance(FakeInstance {
            instance_id: "i-peer-running".into(),
            instance_name: "peer-box".into(),
            region_id: "cn-hangzhou".into(),
            zone_id: "cn-hangzhou-h".into(),
            status: "Running".into(),
            vpc_id: "vpc-peer-1".into(),
            vswitch_id: "vsw-peer-1".into(),
            security_group_id: "sg-peer-1".into(),
            tags: owner_tags,
            ..Default::default()
        });
        f.transient_dependency_errors = 10;
    }

    let started = Instant::now();
    for (kind, id) in [
        ("vswitch", "vsw-peer-1"),
        ("security_group", "sg-peer-1"),
        ("vpc", "vpc-peer-1"),
    ] {
        let r = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: kind.into(),
            id: id.into(),
            region: "cn-hangzhou".into(),
            name: id.into(),
            state: "active".into(),
            ..Default::default()
        };
        let err = api.delete(&conn, &r, owner).await.unwrap_err();
        assert!(
            err.to_string().contains("still in use")
                || err.to_string().contains("active")
                || err.to_string().contains("DependencyViolation"),
            "unexpected error for {kind}: {err}"
        );
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "fast rollback with active Cua-owned peer took {elapsed:?} (expected < 1s)"
    );
    assert_eq!(count_action(&s, "DeleteVSwitch"), 1);
    assert_eq!(count_action(&s, "DeleteSecurityGroup"), 1);
    assert_eq!(count_action(&s, "DeleteVpc"), 1);
    assert_eq!(
        count_action(&s, "DescribeVSwitches"),
        1,
        "expected single DescribeVSwitches ownership check on delete_resource"
    );
    assert_eq!(
        count_action(&s, "DescribeSecurityGroups"),
        1,
        "expected single DescribeSecurityGroups ownership check on delete_resource"
    );
    assert_eq!(
        count_action(&s, "DescribeVpcs"),
        1,
        "expected single DescribeVpcs ownership check on delete_resource"
    );
}

#[tokio::test]
async fn canonical_fake_preserves_client_token_idempotency_across_requests() {
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let conn = api
        .resolve(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            ..Default::default()
        })
        .unwrap();

    let spec = ProvisionSpec {
        name: "cua-idempotent-token-1".into(),
        family: "linux".into(),
        image: "linux".into(),
        kind: "container".into(),
        arch: "amd64".into(),
        tags: model::tags("owner-idem", "idem-sb", "cloud-idem", 1_900_000_000),
        ttl_secs: 3600,
        ..Default::default()
    };

    let first = api.provision(&conn, &spec).await.unwrap();
    let second = api.provision(&conn, &spec).await.unwrap();
    assert_eq!(
        first[0].id, second[0].id,
        "repeated RunInstances with identical ClientToken must return the same instance id"
    );
    assert_eq!(
        s.lock().unwrap().instances.len(),
        1,
        "idempotent ClientToken replay must not create a second instance"
    );
}

#[tokio::test]
async fn direct_provision_unprepared_cloud_image_id_runs_prepare_and_fails_validation() {
    let (api, s, _) = start_fake(Duration::from_millis(5)).await;
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let conn = api
        .resolve(&Target {
            provider: "aliyun-ecs".into(),
            region: Some("cn-hangzhou".into()),
            ..Default::default()
        })
        .unwrap();

    let mut spec = ProvisionSpec {
        name: "cua-direct-unprepared-1".into(),
        family: "linux".into(),
        image: "linux".into(),
        kind: "container".into(),
        arch: "amd64".into(),
        machine_type: "ecs.g7.large".into(),
        disk_gb: 60,
        cloud_image_id: Some("m-missing".into()),
        tags: model::tags("owner-unprep", "unprep-sb", "cloud-unprep", 1_900_000_000),
        ttl_secs: 3600,
        prepared: false,
        ..Default::default()
    };
    assert!(format!("{spec:?}").contains("prepared: false"), "{spec:?}");

    let err = api
        .provision(&conn, &spec)
        .await
        .expect_err("unprepared direct provision with unknown cloud_image_id must fail validation");
    assert!(
        err.to_string().contains("m-missing"),
        "expected missing image error, got: {err}"
    );
    assert!(
        count_action(&s, "DescribeImages") >= 1,
        "expected prepare_provision image lookup before launch"
    );
    assert_eq!(
        count_action(&s, "RunInstances"),
        0,
        "must not launch an instance when image validation fails"
    );
    assert!(s.lock().unwrap().instances.is_empty());

    cua_byoc::api::PreparedProvision::default().apply_to(&mut spec);
    assert!(spec.prepared);
}

#[tokio::test]
async fn preflight_allows_remaining_stock_only_for_the_requested_type_and_zone() {
    let (api, state, _) = start_fake(Duration::from_millis(5)).await;
    api.stage_secret(&Target {
        provider: "aliyun-ecs".into(),
        token: Some("LTAI_TEST_AK:secret123".into()),
        ..Default::default()
    });
    let sku = "ecs.c6.xlarge";
    let zone = |id: &str, stock: &str| {
        serde_json::json!({
            "RegionId": "cn-beijing", "ZoneId": id, "Status":"Available",
            "AvailableResources":{"AvailableResource":[{
                "Type":"InstanceType","SupportedResources":{"SupportedResource":[
                    {"Value":sku, "Status":"Available", "StatusCategory":stock}
                ]}
            }]}
        })
    };
    let mut conn = model::Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    conn.vpc_id = Some("vpc-stock".into());
    conn.vswitch_id = Some("vsw-stock".into());
    conn.instance_type = Some(sku.into());
    {
        let mut f = state.lock().unwrap();
        f.add_instance_type(sku, 4, 8.0);
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-stock".into(),
            region_id: conn.region.clone(),
            status: "Available".into(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vpc_id: "vpc-stock".into(),
            vswitch_id: "vsw-stock".into(),
            zone_id: "cn-beijing-h".into(),
            region_id: conn.region.clone(),
            status: "Available".into(),
            available_ip_address_count: Some(64),
            ..Default::default()
        });
        f.available_zones_override = Some(vec![zone("cn-beijing-h", "ClosedWithStock")]);
    }
    let connected = api.test(&conn).await;
    assert!(connected.ok(), "{:?}", connected.checks);
    conn.instance_type = None;
    let mut spec = ProvisionSpec {
        family: "windows".into(),
        runtime: "native".into(),
        disk_gb: 100,
        machine_type: sku.into(),
        machine_type_explicit: true,
        ..Default::default()
    };
    let created = api.preflight_provision(&conn, &spec).await;
    assert!(created.ok(), "{:?}", created.checks);
    {
        let f = state.lock().unwrap();
        let dry_runs = f.calls_for("RunInstances");
        assert!(dry_runs.len() >= 2);
        for call in dry_runs {
            assert_eq!(call.params["InstanceType"], sku);
            assert_eq!(call.params["DryRun"], "true");
        }
        assert!(f.instances.is_empty());
    }
    spec.machine_type_explicit = false;
    assert!(!api.preflight_provision(&conn, &spec).await.ok());
    spec.machine_type_explicit = true;
    state.lock().unwrap().available_zones_override = Some(vec![
        zone("cn-beijing-h", "WithoutStock"),
        zone("cn-beijing-i", "ClosedWithStock"),
    ]);
    assert!(!api.preflight_provision(&conn, &spec).await.ok());
}

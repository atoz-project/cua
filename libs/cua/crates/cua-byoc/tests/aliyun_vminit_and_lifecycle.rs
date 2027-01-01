// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Focused integration tests for Alibaba Cloud Windows `vminit` image selection,
//! relaxed CSAS/operator security group egress verification, and `DeleteInstance`
//! permission-denied degradation across `delete`, `sweep`, and `disconnect`.
#![cfg(feature = "aliyun-ecs")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use cua_byoc::RelayAccess;
use cua_byoc::aliyun_ecs::{AliyunEcs, TokenStore};
use cua_byoc::aliyun_net;
use cua_byoc::api::{CloudApi, Target};
use cua_byoc::model::{self, Connection, Resource};
use cua_byoc::testing::fake_aliyun::{
    BootFailMode, FakeImage, FakeInstance, FakeSg, FakeVSwitch, FakeVpc, MemStore, S, sig,
    start_fake,
};
use cua_host::testing::FakeRelay;
use cua_sandbox_core::byoc::{CloudManager, ConnectRequest};
use cua_sandbox_core::{CreateOptions, Error, ProviderKind, Sandboxes, Status};
use cua_spacesd_client::testing::{MockAuth, MockServer};
use serde_json::json;

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn decode_b64_str(s: &str) -> String {
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(s).unwrap()).unwrap()
}

fn conn(api: &AliyunEcs) -> Connection {
    api.resolve(&Target {
        provider: "aliyun-ecs".into(),
        ..Default::default()
    })
    .unwrap()
}

struct EnvGuard {
    prev_id: Option<String>,
    prev_secret: Option<String>,
}

impl EnvGuard {
    fn clear() -> Self {
        let prev_id = std::env::var("ALIBABA_CLOUD_ACCESS_KEY_ID").ok();
        let prev_secret = std::env::var("ALIBABA_CLOUD_ACCESS_KEY_SECRET").ok();
        unsafe {
            std::env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_ID");
            std::env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_SECRET");
        }
        Self {
            prev_id,
            prev_secret,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        unsafe {
            match &self.prev_id {
                Some(v) => std::env::set_var("ALIBABA_CLOUD_ACCESS_KEY_ID", v),
                None => std::env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_ID"),
            }
            match &self.prev_secret {
                Some(v) => std::env::set_var("ALIBABA_CLOUD_ACCESS_KEY_SECRET", v),
                None => std::env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_SECRET"),
            }
        }
    }
}

struct ForbiddenDeleteFixture {
    home: tempfile::TempDir,
    sbx: Sandboxes,
    api: Arc<AliyunEcs>,
    s: S,
    _store: Arc<MemStore>,
    _relay: Arc<FakeRelay>,
    _mock_spacesd: MockServer,
    owner: String,
    owner_tag: String,
}

impl ForbiddenDeleteFixture {
    async fn start() -> Self {
        Self::start_with_state_dir(|h| h.join("sandboxes"), false).await
    }

    async fn start_with_state_dir(
        state_dir_for: impl FnOnce(&std::path::Path) -> std::path::PathBuf,
        state_dir_after_install: bool,
    ) -> Self {
        let home = tempfile::tempdir().unwrap();
        let state_dir = state_dir_for(home.path());
        let relay = Arc::new(FakeRelay::start().await);
        relay.add_account("acct-tok", "user-1", Some("ada@example.com"));
        let relay_access = RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
        );
        let mock_spacesd = MockServer::start(MockAuth::default()).await;
        let (api, s, store) = start_fake(Duration::from_millis(5)).await;
        {
            let mut f = s.lock().unwrap();
            f.enforce_cua_managed_tag_condition = true;
            f.forbidden_actions.insert("ecs:DeleteInstance".into());
            f.add_image(FakeImage {
                image_id: "m-2zeeqpoalo73r1psdqjb".into(),
                image_name: "siren-chrome-win11".into(),
                owner_alias: "self".into(),
                os_type: "windows".into(),
                arch: "x86_64".into(),
                status: "Available".into(),
                creation_time: "2026-10-31T17:14:23Z".into(),
                size_gb: 100,
                ..Default::default()
            });
            let relay_hook = relay.clone();
            let mock_url = mock_spacesd.url();
            f.on_run_instance = Some(Arc::new(move |_id, params| {
                let ud = decode_b64_str(params.get("UserData").unwrap());
                assert!(
                    ud.starts_with("[powershell]\n"),
                    "Windows image must receive [powershell] header: {}",
                    &ud[..ud.len().min(60)]
                );
                let mid = sig::extract_machine_id(&ud).unwrap();
                relay_hook.tunnel(&mid, &mock_url);
                relay_hook.set_online(&mid, true, "0.16.5");
            }));
        }

        let sbx = if state_dir_after_install {
            cua_byoc::install_with(
                Sandboxes::builder(),
                home.path(),
                vec![api.clone()],
                relay_access,
            )
            .state_dir(state_dir)
            .build()
        } else {
            cua_byoc::install_with(
                Sandboxes::builder().state_dir(state_dir),
                home.path(),
                vec![api.clone()],
                relay_access,
            )
            .build()
        };
        let clouds = sbx.clouds().unwrap();
        clouds
            .connect_with(&ConnectRequest {
                target: Target {
                    provider: "aliyun-ecs".into(),
                    region: Some("cn-hangzhou".into()),
                    token: Some("LTAI_TEST_AK:secret123".into()),
                    windows_image_id: Some("m-2zeeqpoalo73r1psdqjb".into()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
        let owner = cua_byoc::Store::new(home.path()).owner_id().unwrap();
        let owner_tag = model::label_value(&owner);
        Self {
            home,
            sbx,
            api,
            s,
            _store: store,
            _relay: relay,
            _mock_spacesd: mock_spacesd,
            owner,
            owner_tag,
        }
    }

    fn clouds(&self) -> Arc<dyn CloudManager> {
        self.sbx.clouds().unwrap().clone()
    }
}

#[tokio::test]
async fn official_windows_image_excludes_server_core_and_prefers_win2025() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    {
        let mut f = s.lock().unwrap();
        f.add_image(FakeImage {
            image_id: "wincore_2025_x64_dtc_en-us_40G_alibase_20261015.vhd".into(),
            image_name: "wincore_2025_x64_dtc_en-us_40G_alibase_20261015.vhd".into(),
            os_type: "windows".into(),
            os_name_en: Some(
                "Windows Server 2025 DataCenter Edition 64bit English Edition(Without UI)".into(),
            ),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "system".into(),
            creation_time: "2026-10-15T00:00:00Z".into(),
            size_gb: 40,
            ..Default::default()
        });
        f.add_image(FakeImage {
            image_id: "wincore_2022_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
            image_name: "wincore_2022_x64_dtc_en-us_40G_alibase_20261014.vhd".into(),
            os_type: "windows".into(),
            os_name_en: Some(
                "Windows Server 2022 DataCenter Edition 64bit English Edition(Without UI)".into(),
            ),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "system".into(),
            creation_time: "2026-10-14T00:00:00Z".into(),
            size_gb: 40,
            ..Default::default()
        });
        f.add_image(FakeImage {
            image_id: "win2019_1809_x64_dtc_en-us_40G_alibase_20251101.vhd".into(),
            image_name: "win2019_1809_x64_dtc_en-us_40G_alibase_20251101.vhd".into(),
            os_type: "windows".into(),
            os_name_en: Some("Windows Server 2019 DataCenter Edition 64bit English Edition".into()),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "system".into(),
            creation_time: "2025-11-01T00:00:00Z".into(),
            size_gb: 40,
            ..Default::default()
        });
        f.add_image(FakeImage {
            image_id: "win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd".into(),
            image_name: "win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd".into(),
            os_type: "windows".into(),
            os_name_en: Some("Windows Server 2025 DataCenter Edition 64bit English Edition".into()),
            arch: "x86_64".into(),
            status: "Available".into(),
            owner_alias: "system".into(),
            creation_time: "2025-10-01T00:00:00Z".into(),
            size_gb: 40,
            ..Default::default()
        });
    }
    let c = Connection {
        provider: "aliyun-ecs".into(),
        region: "cn-beijing".into(),
        ..Default::default()
    };
    let win = api.resolve_official_image(&c, "windows").await.unwrap();
    assert_eq!(
        win.image_id,
        "win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd"
    );
}

#[tokio::test]
async fn verify_sg_allows_csas_and_operator_ingress_while_repairing_missing_egress() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let (api, s, store) = start_fake(Duration::from_millis(5)).await;
    store.save("LTAI_TEST_AK:secret123").unwrap();
    let owner = "owner-csas";
    let tags = aliyun_net::part_tags(owner);
    {
        let mut f = s.lock().unwrap();
        f.seed_vpc(FakeVpc {
            vpc_id: "vpc-csas-1".into(),
            vpc_name: aliyun_net::vpc_name(owner),
            cidr_block: "10.77.0.0/16".into(),
            region_id: "cn-hangzhou".into(),
            status: "Available".into(),
            tags: tags.clone(),
            ..Default::default()
        });
        f.seed_vswitch(FakeVSwitch {
            vswitch_id: "vsw-csas-1".into(),
            vswitch_name: aliyun_net::vswitch_name(owner, "cn-hangzhou-h"),
            vpc_id: "vpc-csas-1".into(),
            zone_id: "cn-hangzhou-h".into(),
            cidr_block: "10.77.0.0/20".into(),
            region_id: "cn-hangzhou".into(),
            status: "Available".into(),
            tags: tags.clone(),
            ..Default::default()
        });
        f.seed_sg(FakeSg {
            sg_id: "sg-csas-1".into(),
            sg_name: aliyun_net::sg_name(owner),
            vpc_id: "vpc-csas-1".into(),
            region_id: "cn-hangzhou".into(),
            sg_type: "enterprise".into(),
            inner_access_policy: "Accept".into(),
            tags: tags.clone(),
            ingress_rules: vec![
                json!({
                    "Direction": "ingress",
                    "Policy": "Accept",
                    "Priority": 1,
                    "IpProtocol": "ALL",
                    "PortRange": "-1/-1",
                    "NicType": "intranet",
                    "SourceCidrIp": "172.20.0.250",
                    "Description": "Created by CSAS automatically. Do not modify or delete this rule."
                }),
                json!({
                    "Direction": "ingress",
                    "Policy": "Accept",
                    "Priority": 1,
                    "IpProtocol": "ALL",
                    "PortRange": "-1/-1",
                    "NicType": "intranet",
                    "SourceCidrIp": "172.20.0.251",
                    "Description": "Created by CSAS automatically. Do not modify or delete this rule."
                }),
                json!({
                    "Direction": "ingress",
                    "Policy": "Accept",
                    "Priority": 10,
                    "IpProtocol": "TCP",
                    "PortRange": "3389/3389",
                    "NicType": "internet",
                    "SourceCidrIp": "0.0.0.0/0"
                }),
                json!({
                    "Direction": "ingress",
                    "Policy": "Accept",
                    "Priority": 10,
                    "IpProtocol": "TCP",
                    "PortRange": "443/443",
                    "NicType": "internet",
                    "Ipv6SourceCidrIp": "::/0"
                }),
            ],
            ..Default::default()
        });
    }

    let c = conn(&api);
    let cfg = aliyun_net::NetworkConfig::from_connection(&c).unwrap();
    let locks = aliyun_net::NetLocks::default();
    let prepared = aliyun_net::prepare_network(
        &api,
        &c,
        "cn-hangzhou",
        owner,
        "ecs.c7.xlarge",
        &cfg,
        &locks,
    )
    .await
    .unwrap();
    assert_eq!(prepared.security_group_id, "sg-csas-1");

    let f = s.lock().unwrap();
    assert_eq!(f.count_calls("AuthorizeSecurityGroupEgress"), 1);
    let attr_call = f
        .calls_for("DescribeSecurityGroupAttribute")
        .into_iter()
        .last()
        .unwrap();
    assert_eq!(
        attr_call.params.get("Direction").map(String::as_str),
        Some("egress")
    );
    let egress_rules = f.security_group_rules.get("sg-csas-1").unwrap();
    assert!(
        egress_rules
            .iter()
            .any(|r| r["Direction"] == "egress" && r["DestCidrIp"] == "0.0.0.0/0"),
        "expected repaired egress rule: {egress_rules:?}"
    );
}

#[tokio::test]
async fn delete_instance_forbidden_force_stops_tightens_autorelease_and_keeps_network_in_sweep_all()
{
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let clouds = fix.clouds();

    let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts.contrib = Some("aliyun-ecs".into());
    opts.name = Some("win11-scp-del".into());
    opts.os = "windows".into();
    opts.disk_gb = Some(100);
    opts.ready_timeout = Duration::from_secs(10);
    let sb = fix.sbx.create(opts).await.unwrap();

    // Owned network parts still verify ownership first, then reject stop/start with
    // InvalidArgument; non-instance, non-network types reject immediately with zero calls.
    let vsw_id = {
        let f = fix.s.lock().unwrap();
        f.vswitches.keys().next().unwrap().clone()
    };
    let vsw_res = Resource {
        provider: "aliyun-ecs".into(),
        id: vsw_id,
        resource_type: "vswitch".into(),
        region: "cn-hangzhou".into(),
        ..Default::default()
    };
    fix.s.lock().unwrap().calls.clear();
    let err = fix
        .api
        .stop(&conn(&fix.api), &vsw_res, &fix.owner)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    {
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("DescribeVSwitches"), 1);
        assert_eq!(f.count_calls("StopInstance"), 0);
        assert_eq!(f.count_calls("DescribeInstances"), 0);
    }

    let disk_res = Resource {
        provider: "aliyun-ecs".into(),
        id: "d-noninstance".into(),
        resource_type: "disk".into(),
        region: "cn-hangzhou".into(),
        ..Default::default()
    };
    fix.s.lock().unwrap().calls.clear();
    let err = fix
        .api
        .stop(&conn(&fix.api), &disk_res, &fix.owner)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    assert!(fix.s.lock().unwrap().calls.is_empty());

    fix.s.lock().unwrap().calls.clear();
    let del_now = model::now();
    let original_details = sb.provider_details();
    let inst_id = original_details["id"].clone();
    let delete_err = sb.delete().await.unwrap_err();

    let rel_str = {
        let f = fix.s.lock().unwrap();
        let stop_call = f
            .calls_for("StopInstance")
            .into_iter()
            .last()
            .expect("expected StopInstance fallback");
        assert_eq!(
            stop_call.params.get("StoppedMode").map(String::as_str),
            Some("StopCharging")
        );
        assert_eq!(
            stop_call.params.get("ForceStop").map(String::as_str),
            Some("true")
        );
        let rel_call = f
            .calls_for("ModifyInstanceAutoReleaseTime")
            .into_iter()
            .last()
            .expect("expected ModifyInstanceAutoReleaseTime tightening");
        assert_eq!(
            rel_call.params.get("RegionId").map(String::as_str),
            Some("cn-hangzhou")
        );
        let rel_str = rel_call.params.get("AutoReleaseTime").unwrap().clone();
        assert!(rel_str.ends_with(":00Z"), "expected :00Z UTC: {rel_str}");
        let rel_secs = humantime::parse_rfc3339(&rel_str)
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            rel_secs >= del_now + 1800 && rel_secs <= del_now + 1980,
            "AutoReleaseTime {rel_str} ({rel_secs}) must be ~31m ahead of {del_now}"
        );
        let tag_call = f
            .calls_for("TagResources")
            .into_iter()
            .last()
            .expect("expected TagResources fallback");
        let applied_tags = sig::parse_tags(&tag_call.params);
        assert_eq!(
            applied_tags.get("cua-managed").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            applied_tags.get("cua-decommissioned").map(String::as_str),
            Some("true")
        );
        assert_eq!(f.instances.len(), 1);
        let inst = f.instances.values().next().unwrap();
        assert_eq!(inst.status, "Stopped");
        assert_eq!(inst.stopped_mode, "StopCharging");
        assert_eq!(inst.auto_release_time.as_deref(), Some(rel_str.as_str()));
        assert_eq!(
            inst.tags.get("cua-decommissioned").map(String::as_str),
            Some("true")
        );
        rel_str
    };

    let delete_error = delete_err.to_string();
    assert!(
        delete_error.contains("Forbidden.RAM")
            && delete_error.contains("AutoReleaseTime")
            && delete_error.contains(&rel_str),
        "scheduled deletion must retain its evidence: {delete_error}"
    );

    let listed = fix.sbx.list().await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "win11-scp-del");
    assert_eq!(listed[0].status, Status::Suspended);
    let persisted = fix.sbx.persisted_details("win11-scp-del");
    assert_eq!(persisted.get("auto_release_time"), Some(&rel_str));
    assert_eq!(
        persisted.get(cua_sandbox_core::byoc::DETAIL_RELAY_MACHINE),
        original_details.get(cua_sandbox_core::byoc::DETAIL_RELAY_MACHINE)
    );

    let store = cua_byoc::Store::new(fix.home.path());
    let recorded = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.id == inst_id)
        .expect("scheduled instance record must be retained");
    assert_eq!(recorded.state, "stopped");
    assert_eq!(recorded.extra.get("auto_release_time"), Some(&rel_str));
    let status = clouds.status(Some("aliyun-ecs")).await.unwrap();
    let status_instance = status
        .resources
        .iter()
        .find(|r| r.id == inst_id)
        .expect("cloud status must retain the scheduled instance");
    assert_eq!(status_instance.state, "stopped");
    let audits = store.audit_entries(1000).unwrap();
    assert!(
        audits.iter().any(|a| {
            a.action == "resource_deleted" && a.id == inst_id && a.outcome == "failed"
        })
    );
    assert!(
        !audits
            .iter()
            .any(|a| { a.action == "resource_deleted" && a.id == inst_id && a.outcome == "ok" })
    );

    // A scheduled instance remains visible in every sweep, while shared network
    // parts stay held until its provider-attested release timer fires.
    let swept_normal = clouds
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let normal_instance = swept_normal
        .resources
        .iter()
        .find(|i| i.resource.id == inst_id)
        .expect("normal sweep must list the scheduled instance");
    assert_eq!(normal_instance.resource.state, "stopped");
    assert_ne!(normal_instance.action, "deleted");
    let swept_all = clouds.sweep(Some("aliyun-ecs"), false, true).await.unwrap();
    let held_instance = swept_all
        .resources
        .iter()
        .find(|i| i.resource.id == inst_id)
        .expect("forced sweep must list the scheduled instance");
    assert_eq!(held_instance.action, "keep");
    assert_eq!(held_instance.resource.state, "stopped");
    assert!(
        held_instance.reason.contains("DeleteInstance") && held_instance.reason.contains(&rel_str),
        "expected decommission reason and provider-read schedule: {held_instance:?}"
    );
    assert!(
        swept_all
            .resources
            .iter()
            .filter(|i| i.resource.resource_type != "instance")
            .all(|i| i.action == "keep" && i.reason.contains("AutoReleaseTime")),
        "expected AutoReleaseTime network holds: {swept_all:?}"
    );

    // Direct `CloudApi::delete` on a held shared network part must return a clean diagnostic
    // error rather than an internal prefix token.
    let held_vsw = swept_all
        .resources
        .iter()
        .find(|i| i.resource.resource_type == "vswitch")
        .unwrap()
        .resource
        .id
        .clone();
    let held_vsw_res = Resource {
        provider: "aliyun-ecs".into(),
        id: held_vsw,
        resource_type: "vswitch".into(),
        region: "cn-hangzhou".into(),
        ..Default::default()
    };
    let direct_del_err = fix
        .api
        .delete(&conn(&fix.api), &held_vsw_res, &fix.owner)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        direct_del_err.contains("cannot delete vswitch")
            && direct_del_err.contains("AutoReleaseTime")
            && !direct_del_err.contains("cua-decommissioning-hold"),
        "unexpected direct delete error: {direct_del_err}"
    );

    // `disconnect --delete` fails clearly naming AutoReleaseTime hold while instance still exists,
    // then succeeds cleanly once AutoReleaseTime releases the instance.
    let disc_err = clouds.disconnect("aliyun-ecs", true).await.unwrap_err();
    assert!(
        disc_err.to_string().contains("AutoReleaseTime"),
        "expected AutoReleaseTime guidance in disconnect error: {disc_err}"
    );

    // Repeating deletion of the still-visible decommissioned instance stays
    // pending and does not issue another DeleteInstance.
    fix.s.lock().unwrap().calls.clear();
    let repeated = fix.sbx.delete("win11-scp-del").await.unwrap_err();
    assert!(repeated.to_string().contains("AutoReleaseTime"));
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
    assert!(store.resources().unwrap().iter().any(|r| r.id == inst_id));

    // Only the instance's actual disappearance permits record and state removal.
    fix.s.lock().unwrap().instances.clear();
    fix.sbx.delete("win11-scp-del").await.unwrap();
    assert!(fix.sbx.list().await.unwrap().is_empty());
    assert!(!store.resources().unwrap().iter().any(|r| r.id == inst_id));
    assert!(
        !clouds
            .status(Some("aliyun-ecs"))
            .await
            .unwrap()
            .resources
            .iter()
            .any(|r| r.id == inst_id)
    );
    let disc_ok = clouds.disconnect("aliyun-ecs", true).await.unwrap();
    assert!(disc_ok.left.is_empty(), "{disc_ok:?}");
    let f = fix.s.lock().unwrap();
    assert!(f.vpcs.is_empty() && f.vswitches.is_empty() && f.security_groups.is_empty());
    drop(fix.home);
}

#[tokio::test]
async fn delete_instance_forbidden_handles_pending_and_failed_boot_rollback() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;

    // Pending instance waits until Running before StopInstance(ForceStop=true, StopCharging).
    {
        let mut f = fix.s.lock().unwrap();
        f.seed_instance(FakeInstance {
            instance_id: "i-scp-pending".into(),
            instance_name: "cua-aliyun-ecs-pending".into(),
            region_id: "cn-hangzhou".into(),
            status: "Pending".into(),
            pending_describe_ticks: 2,
            tags: BTreeMap::from([
                ("cua-managed".into(), "true".into()),
                ("cua-owner".into(), fix.owner_tag.clone()),
                ("cua-expires".into(), "0".into()),
            ]),
            ..Default::default()
        });
        f.calls.clear();
    }
    let pend_res = Resource {
        provider: "aliyun-ecs".into(),
        id: "i-scp-pending".into(),
        resource_type: "instance".into(),
        region: "cn-hangzhou".into(),
        ..Default::default()
    };
    let pending_err = fix
        .api
        .delete(&conn(&fix.api), &pend_res, &fix.owner)
        .await
        .unwrap_err();
    assert!(pending_err.to_string().contains("AutoReleaseTime"));
    {
        let f = fix.s.lock().unwrap();
        let inst = f.instances.get("i-scp-pending").unwrap();
        assert_eq!(inst.status, "Stopped");
        assert_eq!(inst.stopped_mode, "StopCharging");
        assert_eq!(
            inst.tags.get("cua-decommissioned").map(String::as_str),
            Some("true")
        );
        let stop_call = f.calls_for("StopInstance").into_iter().last().unwrap();
        assert_eq!(
            stop_call.params.get("ForceStop").map(String::as_str),
            Some("true")
        );
    }

    // Failed boot rollback retains its schedule and remains eligible for sweep deletion.
    {
        let mut f = fix.s.lock().unwrap();
        f.on_run_instance = None;
        f.boot_fail = Some(BootFailMode::StopImmediately);
        f.calls.clear();
    }
    let mut opts_fail = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts_fail.contrib = Some("aliyun-ecs".into());
    opts_fail.name = Some("win11-scp-rollback".into());
    opts_fail.os = "windows".into();
    opts_fail.disk_gb = Some(100);
    opts_fail.ready_timeout = Duration::from_millis(80);
    assert!(fix.sbx.create(opts_fail).await.is_err());
    fix.s.lock().unwrap().boot_fail = None;
    assert_eq!(fix.s.lock().unwrap().instances.len(), 2);
    assert!(fix.s.lock().unwrap().instances.values().all(|i| {
        i.status == "Stopped"
            && i.stopped_mode == "StopCharging"
            && i.tags.get("cua-decommissioned").map(String::as_str) == Some("true")
    }));
    assert!(fix.sbx.list().await.unwrap().is_empty());
    let store = cua_byoc::Store::new(fix.home.path());
    let rollback = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:win11-scp-rollback")
        .expect("failed-create rollback record must remain");
    assert_eq!(rollback.state, "failed");
    let rollback_release = fix.s.lock().unwrap().instances[&rollback.id]
        .auto_release_time
        .clone()
        .unwrap();
    assert_eq!(
        rollback.extra.get("auto_release_time"),
        Some(&rollback_release)
    );
}

#[tokio::test]
async fn failed_create_rollback_without_ttl_remains_sweep_deletable_after_refresh() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.on_run_instance = None;
        f.boot_fail = Some(BootFailMode::StopImmediately);
        f.forbidden_actions
            .insert("ecs:ModifyInstanceAutoReleaseTime".into());
    }
    let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts.contrib = Some("aliyun-ecs".into());
    opts.name = Some("win11-no-ttl-rollback".into());
    opts.os = "windows".into();
    opts.disk_gb = Some(100);
    opts.ttl = Some(Duration::ZERO);
    opts.ready_timeout = Duration::from_millis(80);
    assert!(fix.sbx.create(opts).await.is_err());

    let store = cua_byoc::Store::new(fix.home.path());
    let rollback = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:win11-no-ttl-rollback")
        .expect("failed-create rollback record must remain");
    assert_eq!(rollback.expires, 0);
    let delete_calls = fix.s.lock().unwrap().count_calls("DeleteInstance");

    let swept = fix
        .clouds()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let row = swept
        .resources
        .iter()
        .find(|item| item.resource.id == rollback.id)
        .expect("rollback instance must remain in sweep");
    assert_eq!(row.action, "failed");
    assert!(row.reason.contains("a failed create left it"), "{row:?}");
    assert!(
        row.reason.contains("ModifyInstanceAutoReleaseTime"),
        "{row:?}"
    );
    assert_eq!(
        fix.s.lock().unwrap().count_calls("DeleteInstance"),
        delete_calls + 1,
        "a no-TTL failed create must retry deletion"
    );
    let retained = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.id == rollback.id)
        .unwrap();
    assert_eq!(retained.state, "failed");

    // No delayed rollback is running after a RAM denial. Once permissions
    // recover, the daemon must be able to arm a release using the saved
    // record alone, even if ECS still refuses immediate deletion.
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.forbidden_actions
            .remove("ecs:ModifyInstanceAutoReleaseTime");
        f.delete_instance_error = Some((
            403,
            "IncorrectInstanceStatus.Initializing".into(),
            "instance is initializing".into(),
        ));
        let inst = f.instances.get_mut(&retained.id).unwrap();
        assert!(inst.auto_release_time.is_none());
        inst.status = "Starting".into();
    }
    fix.clouds().auto_sweep().await.unwrap();
    assert!(
        fix.s.lock().unwrap().instances[&retained.id]
            .auto_release_time
            .is_some()
    );
    assert!(
        store
            .resources()
            .unwrap()
            .iter()
            .any(|r| r.id == retained.id)
    );
    // Simulate ECS honoring AutoReleaseTime while no SDK worker is alive.
    fix.s.lock().unwrap().instances.remove(&retained.id);
    fix.clouds().auto_sweep().await.unwrap();
    assert!(
        !store
            .resources()
            .unwrap()
            .iter()
            .any(|r| r.id == retained.id)
    );
}

#[tokio::test]
async fn sweep_first_forbidden_delete_refreshes_held_item_and_record() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let store = cua_byoc::Store::new(fix.home.path());
    let id = "i-sweep-first-held";
    let expires = model::now().saturating_sub(60);
    let tags = BTreeMap::from([
        ("cua-managed".into(), "true".into()),
        ("cua-owner".into(), fix.owner_tag.clone()),
        ("cua-expires".into(), expires.to_string()),
    ]);
    store
        .record(Resource {
            provider: "aliyun-ecs".into(),
            id: id.into(),
            resource_type: "instance".into(),
            name: "cua-sweep-first-held".into(),
            region: "cn-hangzhou".into(),
            sandbox: "aliyun-ecs:sweep-first-held".into(),
            state: "running".into(),
            expires,
            tags: tags.clone(),
            ..Default::default()
        })
        .unwrap();
    fix.s.lock().unwrap().seed_instance(FakeInstance {
        instance_id: id.into(),
        instance_name: "cua-sweep-first-held".into(),
        region_id: "cn-hangzhou".into(),
        status: "Running".into(),
        tags,
        ..Default::default()
    });

    let clouds = fix.clouds();
    let swept = clouds
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let row = swept
        .resources
        .iter()
        .find(|item| item.resource.id == id)
        .expect("held instance must remain in sweep");
    let release = fix.s.lock().unwrap().instances[id]
        .auto_release_time
        .clone()
        .unwrap();
    assert_eq!(row.action, "keep");
    assert_eq!(row.resource.state, "stopped");
    assert_eq!(row.resource.sandbox, "aliyun-ecs:sweep-first-held");
    assert!(row.reason.contains(&release), "{row:?}");

    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap();
    assert_eq!(record.state, "stopped");
    assert_eq!(record.extra.get("auto_release_time"), Some(&release));
    let status = clouds.status(Some("aliyun-ecs")).await.unwrap();
    let status_row = status.resources.iter().find(|r| r.id == id).unwrap();
    assert_eq!(status_row.state, "stopped");
}

#[tokio::test]
async fn delete_instance_forbidden_sweeps_expired_orphan_and_enforces_cloud_backstop() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let clouds = fix.clouds();

    // Expired orphan with NO cloud AutoReleaseTime gets StopCharging + ~31m timer armed.
    fix.s.lock().unwrap().seed_instance(FakeInstance {
        instance_id: "i-scp-expired".into(),
        instance_name: "cua-aliyun-ecs-scp-exp".into(),
        region_id: "cn-hangzhou".into(),
        status: "Running".into(),
        auto_release_time: None,
        tags: BTreeMap::from([
            ("cua-managed".into(), "true".into()),
            ("cua-owner".into(), fix.owner_tag.clone()),
            (
                "cua-expires".into(),
                model::now().saturating_sub(60).to_string(),
            ),
            ("cua-machine".into(), "cloud-scp-exp".into()),
        ]),
        ..Default::default()
    });
    let exp_now = model::now();
    let swept_exp = clouds
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let expired = swept_exp
        .resources
        .iter()
        .find(|i| i.resource.id == "i-scp-expired")
        .expect("scheduled expired instance must remain in sweep");
    assert_eq!(expired.action, "keep");
    assert!(expired.reason.contains("AutoReleaseTime"));
    {
        let f = fix.s.lock().unwrap();
        let exp_inst = f.instances.get("i-scp-expired").unwrap();
        assert_eq!(exp_inst.status, "Stopped");
        assert_eq!(exp_inst.stopped_mode, "StopCharging");
        assert_eq!(
            exp_inst.tags.get("cua-decommissioned").map(String::as_str),
            Some("true")
        );
        let rel_str = exp_inst
            .auto_release_time
            .as_deref()
            .expect("expired orphan missing cloud AutoReleaseTime must have timer armed");
        let rel_secs = humantime::parse_rfc3339(rel_str)
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(rel_secs >= exp_now + 1800 && rel_secs <= exp_now + 1980);
    }

    // --no-ttl (expires == 0) remains held when ModifyInstanceAutoReleaseTime is allowed.
    fix.s.lock().unwrap().seed_instance(FakeInstance {
        instance_id: "i-scp-no-ttl-allowed".into(),
        instance_name: "cua-aliyun-ecs-no-ttl-ok".into(),
        region_id: "cn-hangzhou".into(),
        status: "Running".into(),
        tags: BTreeMap::from([
            ("cua-managed".into(), "true".into()),
            ("cua-owner".into(), fix.owner_tag.clone()),
            ("cua-expires".into(), "0".into()),
        ]),
        ..Default::default()
    });
    let no_ttl_allowed = fix
        .api
        .delete(
            &conn(&fix.api),
            &Resource {
                provider: "aliyun-ecs".into(),
                id: "i-scp-no-ttl-allowed".into(),
                resource_type: "instance".into(),
                region: "cn-hangzhou".into(),
                expires: 0,
                ..Default::default()
            },
            &fix.owner,
        )
        .await
        .unwrap_err();
    assert!(no_ttl_allowed.to_string().contains("AutoReleaseTime"));
    assert!(
        fix.s
            .lock()
            .unwrap()
            .instances
            .get("i-scp-no-ttl-allowed")
            .unwrap()
            .auto_release_time
            .is_some()
    );

    // If ModifyInstanceAutoReleaseTime is also forbidden, a missing cloud timer
    // fails and an existing provider timer remains the held release deadline.
    let future_rel = model::rfc3339(((model::now() + 28800).div_ceil(60)) * 60);
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions
            .insert("ecs:ModifyInstanceAutoReleaseTime".into());
        f.seed_instance(FakeInstance {
            instance_id: "i-scp-no-ttl".into(),
            instance_name: "cua-aliyun-ecs-no-ttl".into(),
            region_id: "cn-hangzhou".into(),
            status: "Running".into(),
            auto_release_time: None,
            tags: BTreeMap::from([
                ("cua-managed".into(), "true".into()),
                ("cua-owner".into(), fix.owner_tag.clone()),
                ("cua-expires".into(), "0".into()),
            ]),
            ..Default::default()
        });
        f.seed_instance(FakeInstance {
            instance_id: "i-scp-with-ttl".into(),
            instance_name: "cua-aliyun-ecs-with-ttl".into(),
            region_id: "cn-hangzhou".into(),
            status: "Running".into(),
            auto_release_time: Some(future_rel.clone()),
            tags: BTreeMap::from([
                ("cua-managed".into(), "true".into()),
                ("cua-owner".into(), fix.owner_tag.clone()),
                ("cua-expires".into(), (model::now() + 28800).to_string()),
            ]),
            ..Default::default()
        });
    }
    let no_ttl_err = fix
        .api
        .delete(
            &conn(&fix.api),
            &Resource {
                provider: "aliyun-ecs".into(),
                id: "i-scp-no-ttl".into(),
                resource_type: "instance".into(),
                region: "cn-hangzhou".into(),
                expires: 0,
                ..Default::default()
            },
            &fix.owner,
        )
        .await
        .unwrap_err();
    assert!(
        no_ttl_err
            .to_string()
            .contains("ModifyInstanceAutoReleaseTime"),
        "{no_ttl_err}"
    );
    assert_eq!(
        fix.s.lock().unwrap().instances["i-scp-no-ttl"].status,
        "Stopped"
    );

    let with_ttl_err = fix
        .api
        .delete(
            &conn(&fix.api),
            &Resource {
                provider: "aliyun-ecs".into(),
                id: "i-scp-with-ttl".into(),
                resource_type: "instance".into(),
                region: "cn-hangzhou".into(),
                expires: model::now() + 28800,
                ..Default::default()
            },
            &fix.owner,
        )
        .await
        .unwrap_err();
    assert!(
        with_ttl_err.to_string().contains(&future_rel),
        "held error must expose the existing provider timer: {with_ttl_err}"
    );
    let listed = fix
        .api
        .list_owned(&conn(&fix.api), &fix.owner)
        .await
        .unwrap();
    let listed_with_ttl = listed
        .iter()
        .find(|r| r.id == "i-scp-with-ttl")
        .expect("modification-denied instance must remain listed");
    assert_eq!(listed_with_ttl.state, "stopped");
    assert_eq!(
        listed_with_ttl.extra.get("auto_release_time"),
        Some(&future_rel)
    );
    let f = fix.s.lock().unwrap();
    let with_ttl = f.instances.get("i-scp-with-ttl").unwrap();
    assert_eq!(with_ttl.status, "Stopped");
    assert_eq!(with_ttl.stopped_mode, "StopCharging");
    assert_eq!(
        with_ttl.tags.get("cua-decommissioned").map(String::as_str),
        Some("true")
    );
}

fn windows_options(name: &str) -> CreateOptions {
    let mut opts = CreateOptions::new(ProviderKind::Contrib, "windows");
    opts.contrib = Some("aliyun-ecs".into());
    opts.name = Some(name.into());
    opts.os = "windows".into();
    opts.disk_gb = Some(100);
    opts.ready_timeout = Duration::from_secs(10);
    opts
}

#[tokio::test]
async fn delete_after_region_switch_refreshes_record_in_instance_region() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let sb = fix
        .sbx
        .create(windows_options("win11-region-switch"))
        .await
        .unwrap();
    let inst_id = sb.provider_details()["id"].clone();

    let clouds = fix.clouds();
    clouds
        .connect_with(&ConnectRequest {
            target: Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-beijing".into()),
                token: Some("LTAI_TEST_AK:secret123".into()),
                windows_image_id: Some("m-2zeeqpoalo73r1psdqjb".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    let store = cua_byoc::Store::new(fix.home.path());
    assert_eq!(
        store.connection("aliyun-ecs").unwrap().unwrap().region,
        "cn-beijing"
    );

    let err = sb.delete().await.unwrap_err();
    assert!(err.to_string().contains("AutoReleaseTime"), "{err}");
    let release = fix.s.lock().unwrap().instances[&inst_id]
        .auto_release_time
        .clone()
        .unwrap();
    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.id == inst_id)
        .unwrap();
    assert_eq!(record.region, "cn-hangzhou");
    assert_eq!(record.state, "stopped");
    assert_eq!(record.extra.get("auto_release_time"), Some(&release));
    assert_eq!(
        fix.sbx.persisted_details("win11-region-switch")["auto_release_time"],
        release
    );
}

#[tokio::test]
async fn terminated_instance_remains_in_sweep_and_blocks_disconnect_until_exact_absence() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.delete_instance_without_removal = true;
    }
    let sb = fix
        .sbx
        .create(windows_options("win11-terminated-visible"))
        .await
        .unwrap();
    let inst_id = sb.provider_details()["id"].clone();
    fix.s
        .lock()
        .unwrap()
        .instances
        .get_mut(&inst_id)
        .unwrap()
        .status = "Terminated".into();

    let err = sb.delete().await.unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    let store = cua_byoc::Store::new(fix.home.path());
    assert!(store.resources().unwrap().iter().any(|r| r.id == inst_id));

    let clouds = fix.clouds();
    let swept = clouds
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let row = swept
        .resources
        .iter()
        .find(|item| item.resource.id == inst_id)
        .expect("a visible Terminated instance must remain in sweep");
    assert_eq!(row.resource.state, "terminated");
    assert_eq!(row.action, "keep");

    let err = clouds.disconnect("aliyun-ecs", true).await.unwrap_err();
    assert!(err.to_string().contains(&inst_id), "{err}");
    assert!(store.connection("aliyun-ecs").unwrap().is_some());
    assert!(store.resources().unwrap().iter().any(|r| r.id == inst_id));

    fix.s.lock().unwrap().instances.clear();
    clouds.disconnect("aliyun-ecs", true).await.unwrap();
    assert!(store.connection("aliyun-ecs").unwrap().is_none());
    assert!(!store.resources().unwrap().iter().any(|r| r.id == inst_id));
}

#[tokio::test]
async fn delete_instance_retains_record_until_empty_response_has_consistent_count() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let name = "exact-count";
    let sb = fix.sbx.create(windows_options(name)).await.unwrap();
    let id = sb.provider_details()["id"].clone();
    let store = cua_byoc::Store::new(fix.home.path());
    let recorded = || store.resources().unwrap().iter().any(|row| row.id == id);
    assert!(recorded());
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.describe_instances_response = Some(json!({"Instances": {"Instance": []}}));
    }

    let err = fix.sbx.delete(name).await.unwrap_err();
    assert!(
        matches!(&err, Error::Cloud(msg) if msg.contains("TotalCount")),
        "{err:?}"
    );
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
    assert!(recorded());

    // Let ownership verification succeed. Change only the reply after DeleteInstance.
    {
        let mut f = fix.s.lock().unwrap();
        f.describe_instances_response = None;
        let state = Arc::downgrade(&fix.s);
        f.on_power = Some(Arc::new(move |_, _| {
            let state = state.upgrade().unwrap();
            state.lock().unwrap().describe_instances_response =
                Some(json!({"TotalCount": 1, "Instances": {"Instance": []}}));
        }));
    }
    let err = fix.sbx.delete(name).await.unwrap_err();
    assert!(
        matches!(&err, Error::Cloud(msg) if msg.contains("TotalCount")),
        "{err:?}"
    );
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);
    assert!(recorded());

    fix.s.lock().unwrap().describe_instances_response = None;
    fix.sbx.delete(name).await.unwrap();
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);
    assert!(!recorded());
}

#[tokio::test]
async fn delete_instance_without_record_rejects_an_incomplete_ownership_listing() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let name = "missing-record";
    let sb = fix.sbx.create(windows_options(name)).await.unwrap();
    let id = sb.provider_details()["id"].clone();
    let store = cua_byoc::Store::new(fix.home.path());
    let instance = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap();
    store.forget(&instance).unwrap();

    for response in [
        json!({"Instances": {"Instance": []}}),
        json!({"TotalCount": 0.5, "Instances": {"Instance": []}}),
        json!({"TotalCount": 1, "Instances": {"Instance": []}}),
        json!({"TotalCount": 0, "Instances": {}}),
        json!({"TotalCount": 1, "Instances": {"Instance": [{}]}}),
        json!({"TotalCount": 1, "Instances": {"Instance": [{"InstanceId": " "}]}}),
        json!({"TotalCount": 2, "Instances": {"Instance": [
            {"InstanceId": "i-other"}, {"InstanceId": "i-other"}
        ]}}),
    ] {
        fix.s.lock().unwrap().describe_instances_response = Some(response);
        let err = fix.sbx.delete(name).await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        let f = fix.s.lock().unwrap();
        assert!(f.instances.contains_key(&id));
        assert_eq!(f.count_calls("DeleteInstance"), 0);
    }
    {
        let mut f = fix.s.lock().unwrap();
        f.describe_instances_response = None;
        f.forbidden_actions.remove("ecs:DeleteInstance");
    }
    fix.sbx.delete(name).await.unwrap();
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);
}

#[tokio::test]
async fn describe_instances_validates_the_whole_ownership_listing_across_pages() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.calls.clear();
        for n in 0..51 {
            f.seed_instance(FakeInstance {
                instance_id: format!("i-page-{n}"),
                region_id: "cn-hangzhou".into(),
                status: "Running".into(),
                tags: BTreeMap::from([
                    ("cua-managed".into(), "true".into()),
                    ("cua-owner".into(), fix.owner_tag.clone()),
                ]),
                ..Default::default()
            });
        }
    }
    let listed = fix
        .api
        .list_owned(&conn(&fix.api), &fix.owner)
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .filter(|r| r.resource_type == "instance")
            .count(),
        51
    );
    assert_eq!(fix.s.lock().unwrap().count_calls("DescribeInstances"), 2);
}

#[tokio::test]
async fn delete_instance_success_requires_provider_absence_before_completion() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.delete_instance_without_removal = true;
        for (id, status) in [
            ("i-delete-visible", "Running"),
            ("i-delete-terminated", "Terminated"),
        ] {
            f.seed_instance(FakeInstance {
                instance_id: id.into(),
                instance_name: format!("cua-{id}"),
                region_id: "cn-hangzhou".into(),
                status: status.into(),
                tags: BTreeMap::from([
                    ("cua-managed".into(), "true".into()),
                    ("cua-owner".into(), fix.owner_tag.clone()),
                ]),
                ..Default::default()
            });
        }
    }

    for (id, status) in [
        ("i-delete-visible", "Running"),
        ("i-delete-terminated", "Terminated"),
    ] {
        fix.s.lock().unwrap().calls.clear();
        let err = fix
            .api
            .delete(
                &conn(&fix.api),
                &Resource {
                    provider: "aliyun-ecs".into(),
                    id: id.into(),
                    resource_type: "instance".into(),
                    region: "cn-hangzhou".into(),
                    ..Default::default()
                },
                &fix.owner,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Timeout(_)), "{err:?}");
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("DeleteInstance"), 1);
        assert_eq!(f.instances[id].status, status);
    }
}

#[tokio::test]
async fn delete_instance_forbidden_tag_failure_still_returns_held() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.insert("ecs:TagResources".into());
        f.seed_instance(FakeInstance {
            instance_id: "i-tag-denied".into(),
            instance_name: "cua-aliyun-ecs-tag-denied".into(),
            region_id: "cn-hangzhou".into(),
            status: "Running".into(),
            tags: BTreeMap::from([
                ("cua-managed".into(), "true".into()),
                ("cua-owner".into(), fix.owner_tag.clone()),
            ]),
            ..Default::default()
        });
    }
    let err = fix
        .api
        .delete(
            &conn(&fix.api),
            &Resource {
                provider: "aliyun-ecs".into(),
                id: "i-tag-denied".into(),
                resource_type: "instance".into(),
                region: "cn-hangzhou".into(),
                ..Default::default()
            },
            &fix.owner,
        )
        .await
        .unwrap_err();
    let actual_release = fix.s.lock().unwrap().instances["i-tag-denied"]
        .auto_release_time
        .clone()
        .unwrap();
    assert!(
        err.to_string().contains("Forbidden.RAM") && err.to_string().contains(&actual_release),
        "tag failure must not erase the scheduled outcome: {err}"
    );
    let listed = fix
        .api
        .list_owned(&conn(&fix.api), &fix.owner)
        .await
        .unwrap();
    let instance = listed
        .iter()
        .find(|r| r.id == "i-tag-denied")
        .expect("tag failure must not hide the scheduled instance");
    assert_eq!(instance.state, "stopped");
    assert_eq!(
        instance.extra.get("auto_release_time"),
        Some(&actual_release)
    );
    assert!(!instance.tags.contains_key("cua-decommissioned"));
}

#[tokio::test]
async fn describe_instances_rejects_malformed_multiple_and_mismatched_rows() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let resource = Resource {
        provider: "aliyun-ecs".into(),
        id: "i-exact".into(),
        resource_type: "instance".into(),
        region: "cn-hangzhou".into(),
        ..Default::default()
    };
    let empty =
        |total: serde_json::Value| json!({ "TotalCount": total, "Instances": { "Instance": [] } });
    let cases = [
        ("missing array", json!({ "TotalCount": 0, "Instances": {} })),
        ("missing count", json!({ "Instances": { "Instance": [] } })),
        ("null count", empty(json!(null))),
        ("string count", empty(json!("0"))),
        ("negative count", empty(json!(-1))),
        ("fractional count", empty(json!(0.5))),
        ("missing row", empty(json!(1))),
        (
            "unexpected row",
            json!({ "TotalCount": 0, "Instances": { "Instance": [{ "InstanceId": "i-exact" }] } }),
        ),
        (
            "multiple rows",
            json!({ "TotalCount": 2, "Instances": { "Instance": [
                { "InstanceId": "i-exact" },
                { "InstanceId": "i-exact" }
            ] } }),
        ),
        (
            "mismatched ID",
            json!({ "TotalCount": 1, "Instances": { "Instance": [{ "InstanceId": "i-other" }] } }),
        ),
    ];
    for (case, response) in cases {
        fix.s.lock().unwrap().describe_instances_response = Some(response);
        let err = fix
            .api
            .describe(&conn(&fix.api), &resource)
            .await
            .expect_err(case);
        assert!(matches!(err, Error::Cloud(_)), "{case}: {err:?}");
    }
}

#[tokio::test]
async fn rollback_without_instance_id_preserves_pending_record_across_inconclusive_listings_and_converges()
 {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Five rollback cohorts after RunInstances allocates an instance but omits InstanceIdSets.
    for mode in [
        "good-list",
        "row-without-count",
        "row-with-count-conflict",
        "malformed-list",
        "denied-list",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.omit_run_instance_ids = true;
            match mode {
                "good-list" => {}
                "row-without-count" => f.describe_instances_omit_total_count = true,
                "row-with-count-conflict" => {
                    f.describe_instances_total_count_override = Some(json!(2));
                }
                "malformed-list" => {
                    f.describe_instances_response = Some(json!({"Instances": {"Instance": []}}));
                }
                "denied-list" => {
                    f.forbidden_actions.insert("ecs:DescribeInstances".into());
                }
                _ => unreachable!(),
            }
        }

        let create_err = fix
            .sbx
            .create(windows_options("partial-create"))
            .await
            .unwrap_err();
        assert!(
            matches!(create_err, Error::Cloud(_)),
            "{mode}: expected Cloud error, got {create_err:?}"
        );

        let id = {
            let f = fix.s.lock().unwrap();
            assert_eq!(f.count_calls("RunInstances"), 1, "{mode}");
            assert!(f.count_calls("DescribeInstances") >= 1, "{mode}");
            assert_eq!(f.instances.len(), 1, "{mode}");
            assert!(
                f.instances.values().all(|r| r.auto_release_time.is_some()),
                "{mode}: expected AutoReleaseTime schedule on allocated instance"
            );
            f.instances.keys().next().unwrap().clone()
        };

        // Re-open store from disk: every cohort must retain 1 tracked instance record.
        let reopened = cua_byoc::Store::new(fix.home.path());
        let inst_records: Vec<Resource> = reopened
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        assert_eq!(
            inst_records.len(),
            1,
            "{mode}: rollback must retain a recoverable record instead of dropping it"
        );
        assert_eq!(inst_records[0].region, "cn-hangzhou", "{mode}");
        assert_eq!(inst_records[0].state, "failed", "{mode}");
        let status = fix.clouds().status(Some("aliyun-ecs")).await.unwrap();
        assert_eq!(
            status
                .resources
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "{mode}: status must expose the retained instance record"
        );

        // Switch region while the fault is still active for the four inconclusive cohorts:
        // sweep must NOT forget the unverified record in cn-hangzhou (whether cn-beijing
        // succeeds while cn-hangzhou fails, or both regions fail).
        if mode != "good-list" {
            let mut switched = store.connection("aliyun-ecs").unwrap().unwrap();
            switched.region = "cn-beijing".into();
            store.connect(switched).unwrap();

            // First, with fault active globally (denied-list / global fault), sweep fails safely
            // without forgetting anything; then scope the non-denied fault to cn-hangzhou so
            // cn-beijing answers cleanly while cn-hangzhou remains inconclusive.
            if mode == "denied-list" {
                assert!(
                    fix.clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .is_err(),
                    "{mode}: denied current-region listing must fail sweep"
                );
            } else {
                fix.s.lock().unwrap().describe_instances_fault_region = Some("cn-hangzhou".into());
                let swept_still_broken = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    swept_still_broken
                        .resources
                        .iter()
                        .all(|item| item.action != "forgotten" && item.action != "forget"),
                    "{mode}: unverified pending record must not be forgotten while origin region fails: {swept_still_broken:?}"
                );
                assert!(
                    swept_still_broken
                        .resources
                        .iter()
                        .any(|item| item.resource.resource_type == "instance"
                            && item.action == "keep"),
                    "{mode}: unverified pending record must be reported as keep: {swept_still_broken:?}"
                );
                // Disconnect must also refuse while origin region cannot verify the pending record.
                assert!(
                    fix.clouds().disconnect("aliyun-ecs", false).await.is_err(),
                    "{mode}: disconnect must refuse while pending record is unverified"
                );
            }
            assert_eq!(
                reopened
                    .resources()
                    .unwrap()
                    .iter()
                    .filter(|r| r.resource_type == "instance")
                    .count(),
                1,
                "{mode}: unverified pending record must remain in store after broken sweep"
            );

            // Restore cn-hangzhou for same-region recovery check below.
            let mut back = store.connection("aliyun-ecs").unwrap().unwrap();
            back.region = "cn-hangzhou".into();
            store.connect(back).unwrap();
        }

        // Recover DescribeInstances in the fake cloud.
        {
            let mut f = fix.s.lock().unwrap();
            f.describe_instances_response = None;
            f.describe_instances_fault_region = None;
            f.describe_instances_omit_total_count = false;
            f.describe_instances_total_count_override = None;
            f.forbidden_actions.remove("ecs:DescribeInstances");
        }

        // Same-region dry-run sweep finds the leaked instance and proposes delete.
        let dry_same = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), true, false)
            .await
            .unwrap();
        let same_row = dry_same
            .resources
            .iter()
            .find(|r| r.resource.id == id)
            .unwrap_or_else(|| {
                panic!("{mode}: expected {id} in same-region dry-run: {dry_same:?}")
            });
        assert_eq!(same_row.action, "delete", "{mode}: {same_row:?}");

        // Region-switched dry-run sweep STILL discovers the leaked instance in cn-hangzhou.
        let mut switched = store.connection("aliyun-ecs").unwrap().unwrap();
        switched.region = "cn-beijing".into();
        store.connect(switched).unwrap();
        let dry_switched = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), true, false)
            .await
            .unwrap();
        let switched_row = dry_switched
            .resources
            .iter()
            .find(|r| r.resource.id == id)
            .unwrap_or_else(|| {
                panic!("{mode}: expected {id} after region switch: {dry_switched:?}")
            });
        assert_eq!(switched_row.action, "delete", "{mode}: {switched_row:?}");

        // Real sweep while DeleteInstance is forbidden decommissions/holds the instance
        // and upgrades the local record with the concrete cloud ID.
        let held_sweep = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        let held_row = held_sweep
            .resources
            .iter()
            .find(|r| r.resource.id == id)
            .unwrap_or_else(|| panic!("{mode}: expected held row for {id}: {held_sweep:?}"));
        assert_eq!(held_row.action, "keep", "{mode}: {held_row:?}");
        assert!(
            reopened
                .resources()
                .unwrap()
                .iter()
                .any(|r| r.resource_type == "instance" && r.id == id),
            "{mode}: held sweep must bind the concrete cloud ID {id}"
        );

        // Once DeleteInstance is allowed (or the cloud releases the instance), sweep converges to 0 records.
        fix.s.lock().unwrap().instances.remove(&id);
        let converged = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        let gone_row = converged
            .resources
            .iter()
            .find(|r| r.resource.id == id)
            .unwrap_or_else(|| panic!("{mode}: expected forgotten row for {id}: {converged:?}"));
        assert_eq!(gone_row.action, "forgotten", "{mode}: {gone_row:?}");
        assert_eq!(
            reopened
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0,
            "{mode}: credible absence evidence must converge to 0 records"
        );
    }

    // 2. When RunInstances actually creates nothing AND rollback listing is malformed,
    // the pending record is retained until a valid empty listing proves absence and converges.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.run_instances_error = Some((
                400,
                "InvalidInstanceChargeType".into(),
                "fixture failure".into(),
            ));
            f.describe_instances_response = Some(json!({"Instances": {"Instance": []}}));
        }
        assert!(
            fix.sbx
                .create(windows_options("failed-no-alloc"))
                .await
                .is_err()
        );
        assert_eq!(fix.s.lock().unwrap().instances.len(), 0);
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "inconclusive rollback listing must retain pending record"
        );
        fix.s.lock().unwrap().describe_instances_response = None;
        let swept = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            swept
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance" && r.action == "forgotten"),
            "valid empty listing after recovery must converge pending record: {swept:?}"
        );
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0
        );
    }

    // 3. Multi-page incomplete pagination during rollback (page 1 has 50 matching rows,
    // TotalCount=52, page 2 has 1 matching row => 51 != 52) is rejected by strict validation
    // and retains the pending record, verifying the target InstanceName query actually pages to 2.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            f.describe_instances_total_count_override = Some(json!(52));
            let weak = Arc::downgrade(&fix.s);
            let owner_tag = fix.owner_tag.clone();
            f.on_run_instance = Some(Arc::new(move |created_id, _| {
                if let Some(state) = weak.upgrade() {
                    let mut st = state.lock().unwrap();
                    let target_name = st.instances[created_id].instance_name.clone();
                    for n in 0..50 {
                        st.seed_instance(FakeInstance {
                            instance_id: format!("i-paginated-{n}"),
                            instance_name: target_name.clone(),
                            region_id: "cn-hangzhou".into(),
                            status: "Running".into(),
                            tags: BTreeMap::from([
                                ("cua-managed".into(), "true".into()),
                                ("cua-owner".into(), owner_tag.clone()),
                            ]),
                            ..Default::default()
                        });
                    }
                }
            }));
        }
        assert!(
            fix.sbx
                .create(windows_options("incomplete-page-rollback"))
                .await
                .is_err()
        );
        {
            let f = fix.s.lock().unwrap();
            assert!(
                f.calls.iter().any(|c| {
                    c.action == "DescribeInstances"
                        && c.params.contains_key("InstanceName")
                        && c.params.get("PageNumber").map(String::as_str) == Some("2")
                }),
                "target InstanceName pending-verification query must request PageNumber=2: {:?}",
                f.calls
                    .iter()
                    .filter(|c| c.action == "DescribeInstances")
                    .map(|c| &c.params)
                    .collect::<Vec<_>>()
            );
        }
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "incomplete multi-page listing must retain pending record"
        );
    }

    // 4. When DeleteInstance IS permitted and rollback finds the allocated instance by name,
    // rollback deletes it immediately and leaves 0 cloud instances and 0 records.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
        }
        assert!(
            fix.sbx
                .create(windows_options("rollback-deletes-found"))
                .await
                .is_err()
        );
        assert!(fix.s.lock().unwrap().instances.is_empty());
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0
        );
    }
}

#[tokio::test]
async fn delete_refuses_uncertain_identity_region_ownership_account_empty_id_and_recovers_in_origin_region()
 {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Empty / whitespace IDs are rejected with InvalidArgument and zero cloud requests,
    // both at CloudApi and at CloudSandboxes (sandbox provider) layers.
    {
        use cua_sandbox_core::Provider as _;
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let c = store.connection("aliyun-ecs").unwrap().unwrap();
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store,
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
            ),
        );
        for bad_id in ["", "   "] {
            let rec = Resource {
                provider: "aliyun-ecs".into(),
                id: bad_id.into(),
                resource_type: "instance".into(),
                region: c.region.clone(),
                ..Default::default()
            };
            fix.s.lock().unwrap().calls.clear();
            let del_err = fix.api.delete(&c, &rec, &fix.owner).await.unwrap_err();
            assert!(
                matches!(del_err, Error::InvalidArgument(_)),
                "delete({bad_id:?}) must fail with InvalidArgument, got {del_err:?}"
            );
            let desc_err = fix.api.describe(&c, &rec).await.unwrap_err();
            assert!(
                matches!(desc_err, Error::InvalidArgument(_)),
                "describe({bad_id:?}) must fail with InvalidArgument, got {desc_err:?}"
            );
            let prov_err = provider.delete(bad_id).await.unwrap_err();
            assert!(
                matches!(prov_err, Error::InvalidArgument(_)),
                "CloudSandboxes::delete({bad_id:?}) must fail with InvalidArgument, got {prov_err:?}"
            );
            assert_eq!(
                fix.s.lock().unwrap().calls.len(),
                0,
                "empty ID must make zero cloud requests"
            );
        }
    }

    // 2. Normal same-target delete + idempotent delete when confirmed absent in bound scope.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("control-del"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        fix.s.lock().unwrap().calls.clear();
        fix.sbx.delete("control-del").await.unwrap();
        assert!(!fix.s.lock().unwrap().instances.contains_key(&id));
        assert!(!store.resources().unwrap().iter().any(|r| r.id == id));

        // Seeded record whose instance is confirmed absent (TotalCount=0) in same account/region is idempotent.
        let sb2 = fix
            .sbx
            .create(windows_options("idempotent-absent"))
            .await
            .unwrap();
        let id2 = sb2.provider_details()["id"].clone();
        fix.s.lock().unwrap().instances.remove(&id2);
        fix.sbx.delete("idempotent-absent").await.unwrap();
        assert!(!store.resources().unwrap().iter().any(|r| r.id == id2));
    }

    // 3. Lost local record + region switch must refuse deletion (no false success),
    // and switching back to the origin region must recover and delete safely.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("lost-region-switch"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        let rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        store.forget(&rec).unwrap();

        let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
        c.region = "cn-beijing".into();
        store.connect(c.clone()).unwrap();

        fix.s.lock().unwrap().calls.clear();
        let err = fix.sbx.delete("lost-region-switch").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        {
            let f = fix.s.lock().unwrap();
            assert_eq!(f.count_calls("DeleteInstance"), 0);
            assert!(f.instances.contains_key(&id));
        }

        // Recover in original region cn-hangzhou.
        c.region = "cn-hangzhou".into();
        store.connect(c).unwrap();
        fix.sbx.delete("lost-region-switch").await.unwrap();
        assert!(!fix.s.lock().unwrap().instances.contains_key(&id));
    }

    // 4. Lost local record + ownership tag removed in same region must refuse without deleting.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("lost-tag-change"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        let rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        store.forget(&rec).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
        }
        let err = fix.sbx.delete("lost-tag-change").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("DeleteInstance"), 0);
        assert!(f.instances.contains_key(&id));
    }

    // 5. Account identity mismatch (local connection account or active credential account)
    // and STS/Describe permission denial must refuse deletion and retain tracking.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("account-mismatch"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();

        // 5a. Stored connection account disagrees with GetCallerIdentity, even with synthetic TotalCount=0.
        let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
        let orig_account = c.account.clone();
        c.account = "000000000000".into();
        store.connect(c.clone()).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.describe_instances_response =
                Some(json!({"TotalCount": 0, "Instances": {"Instance": []}}));
        }
        let err = fix.sbx.delete("account-mismatch").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        assert!(store.resources().unwrap().iter().any(|r| r.id == id));
        {
            let f = fix.s.lock().unwrap();
            assert_eq!(f.count_calls("DeleteInstance"), 0);
            assert!(f.instances.contains_key(&id));
        }

        // 5b. Stored connection account restored, but active credentials belong to another account.
        c.account = orig_account.clone();
        store.connect(c.clone()).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.account_id = "999999999999".into();
        }
        let err = fix.sbx.delete("account-mismatch").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        assert!(store.resources().unwrap().iter().any(|r| r.id == id));
        {
            let f = fix.s.lock().unwrap();
            assert!(f.count_calls("GetCallerIdentity") >= 1);
            assert_eq!(f.count_calls("DeleteInstance"), 0);
            assert!(f.instances.contains_key(&id));
        }

        // 5c. STS GetCallerIdentity forbidden -> refused, record retained.
        {
            let mut f = fix.s.lock().unwrap();
            f.account_id = orig_account.clone();
            f.forbidden_actions.insert("sts:GetCallerIdentity".into());
        }
        let err = fix.sbx.delete("account-mismatch").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        assert!(store.resources().unwrap().iter().any(|r| r.id == id));

        // 5d. DescribeInstances forbidden -> refused, record retained.
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("sts:GetCallerIdentity");
            f.forbidden_actions.insert("ecs:DescribeInstances".into());
            f.describe_instances_response = None;
        }
        let err = fix.sbx.delete("account-mismatch").await.unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        assert!(store.resources().unwrap().iter().any(|r| r.id == id));

        // Restore valid identity & permissions -> delete succeeds cleanly.
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DescribeInstances");
        fix.sbx.delete("account-mismatch").await.unwrap();
        assert!(!fix.s.lock().unwrap().instances.contains_key(&id));
        assert!(!store.resources().unwrap().iter().any(|r| r.id == id));
    }
}

#[tokio::test]
async fn manual_and_auto_sweep_preserve_tracking_on_ownership_change_and_unverifiable_instances() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let fix = ForbiddenDeleteFixture::start().await;
    fix.s
        .lock()
        .unwrap()
        .forbidden_actions
        .remove("ecs:DeleteInstance");
    let store = cua_byoc::Store::new(fix.home.path());
    let sb = fix
        .sbx
        .create(windows_options("sweep-ownership"))
        .await
        .unwrap();
    let id = sb.provider_details()["id"].clone();

    // Strip cua-owner tag while instance stays running in the cloud.
    {
        let mut f = fix.s.lock().unwrap();
        f.calls.clear();
        f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
    }

    // Manual sweep must NOT misreport as gone/forgotten or drop tracking, and must NOT delete.
    let manual = fix
        .clouds()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let row = manual
        .resources
        .iter()
        .find(|i| i.resource.id == id)
        .expect("ownership-changed instance must remain reported in manual sweep");
    assert_eq!(row.action, "keep", "{row:?}");
    assert_ne!(row.resource.state, "gone", "{row:?}");
    assert!(
        store.resources().unwrap().iter().any(|r| r.id == id),
        "manual sweep must keep local record when ownership changed on a live instance"
    );
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
    assert!(fix.s.lock().unwrap().instances.contains_key(&id));

    // Automatic sweep must also preserve tracking without deleting or forgetting.
    let auto = fix.clouds().auto_sweep().await.unwrap();
    let auto_row = auto
        .resources
        .iter()
        .find(|i| i.resource.id == id)
        .expect("ownership-changed instance must remain reported in auto sweep");
    assert_eq!(auto_row.action, "keep", "{auto_row:?}");
    assert_ne!(auto_row.resource.state, "gone", "{auto_row:?}");
    assert!(store.resources().unwrap().iter().any(|r| r.id == id));
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);

    // Disconnect must not silently treat the live ownership-changed instance as gone.
    let disc_err = fix
        .clouds()
        .disconnect("aliyun-ecs", false)
        .await
        .unwrap_err();
    assert!(disc_err.to_string().contains(&id), "{disc_err}");

    // Account mismatch during manual and auto sweep must not drop tracking.
    {
        let mut f = fix.s.lock().unwrap();
        f.account_id = "999999999999".into();
    }
    assert!(
        fix.clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .is_err()
    );
    let auto_mismatch = fix.clouds().auto_sweep().await.unwrap();
    assert!(
        auto_mismatch
            .resources
            .iter()
            .any(|i| i.action == "failed" && i.resource.provider == "aliyun-ecs"),
        "{auto_mismatch:?}"
    );
    assert!(store.resources().unwrap().iter().any(|r| r.id == id));

    // Restore account; once the instance truly disappears in the cloud (exact TotalCount=0),
    // manual sweep converges and forgets the record.
    {
        let mut f = fix.s.lock().unwrap();
        f.account_id = "123456789012".into();
        f.instances.remove(&id);
    }
    let final_sweep = fix
        .clouds()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let gone = final_sweep
        .resources
        .iter()
        .find(|i| i.resource.id == id)
        .expect("confirmed absent instance must be reported as forgotten");
    assert_eq!(gone.action, "forgotten", "{gone:?}");
    assert_eq!(gone.resource.state, "gone", "{gone:?}");
    assert!(!store.resources().unwrap().iter().any(|r| r.id == id));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExactDeleteOutcome {
    Ok,
    CloudError,
    Timeout,
    Other,
}

#[tokio::test]
async fn exact_delete_response_matrix_rejects_all_incomplete_or_visible_replies() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let cases = [
        (
            "zero",
            json!({"TotalCount": 0, "Instances": {"Instance": []}}),
            ExactDeleteOutcome::Ok,
        ),
        (
            "no-count",
            json!({"Instances": {"Instance": []}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "count-contradiction",
            json!({"TotalCount": 1, "Instances": {"Instance": []}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "fractional-count",
            json!({"TotalCount": 0.5, "Instances": {"Instance": []}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "missing-array",
            json!({"TotalCount": 0, "Instances": {}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "two-rows",
            json!({"TotalCount": 2, "Instances": {"Instance": [
                {"InstanceId": "i-verify"},
                {"InstanceId": "i-verify"}
            ]}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "wrong-id",
            json!({"TotalCount": 1, "Instances": {"Instance": [
                {"InstanceId": "i-different"}
            ]}}),
            ExactDeleteOutcome::CloudError,
        ),
        (
            "terminated",
            json!({"TotalCount": 1, "Instances": {"Instance": [{
                "InstanceId": "i-verify",
                "Status": "Terminated",
                "InstanceChargeType": "PostPaid"
            }]}}),
            ExactDeleteOutcome::Timeout,
        ),
        (
            "stopped-scheduled",
            json!({"TotalCount": 1, "Instances": {"Instance": [{
                "InstanceId": "i-verify",
                "Status": "Stopped",
                "StoppedMode": "StopCharging",
                "InstanceChargeType": "PostPaid",
                "AutoReleaseTime": "2030-12-20T08:10Z"
            }]}}),
            ExactDeleteOutcome::Timeout,
        ),
    ];

    for (name, reply, expected) in cases {
        let fix = ForbiddenDeleteFixture::start().await;
        let bound_conn = cua_byoc::Store::new(fix.home.path())
            .connection("aliyun-ecs")
            .unwrap()
            .unwrap();
        assert!(!bound_conn.account.is_empty());
        let mut rec = Resource {
            provider: "aliyun-ecs".into(),
            id: "i-verify".into(),
            resource_type: "instance".into(),
            region: "cn-hangzhou".into(),
            ..Default::default()
        };
        rec.extra
            .insert("account".into(), bound_conn.account.clone());
        let is_zero = name == "zero";
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.seed_instance(FakeInstance {
                instance_id: rec.id.clone(),
                region_id: rec.region.clone(),
                status: "Running".into(),
                tags: BTreeMap::from([
                    ("cua-managed".into(), "true".into()),
                    ("cua-owner".into(), fix.owner_tag.clone()),
                ]),
                ..Default::default()
            });
            let state = Arc::downgrade(&fix.s);
            let post_reply = reply.clone();
            f.on_power = Some(Arc::new(move |inst, _| {
                let state = state.upgrade().unwrap();
                let mut fake = state.lock().unwrap();
                if !is_zero {
                    fake.seed_instance(inst.clone());
                }
                fake.describe_instances_response = Some(post_reply.clone());
            }));
        }
        let result = fix.api.delete(&bound_conn, &rec, &fix.owner).await;
        let got = match result {
            Ok(()) => ExactDeleteOutcome::Ok,
            Err(Error::Timeout(_)) => ExactDeleteOutcome::Timeout,
            Err(Error::Cloud(_)) => ExactDeleteOutcome::CloudError,
            Err(_) => ExactDeleteOutcome::Other,
        };
        assert_eq!(got, expected, "{name}: unexpected outcome {result:?}");
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("GetCallerIdentity"), 1, "{name}");
        assert_eq!(f.count_calls("DeleteInstance"), 1, "{name}");
        assert_eq!(f.instances.contains_key(&rec.id), !is_zero, "{name}");
        if expected == ExactDeleteOutcome::Timeout {
            assert_eq!(f.count_calls("DescribeInstances"), 31, "{name}");
        } else {
            assert_eq!(f.count_calls("DescribeInstances"), 2, "{name}");
        }
    }
}

#[tokio::test]
async fn delete_instance_not_found_rechecks_exact_describe_across_four_outcomes() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for mode in ["present", "absent", "malformed", "denied"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let bound_conn = cua_byoc::Store::new(fix.home.path())
            .connection("aliyun-ecs")
            .unwrap()
            .unwrap();
        assert!(!bound_conn.account.is_empty());
        let id = format!("i-nf-{mode}");
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.seed_instance(FakeInstance {
                instance_id: id.clone(),
                region_id: "cn-hangzhou".into(),
                status: "Running".into(),
                tags: BTreeMap::from([
                    ("cua-managed".into(), "true".into()),
                    ("cua-owner".into(), fix.owner_tag.clone()),
                ]),
                ..Default::default()
            });
            f.delete_instance_error = Some((
                404,
                "InvalidInstanceId.NotFound".into(),
                "Instance not found.".into(),
            ));
            let state = Arc::downgrade(&fix.s);
            f.on_delete_error = Some(Arc::new(move |deleted_id| {
                let state = state.upgrade().unwrap();
                let mut fake = state.lock().unwrap();
                match mode {
                    "present" => {}
                    "absent" => {
                        fake.instances.remove(deleted_id);
                    }
                    "malformed" => {
                        fake.describe_instances_response =
                            Some(json!({"Instances": {"Instance": []}}));
                    }
                    "denied" => {
                        fake.forbidden_actions
                            .insert("ecs:DescribeInstances".into());
                    }
                    _ => unreachable!(),
                }
            }));
        }
        let mut rec = Resource {
            provider: "aliyun-ecs".into(),
            id: id.clone(),
            resource_type: "instance".into(),
            region: "cn-hangzhou".into(),
            ..Default::default()
        };
        rec.extra
            .insert("account".into(), bound_conn.account.clone());
        let res = fix.api.delete(&bound_conn, &rec, &fix.owner).await;
        assert_eq!(
            res.is_ok(),
            mode == "absent",
            "notfound-{mode}: unexpected result {res:?}"
        );
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("GetCallerIdentity"), 1, "notfound-{mode}");
        assert_eq!(f.count_calls("DeleteInstance"), 1, "notfound-{mode}");
        assert_eq!(f.count_calls("DescribeInstances"), 2, "notfound-{mode}");
        assert_eq!(
            f.instances.contains_key(&id),
            mode != "absent",
            "notfound-{mode}"
        );
    }
}

#[tokio::test]
async fn pending_record_never_shadows_bound_sandbox_or_expands_deletion_on_name_collisions() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Healthy bound sandbox renamed to match a failed pending record's name must NEVER be
    // deleted across manual sweep, auto sweep, and region switch; only the unique pending target goes.
    for case in [
        "distinct-active",
        "collision-active",
        "collision-auto",
        "collision-region",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(
            fix.sbx
                .create(windows_options("pending-probe"))
                .await
                .is_err()
        );
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .unwrap();
        assert!(pending.id.is_empty());
        let orig_id = fix
            .s
            .lock()
            .unwrap()
            .instances
            .keys()
            .next()
            .unwrap()
            .clone();
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = false;
            f.describe_instances_omit_total_count = false;
        }
        if case == "collision-region" {
            let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
            c.region = "cn-beijing".into();
            store.connect(c).unwrap();
        }
        let sb = fix
            .sbx
            .create(windows_options("healthy-probe"))
            .await
            .unwrap();
        let active_id = sb.provider_details()["id"].clone();
        assert_ne!(active_id, orig_id);
        {
            let mut f = fix.s.lock().unwrap();
            if case != "distinct-active" {
                f.instances.get_mut(&active_id).unwrap().instance_name = pending.name.clone();
            }
            f.calls.clear();
        }

        let sweep = if case == "collision-auto" {
            fix.clouds().auto_sweep().await.unwrap()
        } else {
            fix.clouds()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap()
        };
        let active_item = sweep
            .resources
            .iter()
            .find(|r| r.resource.id == active_id)
            .unwrap_or_else(|| panic!("{case}: missing active item {active_id}: {sweep:?}"));
        assert_eq!(active_item.action, "keep", "{case}: {active_item:?}");
        assert_eq!(
            active_item.reason, "its sandbox exists",
            "{case}: {active_item:?}"
        );
        assert!(
            store.resources().unwrap().iter().any(|r| r.id == active_id),
            "{case}: healthy active sandbox record must remain tracked"
        );
        let f = fix.s.lock().unwrap();
        assert!(
            f.instances.contains_key(&active_id),
            "{case}: healthy active sandbox must never be deleted"
        );
        assert!(
            !f.instances.contains_key(&orig_id),
            "{case}: uniquely matched failed pending instance should still converge"
        );
        assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
    }

    // 2. Unrecorded name-colliding aliases (different machine, region, account, or duplicate machine)
    // must never be handed to orphan or failed-create deletion.
    for case in [
        "same-name",
        "same-name-auto",
        "other-region",
        "other-account",
        "one-alias",
        "duplicate-machine",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .unwrap();
        assert!(pending.id.is_empty());
        let orig_id = {
            let mut f = fix.s.lock().unwrap();
            f.describe_instances_omit_total_count = false;
            f.calls.clear();
            let id = f.instances.keys().next().unwrap().clone();
            if case != "other-account" {
                let mut alias = f.instances[&id].clone();
                alias.instance_id = "i-fixture-alias".into();
                if case != "duplicate-machine" {
                    alias
                        .tags
                        .insert("cua-machine".into(), "another-machine".into());
                }
                if case == "other-region" {
                    alias.region_id = "cn-beijing".into();
                }
                f.seed_instance(alias);
                if case == "one-alias" {
                    f.instances.remove(&id);
                }
            } else {
                f.account_id = "999999999999".into();
            }
            id
        };
        if case == "other-region" || case == "other-account" {
            let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
            if case == "other-region" {
                c.region = "cn-beijing".into();
            } else {
                c.account = "999999999999".into();
            }
            store.connect(c).unwrap();
        }

        let _sweep = if case == "same-name-auto" {
            fix.clouds().auto_sweep().await.unwrap()
        } else {
            fix.clouds()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap()
        };
        let tracked = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .count();
        let f = fix.s.lock().unwrap();
        match case {
            "same-name" | "same-name-auto" | "other-region" => {
                assert!(
                    f.instances.contains_key("i-fixture-alias"),
                    "{case}: colliding alias must never be deleted"
                );
                assert!(
                    !f.instances.contains_key(&orig_id),
                    "{case}: uniquely matched original pending instance should converge"
                );
                assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
                assert_eq!(tracked, 0, "{case}");
            }
            "other-account" => {
                assert!(
                    f.instances.contains_key(&orig_id),
                    "{case}: cross-account instance must never be deleted"
                );
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert_eq!(tracked, 1, "{case}");
            }
            "one-alias" => {
                assert!(
                    f.instances.contains_key("i-fixture-alias"),
                    "{case}: distinct-machine alias must never be deleted"
                );
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert_eq!(tracked, 1, "{case}");
            }
            "duplicate-machine" => {
                assert!(f.instances.contains_key(&orig_id), "{case}");
                assert!(f.instances.contains_key("i-fixture-alias"), "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert_eq!(tracked, 1, "{case}");
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn empty_id_pending_preserves_tracking_when_owner_tag_lost_and_writes_failed_before_rollback_delete()
 {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. After empty-ID rollback with inconclusive listing, stripping cua-owner must NOT cause
    // manual sweep, auto sweep, or disconnect to treat the live instance as gone.
    for mode in ["owner-lost", "owner-auto", "owner-disconnect"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(fix.sbx.create(windows_options(mode)).await.is_err());
        let id = {
            let mut f = fix.s.lock().unwrap();
            f.describe_instances_omit_total_count = false;
            f.calls.clear();
            let id = f.instances.keys().next().unwrap().clone();
            f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
            id
        };

        if mode == "owner-disconnect" {
            let err = fix
                .clouds()
                .disconnect("aliyun-ecs", false)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("ownership") || err.to_string().contains("unverified"),
                "{mode}: expected unverified ownership refusal, got {err}"
            );
        } else {
            let sweep = if mode == "owner-auto" {
                fix.clouds().auto_sweep().await.unwrap()
            } else {
                fix.clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap()
            };
            let inst_row = sweep
                .resources
                .iter()
                .find(|r| r.resource.resource_type == "instance")
                .unwrap_or_else(|| panic!("{mode}: expected kept instance row in {sweep:?}"));
            assert_eq!(inst_row.action, "keep", "{mode}: {inst_row:?}");
            assert_ne!(inst_row.resource.state, "gone", "{mode}: {inst_row:?}");
        }
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "{mode}: pending record must stay tracked while live instance exists"
        );
        assert!(fix.s.lock().unwrap().instances.contains_key(&id), "{mode}");
        assert_eq!(
            fix.s.lock().unwrap().count_calls("DeleteInstance"),
            0,
            "{mode}"
        );

        // Once the instance truly disappears in the cloud, an uncertain empty-ID record
        // stays protected during grace, and converges to 0 records once past grace.
        fix.s.lock().unwrap().instances.remove(&id);
        for mut r in store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
        {
            r.created = 1;
            store.record(r).unwrap();
        }
        let converged = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            converged
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance" && r.action == "forgotten"),
            "{mode}: expected convergence after cloud absence: {converged:?}"
        );
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0,
            "{mode}"
        );
    }

    // 2. Unique rollback match writes bound concrete ID + `failed` state BEFORE DeleteInstance runs,
    // so an interrupted delete leaves a sweep-recoverable failed record instead of `running`.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let home_path = fix.home.path().to_path_buf();
        let observed_state = Arc::new(std::sync::Mutex::new(None::<(String, String)>));
        let observed_hook = observed_state.clone();
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.delete_instance_error = Some((
                500,
                "InternalError".into(),
                "simulated crash during rollback delete".into(),
            ));
            f.on_delete_error = Some(Arc::new(move |deleted_id| {
                let s = cua_byoc::Store::new(&home_path);
                if let Some(rec) = s
                    .resources()
                    .unwrap()
                    .into_iter()
                    .find(|r| r.id == deleted_id)
                {
                    *observed_hook.lock().unwrap() = Some((rec.id, rec.state));
                }
            }));
        }
        assert!(
            fix.sbx
                .create(windows_options("crash-safe-rollback"))
                .await
                .is_err()
        );
        let seen = observed_state
            .lock()
            .unwrap()
            .clone()
            .expect("rollback must persist bound record before issuing DeleteInstance");
        assert!(!seen.0.is_empty());
        assert_eq!(
            seen.1, "failed",
            "first persisted record before rollback delete must already be state=failed"
        );
    }
}

#[tokio::test]
async fn identity_binding_idempotency_and_pinned_credentials_across_create_and_delete() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Account switch before create: verified via STS before any VPC/VSwitch/SG/RunInstances.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.account_id = "999999999999".into();
            f.calls.clear();
        }
        let err = fix
            .sbx
            .create(windows_options("switch-before-create"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Cloud(_)), "{err:?}");
        let f = fix.s.lock().unwrap();
        assert!(f.count_calls("GetCallerIdentity") >= 1);
        assert_eq!(f.count_calls("RunInstances"), 0);
        assert_eq!(f.count_calls("CreateVpc"), 0);
        assert_eq!(f.count_calls("CreateSecurityGroup"), 0);
        assert!(f.instances.is_empty());
        assert!(store.resources().unwrap().is_empty());
    }

    // 2. Mid-operation credential swap (TOCTOU): credentials pinned at STS verification stay used
    // across DescribeInstances and DeleteInstance even if the token store changes mid-operation.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("pinned-creds-del"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        let cred_store = fix._store.clone();
        {
            let mut f = fix.s.lock().unwrap();
            f.add_key("LTAI_OTHER_AK", "othersecret");
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
            // Swap stored credentials right when DeleteInstance executes (before post-delete DescribeInstances).
            f.on_power = Some(Arc::new(move |_, _| {
                cred_store.save("LTAI_OTHER_AK:othersecret").unwrap();
            }));
        }
        fix.sbx.delete("pinned-creds-del").await.unwrap();
        let f = fix.s.lock().unwrap();
        assert!(!f.calls.is_empty());
        assert!(
            f.calls
                .iter()
                .all(|call| call.access_key_id == "LTAI_TEST_AK"),
            "all calls within a verified delete must use the pinned credentials: {:?}",
            f.calls
                .iter()
                .map(|c| (&c.action, &c.access_key_id))
                .collect::<Vec<_>>()
        );
        assert!(!store.resources().unwrap().iter().any(|r| r.id == id));
    }

    // 3. refresh-retry must NEVER overwrite original bound account; missing-region,
    // no-record-account, and both-accounts-empty must refuse false absence.
    for case in [
        "refresh-retry",
        "missing-region",
        "no-record-account",
        "both-accounts-empty",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|x| x.id == id)
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
        }
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        match case {
            "refresh-retry" => {
                rec.extra.insert("account".into(), "999999999999".into());
                store.record(rec).unwrap();
            }
            "missing-region" => {
                rec.region.clear();
                store.record(rec).unwrap();
                c.region = "cn-beijing".into();
                store.connect(c).unwrap();
            }
            "no-record-account" | "both-accounts-empty" => {
                rec.extra.remove("account");
                store.record(rec).unwrap();
                {
                    let mut f = fix.s.lock().unwrap();
                    f.account_id = "999999999999".into();
                    f.describe_instances_response =
                        Some(json!({"TotalCount": 0, "Instances": {"Instance": []}}));
                }
                c.account = if case == "no-record-account" {
                    "999999999999".into()
                } else {
                    String::new()
                };
                store.connect(c).unwrap();
            }
            _ => unreachable!(),
        }

        let first_err = provider.delete(&id).await.unwrap_err();
        assert!(
            matches!(first_err, Error::Cloud(_)),
            "{case}: {first_err:?}"
        );
        let after = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|x| x.id == id)
            .unwrap_or_else(|| panic!("{case}: record must remain tracked after refusal"));
        if case == "refresh-retry" {
            assert_eq!(
                after.extra.get("account").map(String::as_str),
                Some("999999999999"),
                "failed refresh must not overwrite original bound account"
            );
            let second_err = provider.delete(&id).await.unwrap_err();
            assert!(
                matches!(second_err, Error::Cloud(_)),
                "second delete after refresh-retry must still refuse: {second_err:?}"
            );
        }
        let f = fix.s.lock().unwrap();
        assert!(f.instances.contains_key(&id), "{case}");
        assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
    }

    // 4. Legacy record without `extra.account` CAN still recover and delete when the instance
    // is actually observed and verified Cua-owned in the active account.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let sb = fix
            .sbx
            .create(windows_options("legacy-recoverable"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|x| x.id == id)
            .unwrap();
        rec.extra.remove("account");
        store.record(rec).unwrap();
        fix.sbx.delete("legacy-recoverable").await.unwrap();
        assert!(!fix.s.lock().unwrap().instances.contains_key(&id));
        assert!(!store.resources().unwrap().iter().any(|r| r.id == id));
    }

    // 5. Idempotency: repeat delete of same ID and sandbox delete after sweep-confirmed absence
    // both succeed, while an unknown/stranger ID is still refused.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );

        // 5a. Repeat delete on same ID.
        let sb = fix
            .sbx
            .create(windows_options("repeat-idempotent"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        fix.s.lock().unwrap().calls.clear();
        provider.delete(&id).await.unwrap();
        provider.delete(&id).await.unwrap();
        assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);

        // 5b. Sandbox delete after manual sweep confirms absence and forgets BYOC record.
        let sb2 = fix
            .sbx
            .create(windows_options("after-sweep-cleanup"))
            .await
            .unwrap();
        let id2 = sb2.provider_details()["id"].clone();
        fix.s.lock().unwrap().instances.remove(&id2);
        let sweep = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            sweep
                .resources
                .iter()
                .any(|row| row.resource.id == id2 && row.action == "forgotten"),
            "{sweep:?}"
        );
        fix.sbx.delete("after-sweep-cleanup").await.unwrap();

        // 5c. Stranger/unknown ID never confirmed deleted must still be refused.
        let stranger_err = provider.delete("i-never-created-999").await.unwrap_err();
        assert!(matches!(stranger_err, Error::Cloud(_)), "{stranger_err:?}");
    }
}

#[tokio::test]
async fn r3_concrete_origin_conflicts_and_unbound_connection_consistent_across_entry_points() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Concrete-ID origin conflicts (account / region) must match across delete, sweep, and auto_sweep.
    for case in [
        "match",
        "account",
        "account-auto",
        "account-expired",
        "region",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
        }
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        if case.starts_with("account") {
            rec.extra.insert("account".into(), "999999999999".into());
        }
        if case == "region" {
            rec.region = "cn-beijing".into();
        }
        if case == "account-expired" {
            rec.expires = 1;
        } else {
            rec.state = "failed".into();
        }
        store.record(rec).unwrap();

        if case.starts_with("account") {
            assert!(
                provider.delete(&id).await.is_err(),
                "{case}: direct delete must refuse mismatched account"
            );
        }
        let sweep = if case.ends_with("-auto") {
            fix.clouds().auto_sweep().await.unwrap()
        } else {
            fix.clouds()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap()
        };
        let row = sweep
            .resources
            .iter()
            .find(|i| i.resource.id == id)
            .unwrap_or_else(|| panic!("{case}: missing sweep row for {id}: {sweep:?}"));
        let tracked = store.resources().unwrap().iter().any(|r| r.id == id);
        let f = fix.s.lock().unwrap();
        if case == "match" {
            assert_eq!(row.action, "deleted", "{case}: {row:?}");
            assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
            assert!(!f.instances.contains_key(&id), "{case}");
            assert!(!tracked, "{case}");
        } else {
            assert_eq!(row.action, "keep", "{case}: {row:?}");
            assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
            assert!(f.instances.contains_key(&id), "{case}");
            assert!(tracked, "{case}");
        }
    }

    // 2. Unbound connection account (`no-conn`, `empty-account`) must refuse sweep and disconnect
    // without deleting or dropping records.
    for case in ["no-conn", "empty-account"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        if case == "empty-account" {
            rec.extra.remove("account");
        }
        rec.expires = 1;
        store.record(rec).unwrap();
        let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
        c.account.clear();
        store.connect(c).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.forbidden_actions.remove("ecs:DeleteInstance");
        }
        assert!(
            fix.clouds()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .is_err(),
            "{case}: sweep must refuse unbound connection account"
        );
        assert!(
            fix.clouds().disconnect("aliyun-ecs", false).await.is_err(),
            "{case}: disconnect must refuse unbound connection account"
        );
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "{case}: tracked record must remain"
        );
        let f = fix.s.lock().unwrap();
        assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
        assert!(f.instances.contains_key(&id), "{case}");
    }
}

#[tokio::test]
async fn r3_pending_empty_id_evidence_ambiguity_convergence_and_cloud_state() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Incomplete non-empty row (`incomplete-row`) and transient empty rollback (`brief-empty`)
    // must retain the pending record instead of treating it as absent.
    for case in ["incomplete-row", "brief-empty"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            if case == "incomplete-row" {
                let weak = Arc::downgrade(&fix.s);
                f.on_run_instance = Some(Arc::new(move |id, _| {
                    if let Some(s) = weak.upgrade() {
                        s.lock().unwrap().describe_instances_response = Some(
                            json!({"TotalCount": 1, "Instances": {"Instance": [{"InstanceId": id}]}}),
                        );
                    }
                }));
            } else {
                f.describe_instances_response =
                    Some(json!({"TotalCount": 0, "Instances": {"Instance": []}}));
            }
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "{case}: rollback must retain pending record"
        );
        let f = fix.s.lock().unwrap();
        assert_eq!(f.instances.len(), 1, "{case}");
        assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
    }

    // 2. Pending record after rename + lost machine/owner tags (`missing-two` & `missing-two-disc`),
    // hidden twin (`hidden-twin`), rename-only convergence (`rename-only`), and held cloud state (`held`).
    for case in ["missing-two", "hidden-twin", "rename-only", "held"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            if case != "held" {
                f.forbidden_actions.remove("ecs:DeleteInstance");
                f.describe_instances_omit_total_count = true;
            }
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        let id = {
            let mut f = fix.s.lock().unwrap();
            assert_eq!(f.instances.len(), 1, "{case}");
            let id = f.instances.keys().next().unwrap().clone();
            f.describe_instances_omit_total_count = false;
            f.calls.clear();
            if case == "missing-two" || case == "rename-only" {
                let inst = f.instances.get_mut(&id).unwrap();
                inst.instance_name = "new-fixture-name".into();
                if case == "missing-two" {
                    inst.tags.remove("cua-machine");
                    inst.tags.remove("cua-owner");
                }
            }
            if case == "hidden-twin" {
                let mut alias = f.instances[&id].clone();
                alias.instance_id = "i-fixture-alias".into();
                f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
                f.seed_instance(alias);
            }
            id
        };

        match case {
            "missing-two" => {
                assert!(
                    fix.clouds().disconnect("aliyun-ecs", false).await.is_err(),
                    "missing-two must refuse disconnect while instance still runs"
                );
                let swept = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                let inst_rows: Vec<_> = swept
                    .resources
                    .iter()
                    .filter(|r| r.resource.resource_type == "instance")
                    .collect();
                assert_eq!(inst_rows.len(), 1, "{inst_rows:?}");
                assert_eq!(inst_rows[0].action, "keep", "{inst_rows:?}");
                assert_eq!(
                    store
                        .resources()
                        .unwrap()
                        .iter()
                        .filter(|r| r.resource_type == "instance")
                        .count(),
                    1
                );
                assert_eq!(fix.s.lock().unwrap().instances.len(), 1);
                // Once the cloud actually releases the instance, an uncertain empty-ID
                // record stays protected during grace and converges once aged past grace.
                fix.s.lock().unwrap().instances.remove(&id);
                for mut r in store
                    .resources()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.resource_type == "instance")
                {
                    r.created = 1;
                    store.record(r).unwrap();
                }
                let converged = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    converged
                        .resources
                        .iter()
                        .any(|r| r.resource.resource_type == "instance" && r.action == "forgotten"),
                    "{converged:?}"
                );
                assert_eq!(
                    store
                        .resources()
                        .unwrap()
                        .iter()
                        .filter(|r| r.resource_type == "instance")
                        .count(),
                    0
                );
            }
            "hidden-twin" => {
                let swept = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    swept
                        .resources
                        .iter()
                        .filter(|r| r.resource.resource_type == "instance")
                        .all(|r| r.action == "keep"),
                    "hidden-twin must keep instead of deleting alias: {swept:?}"
                );
                let f = fix.s.lock().unwrap();
                assert_eq!(f.count_calls("DeleteInstance"), 0);
                assert_eq!(f.instances.len(), 2);
                assert_eq!(
                    store
                        .resources()
                        .unwrap()
                        .iter()
                        .filter(|r| r.resource_type == "instance")
                        .count(),
                    1
                );
            }
            "rename-only" => {
                let first = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                let first_inst: Vec<_> = first
                    .resources
                    .iter()
                    .filter(|r| r.resource.resource_type == "instance")
                    .collect();
                assert_eq!(first_inst.len(), 1, "no duplicate rows: {first_inst:?}");
                assert_eq!(first_inst[0].action, "deleted", "{first_inst:?}");
                assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);
                assert!(fix.s.lock().unwrap().instances.is_empty());
                assert_eq!(
                    store
                        .resources()
                        .unwrap()
                        .iter()
                        .filter(|r| r.resource_type == "instance")
                        .count(),
                    0
                );
                let second = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    second
                        .resources
                        .iter()
                        .all(|r| r.resource.resource_type != "instance"),
                    "{second:?}"
                );
            }
            "held" => {
                let swept = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                let inst_row = swept
                    .resources
                    .iter()
                    .find(|r| r.resource.id == id)
                    .expect("held sweep row");
                assert_eq!(inst_row.action, "keep", "{inst_row:?}");
                assert_eq!(
                    inst_row.resource.state, "stopped",
                    "held sweep must report real cloud state stopped: {inst_row:?}"
                );
                let status = fix.clouds().status(Some("aliyun-ecs")).await.unwrap();
                let status_row = status
                    .resources
                    .iter()
                    .find(|r| r.id == id)
                    .expect("held status row");
                assert_eq!(
                    status_row.state, "stopped",
                    "held status must report real cloud state stopped: {status_row:?}"
                );
                assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
                // Remains tracked and converges when cloud releases it.
                fix.s.lock().unwrap().instances.remove(&id);
                let converged = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    converged
                        .resources
                        .iter()
                        .any(|r| r.resource.id == id && r.action == "forgotten"),
                    "{converged:?}"
                );
            }
            _ => unreachable!(),
        }
    }

    // 3. Legacy empty-ID pending record without account recovers when uniquely owned,
    // and refuses to forget when absent.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(
            fix.sbx
                .create(windows_options("legacy-empty"))
                .await
                .is_err()
        );
        let mut pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .unwrap();
        pending.extra.remove("account");
        store.record(pending.clone()).unwrap();
        fix.s.lock().unwrap().describe_instances_omit_total_count = false;
        // When uniquely owned in active verified account, sweep recovers and cleans up.
        let swept = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            swept
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance" && r.action == "deleted"),
            "legacy empty-ID record must recover when uniquely owned: {swept:?}"
        );
        // When absent with no bound origin account, sweep keeps it rather than assuming gone.
        store.record(pending).unwrap();
        let absent_sweep = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            absent_sweep
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance" && r.action == "keep"),
            "legacy empty-ID record without account must not be forgotten on miss: {absent_sweep:?}"
        );
    }

    // 4. Deleting a recovered healthy instance H whose name collides with pending P
    // must never forget P, even when H lacks the `cua-machine` tag (`both-labeled`, `missing-machine`).
    for case in ["both-labeled", "missing-machine"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(
            fix.sbx
                .create(windows_options("pending-probe"))
                .await
                .is_err()
        );
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .unwrap();
        assert!(pending.id.is_empty());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = false;
            f.describe_instances_omit_total_count = false;
        }
        let sb = fix
            .sbx
            .create(windows_options("healthy-probe"))
            .await
            .unwrap();
        let id = sb.provider_details()["id"].clone();
        let active = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            let alias = f.instances.get_mut(&id).unwrap();
            alias.instance_name = pending.name.clone();
            if case == "missing-machine" {
                alias.tags.remove("cua-machine");
            }
            f.calls.clear();
        }
        store.forget(&active).unwrap();
        fix.sbx.delete("healthy-probe").await.unwrap();
        assert!(
            store
                .resources()
                .unwrap()
                .iter()
                .any(|r| r.resource_type == "instance"
                    && r.id.is_empty()
                    && r.name == pending.name),
            "{case}: deleting H must never forget pending record P"
        );
        let f = fix.s.lock().unwrap();
        assert!(!f.instances.contains_key(&id), "{case}: H must be deleted");
        assert_eq!(
            f.instances.len(),
            1,
            "{case}: P's cloud instance must remain"
        );
    }
}

#[tokio::test]
async fn r3_confirmed_deletion_scope_isolation_eviction_and_direct_api_idempotency() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Confirmed deletion never leaks across accounts (`legacy-tomb`, `modern-tomb`) or types.
    for case in ["legacy-tomb", "modern-tomb"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        if case == "legacy-tomb" {
            rec.extra.remove("account");
            store.record(rec).unwrap();
        }
        provider.delete(&id).await.unwrap();
        let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
        c.account = "999999999999".into();
        store.connect(c).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.account_id = "999999999999".into();
            f.calls.clear();
        }
        assert!(
            provider.delete(&id).await.is_err(),
            "{case}: confirmed deletion from account A must not satisfy account B"
        );
        assert!(
            !fix.s.lock().unwrap().calls.is_empty(),
            "{case}: account B must not short-circuit with zero cloud checks"
        );
    }

    // 2. Cross-type confirmation entries (non-instance / missing resource_type) never satisfy instance delete.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        state["confirmed_deleted"] = json!([
            {
                "provider": "aliyun-ecs",
                "resource_type": "vpc",
                "id": "i-wrong-type-1",
                "region": "cn-hangzhou",
                "account": "123456789012",
                "confirmed_at": model::now()
            },
            {
                "provider": "aliyun-ecs",
                "id": "i-missing-type-1",
                "region": "cn-hangzhou",
                "account": "123456789012",
                "confirmed_at": model::now()
            }
        ]);
        std::fs::write(store.path(), serde_json::to_vec(&state).unwrap()).unwrap();
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store,
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        for bad in ["i-wrong-type-1", "i-missing-type-1"] {
            assert!(
                provider.delete(bad).await.is_err(),
                "{bad}: wrong/empty resource_type confirmation must be rejected"
            );
        }
    }

    // 3. Unrelated provider deletions cannot evict a confirmed deletion still needed by an
    // existing local sandbox state file (`eviction`).
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let sb = fix.sbx.create(windows_options("eviction")).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        provider.delete(&id).await.unwrap();
        provider.delete(&id).await.unwrap();
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let arr = state["confirmed_deleted"].as_array_mut().unwrap();
        assert_eq!(arr.len(), 1);
        for i in 0..255 {
            arr.push(json!({
                "provider": "modal",
                "resource_type": "sandbox",
                "id": format!("fixture-{i}"),
                "confirmed_at": model::now()
            }));
        }
        std::fs::write(store.path(), serde_json::to_vec(&state).unwrap()).unwrap();
        provider.delete(&id).await.unwrap();
        let sb2 = fix.sbx.create(windows_options("one-more")).await.unwrap();
        provider
            .delete(&sb2.provider_details()["id"])
            .await
            .unwrap();
        provider.delete(&id).await.unwrap();
        fix.sbx.delete("eviction").await.unwrap();
    }

    // 4. Direct CloudApi `resolve -> provision -> delete -> delete` binds caller account via STS
    // and succeeds idempotently on the second delete (`direct-api`).
    {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.on_run_instance = None;
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
        }
        let c = fix
            .api
            .resolve(&Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(c.account.is_empty());
        let spec = model::ProvisionSpec {
            name: "cua-aliyun-ecs-direct".into(),
            family: "windows".into(),
            image: "windows".into(),
            kind: "vm".into(),
            machine_type: "ecs.e-c1m2.xlarge".into(),
            disk_gb: 100,
            user_data: "[powershell]\nWrite-Host ok\n".into(),
            tags: model::tags(&fix.owner, "direct-box", "cloud-direct", 0),
            ttl_secs: 3600,
            arch: "amd64".into(),
            runtime: "native".into(),
            ..Default::default()
        };
        let made = fix.api.provision(&c, &spec).await.unwrap();
        let rec = made.iter().find(|r| r.resource_type == "instance").unwrap();
        assert_eq!(
            rec.extra.get("account").map(String::as_str),
            Some("123456789012"),
            "direct CloudApi provision must bind verified STS account onto returned instance"
        );
        fix.api.delete(&c, rec, &fix.owner).await.unwrap();
        fix.api.delete(&c, rec, &fix.owner).await.unwrap();
        let f = fix.s.lock().unwrap();
        assert!(f.count_calls("GetCallerIdentity") >= 1);
        assert!(!f.instances.contains_key(&rec.id));
    }
}

#[tokio::test]
async fn r4_concrete_region_and_machine_conflicts_consistent_across_all_entry_points() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "region-ok",
        "region-switched",
        "region-actual-gone",
        "region-conflict",
        "machine-exact-ok",
        "machine-direct",
        "machine-manual",
        "machine-auto",
        "machine-disconnect",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        if case == "region-conflict" {
            rec.region = "cn-beijing".into();
        }
        if case == "region-switched" || case == "region-actual-gone" {
            let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
            c.region = "cn-beijing".into();
            store.connect(c).unwrap();
        }
        rec.expires = 1;
        store.record(rec).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
            if case.starts_with("machine-") && case != "machine-exact-ok" {
                f.instances
                    .get_mut(&id)
                    .unwrap()
                    .tags
                    .insert("cua-machine".into(), "new-machine".into());
            }
            if case == "region-actual-gone" {
                f.instances.remove(&id);
            }
        }
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        let outcome = match case {
            "machine-manual" | "machine-auto" => {
                let s = if case == "machine-auto" {
                    fix.clouds().auto_sweep().await.unwrap()
                } else {
                    fix.clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .unwrap()
                };
                s.resources
                    .iter()
                    .find(|x| x.resource.id == id)
                    .map(|r| r.action.clone())
                    .unwrap_or_else(|| "no-row".into())
            }
            "machine-disconnect" => {
                if fix.clouds().disconnect("aliyun-ecs", true).await.is_ok() {
                    "ok".into()
                } else {
                    "err".into()
                }
            }
            _ => {
                if provider.delete(&id).await.is_ok() {
                    "ok".into()
                } else {
                    "err".into()
                }
            }
        };
        let tracked = store.resources().unwrap().iter().any(|r| r.id == id);
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let confirmed = state["confirmed_deleted"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|r| r["id"] == id));
        let f = fix.s.lock().unwrap();

        match case {
            "region-ok" | "region-switched" | "machine-exact-ok" => {
                assert_eq!(outcome, "ok", "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
                assert!(!f.instances.contains_key(&id), "{case}");
                assert!(!tracked, "{case}");
                assert!(confirmed, "{case}");
            }
            "region-actual-gone" => {
                assert_eq!(outcome, "ok", "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert!(!f.instances.contains_key(&id), "{case}");
                assert!(!tracked, "{case}");
                assert!(confirmed, "{case}");
            }
            "region-conflict" | "machine-direct" | "machine-disconnect" => {
                assert_eq!(outcome, "err", "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert!(f.instances.contains_key(&id), "{case}");
                assert!(tracked, "{case}");
                assert!(!confirmed, "{case}");
            }
            "machine-manual" | "machine-auto" => {
                assert_eq!(outcome, "keep", "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert!(f.instances.contains_key(&id), "{case}");
                assert!(tracked, "{case}");
                assert!(!confirmed, "{case}");
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn r4_uncertain_vs_refused_create_tag_mutations_rename_held_and_direct_missing() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Uncertain empty-ID creates (`fresh-empty`, `fresh-empty-disconnect`, `after-visible`,
    // `tags-removed`, `tag-owner-only`, `tag-replaced`, `tag-replaced-disc`, `rename-held`)
    // vs explicitly refused creates (`refused-empty`, `refused-other`, `refused-other-aged`).
    for case in [
        "fresh-empty",
        "fresh-empty-disconnect",
        "after-visible",
        "tags-removed",
        "tag-owner-only",
        "tag-replaced",
        "tag-replaced-disc",
        "refused-empty",
        "refused-other",
        "refused-other-aged",
        "rename-held",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let refused = case.starts_with("refused");
        {
            let mut f = fix.s.lock().unwrap();
            if case != "rename-held" {
                f.forbidden_actions.remove("ecs:DeleteInstance");
            }
            if refused {
                f.run_instances_error = Some((
                    400,
                    "InvalidInstanceChargeType".into(),
                    "fixture refusal".into(),
                ));
                if case.starts_with("refused-other") {
                    f.seed_instance(FakeInstance {
                        instance_id: "i-unrelated".into(),
                        instance_name: "other".into(),
                        region_id: "cn-hangzhou".into(),
                        status: "Running".into(),
                        ..Default::default()
                    });
                }
            } else {
                f.omit_run_instance_ids = true;
                if case.starts_with("fresh-empty") || case == "after-visible" {
                    f.describe_instances_response =
                        Some(json!({"TotalCount": 0, "Instances": {"Instance": []}}));
                } else {
                    f.describe_instances_omit_total_count = true;
                }
            }
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        let store = cua_byoc::Store::new(fix.home.path());
        let before: Vec<_> = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        if refused {
            assert_eq!(
                before.len(),
                0,
                "{case}: explicitly refused create must not leave a pending record"
            );
        } else {
            assert_eq!(
                before.len(),
                1,
                "{case}: uncertain create must retain record"
            );
        }
        {
            let mut f = fix.s.lock().unwrap();
            if !refused {
                assert_eq!(f.instances.len(), 1, "{case}");
            }
            f.describe_instances_omit_total_count = false;
            if case == "after-visible" {
                f.describe_instances_response = None;
            }
            if case.starts_with("tag") || case == "rename-held" {
                let inst = f.instances.values_mut().next().unwrap();
                inst.instance_name = "renamed-instance".into();
                if case.starts_with("tag") {
                    if case != "tag-owner-only" {
                        inst.tags.remove("cua-owner");
                    }
                    if case == "tags-removed" || case == "tag-owner-only" {
                        inst.tags.remove("cua-machine");
                    } else {
                        inst.tags.insert("cua-machine".into(), "new-value".into());
                    }
                }
            }
        }

        let mut actions = Vec::new();
        let mut disc = None;
        if !case.ends_with("disc") && !case.ends_with("disconnect") {
            for _ in 0..if case == "rename-held" { 2 } else { 1 } {
                let sweep = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                actions.push(
                    sweep
                        .resources
                        .into_iter()
                        .filter(|r| r.resource.resource_type == "instance")
                        .map(|row| format!("{}/{}", row.action, row.resource.state))
                        .collect::<Vec<_>>(),
                );
            }
        }
        if case.ends_with("disc") || case.ends_with("disconnect") || refused {
            disc = Some(fix.clouds().disconnect("aliyun-ecs", false).await.is_ok());
        }
        let tracked: Vec<_> = cua_byoc::Store::new(fix.home.path())
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        let f = fix.s.lock().unwrap();

        match case {
            "fresh-empty" | "tags-removed" | "tag-replaced" => {
                assert_eq!(actions, vec![vec!["keep/failed".to_string()]], "{case}");
                assert_eq!(tracked.len(), 1, "{case}");
                assert_eq!(f.instances.len(), 1, "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
            }
            "fresh-empty-disconnect" | "tag-replaced-disc" => {
                assert_eq!(disc, Some(false), "{case}: disconnect must be refused");
                assert_eq!(tracked.len(), 1, "{case}");
                assert_eq!(f.instances.len(), 1, "{case}");
            }
            "after-visible" => {
                assert_eq!(actions, vec![vec!["deleted/running".to_string()]], "{case}");
                assert_eq!(tracked.len(), 0, "{case}");
                assert_eq!(f.instances.len(), 0, "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
            }
            "tag-owner-only" => {
                assert!(
                    actions[0].iter().all(|a| a.starts_with("keep/")),
                    "{case}: must not delete unverified instance as orphan: {actions:?}"
                );
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                assert_eq!(f.instances.len(), 1, "{case}");
                assert_eq!(tracked.len(), 1, "{case}");
            }
            "rename-held" => {
                assert_eq!(
                    actions,
                    vec![
                        vec!["keep/stopped".to_string()],
                        vec!["keep/stopped".to_string()]
                    ],
                    "{case}: reopened and second sweep must show one stopped instance"
                );
                assert_eq!(tracked.len(), 1, "{case}: must replace pending in-place");
                assert!(
                    !tracked[0].id.is_empty(),
                    "{case}: bound concrete ID must replace empty-ID pending record"
                );
                assert_eq!(f.instances.len(), 1, "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
            }
            "refused-empty" | "refused-other" | "refused-other-aged" => {
                assert_eq!(
                    disc,
                    Some(true),
                    "{case}: refused create must allow disconnect"
                );
                assert_eq!(tracked.len(), 0, "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
            }
            _ => unreachable!(),
        }
    }

    // 2. Direct Rust CloudApi::provision with missing InstanceId cleans up the uniquely
    // verified instance without broadening deletion (`direct-missing`).
    {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.on_run_instance = None;
            f.omit_run_instance_ids = true;
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
        }
        let c = fix
            .api
            .resolve(&Target {
                provider: "aliyun-ecs".into(),
                region: Some("cn-hangzhou".into()),
                ..Default::default()
            })
            .unwrap();
        let spec = model::ProvisionSpec {
            name: "cua-aliyun-ecs-direct-missing".into(),
            family: "windows".into(),
            image: "windows".into(),
            kind: "vm".into(),
            machine_type: "ecs.e-c1m2.xlarge".into(),
            disk_gb: 100,
            user_data: "[powershell]\nWrite-Host ok\n".into(),
            tags: model::tags(&fix.owner, "direct-missing", "cloud-direct-missing", 0),
            ttl_secs: 3600,
            arch: "amd64".into(),
            runtime: "native".into(),
            ..Default::default()
        };
        assert!(fix.api.provision(&c, &spec).await.is_err());
        let f = fix.s.lock().unwrap();
        assert_eq!(
            f.count_calls("DeleteInstance"),
            1,
            "direct CloudApi::provision must delete uniquely verified missing-ID instance"
        );
        assert!(f.instances.is_empty(), "leaked instance must be reclaimed");
    }
}

#[tokio::test]
async fn r4_same_account_capacity_pinning_default_custom_and_unreferenced() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "pin-default",
        "pin-custom-in-home",
        "pin-custom-external",
        "pin-none",
    ] {
        let external_dir = tempfile::tempdir().unwrap();
        let ext_path = external_dir.path().join("custom-sandboxes");
        let fix = match case {
            "pin-custom-in-home" => {
                ForbiddenDeleteFixture::start_with_state_dir(|h| h.join("alternative-state"), false)
                    .await
            }
            "pin-custom-external" => {
                ForbiddenDeleteFixture::start_with_state_dir(move |_| ext_path, true).await
            }
            _ => ForbiddenDeleteFixture::start().await,
        };
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        if case == "pin-none" {
            fix.sbx.delete(case).await.unwrap();
        } else {
            provider.delete(&id).await.unwrap();
        }
        assert!(provider.delete(&id).await.is_ok(), "{case}: early retry");

        // Fill same-provider/same-account capacity (255 prior entries -> 256 total).
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let entries = state["confirmed_deleted"].as_array_mut().unwrap();
        assert_eq!(entries.len(), 1, "{case}");
        let mut other = entries[0].clone();
        for i in 0..255 {
            other["id"] = json!(format!("i-fake-prior-{i}"));
            entries.push(other.clone());
        }
        std::fs::write(store.path(), serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(provider.delete(&id).await.is_ok(), "{case}: at capacity");

        // Push beyond the 256 per-provider unpinned cap with real same-account deletions.
        let next = fix
            .sbx
            .create(windows_options("another-instance"))
            .await
            .unwrap();
        provider
            .delete(&next.provider_details()["id"])
            .await
            .unwrap();
        fix.sbx.delete("another-instance").await.unwrap();
        let third = fix
            .sbx
            .create(windows_options("third-instance"))
            .await
            .unwrap();
        provider
            .delete(&third.provider_details()["id"])
            .await
            .unwrap();

        if case == "pin-none" {
            assert!(
                provider.delete(&id).await.is_err(),
                "unreferenced ID evicted at capacity must refuse rather than allow unknown IDs"
            );
        } else {
            assert!(
                provider.delete(&id).await.is_ok(),
                "{case}: sandbox still present in state_dir must stay pinned past capacity"
            );
            fix.sbx.delete(case).await.unwrap();
        }
    }
}

#[tokio::test]
async fn r5_region_conflict_owner_loss_pending_collision_and_relay_retention() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Region conflict + owner tag loss across direct delete, manual/auto sweep, and disconnect.
    for case in [
        "lost-direct",
        "lost-manual",
        "lost-auto",
        "lost-disconnect",
        "lost-disconnect-delete",
        "same-region-lost",
        "switched-lost",
        "owned-manual",
        "gone-manual",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        if case.starts_with("lost-") || case == "owned-manual" {
            rec.region = "cn-beijing".into();
        }
        if matches!(case, "switched-lost" | "gone-manual") {
            let mut c = store.connection("aliyun-ecs").unwrap().unwrap();
            c.region = "cn-beijing".into();
            store.connect(c).unwrap();
        }
        rec.expires = 1;
        store.record(rec).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
            if case == "gone-manual" {
                f.instances.remove(&id);
            } else if case != "owned-manual" {
                f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
            }
        }
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        let outcome = match case {
            "lost-direct" => {
                if provider.delete(&id).await.is_ok() {
                    "ok".to_string()
                } else {
                    "err".to_string()
                }
            }
            "lost-disconnect" | "lost-disconnect-delete" => {
                if fix
                    .clouds()
                    .disconnect("aliyun-ecs", case.ends_with("-delete"))
                    .await
                    .is_ok()
                {
                    "ok".to_string()
                } else {
                    "err".to_string()
                }
            }
            _ => {
                let s = if case == "lost-auto" {
                    fix.clouds().auto_sweep().await
                } else {
                    fix.clouds().sweep(Some("aliyun-ecs"), false, false).await
                };
                match s {
                    Ok(report) => report
                        .resources
                        .iter()
                        .find(|x| x.resource.id == id)
                        .map(|r| r.action.clone())
                        .unwrap_or_else(|| "no-row".into()),
                    Err(_) => "err".into(),
                }
            }
        };
        let reopened = cua_byoc::Store::new(fix.home.path());
        let tracked = reopened.resources().unwrap().iter().any(|r| r.id == id);
        let connected = reopened.connection("aliyun-ecs").unwrap().is_some();
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let confirmed = state["confirmed_deleted"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|r| r["id"] == id));
        if case == "gone-manual" {
            assert!(confirmed && !tracked, "{case}: expected confirmed absence");
            assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
        } else {
            assert!(
                tracked && connected && !confirmed,
                "{case}: tracked={tracked} connected={connected} confirmed={confirmed}"
            );
            assert!(
                !matches!(outcome.as_str(), "ok" | "forgotten" | "deleted"),
                "{case}: unexpected outcome {outcome}"
            );
            if case == "lost-manual" {
                assert!(
                    provider.delete(&id).await.is_err(),
                    "repeat delete after lost-manual must still refuse"
                );
            }
            let f = fix.s.lock().unwrap();
            assert!(f.instances.contains_key(&id), "{case}");
            assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
        }
    }

    // 2. Pending collision (`dup-held`, `dup-succeed`, `distinct-held`, `dup-sweep`).
    for case in ["dup-held", "dup-succeed", "distinct-held", "dup-sweep"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance" && r.id.is_empty())
            .unwrap();
        let original = {
            let mut f = fix.s.lock().unwrap();
            assert_eq!(f.instances.len(), 1);
            let mut second = f.instances.values().next().unwrap().clone();
            let orig = second.instance_id.clone();
            second.instance_id = "i-second".into();
            second.instance_name = "other-sandbox".into();
            if case == "distinct-held" {
                second.tags.insert("cua-machine".into(), "unrelated".into());
            }
            f.seed_instance(second);
            f.describe_instances_omit_total_count = false;
            if case == "dup-succeed" {
                f.forbidden_actions.remove("ecs:DeleteInstance");
            }
            f.calls.clear();
            orig
        };
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        let direct_ok = if case == "dup-sweep" {
            let _ = fix.clouds().sweep(Some("aliyun-ecs"), false, false).await;
            None
        } else {
            Some(provider.delete("i-second").await.is_ok())
        };
        let rows = cua_byoc::Store::new(fix.home.path()).resources().unwrap();
        let first_tracked = rows
            .iter()
            .any(|r| r.name == pending.name || r.id == original);
        let second_tracked = rows.iter().any(|r| r.id == "i-second");
        let f = fix.s.lock().unwrap();
        assert!(
            first_tracked && f.instances.contains_key(&original),
            "{case}"
        );
        match case {
            "dup-held" | "distinct-held" => {
                assert_eq!(direct_ok, Some(false), "{case}");
                assert!(
                    second_tracked && f.instances.contains_key("i-second"),
                    "{case}"
                );
            }
            "dup-succeed" => {
                assert_eq!(direct_ok, Some(true), "{case}");
                assert!(!f.instances.contains_key("i-second"), "{case}");
            }
            "dup-sweep" => {
                assert!(f.instances.contains_key("i-second"), "{case}");
                assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
            }
            _ => unreachable!(),
        }
    }

    // 3. Deleting an untracked instance carrying another sandbox's `cua-machine` tag
    // must never unregister the live sandbox's relay machine.
    for case in ["shared-relay-tag", "other-relay-tag"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let first = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        assert!(fix._relay.machine(&first.machine).is_some(), "{case}");
        {
            let mut f = fix.s.lock().unwrap();
            let mut second = f.instances[&id].clone();
            second.instance_id = "i-second".into();
            second.instance_name = "other-sandbox".into();
            if case == "other-relay-tag" {
                second.tags.insert("cua-machine".into(), "unrelated".into());
            }
            f.seed_instance(second);
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.calls.clear();
        }
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
            ),
        );
        assert!(provider.delete("i-second").await.is_ok(), "{case}");
        assert!(
            fix._relay.machine(&first.machine).is_some(),
            "{case}: first sandbox relay machine must stay registered"
        );
        assert!(
            store.resources().unwrap().iter().any(|r| r.id == id),
            "{case}"
        );
        let f = fix.s.lock().unwrap();
        assert!(f.instances.contains_key(&id) && !f.instances.contains_key("i-second"));
    }
}

#[tokio::test]
async fn r5_refusal_interruption_service_codes_and_owner_lost_stopped_state() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Interruption on first network-cleanup await (`DescribeVSwitches`) and on
    // rollback name check (`DescribeInstances`) after 400 refusal both persist unallocated fact.
    for cancel_at_first_await in [true, false] {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.run_instances_error = Some((
                400,
                "InvalidInstanceChargeType".into(),
                "fixture refusal".into(),
            ));
            f.seed_instance(FakeInstance {
                instance_id: "i-unrelated".into(),
                instance_name: "other".into(),
                region_id: "cn-hangzhou".into(),
                status: "Running".into(),
                ..Default::default()
            });
        }
        let interrupted = {
            let create = fix.sbx.create(windows_options(if cancel_at_first_await {
                "interrupted-first"
            } else {
                "interrupted"
            }));
            tokio::pin!(create);
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::task::yield_now() => {
                        let f = fix.s.lock().unwrap();
                        let called = f.calls.iter().position(|r| r.action == "RunInstances" && !r.params.contains_key("DryRun"));
                        if let Some(i) = called {
                            let since = &f.calls[i + 1..];
                            if (cancel_at_first_await && !since.is_empty())
                                || since.iter().any(|r| r.action == "DescribeInstances" && r.params.contains_key("InstanceName"))
                            {
                                break true;
                            }
                        }
                    }
                    _ = &mut create => break false,
                }
            }
        };
        assert!(
            interrupted,
            "create should cancel at refusal window (first_await={cancel_at_first_await})"
        );
        let store = cua_byoc::Store::new(fix.home.path());
        let before: Vec<_> = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        assert_eq!(before.len(), 1);
        assert_eq!(
            before[0].extra.get("create_allocation").map(String::as_str),
            Some("unallocated"),
            "unallocated must persist before first_await={cancel_at_first_await}"
        );
        for mut r in before {
            r.created = 1;
            store.record(r).unwrap();
        }
        let reopened = cua_byoc::install_with(
            Sandboxes::builder().state_dir(fix.home.path().join("sandboxes")),
            fix.home.path(),
            vec![fix.api.clone()],
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
            ),
        )
        .build();
        let _ = reopened
            .clouds()
            .unwrap()
            .sweep(Some("aliyun-ecs"), false, false)
            .await;
        assert!(
            reopened
                .clouds()
                .unwrap()
                .disconnect("aliyun-ecs", false)
                .await
                .is_ok()
        );
        assert_eq!(
            store
                .resources()
                .unwrap()
                .into_iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0
        );
    }

    // 2. Service status codes: 400 and 429 (without prior uncertain retries) are
    // definitive non-allocating refusals and clear immediately during grace.
    // 503 and 500 stay uncertain during grace, but a different-name untagged VM
    // carries no positive correlation and never wedges them past grace.
    for (code, api_code, unallocated_clear) in [
        (400u16, "InvalidInstanceChargeType", true),
        (429, "Throttling.User", true),
        (503, "ServiceUnavailable", false),
        (500, "InternalError", false),
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.run_instances_error = Some((code, api_code.into(), "fixture".into()));
            f.seed_instance(FakeInstance {
                instance_id: "i-unrelated".into(),
                instance_name: "other".into(),
                region_id: "cn-hangzhou".into(),
                status: "Running".into(),
                ..Default::default()
            });
        }
        assert!(
            fix.sbx
                .create(windows_options(&format!("reply-{code}")))
                .await
                .is_err()
        );
        let store = cua_byoc::Store::new(fix.home.path());
        if unallocated_clear {
            let _ = fix.clouds().sweep(Some("aliyun-ecs"), false, false).await;
            let disc = fix.clouds().disconnect("aliyun-ecs", false).await.is_ok();
            let remaining = store
                .resources()
                .unwrap()
                .into_iter()
                .filter(|r| r.resource_type == "instance")
                .count();
            assert!(disc, "status {code}: unallocated refusal clears in grace");
            assert_eq!(remaining, 0, "status {code}");
        } else {
            let grace_disc = fix.clouds().disconnect("aliyun-ecs", false).await;
            assert!(
                matches!(grace_disc, Err(Error::Cloud(_))),
                "status {code}: uncertain create within grace must refuse disconnect: {grace_disc:?}"
            );
            assert_eq!(
                store
                    .resources()
                    .unwrap()
                    .iter()
                    .filter(|r| r.resource_type == "instance")
                    .count(),
                1,
                "status {code}: pending kept during grace"
            );
            for mut r in store
                .resources()
                .unwrap()
                .into_iter()
                .filter(|r| r.resource_type == "instance")
            {
                r.created = 1;
                store.record(r).unwrap();
            }
            let _ = fix.clouds().sweep(Some("aliyun-ecs"), false, false).await;
            let disc = fix.clouds().disconnect("aliyun-ecs", false).await.is_ok();
            let remaining = store
                .resources()
                .unwrap()
                .into_iter()
                .filter(|r| r.resource_type == "instance")
                .count();
            assert!(
                disc,
                "status {code}: different-name untagged VM must not wedge"
            );
            assert_eq!(remaining, 0, "status {code}");
        }
        assert!(
            fix.s.lock().unwrap().instances.contains_key("i-unrelated"),
            "status {code}"
        );
        assert_eq!(
            fix.s.lock().unwrap().count_calls("DeleteInstance"),
            0,
            "status {code}: unrelated VM must never be deleted"
        );
    }

    // A renamed VM still carrying our cua-request tag correlates positively and
    // must keep blocking local absence and disconnect without ever being deleted.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.run_instances_error = Some((503, "ServiceUnavailable".into(), "fixture".into()));
        }
        assert!(
            fix.sbx
                .create(windows_options("reply-503-renamed"))
                .await
                .is_err()
        );
        let store = cua_byoc::Store::new(fix.home.path());
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance" && r.id.is_empty())
            .unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            r7_seed_vm(
                &mut f,
                "i-renamed-ours",
                "renamed-after-503",
                "cn-hangzhou",
                &[("cua-request", req_token.as_str())],
            );
            f.calls.clear();
        }
        for mut r in store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
        {
            r.created = 1;
            store.record(r).unwrap();
        }
        let swept = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(!swept.resources.iter().any(|r| r.action == "forgotten"));
        assert!(matches!(
            fix.clouds().disconnect("aliyun-ecs", false).await,
            Err(Error::Cloud(_))
        ));
        let f = fix.s.lock().unwrap();
        assert!(f.instances.contains_key("i-renamed-ours"));
        assert_eq!(f.count_calls("DeleteInstance"), 0);
    }

    // 3. Missing-ID create whose instance lost `cua-owner` and is Stopped reports `stopped`
    // across initial status, sweep, and later status while remaining tracked with 0 deletes.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            let weak = Arc::downgrade(&fix.s);
            f.on_run_instance = Some(Arc::new(move |id, _| {
                let s = weak.upgrade().unwrap();
                let mut f = s.lock().unwrap();
                let inst = f.instances.get_mut(id).unwrap();
                inst.tags.remove("cua-owner");
                inst.status = "Stopped".into();
            }));
        }
        assert!(
            fix.sbx
                .create(windows_options("owner-stopped"))
                .await
                .is_err()
        );
        let initial = fix
            .clouds()
            .status(Some("aliyun-ecs"))
            .await
            .unwrap()
            .resources
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .map(|r| r.state);
        let during = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap()
            .resources
            .into_iter()
            .find(|r| r.resource.resource_type == "instance")
            .map(|r| r.resource.state);
        let later = fix
            .clouds()
            .status(Some("aliyun-ecs"))
            .await
            .unwrap()
            .resources
            .into_iter()
            .find(|r| r.resource_type == "instance")
            .map(|r| r.state);
        assert_eq!(initial.as_deref(), Some("stopped"));
        assert_eq!(during.as_deref(), Some("stopped"));
        assert_eq!(later.as_deref(), Some("stopped"));
        assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
    }
}

#[tokio::test]
async fn r5_active_state_dir_pinning_links_sidecar_and_non_utf8_unix_path() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Active custom state_dir survives > 16 empty dirs (`pin-17`) and simulated `old-writer`
    // field stripping (`state.json` missing `confirmed_deleted` and `sandbox_state_dirs`).
    for case in ["pin-16", "pin-17", "old-writer"] {
        let fix =
            ForbiddenDeleteFixture::start_with_state_dir(|h| h.join("alternative-state"), false)
                .await;
        let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .remove("ecs:DeleteInstance");
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let id = sb.provider_details()["id"].clone();
        let provider = cua_byoc::CloudSandboxes::new(
            fix.api.clone(),
            store.clone(),
            RelayAccess::new(
                fix._relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        );
        provider.delete(&id).await.unwrap();
        assert!(provider.delete(&id).await.is_ok(), "{case}: early retry");

        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let entries = state["confirmed_deleted"].as_array_mut().unwrap();
        let mut other = entries[0].clone();
        for i in 0..255 {
            other["id"] = json!(format!("i-fake-prior-{i}"));
            entries.push(other.clone());
        }
        std::fs::write(store.path(), serde_json::to_vec(&state).unwrap()).unwrap();

        if case == "old-writer" {
            let mut stripped: serde_json::Value =
                serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
            stripped
                .as_object_mut()
                .unwrap()
                .remove("confirmed_deleted");
            stripped
                .as_object_mut()
                .unwrap()
                .remove("sandbox_state_dirs");
            std::fs::write(store.path(), serde_json::to_vec(&stripped).unwrap()).unwrap();
        } else {
            let extra = if case == "pin-17" { 17 } else { 15 };
            for i in 0..extra {
                let d = fix.home.path().join(format!("other-state-{i}"));
                std::fs::create_dir_all(&d).unwrap();
                let _ = cua_byoc::install_with(
                    Sandboxes::builder().state_dir(&d),
                    fix.home.path(),
                    vec![fix.api.clone()],
                    RelayAccess::new(
                        fix._relay.url.clone(),
                        Arc::new(cua_host::relay::StaticToken("fixture".into())),
                    ),
                )
                .build();
            }
            let next = fix
                .sbx
                .create(windows_options("another-instance"))
                .await
                .unwrap();
            provider
                .delete(&next.provider_details()["id"])
                .await
                .unwrap();
            fix.sbx.delete("another-instance").await.unwrap();
            let third = fix
                .sbx
                .create(windows_options("third-instance"))
                .await
                .unwrap();
            provider
                .delete(&third.provider_details()["id"])
                .await
                .unwrap();
        }
        fix.sbx.delete(case).await.unwrap();
    }

    // 2. Non-UTF-8 Unix path registered via `install_with` must not panic or poison the store mutex.
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let dir = tempfile::tempdir().unwrap();
        let mut raw = dir.path().as_os_str().as_encoded_bytes().to_vec();
        raw.extend_from_slice(b"/bad-\xff-sandboxes");
        let bad_path = std::path::PathBuf::from(OsString::from_vec(raw));
        let (api, _s, _tok) = start_fake(Duration::from_millis(5)).await;
        let relay = FakeRelay::start().await;
        let _sbx = cua_byoc::install_with(
            Sandboxes::builder().state_dir(&bad_path),
            dir.path(),
            vec![api],
            RelayAccess::new(
                relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("fixture".into())),
            ),
        )
        .build();
        // Subsequent store operations must succeed without mutex poisoning.
        let store = cua_byoc::Store::new(dir.path());
        assert!(store.resources().unwrap().is_empty());
    }
}

#[tokio::test]
async fn r6_misdeletion_guards_twins_and_pending_region_conflicts() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Managed tag swap / duplicate keeps both; unique rename deletes only the second.
    for case in ["managed-swapped", "managed-duplicate", "managed-rename"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let first = fix.sbx.create(windows_options("existing")).await.unwrap();
        let id = first.provider_details()["id"].clone();
        let rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.calls.clear();
            f.forbidden_actions.remove("ecs:DeleteInstance");
            f.omit_run_instance_ids = true;
            let prior = id.clone();
            let weak = Arc::downgrade(&fix.s);
            f.on_run_instance = Some(Arc::new(move |next, _| {
                let s = weak.upgrade().unwrap();
                let mut f = s.lock().unwrap();
                if case == "managed-rename" {
                    f.instances.get_mut(next).unwrap().instance_name = "renamed".into();
                } else {
                    let m = f.instances[next].tags["cua-machine"].clone();
                    let old_m = f
                        .instances
                        .get_mut(&prior)
                        .unwrap()
                        .tags
                        .insert("cua-machine".into(), m)
                        .unwrap();
                    if case == "managed-swapped" {
                        f.instances
                            .get_mut(next)
                            .unwrap()
                            .tags
                            .insert("cua-machine".into(), old_m);
                    }
                }
            }));
        }
        assert!(
            fix.sbx.create(windows_options(case)).await.is_err(),
            "{case}"
        );
        let rows: Vec<_> = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        let f = fix.s.lock().unwrap();
        assert!(f.instances.contains_key(&id), "{case}: first must survive");
        assert!(
            rows.iter()
                .any(|r| r.id == id && r.machine == rec.machine && r.sandbox == rec.sandbox),
            "{case}: first record must stay intact"
        );
        if case == "managed-rename" {
            assert_eq!(f.instances.len(), 1, "{case}: second must be deleted");
            assert_eq!(rows.iter().filter(|r| r.id.is_empty()).count(), 0, "{case}");
        } else {
            assert_eq!(f.instances.len(), 2, "{case}: both must survive");
            assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
            assert_eq!(rows.iter().filter(|r| r.id.is_empty()).count(), 1, "{case}");
        }
    }

    // 2. Weak pending record without `cua-machine` never deletes a live sandbox even when
    // its cloud record is missing and only its local sandbox file binds its ID.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix
            .sbx
            .create(windows_options("already-live"))
            .await
            .unwrap();
        let first = sb.provider_details()["id"].clone();
        let old = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == first)
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(
            fix.sbx
                .create(windows_options("weak-no-machine"))
                .await
                .is_err()
        );
        let mut pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance" && r.id.is_empty())
            .unwrap();
        store.forget(&old).unwrap();
        store.forget(&pending).unwrap();
        pending.machine.clear();
        pending.tags.remove("cua-machine");
        store.record(pending.clone()).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            let second = f.client_tokens[&pending.name].clone();
            let new = f.instances.get_mut(&second).unwrap();
            new.instance_name = "renamed".into();
            new.tags.remove("cua-owner");
            let prev = f.instances.get_mut(&first).unwrap();
            prev.instance_name = pending.name.clone();
            prev.tags.remove("cua-machine");
            f.calls.clear();
            f.describe_instances_omit_total_count = false;
            f.forbidden_actions.remove("ecs:DeleteInstance");
        }
        fix.clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        let f = fix.s.lock().unwrap();
        assert_eq!(f.instances.len(), 2);
        assert_eq!(f.count_calls("DeleteInstance"), 0);
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance" && r.id.is_empty())
                .count(),
            1
        );
    }

    // 3. Twins with identical name and tags: failed delete refresh of `i-another` must not
    // overwrite the original empty-ID pending record.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(fix.sbx.create(windows_options("twins-held")).await.is_err());
        let pending = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance" && r.id.is_empty())
            .unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.describe_instances_omit_total_count = false;
            let mut other = f.instances.values().next().unwrap().clone();
            other.instance_id = "i-another".into();
            other.client_token = None;
            f.seed_instance(other);
            f.calls.clear();
        }
        assert!(
            fix.sbx
                .contrib_provider("aliyun-ecs")
                .unwrap()
                .delete("i-another")
                .await
                .is_err()
        );
        let rows: Vec<_> = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        assert_eq!(
            rows.len(),
            2,
            "both pending and twin records must remain: {rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.id.is_empty() && r.name == pending.name)
        );
        assert!(rows.iter().any(|r| r.id == "i-another"));
    }

    // 4. Aged empty-ID pending record with region conflict (rec.region != conn.region)
    // must never be forgotten or reported gone across sweep, disconnect, or disconnect --delete.
    for case in [
        "pending-owned",
        "pending-owner-lost",
        "pending-disconnect",
        "pending-disconnect-delete",
        "pending-gone",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        {
            let mut f = fix.s.lock().unwrap();
            f.omit_run_instance_ids = true;
            f.describe_instances_omit_total_count = true;
        }
        assert!(fix.sbx.create(windows_options(case)).await.is_err());
        let mut rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.resource_type == "instance" && r.id.is_empty())
            .unwrap();
        let id = fix
            .s
            .lock()
            .unwrap()
            .instances
            .keys()
            .next()
            .unwrap()
            .clone();
        store.forget(&rec).unwrap();
        if case != "pending-gone" {
            rec.region = "cn-beijing".into();
        }
        rec.created = 1;
        store.record(rec).unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            f.describe_instances_omit_total_count = false;
            f.forbidden_actions.remove("ecs:DeleteInstance");
            if case == "pending-gone" {
                f.instances.remove(&id);
            } else if case != "pending-owned" {
                f.instances.get_mut(&id).unwrap().tags.remove("cua-owner");
            }
        }
        if case.starts_with("pending-disconnect") {
            let err = fix
                .clouds()
                .disconnect("aliyun-ecs", case.ends_with("-delete"))
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("instance ") && err.to_string().contains("unverified:"),
                "{case}: {err}"
            );
            assert!(store.connection("aliyun-ecs").unwrap().is_some(), "{case}");
        } else {
            let rep = fix
                .clouds()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap();
            let inst_rows: Vec<_> = rep
                .resources
                .iter()
                .filter(|r| r.resource.resource_type == "instance")
                .collect();
            if case == "pending-gone" {
                assert!(
                    inst_rows
                        .iter()
                        .all(|r| r.action == "forgotten" && r.resource.state == "gone")
                );
            } else {
                assert!(
                    inst_rows
                        .iter()
                        .all(|r| r.action == "keep" && r.resource.state != "gone"),
                    "{case}: {inst_rows:?}"
                );
            }
        }
        let left = store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .count();
        assert_eq!(left, usize::from(case != "pending-gone"), "{case}");
        assert_eq!(
            fix.s.lock().unwrap().count_calls("DeleteInstance"),
            0,
            "{case}"
        );
    }
}

#[tokio::test]
async fn r6_post_allocation_503_mixed_retries_and_refusal_relabel_safety() {
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use cua_byoc::testing::fake_aliyun::dispatch_locked;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "post-503-text",
        "post-503-json",
        "pre-503-json-grace",
        "mixed-503-then-429",
        "denied-relabel",
    ] {
        let s: S = Arc::default();
        let run_attempts = Arc::new(AtomicUsize::new(0));
        let mode = case;
        let s_proxy = s.clone();
        let attempts_proxy = run_attempts.clone();
        let app = axum::Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let s_proxy = s_proxy.clone();
                let attempts_proxy = attempts_proxy.clone();
                async move {
                    let is_run = headers.get("x-acs-action").and_then(|v| v.to_str().ok())
                        == Some("RunInstances");
                    let body_str = String::from_utf8_lossy(&body);
                    let is_dry = body_str.contains("DryRun=true")
                        || uri.query().is_some_and(|q| q.contains("DryRun=true"));
                    let attempt = if is_run && !is_dry {
                        attempts_proxy.fetch_add(1, Ordering::SeqCst) + 1
                    } else {
                        0
                    };
                    if mode == "mixed-503-then-429" && is_run && !is_dry && attempt >= 2 {
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            axum::Json(json!({
                                "Code": "Throttling.User",
                                "Message": "retry rate limited",
                                "RequestId": "proxy-req"
                            })),
                        )
                            .into_response();
                    }
                    let (resp, hooks) = {
                        let mut f = s_proxy.lock().unwrap();
                        dispatch_locked(&mut f, &method, &uri, &headers, &body)
                    };
                    hooks.fire();
                    if is_run && !is_dry {
                        match mode {
                            "post-503-text" => {
                                return (StatusCode::SERVICE_UNAVAILABLE, "gateway 503")
                                    .into_response();
                            }
                            "post-503-json" | "mixed-503-then-429" => {
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    axum::Json(json!({
                                        "Code": "ServiceUnavailable",
                                        "Message": "post-allocation 503",
                                        "RequestId": "proxy-req"
                                    })),
                                )
                                    .into_response();
                            }
                            "denied-relabel" if resp.status() == StatusCode::BAD_REQUEST => {
                                let params: BTreeMap<String, String> =
                                    url::form_urlencoded::parse(&body).into_owned().collect();
                                let requested = (1..=12)
                                    .find_map(|i| {
                                        (params.get(&format!("Tag.{i}.Key")).map(String::as_str)
                                            == Some("cua-machine"))
                                        .then(|| params.get(&format!("Tag.{i}.Value")).cloned())
                                        .flatten()
                                    })
                                    .unwrap();
                                let mut f = s_proxy.lock().unwrap();
                                let existing = f.instances.values_mut().next().unwrap();
                                existing.tags.insert("cua-machine".into(), requested);
                            }
                            _ => {}
                        }
                    }
                    resp
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let home = tempfile::tempdir().unwrap();
        let tok: Arc<dyn TokenStore> = Arc::new(MemStore::default());
        tok.save("LTAI_TEST_AK:secret123").unwrap();
        let api = Arc::new(
            AliyunEcs::with_endpoints(&proxy_url, &proxy_url, &proxy_url, tok, None)
                .with_poll(Duration::from_millis(5)),
        );
        let relay = Arc::new(FakeRelay::start().await);
        relay.add_account("acct-tok", "user-1", Some("ada@example.com"));
        let mock_spacesd = MockServer::start(MockAuth::default()).await;
        let relay_access = RelayAccess::new(
            relay.url.clone(),
            Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
        );
        let sbx = cua_byoc::install_with(
            Sandboxes::builder().state_dir(home.path().join("sandboxes")),
            home.path(),
            vec![api.clone()],
            relay_access,
        )
        .build();
        {
            let mut f = s.lock().unwrap();
            f.add_image(FakeImage {
                image_id: "m-2zeeqpoalo73r1psdqjb".into(),
                image_name: "siren-chrome-win11".into(),
                owner_alias: "self".into(),
                os_type: "windows".into(),
                arch: "x86_64".into(),
                status: "Available".into(),
                creation_time: "2026-10-31T17:14:23Z".into(),
                size_gb: 100,
                ..Default::default()
            });
            let relay_ref = relay.clone();
            let mock_url = mock_spacesd.url();
            f.on_run_instance = Some(Arc::new(move |_id, params| {
                if let Some(raw_ud) = params.get("UserData") {
                    let ud = decode_b64_str(raw_ud);
                    if let Some(mid) = sig::extract_machine_id(&ud) {
                        relay_ref.tunnel(&mid, &mock_url);
                        relay_ref.set_online(&mid, true, "0.16.5");
                    }
                }
            }));
        }
        sbx.clouds()
            .unwrap()
            .connect(
                &Target {
                    provider: "aliyun-ecs".into(),
                    region: Some("cn-hangzhou".into()),
                    ..Default::default()
                },
                false,
                None,
            )
            .await
            .unwrap();

        let store = cua_byoc::Store::new(home.path());
        if case == "denied-relabel" {
            let first = sbx.create(windows_options("existing")).await.unwrap();
            let first_id = first.provider_details()["id"].clone();
            {
                let mut f = s.lock().unwrap();
                f.calls.clear();
                f.run_instances_error = Some((
                    400,
                    "InvalidInstanceChargeType".into(),
                    "explicit refusal".into(),
                ));
            }
            assert!(sbx.create(windows_options(case)).await.is_err());
            let f = s.lock().unwrap();
            assert!(f.instances.contains_key(&first_id));
            assert_eq!(f.count_calls("DeleteInstance"), 0);
            assert!(store.resources().unwrap().iter().any(|r| r.id == first_id));
            assert_eq!(
                store
                    .resources()
                    .unwrap()
                    .iter()
                    .filter(|r| r.resource_type == "instance" && r.id.is_empty())
                    .count(),
                0
            );
            continue;
        }

        {
            let mut f = s.lock().unwrap();
            f.calls.clear();
            if case == "pre-503-json-grace" {
                f.run_instances_error = Some((
                    503,
                    "ServiceUnavailable".into(),
                    "pre-allocation 503".into(),
                ));
            }
            f.describe_instances_response =
                Some(json!({ "TotalCount": 0, "Instances": { "Instance": [] } }));
        }
        assert!(sbx.create(windows_options(case)).await.is_err(), "{case}");
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            1,
            "{case}: must retain pending record on 503 / mixed retry"
        );
        assert!(
            sbx.clouds()
                .unwrap()
                .disconnect("aliyun-ecs", false)
                .await
                .is_err(),
            "{case}: disconnect must refuse while allocation is uncertain"
        );
        s.lock().unwrap().describe_instances_response = None;
        if case == "pre-503-json-grace" {
            for mut r in store
                .resources()
                .unwrap()
                .into_iter()
                .filter(|r| r.resource_type == "instance")
            {
                r.created = 1;
                store.record(r).unwrap();
            }
            sbx.clouds()
                .unwrap()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap();
            assert_eq!(s.lock().unwrap().count_calls("DeleteInstance"), 0);
        } else {
            sbx.clouds()
                .unwrap()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap();
            assert_eq!(s.lock().unwrap().count_calls("DeleteInstance"), 1, "{case}");
        }
        assert_eq!(s.lock().unwrap().instances.len(), 0, "{case}");
        assert_eq!(
            store
                .resources()
                .unwrap()
                .iter()
                .filter(|r| r.resource_type == "instance")
                .count(),
            0,
            "{case}: must converge cleanly"
        );
    }
}

#[tokio::test]
async fn r6_relay_provenance_queue_local_binding_and_persistence_recovery() {
    use cua_sandbox_core::Provider as _;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Relay retry with cloud-tag-only recovered twin preserves live sandbox relay;
    // queued orphan relay entry for live sandbox is kept; recovered local sandbox binding
    // unregisters relay when deleted; corrupt sandbox file fails closed.
    for case in [
        "relay-retry",
        "relay-queued",
        "relay-recovered-local",
        "relay-corrupt-sandbox-file",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let sb = fix.sbx.create(windows_options(case)).await.unwrap();
        let first = sb.provider_details()["id"].clone();
        let rec = store
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == first)
            .unwrap();
        assert!(fix._relay.machine(&rec.machine).is_some());
        let fresh_provider = || {
            cua_byoc::CloudSandboxes::new(
                fix.api.clone(),
                Arc::new(cua_byoc::Store::new(fix.home.path())),
                RelayAccess::new(
                    fix._relay.url.clone(),
                    Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
                ),
            )
        };
        match case {
            "relay-retry" => {
                store.forget(&rec).unwrap();
                {
                    let mut f = fix.s.lock().unwrap();
                    let mut second = f.instances[&first].clone();
                    second.instance_id = "i-second".into();
                    second.instance_name = "other-name".into();
                    f.seed_instance(second);
                }
                assert!(fresh_provider().delete("i-second").await.is_err());
                fix.s.lock().unwrap().instances.remove("i-second");
                assert!(fresh_provider().delete("i-second").await.is_ok());
                assert!(
                    fix._relay.machine(&rec.machine).is_some(),
                    "cloud-tag-only recovered retry must not unregister live relay"
                );
            }
            "relay-queued" => {
                store
                    .record(Resource {
                        provider: rec.provider.clone(),
                        resource_type: model::RELAY_MACHINE.into(),
                        id: rec.machine.clone(),
                        name: rec.machine.clone(),
                        machine: rec.machine.clone(),
                        state: "orphaned".into(),
                        ..Default::default()
                    })
                    .unwrap();
                let rep = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    rep.resources
                        .iter()
                        .any(|r| r.resource.id == first && r.action == "keep")
                );
                assert!(fix._relay.machine(&rec.machine).is_some());
            }
            "relay-recovered-local" => {
                store.forget(&rec).unwrap();
                fix.s
                    .lock()
                    .unwrap()
                    .forbidden_actions
                    .remove("ecs:DeleteInstance");
                fix.sbx.delete(case).await.unwrap();
                assert!(!fix.s.lock().unwrap().instances.contains_key(&first));
                assert!(
                    fix._relay.machine(&rec.machine).is_none(),
                    "authoritative local sandbox binding must unregister relay"
                );
            }
            "relay-corrupt-sandbox-file" => {
                std::fs::write(
                    fix.home.path().join("sandboxes").join("corrupt.json"),
                    b"{not-json",
                )
                .unwrap();
                fix.s
                    .lock()
                    .unwrap()
                    .forbidden_actions
                    .remove("ecs:DeleteInstance");
                assert!(fresh_provider().delete(&first).await.is_ok());
                assert!(
                    fix._relay.machine(&rec.machine).is_some(),
                    "unreadable/corrupt sandbox file must fail closed and keep relay"
                );
            }
            _ => unreachable!(),
        }
    }

    // 2. Late-activated custom UTF-8 dir, non-UTF-8 Unix dir across fresh Store,
    // and double-file overwrite (`state.json` + `links.json` both stripped).
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;

        for case in ["pin-active-late", "pin-raw-new-store", "writer-both-files"] {
            let dirname = if case == "pin-raw-new-store" {
                std::ffi::OsString::from_vec(b"raw-\xff".to_vec())
            } else {
                std::ffi::OsString::from("custom")
            };
            let fix =
                ForbiddenDeleteFixture::start_with_state_dir(|h| h.join(&dirname), false).await;
            let store = cua_byoc::Store::new(fix.home.path());
            if case == "pin-active-late" {
                for i in 0..16 {
                    let d = fix.home.path().join(format!("unused-{i}"));
                    std::fs::create_dir_all(&d).unwrap();
                    let _ = Sandboxes::builder()
                        .clouds(fix.clouds())
                        .state_dir(d)
                        .build();
                }
            }
            fix.s
                .lock()
                .unwrap()
                .forbidden_actions
                .remove("ecs:DeleteInstance");
            let sb = fix.sbx.create(windows_options(case)).await.unwrap();
            let id = sb.provider_details()["id"].clone();
            let fresh_provider = || {
                cua_byoc::CloudSandboxes::new(
                    fix.api.clone(),
                    Arc::new(cua_byoc::Store::new(fix.home.path())),
                    RelayAccess::new(
                        fix._relay.url.clone(),
                        Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
                    ),
                )
            };
            fix.sbx
                .contrib_provider("aliyun-ecs")
                .unwrap()
                .delete(&id)
                .await
                .unwrap();

            if case == "writer-both-files" {
                let mut v: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
                for key in [
                    "confirmed_deleted",
                    "sandbox_state_dirs",
                    "sandbox_state_dirs_raw",
                ] {
                    v.as_object_mut().unwrap().remove(key);
                }
                std::fs::write(store.path(), serde_json::to_vec(&v).unwrap()).unwrap();
                let _ = std::fs::remove_file(store.links_path());
            } else {
                let mut state: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
                let entries = state["confirmed_deleted"].as_array_mut().unwrap();
                let mut row = entries[0].clone();
                for i in 0..255 {
                    row["id"] = json!(format!("i-synthetic-{i}"));
                    entries.push(row.clone());
                }
                std::fs::write(store.path(), serde_json::to_vec(&state).unwrap()).unwrap();
                fix.s.lock().unwrap().seed_instance(FakeInstance {
                    instance_id: "i-another".into(),
                    instance_name: "different".into(),
                    region_id: "cn-hangzhou".into(),
                    status: "Running".into(),
                    tags: model::tags(&fix.owner, "different", "cloud-different", 0),
                    ..Default::default()
                });
                fresh_provider().delete("i-another").await.unwrap();
            }

            assert!(
                fresh_provider().delete(&id).await.is_ok(),
                "{case}: retry delete must succeed via pinned/restored provenance"
            );
            assert!(
                fresh_provider().delete("i-unknown").await.is_err(),
                "{case}: unknown ID must still be refused"
            );
            fix.sbx.delete(case).await.unwrap();
        }
    }
}

#[path = "aliyun_vminit_and_lifecycle/failed_create.rs"]
mod failed_create;

#[tokio::test]
async fn failed_create_reports_allocated_origin_and_initializing_rollback_converges() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.on_run_instance = None;
        f.boot_fail = Some(BootFailMode::StopImmediately);
        f.delete_instance_error = Some((
            400,
            "IncorrectInstanceStatus.Initializing".into(),
            "instance is initializing".into(),
        ));
    }

    let mut opts = windows_options("allocated-origin");
    opts.ready_timeout = Duration::from_millis(80);
    let err = fix.sbx.create(opts).await.unwrap_err();
    let store = cua_byoc::Store::new(fix.home.path());
    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:allocated-origin")
        .expect("exact allocated ID must remain recorded for cleanup");
    assert!(!record.id.is_empty());
    assert_eq!(record.state, "failed");
    assert_eq!(record.region, "cn-hangzhou");
    let message = err.to_string();
    let release = &record.extra["auto_release_time"];
    assert!(release <= &model::rfc3339(model::now() + 32 * 60));
    assert!(message.contains(release));
    assert!(
        message.contains("stopped before its sandbox came online")
            && !message.contains("instance is initializing"),
        "rollback failure must not replace the original create error: {message}"
    );
    assert!(
        message.contains(&format!("instance {}", record.id))
            && message.contains("cn-hangzhou")
            && message.contains("123456789012"),
        "create error must expose exact ID and origin: {message}"
    );
    assert_eq!(
        fix.s.lock().unwrap().count_calls("DeleteInstance"),
        4,
        "persistent Initializing must exhaust the bounded rollback retry budget"
    );
    assert!(fix.s.lock().unwrap().instances.contains_key(&record.id));

    {
        let mut f = fix.s.lock().unwrap();
        f.delete_instance_error = None;
        f.instances.get_mut(&record.id).unwrap().status = "Running".into();
    }
    fix.clouds()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    assert!(!fix.s.lock().unwrap().instances.contains_key(&record.id));
    assert!(!store.resources().unwrap().iter().any(|r| r.id == record.id));
}

fn r7_seed_vm(
    f: &mut cua_byoc::testing::fake_aliyun::FakeAliyun,
    id: &str,
    name: &str,
    region: &str,
    tags: &[(&str, &str)],
) {
    r7_seed_vm_in_zone(f, id, name, region, "", tags);
}

fn r7_seed_vm_in_zone(
    f: &mut cua_byoc::testing::fake_aliyun::FakeAliyun,
    id: &str,
    name: &str,
    region: &str,
    zone: &str,
    tags: &[(&str, &str)],
) {
    let mut t = BTreeMap::new();
    for (k, v) in tags {
        t.insert((*k).to_string(), (*v).to_string());
    }
    f.seed_instance(FakeInstance {
        instance_id: id.into(),
        instance_name: name.into(),
        region_id: region.into(),
        zone_id: zone.into(),
        status: "Running".into(),
        tags: t,
        ..Default::default()
    });
}

/// Sorted `InstanceId` params from every `DeleteInstance` API call (attempted
/// calls, including any that the fake cloud rejected). Pair with
/// `f.instances.contains_key` to check actual cloud survival.
fn r7_delete_call_ids(f: &cua_byoc::testing::fake_aliyun::FakeAliyun) -> Vec<String> {
    let mut ids: Vec<String> = f
        .calls
        .iter()
        .filter(|c| c.action == "DeleteInstance")
        .filter_map(|c| c.params.get("InstanceId").cloned())
        .collect();
    ids.sort();
    ids
}

fn r7_no_empty_pending(store: &cua_byoc::Store) -> bool {
    store
        .resources()
        .unwrap()
        .iter()
        .all(|r| !(r.resource_type == "instance" && r.id.is_empty()))
}

fn r7_age_pending(store: &cua_byoc::Store, pending: &Resource) -> Resource {
    let mut aged = pending.clone();
    aged.created = 1;
    r7_store_replace(store, pending, aged.clone());
    aged
}

fn r7_owned_tags<'a>(
    machine: &'a str,
    req: &'a str,
    owner_tag: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("cua-managed", "true"),
        ("cua-owner", owner_tag),
        ("cua-machine", machine),
        ("cua-request", req),
    ]
}

async fn r7_pending_with_own_instance_removed(
    fix: &ForbiddenDeleteFixture,
    store: &cua_byoc::Store,
    name: &str,
) -> Resource {
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.omit_run_instance_ids = true;
        f.describe_instances_omit_total_count = true;
    }
    assert!(fix.sbx.create(windows_options(name)).await.is_err());
    let pending = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.resource_type == "instance" && r.id.is_empty())
        .unwrap();
    {
        let mut f = fix.s.lock().unwrap();
        f.instances.clear();
        f.describe_instances_omit_total_count = false;
        f.describe_instances_response = None;
        f.calls.clear();
    }
    pending
}

fn r7_store_replace(store: &cua_byoc::Store, before: &Resource, after: Resource) {
    store.forget(before).unwrap();
    store.record(after).unwrap();
}

#[tokio::test]
async fn r7_pending_unrelated_instances_converge_and_are_never_deleted() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "foreign-request-token-only",
        "foreign-owner-label-only",
        "same-name-other-machine-other-request",
        "same-name-foreign-owner-untagged-machine",
        "conn-region-unrelated-only",
    ] {
        for mode in ["manual-sweep", "disconnect", "auto-sweep-then-disconnect"] {
            let fix = ForbiddenDeleteFixture::start().await;
            let store = cua_byoc::Store::new(fix.home.path());
            let label = format!("r7-{case}-{mode}");
            let mut pending = r7_pending_with_own_instance_removed(&fix, &store, &label).await;
            let req_token = pending.tags.get("cua-request").cloned().unwrap();
            assert!(!req_token.is_empty());
            assert!(!pending.machine.is_empty());

            let before_replace = pending.clone();
            let mut seeded_unrelated: Vec<String> = Vec::new();
            let seed_orphan = mode != "disconnect";
            {
                let mut f = fix.s.lock().unwrap();
                match case {
                    "foreign-request-token-only" => {
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-req",
                            "other-team-vm",
                            "cn-hangzhou",
                            &[("cua-request", "req-other-create-token")],
                        );
                        seeded_unrelated.push("i-foreign-req".into());
                    }
                    "foreign-owner-label-only" => {
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-owner",
                            "foreign-owner-vm",
                            "cn-hangzhou",
                            &[
                                ("cua-managed", "true"),
                                ("cua-owner", "someone-else-owner-label"),
                            ],
                        );
                        seeded_unrelated.push("i-foreign-owner".into());
                    }
                    "same-name-other-machine-other-request" => {
                        r7_seed_vm(
                            &mut f,
                            "i-same-name",
                            &pending.name,
                            "cn-hangzhou",
                            &[
                                ("cua-machine", "m-unrelated-machine"),
                                ("cua-request", "req-unrelated-token"),
                            ],
                        );
                        seeded_unrelated.push("i-same-name".into());
                    }
                    "same-name-foreign-owner-untagged-machine" => {
                        r7_seed_vm(
                            &mut f,
                            "i-same-name-owner",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-owner", "someone-else-owner-label")],
                        );
                        seeded_unrelated.push("i-same-name-owner".into());
                    }
                    "conn-region-unrelated-only" => {
                        pending.region = "cn-beijing".into();
                        r7_seed_vm(
                            &mut f,
                            "i-conn-other-token",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-request", "req-conn-other")],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-conn-foreign-machine",
                            "different-conn-vm",
                            "cn-hangzhou",
                            &[("cua-machine", "m-conn-foreign")],
                        );
                        seeded_unrelated.push("i-conn-other-token".into());
                        seeded_unrelated.push("i-conn-foreign-machine".into());
                    }
                    _ => unreachable!(),
                }
                if seed_orphan {
                    let origin_region = pending.region.clone();
                    r7_seed_vm(
                        &mut f,
                        "i-orphan",
                        "expired-orphan-vm",
                        &origin_region,
                        &[
                            ("cua-managed", "true"),
                            ("cua-owner", fix.owner_tag.as_str()),
                            ("cua-machine", "m-expired-orphan"),
                            ("cua-expires", "1"),
                        ],
                    );
                }
            }
            pending.created = model::now();
            r7_store_replace(&store, &before_replace, pending.clone());

            let conn = store.connection("aliyun-ecs").unwrap().unwrap();
            let v = fix
                .api
                .verify_pending(&conn, &pending, &fix.owner)
                .await
                .unwrap();
            assert_eq!(v, PendingVerification::Absent, "{case}: {v:?}");

            if mode == "disconnect" {
                let err = fix
                    .clouds()
                    .disconnect("aliyun-ecs", false)
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("unverified:"), "{case}: {err}");
                assert!(store.connection("aliyun-ecs").unwrap().is_some());
            } else {
                let s1 = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                assert!(
                    s1.resources
                        .iter()
                        .any(|r| r.resource.resource_type == "instance" && r.action == "keep"),
                    "{case}/{mode}: missing pending keep row: {s1:?}"
                );
                assert!(
                    store
                        .resources()
                        .unwrap()
                        .iter()
                        .any(|r| r.resource_type == "instance" && r.id.is_empty()),
                    "{case}/{mode}: pending record removed during grace"
                );
                assert!(
                    fix.s.lock().unwrap().instances.contains_key("i-orphan"),
                    "{case}/{mode}: grace must still protect orphans while pending is unresolved"
                );
                assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 0);
            }
            {
                let f = fix.s.lock().unwrap();
                for id in &seeded_unrelated {
                    assert!(
                        f.instances.contains_key(id),
                        "{case}: {id} deleted in grace"
                    );
                }
            }

            let before_age = pending.clone();
            pending.created = 1;
            r7_store_replace(&store, &before_age, pending.clone());

            match mode {
                "manual-sweep" => {
                    let s2 = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .unwrap();
                    assert!(
                        s2.resources
                            .iter()
                            .any(|r| r.resource.resource_type == "instance"
                                && r.action == "forgotten"
                                && r.resource.state == "gone"),
                        "{case}: aged unrelated pending must be forgotten: {s2:?}"
                    );
                    assert!(
                        s2.resources
                            .iter()
                            .any(|r| r.resource.id == "i-orphan" && r.action == "deleted"),
                        "{case}: orphan sweep must unwedge once pending resolves: {s2:?}"
                    );
                    let f = fix.s.lock().unwrap();
                    assert!(
                        !f.instances.contains_key("i-orphan"),
                        "{case}: expired orphan must be deleted"
                    );
                    assert_eq!(
                        f.count_calls("DeleteInstance"),
                        1,
                        "{case}: only orphan deleted"
                    );
                    for id in &seeded_unrelated {
                        assert!(
                            f.instances.contains_key(id),
                            "{case}: unrelated {id} must survive sweep"
                        );
                        assert!(
                            !s2.resources
                                .iter()
                                .any(|r| r.resource.id == *id && r.action == "deleted"),
                            "{case}: unrelated {id} reported deleted"
                        );
                    }
                    assert!(
                        store
                            .resources()
                            .unwrap()
                            .iter()
                            .all(|r| !(r.resource_type == "instance" && r.id.is_empty())),
                        "{case}: no empty-ID record left in store"
                    );
                }
                "disconnect" => {
                    fix.clouds()
                        .disconnect("aliyun-ecs", false)
                        .await
                        .unwrap_or_else(|e| {
                            panic!("{case}: disconnect must converge after grace: {e}")
                        });
                    assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    let f = fix.s.lock().unwrap();
                    assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
                    for id in &seeded_unrelated {
                        assert!(f.instances.contains_key(id), "{case}: {id} deleted");
                    }
                }
                "auto-sweep-then-disconnect" => {
                    let auto = fix.clouds().auto_sweep().await.unwrap();
                    assert!(
                        auto.resources
                            .iter()
                            .any(|r| r.resource.id == "i-orphan" && r.action == "deleted"),
                        "{case}: auto-sweep must unwedge orphans on ConfirmedAbsent: {auto:?}"
                    );
                    assert_eq!(
                        fix.s.lock().unwrap().count_calls("DeleteInstance"),
                        1,
                        "{case}: only orphan deleted by auto-sweep"
                    );
                    fix.clouds()
                        .disconnect("aliyun-ecs", false)
                        .await
                        .unwrap_or_else(|e| {
                            panic!("{case}: disconnect after auto-sweep must succeed: {e}")
                        });
                    assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    let f = fix.s.lock().unwrap();
                    assert_eq!(f.count_calls("DeleteInstance"), 1, "{case}");
                    for id in &seeded_unrelated {
                        assert!(f.instances.contains_key(id), "{case}: {id} deleted");
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

#[tokio::test]
async fn r7_unallocated_pending_with_unrelated_vm_converges_without_grace_wait() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let fix = ForbiddenDeleteFixture::start().await;
    let store = cua_byoc::Store::new(fix.home.path());
    let mut pending = r7_pending_with_own_instance_removed(&fix, &store, "r7-unallocated").await;
    {
        let mut f = fix.s.lock().unwrap();
        r7_seed_vm(
            &mut f,
            "i-noncua",
            "unrelated-box",
            "cn-hangzhou",
            &[("env", "prod")],
        );
        r7_seed_vm(
            &mut f,
            "i-same-name-noncua",
            &pending.name,
            "cn-hangzhou",
            &[],
        );
        f.calls.clear();
    }
    let before = pending.clone();
    pending
        .extra
        .insert("create_allocation".into(), "unallocated".into());
    pending.created = model::now();
    r7_store_replace(&store, &before, pending.clone());

    let conn = store.connection("aliyun-ecs").unwrap().unwrap();
    let v = fix
        .api
        .verify_pending(&conn, &pending, &fix.owner)
        .await
        .unwrap();
    assert_eq!(v, PendingVerification::Absent);
    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
    assert!(store.connection("aliyun-ecs").unwrap().is_none());
    let f = fix.s.lock().unwrap();
    assert_eq!(f.count_calls("DeleteInstance"), 0);
    assert!(f.instances.contains_key("i-noncua"));
    assert!(f.instances.contains_key("i-same-name-noncua"));
}

#[tokio::test]
async fn r7_pending_verification_preserves_correlated_legacy_and_region_guards() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "legacy-same-name-other-machine",
        "machine-tag-other-request",
        "unfiltered-correlated-request-only",
        "same-name-other-machine-same-request",
        "conn-region-correlated-by-name",
        "conn-region-correlated-in-unfiltered",
        "same-name-cua-owner-tag-no-machine",
        "same-name-our-request-no-machine",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let mut pending =
            r7_pending_with_own_instance_removed(&fix, &store, &format!("r7-guard-{case}")).await;
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        let expected_machine = pending.tags.get("cua-machine").cloned().unwrap();
        let expect_ownership_changed = matches!(
            case,
            "same-name-cua-owner-tag-no-machine" | "same-name-our-request-no-machine"
        );

        let before = pending.clone();
        pending.created = 1;
        let guard_id = format!("i-guard-{case}");
        {
            let mut f = fix.s.lock().unwrap();
            match case {
                "legacy-same-name-other-machine" => {
                    pending.tags.remove("cua-request");
                    pending.extra.remove("create_request");
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        &pending.name,
                        "cn-hangzhou",
                        &[
                            ("cua-machine", "m-legacy-other-machine"),
                            ("cua-request", "req-legacy-other"),
                        ],
                    );
                }
                "same-name-cua-owner-tag-no-machine" => {
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        &pending.name,
                        "cn-hangzhou",
                        &[
                            ("cua-managed", "true"),
                            ("cua-owner", fix.owner_tag.as_str()),
                        ],
                    );
                }
                "same-name-our-request-no-machine" => {
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        &pending.name,
                        "cn-hangzhou",
                        &[("cua-request", req_token.as_str())],
                    );
                }
                "machine-tag-other-request" => {
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        "different-name",
                        "cn-hangzhou",
                        &[
                            ("cua-machine", expected_machine.as_str()),
                            ("cua-request", "req-different-create"),
                            ("cua-owner", "someone-else-owner-label"),
                        ],
                    );
                }
                "unfiltered-correlated-request-only" => {
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        "totally-renamed-vm",
                        "cn-hangzhou",
                        &[
                            ("cua-request", req_token.as_str()),
                            ("cua-owner", "someone-else-owner-label"),
                        ],
                    );
                }
                "same-name-other-machine-same-request" => {
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        &pending.name,
                        "cn-hangzhou",
                        &[
                            ("cua-machine", "m-other-machine"),
                            ("cua-request", req_token.as_str()),
                            ("cua-owner", "someone-else-owner-label"),
                        ],
                    );
                }
                "conn-region-correlated-by-name" => {
                    pending.region = "cn-beijing".into();
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        &pending.name,
                        "cn-hangzhou",
                        &[
                            ("cua-request", req_token.as_str()),
                            ("cua-owner", "someone-else-owner-label"),
                        ],
                    );
                }
                "conn-region-correlated-in-unfiltered" => {
                    pending.region = "cn-beijing".into();
                    r7_seed_vm(
                        &mut f,
                        &guard_id,
                        "renamed-elsewhere",
                        "cn-hangzhou",
                        &[
                            ("cua-request", req_token.as_str()),
                            ("cua-owner", "someone-else-owner-label"),
                        ],
                    );
                }
                _ => unreachable!(),
            }
            f.calls.clear();
        }
        r7_store_replace(&store, &before, pending.clone());

        let conn = store.connection("aliyun-ecs").unwrap().unwrap();
        let v = fix
            .api
            .verify_pending(&conn, &pending, &fix.owner)
            .await
            .unwrap();
        if expect_ownership_changed {
            assert!(
                matches!(v, PendingVerification::OwnershipChanged { .. }),
                "{case}: expected OwnershipChanged guard, got {v:?}"
            );
        } else {
            assert!(
                matches!(v, PendingVerification::Ambiguous(_)),
                "{case}: expected Ambiguous guard, got {v:?}"
            );
        }

        let swept = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, false)
            .await
            .unwrap();
        assert!(
            swept
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance" && r.action == "keep")
                && !swept.resources.iter().any(|r| r.action == "forgotten"),
            "{case}: aged guarded pending must be kept, not forgotten: {swept:?}"
        );
        assert!(
            store
                .resources()
                .unwrap()
                .iter()
                .any(|r| r.resource_type == "instance" && r.id.is_empty())
        );
        let err = fix
            .clouds()
            .disconnect("aliyun-ecs", false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unverified:"), "{case}: {err}");
        assert!(store.connection("aliyun-ecs").unwrap().is_some());
        let f = fix.s.lock().unwrap();
        assert!(
            f.instances.contains_key(&guard_id),
            "{case}: guard VM alive"
        );
        assert_eq!(f.count_calls("DeleteInstance"), 0, "{case}");
    }
}

#[tokio::test]
async fn b1_different_name_untagged_vms_never_wedge_sweeps_or_disconnects() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for legacy in [false, true] {
        for mode in [
            "manual-sweep",
            "manual-all-sweep",
            "auto-sweep-then-disconnect-false",
            "disconnect-false",
            "disconnect-true",
        ] {
            let fix = ForbiddenDeleteFixture::start().await;
            let store = cua_byoc::Store::new(fix.home.path());
            let label = format!("b1-diff-{legacy}-{mode}");
            let mut pending = r7_pending_with_own_instance_removed(&fix, &store, &label).await;
            let before = pending.clone();
            if legacy {
                pending.tags.remove("cua-request");
                pending.extra.remove("create_request");
            }
            pending.region = "cn-beijing".into();
            pending.created = model::now();
            r7_store_replace(&store, &before, pending.clone());

            let seed_orphan = matches!(
                mode,
                "manual-sweep" | "manual-all-sweep" | "auto-sweep-then-disconnect-false"
            );
            let unrelated_ids = [
                "i-origin-untagged".to_string(),
                "i-conn-untagged".to_string(),
                "i-conn-noncua".to_string(),
            ];
            {
                let mut f = fix.s.lock().unwrap();
                r7_seed_vm(
                    &mut f,
                    "i-origin-untagged",
                    "origin-unrelated-box",
                    "cn-beijing",
                    &[("env", "prod")],
                );
                r7_seed_vm(
                    &mut f,
                    "i-conn-untagged",
                    "conn-unrelated-box",
                    "cn-hangzhou",
                    &[],
                );
                r7_seed_vm(
                    &mut f,
                    "i-conn-noncua",
                    "conn-noncua-box",
                    "cn-hangzhou",
                    &[("env", "staging")],
                );
                if seed_orphan {
                    r7_seed_vm(
                        &mut f,
                        "i-orphan",
                        "expired-orphan-vm",
                        "cn-beijing",
                        &[
                            ("cua-managed", "true"),
                            ("cua-owner", fix.owner_tag.as_str()),
                            ("cua-machine", "m-b1-orphan"),
                            ("cua-expires", "1"),
                        ],
                    );
                }
                f.calls.clear();
            }

            let conn = store.connection("aliyun-ecs").unwrap().unwrap();
            let v = fix
                .api
                .verify_pending(&conn, &pending, &fix.owner)
                .await
                .unwrap();
            assert_eq!(v, PendingVerification::Absent, "{label}/{mode}: {v:?}");

            match mode {
                "manual-sweep" => {
                    let s1 = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .unwrap();
                    assert!(
                        s1.resources
                            .iter()
                            .any(|r| r.resource.id == pending.name && r.action == "keep"),
                        "{label}: {s1:?}"
                    );
                    assert!(
                        s1.resources
                            .iter()
                            .any(|r| r.resource.id == "i-orphan" && r.action == "keep")
                    );
                    assert!(!r7_no_empty_pending(&store));
                    assert!(fix.s.lock().unwrap().instances.contains_key("i-orphan"));
                }
                "manual-all-sweep" => {
                    let s1 = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, true)
                        .await
                        .unwrap();
                    assert!(
                        s1.resources
                            .iter()
                            .any(|r| r.resource.id == pending.name && r.action == "keep"),
                        "{label}: {s1:?}"
                    );
                    assert!(!r7_no_empty_pending(&store));
                    assert!(!fix.s.lock().unwrap().instances.contains_key("i-orphan"));
                }
                "auto-sweep-then-disconnect-false" => {
                    let auto = fix.clouds().auto_sweep().await.unwrap();
                    assert!(
                        !auto
                            .resources
                            .iter()
                            .any(|r| r.resource.id == "i-orphan" && r.action == "deleted")
                    );
                    assert!(fix.s.lock().unwrap().instances.contains_key("i-orphan"));
                    assert!(!r7_no_empty_pending(&store));
                    assert!(fix.clouds().disconnect("aliyun-ecs", false).await.is_err());
                    assert!(store.connection("aliyun-ecs").unwrap().is_some());
                }
                "disconnect-false" | "disconnect-true" => {
                    let delete = mode == "disconnect-true";
                    let err = fix
                        .clouds()
                        .disconnect("aliyun-ecs", delete)
                        .await
                        .unwrap_err();
                    assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                    assert!(
                        err.to_string().contains("was NOT disconnected"),
                        "{label}: {err}"
                    );
                    assert!(store.connection("aliyun-ecs").unwrap().is_some());
                    assert!(!r7_no_empty_pending(&store));
                }
                _ => unreachable!(),
            }
            {
                let f = fix.s.lock().unwrap();
                for id in &unrelated_ids {
                    assert!(
                        f.instances.contains_key(id),
                        "{label}: {id} deleted in grace"
                    );
                    assert!(
                        !r7_delete_call_ids(&f).contains(id),
                        "{label}: {id} targeted"
                    );
                }
            }

            r7_age_pending(&store, &pending);
            match mode {
                "manual-sweep" => {
                    let s2 = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .unwrap();
                    assert!(
                        s2.resources.iter().any(|r| r.resource.id == pending.name
                            && r.action == "forgotten"
                            && r.resource.state == "gone"),
                        "{label}: aged unrelated pending must be forgotten: {s2:?}"
                    );
                    assert!(r7_no_empty_pending(&store));
                    assert!(!fix.s.lock().unwrap().instances.contains_key("i-orphan"));
                    assert_eq!(
                        r7_delete_call_ids(&fix.s.lock().unwrap()),
                        vec!["i-orphan".to_string()],
                        "{label}: only orphan deleted"
                    );
                }
                "manual-all-sweep" => {
                    let _ = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, true)
                        .await
                        .unwrap();
                    assert!(r7_no_empty_pending(&store));
                    assert_eq!(
                        r7_delete_call_ids(&fix.s.lock().unwrap()),
                        vec!["i-orphan".to_string()],
                        "{label}: no extra deletes past grace"
                    );
                }
                "auto-sweep-then-disconnect-false" => {
                    let auto = fix.clouds().auto_sweep().await.unwrap();
                    assert!(
                        auto.resources
                            .iter()
                            .any(|r| r.resource.id == "i-orphan" && r.action == "deleted"),
                        "{label}: auto-sweep must unwedge orphans once unrelated VMs stop correlating: {auto:?}"
                    );
                    assert!(!fix.s.lock().unwrap().instances.contains_key("i-orphan"));
                    assert!(!r7_no_empty_pending(&store));
                    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                    assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    assert_eq!(
                        r7_delete_call_ids(&fix.s.lock().unwrap()),
                        vec!["i-orphan".to_string()]
                    );
                }
                "disconnect-false" => {
                    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                    assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                }
                "disconnect-true" => {
                    fix.clouds().disconnect("aliyun-ecs", true).await.unwrap();
                    assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    assert!(r7_no_empty_pending(&store));
                    assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                }
                _ => unreachable!(),
            }
            let f = fix.s.lock().unwrap();
            for id in &unrelated_ids {
                assert!(f.instances.contains_key(id), "{label}: {id} must survive");
                assert!(
                    !r7_delete_call_ids(&f).contains(id),
                    "{label}: DeleteInstance must never target {id}"
                );
            }
        }
    }
}

#[tokio::test]
async fn b1_same_name_untagged_residue_converges_after_grace_without_deleting_vm() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in [
        "origin-pure-untagged",
        "origin-noncua-tags",
        "conn-region-untagged",
        "origin-plus-conn-untagged",
        "legacy-same-name-untagged",
        "machine-less-pending-untagged",
    ] {
        for mode in [
            "manual-sweep",
            "manual-all-sweep",
            "auto-sweep-then-disconnect",
            "disconnect-false-direct",
            "disconnect-true-direct",
        ] {
            let fix = ForbiddenDeleteFixture::start().await;
            let store = cua_byoc::Store::new(fix.home.path());
            let label = format!("b1-same-{case}-{mode}");
            let mut pending = r7_pending_with_own_instance_removed(&fix, &store, &label).await;
            let before = pending.clone();
            if case == "legacy-same-name-untagged" {
                pending.tags.remove("cua-request");
                pending.extra.remove("create_request");
            }
            if case == "machine-less-pending-untagged" {
                pending.machine = String::new();
                pending.tags.remove("cua-machine");
            }
            if matches!(case, "conn-region-untagged" | "origin-plus-conn-untagged") {
                pending.region = "cn-beijing".into();
            }
            pending.created = model::now();
            r7_store_replace(&store, &before, pending.clone());

            let mut residue_ids: Vec<String> = Vec::new();
            {
                let mut f = fix.s.lock().unwrap();
                match case {
                    "origin-pure-untagged" | "legacy-same-name-untagged" => {
                        r7_seed_vm(&mut f, "i-residue", &pending.name, "cn-hangzhou", &[]);
                        residue_ids.push("i-residue".into());
                    }
                    "origin-noncua-tags" => {
                        r7_seed_vm(
                            &mut f,
                            "i-residue",
                            &pending.name,
                            "cn-hangzhou",
                            &[("env", "prod"), ("team", "infra")],
                        );
                        residue_ids.push("i-residue".into());
                    }
                    "conn-region-untagged" => {
                        r7_seed_vm(&mut f, "i-residue", &pending.name, "cn-hangzhou", &[]);
                        residue_ids.push("i-residue".into());
                    }
                    "origin-plus-conn-untagged" => {
                        r7_seed_vm(&mut f, "i-residue", &pending.name, "cn-beijing", &[]);
                        r7_seed_vm(
                            &mut f,
                            "i-residue-conn",
                            &pending.name,
                            "cn-hangzhou",
                            &[("env", "dev")],
                        );
                        residue_ids.push("i-residue".into());
                        residue_ids.push("i-residue-conn".into());
                    }
                    "machine-less-pending-untagged" => {
                        r7_seed_vm(&mut f, "i-residue", &pending.name, "cn-hangzhou", &[]);
                        residue_ids.push("i-residue".into());
                    }
                    _ => unreachable!(),
                }
                f.calls.clear();
            }

            let conn = store.connection("aliyun-ecs").unwrap().unwrap();
            for phase in ["grace", "aged"] {
                let v = fix
                    .api
                    .verify_pending(&conn, &pending, &fix.owner)
                    .await
                    .unwrap();
                assert!(
                    matches!(v, PendingVerification::UntaggedNameResidue { ref state } if state == "running"),
                    "{label}/{phase}: expected UntaggedNameResidue running, got {v:?}"
                );

                if phase == "grace" {
                    match mode {
                        "manual-sweep" => {
                            let s = fix
                                .clouds()
                                .sweep(Some("aliyun-ecs"), false, false)
                                .await
                                .unwrap();
                            assert!(
                                s.resources
                                    .iter()
                                    .any(|r| r.resource.id == pending.name && r.action == "keep"),
                                "{label}: grace pending must be kept: {s:?}"
                            );
                        }
                        "manual-all-sweep" => {
                            let s = fix
                                .clouds()
                                .sweep(Some("aliyun-ecs"), false, true)
                                .await
                                .unwrap();
                            assert!(
                                s.resources
                                    .iter()
                                    .any(|r| r.resource.id == pending.name && r.action == "keep"),
                                "{label}: --all grace pending must be kept: {s:?}"
                            );
                        }
                        "auto-sweep-then-disconnect" => {
                            let _ = fix.clouds().auto_sweep().await.unwrap();
                            assert!(!r7_no_empty_pending(&store));
                            let err = fix
                                .clouds()
                                .disconnect("aliyun-ecs", false)
                                .await
                                .unwrap_err();
                            assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                            assert!(err.to_string().contains("unverified:"), "{label}: {err}");
                        }
                        "disconnect-false-direct" => {
                            let err = fix
                                .clouds()
                                .disconnect("aliyun-ecs", false)
                                .await
                                .unwrap_err();
                            assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                            assert!(err.to_string().contains("unverified:"), "{label}: {err}");
                        }
                        "disconnect-true-direct" => {
                            let err = fix
                                .clouds()
                                .disconnect("aliyun-ecs", true)
                                .await
                                .unwrap_err();
                            assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                            assert!(
                                err.to_string().contains("was NOT disconnected"),
                                "{label}: {err}"
                            );
                        }
                        _ => unreachable!(),
                    }
                    assert!(
                        !r7_no_empty_pending(&store),
                        "{label}: pending kept in grace"
                    );
                    assert!(store.connection("aliyun-ecs").unwrap().is_some());

                    pending = r7_age_pending(&store, &pending);
                    continue;
                }

                match mode {
                    "manual-sweep" => {
                        let s = fix
                            .clouds()
                            .sweep(Some("aliyun-ecs"), false, false)
                            .await
                            .unwrap();
                        assert!(
                            s.resources.iter().any(|r| r.resource.id == pending.name
                                && r.action == "forgotten"
                                && r.resource.state == "gone"),
                            "{label}: aged untagged residue pending must be forgotten: {s:?}"
                        );
                        assert!(r7_no_empty_pending(&store));
                    }
                    "manual-all-sweep" => {
                        let _ = fix
                            .clouds()
                            .sweep(Some("aliyun-ecs"), false, true)
                            .await
                            .unwrap();
                        assert!(r7_no_empty_pending(&store));
                    }
                    "auto-sweep-then-disconnect" => {
                        let _ = fix.clouds().auto_sweep().await.unwrap();
                        assert!(
                            !r7_no_empty_pending(&store),
                            "{label}: auto-sweep never forgets local records"
                        );
                        fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                        assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    }
                    "disconnect-false-direct" => {
                        fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                        assert!(store.connection("aliyun-ecs").unwrap().is_none());
                    }
                    "disconnect-true-direct" => {
                        fix.clouds().disconnect("aliyun-ecs", true).await.unwrap();
                        assert!(store.connection("aliyun-ecs").unwrap().is_none());
                        assert!(r7_no_empty_pending(&store));
                    }
                    _ => unreachable!(),
                }
            }

            let f = fix.s.lock().unwrap();
            assert_eq!(
                f.count_calls("DeleteInstance"),
                0,
                "{label}: untagged residue VMs never authorize DeleteInstance"
            );
            assert!(r7_delete_call_ids(&f).is_empty(), "{label}");
            for id in &residue_ids {
                assert!(
                    f.instances.contains_key(id),
                    "{label}: {id} must remain running"
                );
            }
        }
    }
}

#[tokio::test]
async fn b2_exact_match_beats_same_name_untagged_and_foreign_rows() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for collision in [
        "untagged-same-name",
        "foreign-and-no-machine-same-name",
        "all-collisions-combined",
    ] {
        for mode in [
            "manual-all",
            "manual-nonall",
            "auto-sweep-then-disconnect-false",
            "disconnect-false-then-true",
        ] {
            let fix = ForbiddenDeleteFixture::start().await;
            let store = cua_byoc::Store::new(fix.home.path());
            let label = format!("b2-single-{collision}-{mode}");
            let pending = r7_pending_with_own_instance_removed(&fix, &store, &label).await;
            let machine = pending.tags.get("cua-machine").cloned().unwrap();
            let req_token = pending.tags.get("cua-request").cloned().unwrap();
            assert_eq!(machine, pending.machine);

            let mut collision_ids: Vec<String> = Vec::new();
            {
                let mut f = fix.s.lock().unwrap();
                let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
                r7_seed_vm_in_zone(
                    &mut f,
                    "i-ours",
                    &pending.name,
                    "cn-hangzhou",
                    "cn-hangzhou-h",
                    &owned,
                );
                match collision {
                    "untagged-same-name" => {
                        r7_seed_vm(&mut f, "i-untagged-twin", &pending.name, "cn-hangzhou", &[]);
                        r7_seed_vm(
                            &mut f,
                            "i-untagged-other",
                            "unrelated-name",
                            "cn-hangzhou",
                            &[("env", "prod")],
                        );
                        collision_ids.extend(["i-untagged-twin".into(), "i-untagged-other".into()]);
                    }
                    "foreign-and-no-machine-same-name" => {
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-cua",
                            &pending.name,
                            "cn-hangzhou",
                            &[
                                ("cua-managed", "true"),
                                ("cua-owner", "someone-else-owner-label"),
                                ("cua-machine", "m-foreign"),
                                ("cua-request", "req-foreign"),
                            ],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-req-untagged",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-request", "req-other-create")],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-other-machine",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-machine", "m-other"), ("cua-request", "req-other-2")],
                        );
                        collision_ids.extend([
                            "i-foreign-cua".into(),
                            "i-foreign-req-untagged".into(),
                            "i-other-machine".into(),
                        ]);
                    }
                    "all-collisions-combined" => {
                        r7_seed_vm(&mut f, "i-untagged-twin", &pending.name, "cn-hangzhou", &[]);
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-owner-untagged",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-owner", "someone-else-owner-label")],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-foreign-req-untagged",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-request", "req-other-create")],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-other-machine",
                            &pending.name,
                            "cn-hangzhou",
                            &[("cua-machine", "m-other"), ("cua-request", "req-other-2")],
                        );
                        r7_seed_vm(
                            &mut f,
                            "i-untagged-other",
                            "unrelated-name",
                            "cn-hangzhou",
                            &[],
                        );
                        collision_ids.extend([
                            "i-untagged-twin".into(),
                            "i-foreign-owner-untagged".into(),
                            "i-foreign-req-untagged".into(),
                            "i-other-machine".into(),
                            "i-untagged-other".into(),
                        ]);
                    }
                    _ => unreachable!(),
                }
                f.calls.clear();
            }

            let conn = store.connection("aliyun-ecs").unwrap().unwrap();
            match fix
                .api
                .verify_pending(&conn, &pending, &fix.owner)
                .await
                .unwrap()
            {
                PendingVerification::Owned(found) => assert_eq!(found.id, "i-ours"),
                other => panic!("{label}: expected exact Owned match, got {other:?}"),
            }

            match mode {
                "manual-all" => {
                    let dry = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), true, true)
                        .await
                        .unwrap();
                    assert!(dry.dry_run);
                    assert!(
                        dry.resources
                            .iter()
                            .any(|r| r.resource.id == "i-ours" && r.action == "delete"),
                        "{label}: dry-run must select i-ours: {dry:?}"
                    );
                    assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                    assert!(fix.s.lock().unwrap().instances.contains_key("i-ours"));
                    assert!(!r7_no_empty_pending(&store));

                    let s = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, true)
                        .await
                        .unwrap();
                    assert!(
                        s.resources
                            .iter()
                            .any(|r| r.resource.id == "i-ours" && r.action == "deleted"),
                        "{label}: --all must delete i-ours despite untagged name collision: {s:?}"
                    );
                    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                }
                "manual-nonall" => {
                    let s = fix
                        .clouds()
                        .sweep(Some("aliyun-ecs"), false, false)
                        .await
                        .unwrap();
                    assert!(
                        s.resources
                            .iter()
                            .any(|r| r.resource.id == "i-ours" && r.action == "deleted"),
                        "{label}: non-all failed-create sweep must delete i-ours: {s:?}"
                    );
                    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                }
                "auto-sweep-then-disconnect-false" => {
                    let auto = fix.clouds().auto_sweep().await.unwrap();
                    assert!(
                        auto.resources
                            .iter()
                            .any(|r| r.resource.id == "i-ours" && r.action == "deleted"),
                        "{label}: auto-sweep must delete i-ours: {auto:?}"
                    );
                    fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
                }
                "disconnect-false-then-true" => {
                    let err = fix
                        .clouds()
                        .disconnect("aliyun-ecs", false)
                        .await
                        .unwrap_err();
                    assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                    assert!(
                        err.to_string().contains("was NOT disconnected"),
                        "{label}: {err}"
                    );
                    assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                    assert!(fix.s.lock().unwrap().instances.contains_key("i-ours"));

                    fix.clouds().disconnect("aliyun-ecs", true).await.unwrap();
                }
                _ => unreachable!(),
            }

            assert!(store.connection("aliyun-ecs").unwrap().is_none(), "{label}");
            assert!(
                store
                    .resources()
                    .unwrap()
                    .iter()
                    .all(|r| r.resource_type != "instance"),
                "{label}: no instance rows left in store"
            );
            let f = fix.s.lock().unwrap();
            assert!(
                !f.instances.contains_key("i-ours"),
                "{label}: i-ours deleted"
            );
            assert_eq!(
                r7_delete_call_ids(&f),
                vec!["i-ours".to_string()],
                "{label}: only i-ours may ever receive DeleteInstance"
            );
            for id in &collision_ids {
                assert!(f.instances.contains_key(id), "{label}: {id} must survive");
            }
        }
    }
}

#[tokio::test]
async fn b2_exact_match_ownership_loss_and_request_mismatch_never_delete() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for case in ["owner-lost-single", "machine-match-request-mismatch"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let pending =
            r7_pending_with_own_instance_removed(&fix, &store, &format!("b2-neg-{case}")).await;
        let machine = pending.tags.get("cua-machine").cloned().unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            if case == "owner-lost-single" {
                r7_seed_vm(
                    &mut f,
                    "i-not-ours",
                    &pending.name,
                    "cn-hangzhou",
                    &[
                        ("cua-machine", machine.as_str()),
                        ("cua-request", req_token.as_str()),
                    ],
                );
            } else {
                r7_seed_vm(
                    &mut f,
                    "i-not-ours",
                    &pending.name,
                    "cn-hangzhou",
                    &[
                        ("cua-managed", "true"),
                        ("cua-owner", fix.owner_tag.as_str()),
                        ("cua-machine", machine.as_str()),
                        ("cua-request", "req-other-create"),
                    ],
                );
            }
            f.calls.clear();
        }
        let pending = r7_age_pending(&store, &pending);
        let conn = store.connection("aliyun-ecs").unwrap().unwrap();
        let v = fix
            .api
            .verify_pending(&conn, &pending, &fix.owner)
            .await
            .unwrap();
        if case == "owner-lost-single" {
            assert!(
                matches!(v, PendingVerification::OwnershipChanged { .. }),
                "{case}: {v:?}"
            );
        } else {
            assert!(
                matches!(v, PendingVerification::Ambiguous(_)),
                "{case}: {v:?}"
            );
        }

        let s_all = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, true)
            .await
            .unwrap();
        assert!(
            !s_all
                .resources
                .iter()
                .any(|r| r.resource.resource_type == "instance"
                    && (r.action == "deleted" || r.action == "forgotten")),
            "{case}: no instance deleted or forgotten: {s_all:?}"
        );
        let _ = fix.clouds().auto_sweep().await.unwrap();
        for delete in [false, true] {
            let err = fix
                .clouds()
                .disconnect("aliyun-ecs", delete)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Cloud(_)), "{case}: {err}");
            assert!(
                err.to_string().contains("was NOT disconnected"),
                "{case}: {err}"
            );
        }
        let f = fix.s.lock().unwrap();
        assert!(
            f.instances.contains_key("i-not-ours"),
            "{case}: VM survives"
        );
        assert!(
            r7_delete_call_ids(&f).is_empty(),
            "{case}: zero DeleteInstance"
        );
        assert!(!r7_no_empty_pending(&store), "{case}: pending record kept");
        assert!(store.connection("aliyun-ecs").unwrap().is_some());
    }
}

#[tokio::test]
async fn b2_multi_zone_exact_duplicates_and_guards() {
    use cua_byoc::api::PendingVerification;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    // 1. Positively owned multi-zone duplicates are all deleted across modes,
    //    while same-name untagged/foreign rows stay untouched.
    for mode in [
        "manual-all",
        "manual-nonall",
        "auto-sweep-then-disconnect-false",
        "disconnect-false-then-true",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let label = format!("b2-multi-{mode}");
        let pending = r7_pending_with_own_instance_removed(&fix, &store, &label).await;
        let machine = pending.tags.get("cua-machine").cloned().unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        let zones: &[&str] = if mode == "manual-all" {
            &["cn-hangzhou-h", "cn-hangzhou-i", "cn-hangzhou-j"]
        } else {
            &["cn-hangzhou-h", "cn-hangzhou-i"]
        };
        let mut expected_dup_ids: Vec<String> = Vec::new();
        {
            let mut f = fix.s.lock().unwrap();
            let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
            for (i, z) in zones.iter().enumerate() {
                let id = format!("i-dup-z{i}");
                r7_seed_vm_in_zone(&mut f, &id, &pending.name, "cn-hangzhou", z, &owned);
                expected_dup_ids.push(id);
            }
            r7_seed_vm(&mut f, "i-untagged-twin", &pending.name, "cn-hangzhou", &[]);
            r7_seed_vm(
                &mut f,
                "i-foreign-twin",
                &pending.name,
                "cn-hangzhou",
                &[("cua-request", "req-foreign-twin")],
            );
            f.calls.clear();
        }
        expected_dup_ids.sort();

        let conn = store.connection("aliyun-ecs").unwrap().unwrap();
        match fix
            .api
            .verify_pending(&conn, &pending, &fix.owner)
            .await
            .unwrap()
        {
            PendingVerification::OwnedMany(found) => {
                let got: Vec<String> = found.into_iter().map(|r| r.id).collect();
                assert_eq!(got, expected_dup_ids, "{label}");
            }
            other => panic!("{label}: expected OwnedMany, got {other:?}"),
        }

        match mode {
            "manual-all" => {
                let dry = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), true, true)
                    .await
                    .unwrap();
                for id in &expected_dup_ids {
                    assert!(
                        dry.resources
                            .iter()
                            .any(|r| &r.resource.id == id && r.action == "delete"),
                        "{label}: dry-run selects {id}: {dry:?}"
                    );
                }
                assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                assert!(!r7_no_empty_pending(&store));

                let s = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, true)
                    .await
                    .unwrap();
                for id in &expected_dup_ids {
                    assert!(
                        s.resources
                            .iter()
                            .any(|r| &r.resource.id == id && r.action == "deleted"),
                        "{label}: --all deletes every duplicate: {s:?}"
                    );
                }
            }
            "manual-nonall" => {
                let s = fix
                    .clouds()
                    .sweep(Some("aliyun-ecs"), false, false)
                    .await
                    .unwrap();
                for id in &expected_dup_ids {
                    assert!(
                        s.resources
                            .iter()
                            .any(|r| &r.resource.id == id && r.action == "deleted"),
                        "{label}: non-all deletes every duplicate: {s:?}"
                    );
                }
            }
            "auto-sweep-then-disconnect-false" => {
                let auto = fix.clouds().auto_sweep().await.unwrap();
                for id in &expected_dup_ids {
                    assert!(
                        auto.resources
                            .iter()
                            .any(|r| &r.resource.id == id && r.action == "deleted"),
                        "{label}: auto-sweep deletes every duplicate: {auto:?}"
                    );
                }
            }
            "disconnect-false-then-true" => {
                let err = fix
                    .clouds()
                    .disconnect("aliyun-ecs", false)
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::Cloud(_)), "{label}: {err}");
                assert!(
                    err.to_string().contains("was NOT disconnected"),
                    "{label}: {err}"
                );
                assert!(r7_delete_call_ids(&fix.s.lock().unwrap()).is_empty());
                fix.clouds().disconnect("aliyun-ecs", true).await.unwrap();
            }
            _ => unreachable!(),
        }

        {
            let f = fix.s.lock().unwrap();
            assert_eq!(
                r7_delete_call_ids(&f),
                expected_dup_ids,
                "{label}: every owned duplicate deleted exactly once and nothing else"
            );
            for id in &expected_dup_ids {
                assert!(!f.instances.contains_key(id), "{label}: {id} deleted");
            }
            assert!(f.instances.contains_key("i-untagged-twin"));
            assert!(f.instances.contains_key("i-foreign-twin"));
        }
        assert!(
            store
                .resources()
                .unwrap()
                .iter()
                .all(|r| r.resource_type != "instance"),
            "{label}: store instance rows cleaned up"
        );
        if store.connection("aliyun-ecs").unwrap().is_some() {
            fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
            assert!(store.connection("aliyun-ecs").unwrap().is_none());
        }
    }

    // 2. Same-zone or empty-zone duplicates stay Ambiguous and are never deleted.
    for (case, z0, z1) in [
        ("same-zone", "cn-hangzhou-h", "cn-hangzhou-h"),
        ("empty-zone", "", ""),
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let mut pending =
            r7_pending_with_own_instance_removed(&fix, &store, &format!("b2-{case}")).await;
        let machine = pending.tags.get("cua-machine").cloned().unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
            r7_seed_vm_in_zone(&mut f, "i-dup-z0", &pending.name, "cn-hangzhou", z0, &owned);
            r7_seed_vm_in_zone(&mut f, "i-dup-z1", &pending.name, "cn-hangzhou", z1, &owned);
            r7_seed_vm(&mut f, "i-untagged-twin", &pending.name, "cn-hangzhou", &[]);
            f.calls.clear();
        }
        pending = r7_age_pending(&store, &pending);
        let conn = store.connection("aliyun-ecs").unwrap().unwrap();
        let v = fix
            .api
            .verify_pending(&conn, &pending, &fix.owner)
            .await
            .unwrap();
        assert!(
            matches!(v, PendingVerification::Ambiguous(_)),
            "{case}: {v:?}"
        );

        for all in [false, true] {
            let s = fix
                .clouds()
                .sweep(Some("aliyun-ecs"), false, all)
                .await
                .unwrap();
            for id in ["i-dup-z0", "i-dup-z1"] {
                let item = s
                    .resources
                    .iter()
                    .find(|r| r.resource.id == id)
                    .unwrap_or_else(|| panic!("{case}: missing sweep item for {id}: {s:?}"));
                assert_eq!(item.action, "keep", "{case}/{all}");
                assert!(
                    item.reason.contains("ambiguous match with pending record"),
                    "{case}: exact refusal reason, got {}",
                    item.reason
                );
            }
            assert!(
                !s.resources
                    .iter()
                    .any(|r| r.action == "deleted" || r.action == "forgotten")
            );
        }
        let _ = fix.clouds().auto_sweep().await.unwrap();
        for delete in [false, true] {
            let err = fix
                .clouds()
                .disconnect("aliyun-ecs", delete)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Cloud(_)), "{case}: {err}");
            assert!(
                err.to_string().contains("was NOT disconnected"),
                "{case}: {err}"
            );
        }
        let f = fix.s.lock().unwrap();
        assert!(r7_delete_call_ids(&f).is_empty(), "{case}");
        for id in ["i-dup-z0", "i-dup-z1", "i-untagged-twin"] {
            assert!(f.instances.contains_key(id), "{case}: {id} survives");
        }
        assert!(!r7_no_empty_pending(&store));
        assert!(store.connection("aliyun-ecs").unwrap().is_some());
    }

    // 3. OwnedMany negative guards: never batch-delete on partial ownership,
    //    machine/request conflicts, or legacy pending without request token.
    for case in [
        "one-owner-lost",
        "machine-conflict",
        "legacy-pending-no-request-token",
    ] {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let mut pending =
            r7_pending_with_own_instance_removed(&fix, &store, &format!("b2-guard-{case}")).await;
        let machine = pending.tags.get("cua-machine").cloned().unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        let before = pending.clone();
        if case == "legacy-pending-no-request-token" {
            pending.tags.remove("cua-request");
            pending.extra.remove("create_request");
        }
        pending.created = 1;
        r7_store_replace(&store, &before, pending.clone());

        let dup_ids: Vec<String> = vec!["i-dup-z0".into(), "i-dup-z1".into()];
        {
            let mut f = fix.s.lock().unwrap();
            match case {
                "one-owner-lost" => {
                    let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
                    r7_seed_vm_in_zone(
                        &mut f,
                        "i-dup-z0",
                        &pending.name,
                        "cn-hangzhou",
                        "cn-hangzhou-h",
                        &owned,
                    );
                    r7_seed_vm_in_zone(
                        &mut f,
                        "i-dup-z1",
                        &pending.name,
                        "cn-hangzhou",
                        "cn-hangzhou-i",
                        &[
                            ("cua-managed", "true"),
                            ("cua-machine", machine.as_str()),
                            ("cua-request", req_token.as_str()),
                        ],
                    );
                }
                "machine-conflict" => {
                    let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
                    r7_seed_vm_in_zone(
                        &mut f,
                        "i-dup-z0",
                        &pending.name,
                        "cn-hangzhou",
                        "cn-hangzhou-h",
                        &owned,
                    );
                    r7_seed_vm_in_zone(
                        &mut f,
                        "i-dup-z1",
                        &pending.name,
                        "cn-hangzhou",
                        "cn-hangzhou-i",
                        &[
                            ("cua-managed", "true"),
                            ("cua-owner", "someone-else-owner-label"),
                            ("cua-machine", machine.as_str()),
                            ("cua-request", "req-conflicting-token"),
                        ],
                    );
                }
                "legacy-pending-no-request-token" => {
                    for (i, z) in ["cn-hangzhou-h", "cn-hangzhou-i"].iter().enumerate() {
                        let req = format!("req-zone-{i}");
                        let owned = r7_owned_tags(&machine, &req, &fix.owner_tag);
                        r7_seed_vm_in_zone(
                            &mut f,
                            &dup_ids[i],
                            &pending.name,
                            "cn-hangzhou",
                            z,
                            &owned,
                        );
                    }
                }
                _ => unreachable!(),
            }
            f.calls.clear();
        }

        let conn = store.connection("aliyun-ecs").unwrap().unwrap();
        let v = fix
            .api
            .verify_pending(&conn, &pending, &fix.owner)
            .await
            .unwrap();
        assert!(
            matches!(v, PendingVerification::Ambiguous(_)),
            "{case}: {v:?}"
        );

        let s = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, true)
            .await
            .unwrap();
        assert!(
            !s.resources
                .iter()
                .any(|r| r.action == "deleted" || r.action == "forgotten"),
            "{case}: nothing deleted or forgotten: {s:?}"
        );
        for delete in [false, true] {
            let err = fix
                .clouds()
                .disconnect("aliyun-ecs", delete)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Cloud(_)), "{case}: {err}");
            assert!(
                err.to_string().contains("was NOT disconnected"),
                "{case}: {err}"
            );
        }
        let f = fix.s.lock().unwrap();
        assert!(
            r7_delete_call_ids(&f).is_empty(),
            "{case}: zero DeleteInstance"
        );
        for id in &dup_ids {
            assert!(f.instances.contains_key(id), "{case}: {id} survives");
        }
        assert!(!r7_no_empty_pending(&store), "{case}: pending kept");
        assert!(store.connection("aliyun-ecs").unwrap().is_some());
    }

    // 4. Partial group delete failure keeps the empty-ID pending record and
    //    converges on retry without touching the untagged twin.
    {
        let fix = ForbiddenDeleteFixture::start().await;
        let store = cua_byoc::Store::new(fix.home.path());
        let pending = r7_pending_with_own_instance_removed(&fix, &store, "b2-partial-group").await;
        let machine = pending.tags.get("cua-machine").cloned().unwrap();
        let req_token = pending.tags.get("cua-request").cloned().unwrap();
        {
            let mut f = fix.s.lock().unwrap();
            let owned = r7_owned_tags(&machine, &req_token, &fix.owner_tag);
            r7_seed_vm_in_zone(
                &mut f,
                "i-dup-z0",
                &pending.name,
                "cn-hangzhou",
                "cn-hangzhou-h",
                &owned,
            );
            r7_seed_vm_in_zone(
                &mut f,
                "i-dup-z1",
                &pending.name,
                "cn-hangzhou",
                "cn-hangzhou-i",
                &owned,
            );
            r7_seed_vm(&mut f, "i-untagged-twin", &pending.name, "cn-hangzhou", &[]);
        }
        r7_age_pending(&store, &pending);
        {
            let mut f = fix.s.lock().unwrap();
            f.delete_instance_error = Some((
                400,
                "OperationFailed.FixturePartial".into(),
                "injected partial delete".into(),
            ));
            let weak = Arc::downgrade(&fix.s);
            f.on_delete_error = Some(Arc::new(move |_id| {
                if let Some(s) = weak.upgrade() {
                    let mut f = s.lock().unwrap();
                    f.delete_instance_error = None;
                    f.on_delete_error = None;
                }
            }));
            f.calls.clear();
        }

        let s1 = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, true)
            .await
            .unwrap();
        let dup_items: Vec<_> = s1
            .resources
            .iter()
            .filter(|r| r.resource.id == "i-dup-z0" || r.resource.id == "i-dup-z1")
            .collect();
        assert_eq!(dup_items.len(), 2, "{s1:?}");
        assert_eq!(
            dup_items.iter().filter(|r| r.action == "failed").count(),
            1,
            "{s1:?}"
        );
        assert_eq!(
            dup_items.iter().filter(|r| r.action == "deleted").count(),
            1,
            "{s1:?}"
        );
        {
            let f = fix.s.lock().unwrap();
            assert_eq!(
                r7_delete_call_ids(&f),
                vec!["i-dup-z0".to_string(), "i-dup-z1".to_string()],
                "first pass attempts both duplicates"
            );
            let remaining_dups = ["i-dup-z0", "i-dup-z1"]
                .iter()
                .filter(|id| f.instances.contains_key(**id))
                .count();
            assert_eq!(
                remaining_dups, 1,
                "exactly one duplicate survives failed pass"
            );
            assert!(f.instances.contains_key("i-untagged-twin"));
        }
        assert!(
            !r7_no_empty_pending(&store),
            "pending record must survive incomplete duplicate group deletion"
        );

        let _ = fix
            .clouds()
            .sweep(Some("aliyun-ecs"), false, true)
            .await
            .unwrap();
        {
            let f = fix.s.lock().unwrap();
            assert_eq!(f.instances.len(), 1, "only untagged twin remains in cloud");
            assert!(f.instances.contains_key("i-untagged-twin"));
            let attempted: std::collections::BTreeSet<String> =
                r7_delete_call_ids(&f).into_iter().collect();
            let expected: std::collections::BTreeSet<String> =
                ["i-dup-z0".to_string(), "i-dup-z1".to_string()]
                    .into_iter()
                    .collect();
            assert_eq!(attempted, expected, "untagged twin never targeted");
        }
        assert!(r7_no_empty_pending(&store));
        fix.clouds().disconnect("aliyun-ecs", false).await.unwrap();
        assert!(
            fix.s
                .lock()
                .unwrap()
                .instances
                .contains_key("i-untagged-twin")
        );
    }
}

#[tokio::test]
async fn b2_multi_zone_duplicates_rollback_deletes_all_and_forgets_pending() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    let fix = ForbiddenDeleteFixture::start().await;
    let store = cua_byoc::Store::new(fix.home.path());
    let first_id = Arc::new(std::sync::Mutex::new(None::<String>));
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.omit_run_instance_ids = true;
        let weak = Arc::downgrade(&fix.s);
        let first_cb = first_id.clone();
        f.on_run_instance = Some(Arc::new(move |id, _params| {
            if let Some(s) = weak.upgrade() {
                let mut f = s.lock().unwrap();
                if let Some(inst) = f.instances.get_mut(id) {
                    inst.zone_id = "cn-hangzhou-h".into();
                }
                if let Some(orig) = f.instances.get(id).cloned() {
                    let mut dup_b = orig.clone();
                    dup_b.instance_id = "i-rollback-dup-b".into();
                    dup_b.zone_id = "cn-hangzhou-i".into();
                    f.instances.insert(dup_b.instance_id.clone(), dup_b);
                    let mut untagged = orig;
                    untagged.instance_id = "i-rollback-untagged".into();
                    untagged.zone_id = "cn-hangzhou-j".into();
                    untagged.tags = BTreeMap::new();
                    f.instances.insert(untagged.instance_id.clone(), untagged);
                }
            }
            *first_cb.lock().unwrap() = Some(id.to_string());
        }));
    }

    assert!(
        fix.sbx
            .create(windows_options("b2-rollback-multi"))
            .await
            .is_err()
    );
    let first = first_id.lock().unwrap().clone().unwrap();
    let mut expected_deleted = vec![first.clone(), "i-rollback-dup-b".to_string()];
    expected_deleted.sort();
    {
        let f = fix.s.lock().unwrap();
        assert!(
            !f.instances.contains_key(&first),
            "first owned duplicate deleted by rollback"
        );
        assert!(
            !f.instances.contains_key("i-rollback-dup-b"),
            "second owned duplicate deleted by rollback"
        );
        assert!(
            f.instances.contains_key("i-rollback-untagged"),
            "untagged same-name VM must survive rollback"
        );
        assert_eq!(
            f.instances.len(),
            1,
            "only untagged VM remains in f.instances"
        );
        assert_eq!(
            r7_delete_call_ids(&f),
            expected_deleted,
            "rollback DeleteInstance targets only the two positively owned duplicates"
        );
    }
    assert!(
        store
            .resources()
            .unwrap()
            .iter()
            .all(|r| r.resource_type != "instance"),
        "rollback must forget the empty-ID pending and concrete cleanup rows when all duplicates settle"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum R7PersistFault {
    MalformedSandboxJson,
    ForeignSandboxBinding,
    PreExistingConcreteRow,
    TmpDirOnPersist,
    TmpDirAfterOnline,
    RollbackDeleteFails,
}

struct R7PersistCtl {
    fault: R7PersistFault,
    home: std::path::PathBuf,
    tmp_dir: std::path::PathBuf,
    malformed_path: std::path::PathBuf,
    malformed_bytes: Vec<u8>,
    binding_path: std::path::PathBuf,
    binding_bytes: Vec<u8>,
    allocated_id: Option<String>,
    mid_env: Option<(String, Option<String>)>,
    tmp_fault_armed: bool,
    fault_injected: bool,
    delete_healed: bool,
    failed_delete_attempts: usize,
}

struct R7PersistFixture {
    home: tempfile::TempDir,
    sbx: Sandboxes,
    s: S,
    ctl: Arc<std::sync::Mutex<R7PersistCtl>>,
    store: cua_byoc::Store,
    _relay: Arc<FakeRelay>,
    _mock_spacesd: MockServer,
}

fn r7_decode_ps_put(script: &str, name: &str) -> Option<String> {
    let put_t = format!("'{name}') @'\n");
    if let Some(idx) = script.find(&put_t) {
        let rest = &script[idx + put_t.len()..];
        let end = rest.find("\n'@")?;
        return Some(rest[..end].to_string());
    }
    let needle = format!("'{name}') '");
    let idx = script.find(&needle)? + needle.len();
    let rest = &script[idx..];
    let end = rest.find('\'')?;
    Some(decode_b64_str(&rest[..end]))
}

fn r7_probe_open_dir_err_kind(home: &std::path::Path) -> std::io::ErrorKind {
    let probe_parent = home.join("probe-open-dir");
    std::fs::create_dir_all(&probe_parent).unwrap();
    let probe_dir = probe_parent.join("target-dir");
    std::fs::create_dir(&probe_dir).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe_dir)
        .unwrap_err()
        .kind()
}

fn r7_provider_create(name: &str) -> cua_sandbox_core::ProviderCreate {
    cua_sandbox_core::ProviderCreate {
        name: name.into(),
        image: cua_sandbox_core::ProviderImage {
            reference: "windows".into(),
            pinned_ref: "windows".into(),
            digest: String::new(),
            kind: cua_sandbox_core::RunKind::Vm,
            arch: "amd64".into(),
            spacesd: Some(true),
        },
        os: "windows".into(),
        cpus: 4,
        memory_mb: 8192,
        env: Default::default(),
        command: None,
        ports: vec![],
        ttl: None,
        labels: Default::default(),
        registry_credentials: None,
        timeout: Duration::from_secs(60),
        runtime: cua_sandbox_core::placement::Runtime::Auto,
        gpu: None,
        egress: Default::default(),
        no_network: false,
        protect: false,
        disk_gb: Some(100),
        cloud_image_id: None,
        instance_type: None,
    }
}

async fn r7_persist_fixture(fault: R7PersistFault) -> R7PersistFixture {
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use cua_byoc::testing::fake_aliyun::dispatch_locked;

    let home = tempfile::tempdir().unwrap();
    let store = cua_byoc::Store::new(home.path());
    let sp = store.path();
    let tmp_dir = sp.parent().unwrap().join(format!(
        ".{}.{}.tmp",
        sp.file_name().unwrap().to_str().unwrap(),
        std::process::id()
    ));
    let sandboxes_dir = home.path().join("sandboxes");
    let malformed_path = sandboxes_dir.join("zz-unrelated-broken.json");
    let malformed_bytes = b"{ this is not valid sandbox json".to_vec();
    let binding_path = sandboxes_dir.join("other-local-sandbox.json");
    let binding_bytes = json!({
        "name": "other-local-sandbox",
        "contrib_provider": "aliyun-ecs",
        "contrib_id": "PLACEHOLDER",
    })
    .to_string();

    let s: S = Arc::default();
    {
        let mut f = s.lock().unwrap();
        f.add_image(FakeImage {
            image_id: "m-2zeeqpoalo73r1psdqjb".into(),
            image_name: "siren-chrome-win11".into(),
            owner_alias: "self".into(),
            os_type: "windows".into(),
            arch: "x86_64".into(),
            status: "Available".into(),
            creation_time: "2026-10-31T17:14:23Z".into(),
            size_gb: 100,
            ..Default::default()
        });
    }

    let static_mode = fault == R7PersistFault::TmpDirAfterOnline;
    let relay = Arc::new(FakeRelay::start().await);
    let static_tok = "r7-static-grace-token";
    relay.add_static_token(static_tok);
    if static_mode {
        relay.set_account_auth(false);
    } else {
        relay.add_account("acct-tok", "user-1", Some("ada@example.com"));
    }
    let mock_spacesd = MockServer::start(MockAuth::default()).await;
    let mock_url = mock_spacesd.url();

    let ctl = Arc::new(std::sync::Mutex::new(R7PersistCtl {
        fault,
        home: home.path().to_path_buf(),
        tmp_dir: tmp_dir.clone(),
        malformed_path: malformed_path.clone(),
        malformed_bytes: malformed_bytes.clone(),
        binding_path: binding_path.clone(),
        binding_bytes: binding_bytes.into_bytes(),
        allocated_id: None,
        mid_env: None,
        tmp_fault_armed: false,
        fault_injected: false,
        delete_healed: false,
        failed_delete_attempts: 0,
    }));

    let s_proxy = s.clone();
    let ctl_proxy = ctl.clone();
    let relay_hook = relay.clone();
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let s_proxy = s_proxy.clone();
            let ctl_proxy = ctl_proxy.clone();
            let relay_hook = relay_hook.clone();
            let mock_url = mock_url.clone();
            async move {
                let mut params: BTreeMap<String, String> = uri
                    .query()
                    .map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned())
                    .into_iter()
                    .flatten()
                    .collect();
                for (k, v) in url::form_urlencoded::parse(&body).into_owned() {
                    params.insert(k, v);
                }
                let action = headers
                    .get("x-acs-action")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .or_else(|| params.get("Action").cloned())
                    .unwrap_or_default();
                let is_dry = params.get("DryRun").map(String::as_str) == Some("true")
                    || String::from_utf8_lossy(&body).contains("DryRun=true")
                    || uri.query().is_some_and(|q| q.contains("DryRun=true"));

                // RollbackDeleteFails: reject DeleteInstance with HTTP 500 until healed.
                {
                    let mut c = ctl_proxy.lock().unwrap();
                    if c.fault == R7PersistFault::RollbackDeleteFails
                        && action == "DeleteInstance"
                        && !c.delete_healed
                    {
                        c.failed_delete_attempts += 1;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(json!({
                                "Code": "InternalError",
                                "Message": "injected rollback delete outage",
                                "RequestId": "r7-del-500"
                            })),
                        )
                            .into_response();
                    }
                }

                let before_keys: std::collections::BTreeSet<String> = if action == "RunInstances" {
                    s_proxy.lock().unwrap().instances.keys().cloned().collect()
                } else {
                    Default::default()
                };
                let (resp, hooks) = {
                    let mut f = s_proxy.lock().unwrap();
                    dispatch_locked(&mut f, &method, &uri, &headers, &body)
                };
                hooks.fire();

                // Heal tmp directory fault only AFTER DeleteInstance already ran.
                if action == "DeleteInstance" && resp.status().is_success() {
                    let c = ctl_proxy.lock().unwrap();
                    if c.tmp_fault_armed && c.tmp_dir.is_dir() {
                        let _ = std::fs::remove_dir(&c.tmp_dir);
                    }
                }

                if action == "RunInstances" && !is_dry && resp.status().is_success() {
                    let new_id = {
                        let f = s_proxy.lock().unwrap();
                        f.instances
                            .keys()
                            .find(|k| !before_keys.contains(*k))
                            .cloned()
                    };
                    if let Some(new_id) = new_id {
                        let mut mid = None;
                        for i in 1..=20 {
                            if params.get(&format!("Tag.{i}.Key")).map(String::as_str)
                                == Some(model::tag::MACHINE)
                            {
                                mid = params.get(&format!("Tag.{i}.Value")).cloned();
                            }
                        }
                        let ud = decode_b64_str(
                            params.get("UserData").map(String::as_str).unwrap_or(""),
                        );
                        let env_tok = r7_decode_ps_put(&ud, "env-token");
                        let mid = mid.unwrap();

                        enum RunPost {
                            None,
                            Malformed,
                            Binding,
                            Preexisting,
                            TmpDir,
                        }
                        let post = {
                            let mut c = ctl_proxy.lock().unwrap();
                            c.allocated_id = Some(new_id.clone());
                            c.mid_env = Some((mid.clone(), env_tok));
                            if c.fault_injected || c.fault == R7PersistFault::TmpDirAfterOnline {
                                RunPost::None
                            } else {
                                c.fault_injected = true;
                                match c.fault {
                                    R7PersistFault::MalformedSandboxJson
                                    | R7PersistFault::RollbackDeleteFails => RunPost::Malformed,
                                    R7PersistFault::ForeignSandboxBinding => {
                                        let content = json!({
                                            "name": "other-local-sandbox",
                                            "contrib_provider": "aliyun-ecs",
                                            "contrib_id": new_id,
                                        })
                                        .to_string();
                                        c.binding_bytes = content.into_bytes();
                                        RunPost::Binding
                                    }
                                    R7PersistFault::PreExistingConcreteRow => RunPost::Preexisting,
                                    R7PersistFault::TmpDirOnPersist => {
                                        c.tmp_fault_armed = true;
                                        RunPost::TmpDir
                                    }
                                    R7PersistFault::TmpDirAfterOnline => RunPost::None,
                                }
                            }
                        };
                        match post {
                            RunPost::None => {}
                            RunPost::Malformed => {
                                let (p, b) = {
                                    let c = ctl_proxy.lock().unwrap();
                                    (c.malformed_path.clone(), c.malformed_bytes.clone())
                                };
                                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                                std::fs::write(p, b).unwrap();
                            }
                            RunPost::Binding => {
                                let (p, b) = {
                                    let c = ctl_proxy.lock().unwrap();
                                    (c.binding_path.clone(), c.binding_bytes.clone())
                                };
                                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                                std::fs::write(p, b).unwrap();
                            }
                            RunPost::Preexisting => {
                                std::fs::create_dir_all(sandboxes_dir_for(&ctl_proxy)).unwrap();
                                cua_byoc::Store::new(&home_dir_of(&ctl_proxy))
                                    .record(Resource {
                                        provider: "aliyun-ecs".into(),
                                        id: new_id.clone(),
                                        resource_type: "instance".into(),
                                        name: "preexisting-vm".into(),
                                        region: "cn-hangzhou".into(),
                                        state: "running".into(),
                                        ..Default::default()
                                    })
                                    .unwrap();
                            }
                            RunPost::TmpDir => {
                                std::fs::create_dir(&tmp_dir).unwrap();
                            }
                        }
                    }
                    return resp.into_response();
                }

                if action == "DescribeInstances" && fault_is_tmp_after_online(&ctl_proxy) {
                    let info = {
                        let c = ctl_proxy.lock().unwrap();
                        if c.tmp_fault_armed {
                            None
                        } else {
                            c.allocated_id.clone().zip(c.mid_env.clone())
                        }
                    };
                    if let Some((alloc, (mid, env_tok))) = info {
                        let targets_alloc = params
                            .get("InstanceIds")
                            .is_some_and(|v| v.contains(alloc.as_str()));
                        let persisted_concrete = targets_alloc
                            && cua_byoc::Store::new(&home_dir_of(&ctl_proxy))
                                .resources()
                                .unwrap()
                                .iter()
                                .any(|r| r.id == alloc);
                        if persisted_concrete {
                            // Concrete row is already in state.json (persisted succeeded).
                            // Arm the store write fault and only now bring the relay online
                            // so the NEXT wait_online success reaches the final store.record.
                            {
                                let mut f = s_proxy.lock().unwrap();
                                if let Some(inst) = f.instances.get_mut(&alloc) {
                                    inst.status = "Running".into();
                                }
                            }
                            let tmp = ctl_proxy.lock().unwrap().tmp_dir.clone();
                            std::fs::create_dir(&tmp).unwrap();
                            ctl_proxy.lock().unwrap().tmp_fault_armed = true;
                            let env_tok = env_tok.expect("static mode writes env-token");
                            relay_hook.tunnel(&mid, &mock_url);
                            relay_hook.set_static_online(&mid, true, Some(&env_tok));
                        }
                    }
                }

                resp.into_response()
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let tok: Arc<dyn TokenStore> = Arc::new(MemStore::default());
    tok.save("LTAI_TEST_AK:secret123").unwrap();
    let api = Arc::new(
        AliyunEcs::with_endpoints(&proxy_url, &proxy_url, &proxy_url, tok, None)
            .with_poll(Duration::from_millis(5)),
    );
    let relay_access = RelayAccess::new(
        relay.url.clone(),
        Arc::new(cua_host::relay::StaticToken(if static_mode {
            "unused".into()
        } else {
            "acct-tok".into()
        })),
    );
    let sbx = cua_byoc::install_with(
        Sandboxes::builder().state_dir(home.path().join("sandboxes")),
        home.path(),
        vec![api],
        relay_access,
    )
    .build();

    let mut target = Target {
        provider: "aliyun-ecs".into(),
        region: Some("cn-hangzhou".into()),
        token: Some("LTAI_TEST_AK:secret123".into()),
        windows_image_id: Some("m-2zeeqpoalo73r1psdqjb".into()),
        ..Default::default()
    };
    if static_mode {
        target.relay_url = Some(relay.url.clone());
        target.relay_mode = Some(cua_sandbox_core::byoc::RelayMode::Static);
        target.relay_token = Some(static_tok.into());
    }
    sbx.clouds()
        .unwrap()
        .connect_with(&ConnectRequest {
            target,
            ..Default::default()
        })
        .await
        .unwrap();

    R7PersistFixture {
        home,
        sbx,
        s,
        ctl,
        store,
        _relay: relay,
        _mock_spacesd: mock_spacesd,
    }
}

fn sandboxes_dir_for(ctl: &std::sync::Mutex<R7PersistCtl>) -> std::path::PathBuf {
    ctl.lock().unwrap().home.join("sandboxes")
}

fn home_dir_of(ctl: &std::sync::Mutex<R7PersistCtl>) -> std::path::PathBuf {
    ctl.lock().unwrap().home.clone()
}

fn fault_is_tmp_after_online(ctl: &std::sync::Mutex<R7PersistCtl>) -> bool {
    ctl.lock().unwrap().fault == R7PersistFault::TmpDirAfterOnline
}

#[tokio::test]
async fn r7_post_allocation_store_errors_rollback_and_preserve_concrete_identity() {
    use std::io::ErrorKind;

    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();

    for (fault, name) in [
        (R7PersistFault::MalformedSandboxJson, "r7-badjson"),
        (R7PersistFault::ForeignSandboxBinding, "r7-bind"),
        (R7PersistFault::PreExistingConcreteRow, "r7-duprow"),
        (R7PersistFault::TmpDirOnPersist, "r7-tmp1"),
        (R7PersistFault::TmpDirAfterOnline, "r7-tmp2"),
        (R7PersistFault::RollbackDeleteFails, "r7-del500"),
    ] {
        let expected_kind = match fault {
            R7PersistFault::MalformedSandboxJson | R7PersistFault::RollbackDeleteFails => {
                ErrorKind::InvalidData
            }
            R7PersistFault::ForeignSandboxBinding | R7PersistFault::PreExistingConcreteRow => {
                ErrorKind::AlreadyExists
            }
            R7PersistFault::TmpDirOnPersist | R7PersistFault::TmpDirAfterOnline => {
                // Computed from an isolated probe inside the fixture home below.
                ErrorKind::Other
            }
        };

        let fix = r7_persist_fixture(fault).await;
        let expected_kind = if matches!(
            fault,
            R7PersistFault::TmpDirOnPersist | R7PersistFault::TmpDirAfterOnline
        ) {
            r7_probe_open_dir_err_kind(fix.home.path())
        } else {
            expected_kind
        };

        let provider = fix.sbx.contrib_provider("aliyun-ecs").unwrap().clone();
        let spec = r7_provider_create(name);
        let res = tokio::time::timeout(Duration::from_secs(45), provider.create(&spec))
            .await
            .unwrap_or_else(|_| panic!("{fault:?}: create timed out"));
        let err = res.expect_err(&format!(
            "{fault:?}: create must fail on injected store error"
        ));
        let Error::Io(io_err) = &err else {
            panic!("{fault:?}: expected cua_sandbox_core::Error::Io, got {err:?}");
        };
        assert_eq!(io_err.kind(), expected_kind, "{fault:?}: {io_err}");
        let msg = io_err.to_string();
        assert!(
            msg.contains("allocated aliyun-ecs instance"),
            "{fault:?}: origin missing in {msg}"
        );
        assert!(
            std::error::Error::source(io_err).is_some(),
            "{fault:?}: source chain must preserve underlying io error: {io_err}"
        );

        let alloc = fix
            .ctl
            .lock()
            .unwrap()
            .allocated_id
            .clone()
            .expect("RunInstances allocated an instance");
        assert!(
            msg.contains(&alloc),
            "{fault:?}: concrete identity {alloc} missing from error message: {msg}"
        );

        let audit = fix.store.audit_entries(200).unwrap();
        if fault == R7PersistFault::TmpDirAfterOnline {
            assert!(
                audit
                    .iter()
                    .any(|a| a.action == "resource_created" && a.outcome == "ok" && a.id == alloc),
                "{fault:?}: persisted succeeded before final record failed: {audit:?}"
            );
        } else {
            assert!(
                audit.iter().any(|a| a.action == "resource_created"
                    && a.outcome == "failed"
                    && a.id == alloc
                    && a.detail.contains(&alloc)),
                "{fault:?}: failed resource_created audit with concrete id expected: {audit:?}"
            );
        }

        if fault == R7PersistFault::RollbackDeleteFails {
            // Rollback could not delete: the failed record must retain the concrete ID
            // (never only the empty-ID pending row) and remain sweep-deletable later.
            assert!(fix.ctl.lock().unwrap().failed_delete_attempts >= 1);
            assert!(fix.s.lock().unwrap().instances.contains_key(&alloc));
            assert!(
                audit.iter().any(|a| a.action == "resource_deleted"
                    && a.actor == "rollback"
                    && a.outcome == "failed"),
                "{fault:?}: failed rollback delete must be audited: {audit:?}"
            );
            let rows = fix.store.resources().unwrap();
            let inst_rows: Vec<_> = rows
                .iter()
                .filter(|r| r.resource_type == "instance")
                .collect();
            assert_eq!(
                inst_rows.len(),
                1,
                "{fault:?}: expected exactly one retained concrete failed row, got {inst_rows:?}"
            );
            let row = inst_rows[0];
            assert_eq!(row.id, alloc);
            assert_eq!(row.state, "failed");
            assert_eq!(
                row.extra.get("failed_create").map(String::as_str),
                Some("true")
            );
            // Malformed unrelated sandbox JSON was left untouched by rollback.
            let (mp, mb) = {
                let c = fix.ctl.lock().unwrap();
                (c.malformed_path.clone(), c.malformed_bytes.clone())
            };
            assert_eq!(std::fs::read(&mp).unwrap(), mb);

            // Now let deletion succeed and run a manual sweep: retained concrete ID converges.
            fix.ctl.lock().unwrap().delete_healed = true;
            std::fs::remove_file(&mp).unwrap();
            let swept = fix
                .sbx
                .clouds()
                .unwrap()
                .sweep(Some("aliyun-ecs"), false, false)
                .await
                .unwrap();
            assert!(
                swept.resources.iter().any(|r| r.resource.id == alloc),
                "{fault:?}: sweep should report the concrete failed instance: {swept:?}"
            );
            assert!(!fix.s.lock().unwrap().instances.contains_key(&alloc));
            assert!(
                fix.store
                    .resources()
                    .unwrap()
                    .iter()
                    .all(|r| r.id != alloc && !(r.resource_type == "instance" && r.id.is_empty())),
                "{fault:?}: store clean after converging sweep"
            );
            continue;
        }

        // All other store faults: provider rollback deleted the allocated VM and forgot records.
        assert!(
            audit.iter().any(|a| a.action == "resource_deleted"
                && a.actor == "rollback"
                && a.outcome == "ok"
                && a.id == alloc),
            "{fault:?}: successful rollback delete with concrete id must be audited: {audit:?}"
        );
        {
            let f = fix.s.lock().unwrap();
            assert_eq!(
                f.count_calls("DeleteInstance"),
                1,
                "{fault:?}: exactly one DeleteInstance during rollback"
            );
            assert!(
                !f.instances.contains_key(&alloc),
                "{fault:?}: allocated VM {alloc} must be rolled back"
            );
            assert!(
                f.instances.is_empty(),
                "{fault:?}: no instances left in fake cloud"
            );
        }
        let remaining: Vec<_> = fix
            .store
            .resources()
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_type == "instance")
            .collect();
        assert!(
            remaining.is_empty(),
            "{fault:?}: no concrete or empty-ID instance rows left after rollback: {remaining:?}"
        );

        match fault {
            R7PersistFault::MalformedSandboxJson => {
                let (p, b) = {
                    let c = fix.ctl.lock().unwrap();
                    (c.malformed_path.clone(), c.malformed_bytes.clone())
                };
                assert_eq!(
                    std::fs::read(&p).unwrap(),
                    b,
                    "unrelated malformed sandbox file untouched"
                );
            }
            R7PersistFault::ForeignSandboxBinding => {
                let (p, b) = {
                    let c = fix.ctl.lock().unwrap();
                    (c.binding_path.clone(), c.binding_bytes.clone())
                };
                assert_eq!(
                    std::fs::read(&p).unwrap(),
                    b,
                    "conflicting sandbox binding file untouched"
                );
            }
            R7PersistFault::TmpDirOnPersist | R7PersistFault::TmpDirAfterOnline => {
                let tmp = fix.ctl.lock().unwrap().tmp_dir.clone();
                assert!(!tmp.exists(), "{fault:?}: tmp dir healed during rollback");
                if fault == R7PersistFault::TmpDirAfterOnline {
                    assert!(
                        fix.store
                            .audit_entries(200)
                            .unwrap()
                            .iter()
                            .any(|a| a.action == "resource_created"
                                && a.outcome == "ok"
                                && a.id == alloc),
                        "TmpDirAfterOnline must fail AFTER persisted succeeded, not during persisted"
                    );
                }
            }
            R7PersistFault::PreExistingConcreteRow => {}
            R7PersistFault::RollbackDeleteFails => unreachable!(),
        }
    }
}

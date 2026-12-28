// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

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
async fn expiry_during_vswitch_creation_rolls_back_network_without_allocating() {
    use axum::{
        extract::Request,
        middleware::{self, Next},
    };
    use cua_byoc::testing::fake_aliyun::{MemStore, S, handle};

    let state: S = Arc::default();
    state.lock().unwrap().add_image(private_win_image(
        "m-network-delay",
        accepted_ecs_v1_tags(None),
    ));
    let app = axum::Router::new()
        .fallback(handle)
        .with_state(state.clone())
        .layer(middleware::from_fn(|req: Request, next: Next| async move {
            let slow = req
                .headers()
                .get("x-acs-action")
                .is_some_and(|a| a == "CreateVSwitch");
            let response = next.run(req).await;
            if slow {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            response
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let store = Arc::new(MemStore::default());
    store.save("LTAI_TEST_AK:secret123").unwrap();
    let api = AliyunEcs::with_endpoints(&base, &base, &base, store, None)
        .with_poll(Duration::from_millis(5));
    let mut c = conn(&api);
    c.no_public_ip = true;
    let mut cfg = early_guest::sample_static_config(
        "cloud-network-delay",
        "https://relay.example.com",
        "relay-token",
        "env-token",
    );
    cfg.expires = model::now() + 2;
    let spec = ProvisionSpec {
        name: "cua-aliyun-ecs-network-delay".into(),
        family: "windows".into(),
        runtime: "native".into(),
        ttl_secs: 2,
        cloud_image_id: Some("m-network-delay".into()),
        desktop_password: Some("FreshDeployPass!9988".into()),
        user_data: cfg.user_data().unwrap(),
        tags: model::tags("owner-1", "sb-net", &cfg.machine_id, cfg.expires),
        ..Default::default()
    };
    let err = api.provision(&c, &spec).await.unwrap_err();
    server.abort();
    assert!(
        matches!(err, Error::InvalidArgument(ref e) if e.contains("expired before RunInstances")),
        "{err:?}"
    );
    let f = state.lock().unwrap();
    assert_eq!(f.count_calls("CreateVSwitch"), 1);
    assert_eq!(f.count_calls("RunInstances"), 0);
    assert!(f.vpcs.is_empty() && f.vswitches.is_empty() && f.security_groups.is_empty());
}

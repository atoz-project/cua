// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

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
        let mut desktop =
            private_win_image("m-accel-static", accepted_ecs_v1_tags(Some("standard")));
        desktop.size_gb = 80;
        f.add_image(desktop);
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
                windows_image_id: Some("ecs-v1:m-accel-static".into()),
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
    assert_eq!(run_call.params["SystemDisk.Size"], "80");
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

    // A consumed ecs-v1 handoff cannot reconnect after the guest process dies.
    // Never stop that guest or power up an externally stopped one.
    sb.spacesd().await.unwrap().health().await.unwrap();
    let stops = s.lock().unwrap().count_calls("StopInstance");
    let err = sandboxes.suspend("win-accel-1").await.unwrap_err();
    assert!(
        matches!(err, Error::Unsupported { ref op, .. } if op.contains("ecs-v1")),
        "{err:?}"
    );
    assert_eq!(s.lock().unwrap().count_calls("StopInstance"), stops);
    assert_eq!(
        sandboxes.get("win-accel-1").await.unwrap().status,
        Status::Running
    );
    relay.set_static_online(&parsed.machine_id, false, None);
    let store = cua_byoc::Store::new(home.path());
    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.machine == parsed.machine_id && r.resource_type == "instance")
        .unwrap();
    s.lock()
        .unwrap()
        .instances
        .get_mut(&record.id)
        .unwrap()
        .status = "Stopped".into();
    let connection = store.connection("aliyun-ecs").unwrap().unwrap();
    let err = api
        .start(&connection, &record, &store.owner_id().unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Unsupported { ref op, .. } if op.contains("ecs-v1")),
        "{err:?}"
    );
    assert_eq!(s.lock().unwrap().count_calls("StartInstance"), 0);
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
    sandboxes.suspend("win-stock-1").await.unwrap();
    sandboxes.resume("win-stock-1").await.unwrap();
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

    // 2. Each Windows token alias is normalized to CUA_ENV_TOKEN (no alias left behind).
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

    for alias in [
        "CUA_SPACESD_TOKEN",
        "CUA_GUESTD_TOKEN",
        "cua_spacesd_token",
        "Cua_Env_Token",
    ] {
        let mut ok_opts = CreateOptions::new(ProviderKind::Contrib, "windows");
        ok_opts.contrib = Some("aliyun-ecs".into());
        ok_opts.name = Some("win-alias-single".into());
        ok_opts.os = "windows".into();
        ok_opts.ttl = Some(Duration::from_secs(3600));
        ok_opts
            .env
            .insert(alias.into(), "single-alias-tok-777".into());
        let sandbox = sandboxes.create(ok_opts).await.unwrap();
        assert_eq!(sandbox.env_token().as_deref(), Some("single-alias-tok-777"));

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
        assert!(!parsed.env.contains_key(alias));
        sandboxes.delete("win-alias-single").await.unwrap();
    }
}

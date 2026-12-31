// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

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
    //    cua-decommissioned=true, and retains both the failed record and Static Relay identity.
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
            .is_some(),
        "SCP-constrained rollback must retain Static Relay env_token while deletion is unverified"
    );

    // 4. Out-of-band disappearance is verified absent by sweep. Its retained Static
    //    Relay identity survives while a second live record uses the machine, then
    //    is cleaned when that final record is also verified absent.
    let store = cua_byoc::Store::new(home.path());
    let retained = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:win-accel-scp-rollback")
        .expect("SCP rollback record remains for verified-absent cleanup");
    let machine = retained.machine.clone();
    let owner = store.owner_id().unwrap();
    let mut in_use = model::Resource {
        provider: "aliyun-ecs".into(),
        id: "i-accel-still-in-use".into(),
        resource_type: "instance".into(),
        name: "i-accel-still-in-use".into(),
        region: "cn-hangzhou".into(),
        machine: machine.clone(),
        sandbox: "aliyun-ecs:win-accel-still-in-use".into(),
        state: "running".into(),
        ..Default::default()
    };
    in_use.tags = model::tags(&owner, &in_use.sandbox, &machine, 0);
    in_use.extra.insert("account".into(), "123456789012".into());
    store.record(in_use.clone()).unwrap();
    {
        let mut f = s.lock().unwrap();
        f.instances.clear();
        f.seed_instance(cua_byoc::testing::fake_aliyun::FakeInstance {
            instance_id: in_use.id.clone(),
            instance_name: in_use.name.clone(),
            region_id: in_use.region.clone(),
            status: "Running".into(),
            tags: in_use.tags.clone(),
            ..Default::default()
        });
    }
    sandboxes
        .clouds()
        .unwrap()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    assert!(
        !store
            .resources()
            .unwrap()
            .iter()
            .any(|r| r.id == retained.id)
    );
    assert!(store.resources().unwrap().iter().any(|r| r.id == in_use.id));
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_some(),
        "verified-absent cleanup must not remove a machine identity still in use"
    );

    s.lock().unwrap().instances.clear();
    let final_sweep = sandboxes
        .clouds()
        .unwrap()
        .sweep(Some("aliyun-ecs"), false, false)
        .await
        .unwrap();
    let final_records = store.resources().unwrap();
    assert!(
        !final_records.iter().any(|r| r.id == in_use.id),
        "final sweep: {final_sweep:?}; records: {final_records:?}"
    );
    assert!(
        cua_auth::Store::File(home.path().join("credentials.json"))
            .load_secret("byoc-env-tokens-aliyun-ecs")
            .unwrap()
            .is_none(),
        "verified-absent final record must clean its Static Relay env_token"
    );
}

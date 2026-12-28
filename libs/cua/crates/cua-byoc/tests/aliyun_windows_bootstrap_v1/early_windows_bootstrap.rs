// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;
use cua_bootstrap::engine::{BootstrapError, BootstrapOutcome, Entrypoint};
use cua_bootstrap::state::{BootstrapPhase, read_launcher_record, read_state};
use early_guest::{
    EARLY_COORDINATOR_PID, EarlyGuestHarness, EarlyGuestRun, GUEST_SANDBOX_SID, GuestDesktopMode,
    ImdsMode, ScopedGuestRun, StaticRelayHook, VMINIT_COORDINATOR_PID, assert_no_secrets_in_files,
    assert_no_secrets_in_text, run_early_over_imds, run_early_over_imds_blocking,
    run_early_over_imds_with_mode, run_vminit_with_pid, sample_static_config,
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
    let early_run = EarlyGuestRun::start_early(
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

    let summary = early_run.join_single();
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
        let (out, reqs) = run_early_over_imds_blocking(Arc::clone(&guest), Some(ud.clone())).await;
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

    let early_run = EarlyGuestRun::start_early(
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
        early_run.join_single().outcome,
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

mod recovery;

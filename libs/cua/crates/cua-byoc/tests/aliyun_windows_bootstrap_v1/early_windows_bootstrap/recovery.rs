// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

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

    let (early_out, imds_reqs, vminit_out, ud, mid, env_tok, deploy_pw) = guest_run.join_single();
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

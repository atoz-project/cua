// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;
use std::net::Shutdown;

fn send_raw(addr: SocketAddr, chunks: &[&[u8]], half_close: bool) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        if s.write_all(chunk).is_err() {
            break;
        }
        let _ = s.flush();
    }
    if half_close {
        let _ = s.shutdown(Shutdown::Write);
    }
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    resp
}

#[test]
fn imds_server_handles_fragmented_headers_and_rejects_incomplete_or_oversized() {
    let srv = LoopbackImdsServer::start(Some("ok-body".into()));
    let ok = send_raw(
        srv.addr(),
        &[
            b"PUT /latest/api/token HTTP/1.1\r\n",
            b"X-aliyun-ecs-metadata-token-ttl-seconds: 60\r\n\r\n",
        ],
        false,
    );
    assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        send_raw(
            srv.addr(),
            &[b"GET /latest/user-data HTTP/1.1\r\nHost: 127.0.0.1\r\n"],
            true,
        )
        .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );
    let mut oversized = b"GET /latest/user-data HTTP/1.1\r\nX-Pad: ".to_vec();
    oversized.resize(MAX_HTTP_HEAD_BYTES + 256, b'a');
    assert!(send_raw(srv.addr(), &[&oversized], false).starts_with("HTTP/1.1 431 "));
    assert_eq!(srv.requests(), vec!["PUT /latest/api/token HTTP/1.1"]);
}

#[test]
fn registered_task_session_drift_is_rejected_by_launch_gate() {
    let root = tempfile::tempdir().unwrap();
    let ud = sample_static_config(
        "cloud-session-drift1",
        "http://127.0.0.1:9",
        "static-drift-check-tok",
        "env-drift-check-tok",
    )
    .user_data()
    .unwrap();
    let stager = EarlyGuestHarness::new(
        root.path(),
        GuestDesktopMode::NonDefaultInputDesktopInSession1,
        None,
    );
    assert!(run_early_over_imds(&stager, Some(ud)).0.is_err());

    for (session_id, username, user_sid, want_err) in [
        (2, "sandbox", GUEST_SANDBOX_SID, "launch_session_mismatch"),
        (
            1,
            "Administrator",
            GUEST_ADMIN_SID,
            "launch_owner_sid_mismatch",
        ),
    ] {
        let launcher = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
        let drifted = VerifiedSession {
            session_id,
            username: username.into(),
            domain: GUEST_COMPUTER_NAME.into(),
            user_sid: user_sid.into(),
            explorer_pid: 2100,
        };
        launcher
            .register_tasks(&launcher.paths, &drifted, 1)
            .unwrap();
        launcher.start_spacesd_task().unwrap();
        assert_eq!(launcher.spawn_count.load(Ordering::Relaxed), 0);
        assert!(
            launcher
                .launcher_errors
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.contains(want_err))
        );
    }

    let launcher = EarlyGuestHarness::new(root.path(), GuestDesktopMode::Ready, None);
    let mismatched = VerifiedSession {
        session_id: 1,
        username: "Administrator".into(),
        domain: GUEST_COMPUTER_NAME.into(),
        user_sid: GUEST_SANDBOX_SID.into(),
        explorer_pid: 2100,
    };
    assert_eq!(
        launcher.register_tasks(&launcher.paths, &mismatched, 1),
        Err("task_principal_account_sid_mismatch".into())
    );
}

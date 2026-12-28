// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

struct LoopbackImdsServer {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackImdsServer {
    fn spawn_repeating(raw_resp: Vec<u8>) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_bg.lock().unwrap().push(req);
                let _ = stream.write_all(&raw_resp);
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn spawn_sequence(responses: Vec<Vec<u8>>) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for raw_resp in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_bg.lock().unwrap().push(req);
                let _ = stream.write_all(&raw_resp);
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("loopback IMDS server thread");
        }
        self.seen.lock().unwrap().clone()
    }
}

#[test]
fn early_imds_framed_empty_token_stops_after_one_put_and_allows_vminit_takeover() {
    use cua_bootstrap::imds::AliyunImdsClient;

    let dir = tempfile::tempdir().unwrap();
    let paths = setup_paths(dir.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock = TestClock::new(NOW);
    let sys = FakeSystem::new(910, &paths, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();

    // Matches non-cloud MetadataStub(mode="empty"): explicit 200 OK with Content-Length: 0.
    let server = LoopbackImdsServer::spawn_repeating(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let mut client = AliyunImdsClient::new(server.addr, Duration::from_secs(2));

    let err = run_early(
        Adapter::AliyunEcs,
        &paths,
        &mut client,
        &sessions,
        &sys,
        &clock,
        &fast_budgets(),
    )
    .unwrap_err();
    let reqs = server.finish();

    assert_eq!(
        err,
        BootstrapError::Transient("imds_channel_unavailable:imds_token_empty".into())
    );
    assert_eq!(
        reqs.len(),
        1,
        "early must stop after 1 PUT /latest/api/token with zero retries and zero IMDSv1 GETs: {reqs:?}"
    );
    assert!(
        reqs[0].starts_with("PUT /latest/api/token HTTP/1.1"),
        "expected PUT /latest/api/token, got {:?}",
        reqs[0]
    );
    assert!(
        read_state(&paths.state_file()).unwrap().is_none(),
        "framed empty token must not write sticky Rejected state"
    );

    let log = std::fs::read_to_string(&paths.log_file).unwrap_or_default();
    assert!(
        log.contains(
            "entry=early event=imds_channel_unavailable attempts=1 reason=imds_token_empty"
        ),
        "expected early:imds_channel_unavailable milestone, got:\n{log}"
    );
    assert!(
        !log.contains("event=imds_retry"),
        "must not emit imds_retry or imds_retry_exhausted:\n{log}"
    );

    // Subsequent Vminit stdin handoff succeeds cleanly without poisoning.
    sys.pid.store(911, Ordering::Relaxed);
    let out = run_vminit(&ud, &paths, &sessions, &sys, &clock, &fast_budgets())
        .expect("vminit handoff must succeed after early IMDS empty-token refusal");
    assert_eq!(
        out,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_no_secrets_leaked(&paths);
}

#[test]
fn early_imds_retries_and_recovers_from_ecs_boot_503_and_unframed_eof() {
    use cua_bootstrap::imds::AliyunImdsClient;

    // 1. ECS early-boot 503 -> 503 -> 200 valid token + valid user-data -> HandedOff.
    let dir1 = tempfile::tempdir().unwrap();
    let paths1 = setup_paths(dir1.path());
    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();
    let clock1 = TestClock::new(NOW);
    let sys1 = FakeSystem::new(920, &paths1, &cfg.machine_id);
    let sessions = ScriptedSessions::always_ready();

    let server1 = LoopbackImdsServer::spawn_sequence(vec![
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntok_ecs1".to_vec(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ud}",
            ud.len()
        )
        .into_bytes(),
    ]);
    let mut client1 = AliyunImdsClient::new(server1.addr, Duration::from_secs(2));
    let out1 = run_early(
        Adapter::AliyunEcs,
        &paths1,
        &mut client1,
        &sessions,
        &sys1,
        &clock1,
        &fast_budgets(),
    )
    .expect("early must recover after transient 503s");
    let reqs1 = server1.finish();

    assert_eq!(
        out1,
        BootstrapOutcome::HandedOff {
            session_id: 1,
            spacesd_pid: 9000,
        }
    );
    assert_eq!(reqs1.len(), 4);
    assert!(reqs1[0].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[1].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[2].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs1[3].starts_with("GET /latest/user-data HTTP/1.1"));
    assert!(reqs1[3].contains("X-aliyun-ecs-metadata-token: tok_ecs1\r\n"));
    let log1 = std::fs::read_to_string(&paths1.log_file).unwrap_or_default();
    assert!(
        log1.contains("entry=early event=imds_retry attempts=1 reason=imds_token_http_503"),
        "{log1}"
    );
    assert_no_secrets_leaked(&paths1);

    // 2. Unframed 200 0-byte EOF -> 200 valid token + 404 user-data -> NoConfig.
    let dir2 = tempfile::tempdir().unwrap();
    let paths2 = setup_paths(dir2.path());
    let clock2 = TestClock::new(NOW);
    let sys2 = FakeSystem::new(921, &paths2, "unused");

    let server2 = LoopbackImdsServer::spawn_sequence(vec![
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntok_ecs2".to_vec(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ]);
    let mut client2 = AliyunImdsClient::new(server2.addr, Duration::from_secs(2));
    let out2 = run_early(
        Adapter::AliyunEcs,
        &paths2,
        &mut client2,
        &sessions,
        &sys2,
        &clock2,
        &fast_budgets(),
    )
    .expect("early must retry unframed 200 EOF and recover to NoConfig");
    let reqs2 = server2.finish();

    assert_eq!(out2, BootstrapOutcome::NoConfig);
    assert_eq!(reqs2.len(), 3);
    assert!(reqs2[0].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs2[1].starts_with("PUT /latest/api/token HTTP/1.1"));
    assert!(reqs2[2].starts_with("GET /latest/user-data HTTP/1.1"));
    assert!(!paths2.state_file().exists());
    let log2 = std::fs::read_to_string(&paths2.log_file).unwrap_or_default();
    assert!(
        log2.contains("entry=early event=imds_retry attempts=1 reason=imds_token_empty"),
        "{log2}"
    );
    assert!(
        log2.contains("entry=early event=imds_userdata_absent attempts=2"),
        "{log2}"
    );
}

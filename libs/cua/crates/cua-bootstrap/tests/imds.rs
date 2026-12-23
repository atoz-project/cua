// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Integration tests for the Aliyun ECS IMDSv2 adapter against a real local
//! loopback TCP server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use cua_bootstrap::imds::{
    Adapter, AliyunImdsClient, IMDS_USER_AGENT, MetadataFetch, MetadataSource,
};

type Handler = Box<dyn Fn(&str) -> String + Send + Sync>;

fn spawn_imds_server(
    responses: Vec<(&'static str, String)>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen);
    let queue = Arc::new(Mutex::new(
        responses
            .into_iter()
            .collect::<std::collections::VecDeque<_>>(),
    ));
    let queue_bg = Arc::clone(&queue);

    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            seen_bg.lock().unwrap().push(req.clone());

            let next = queue_bg.lock().unwrap().pop_front();
            if let Some((expected_prefix, resp)) = next {
                assert!(
                    req.starts_with(expected_prefix),
                    "expected request starting with {expected_prefix:?}, got {req:?}"
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            if queue_bg.lock().unwrap().is_empty() {
                break;
            }
        }
    });

    (addr, seen)
}

fn spawn_custom_server(handler: Handler, max_conns: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for _ in 0..max_conns {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = handler(&req);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    addr
}

#[test]
fn adapter_requires_explicit_aliyun_ecs_name() {
    assert_eq!(Adapter::parse("aliyun-ecs").unwrap(), Adapter::AliyunEcs);
    assert!(Adapter::parse("").is_err());
    assert!(Adapter::parse("auto").is_err());
    assert!(Adapter::parse("qemu").is_err());
    assert!(Adapter::parse("aws").is_err());
}

#[test]
fn imds_v2_fetches_token_then_userdata_and_caches_token() {
    let body = "[powershell]\nWrite-Output 'ok'\n";
    let (addr, seen) = spawn_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nimds_tok_secret_1"
                .to_string(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
    ]);

    let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
    assert_eq!(
        client.fetch_user_data(),
        MetadataFetch::Present(body.into())
    );

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let expected_ua = format!(
        "User-Agent: cua-bootstrap/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        IMDS_USER_AGENT,
        format!("cua-bootstrap/{}", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        reqs[0].contains(&expected_ua),
        "PUT missing fixed UA: {}",
        reqs[0]
    );
    assert!(
        reqs[1].contains(&expected_ua),
        "GET missing fixed UA: {}",
        reqs[1]
    );
    assert!(
        reqs[0].contains("X-aliyun-ecs-metadata-token-ttl-seconds: 60\r\n"),
        "{}",
        reqs[0]
    );
    assert!(
        reqs[1].contains("X-aliyun-ecs-metadata-token: imds_tok_secret_1\r\n"),
        "{}",
        reqs[1]
    );
    // Debug must never expose cached IMDSv2 token.
    assert!(!format!("{client:?}").contains("imds_tok_secret_1"));
}

#[test]
fn imds_404_and_empty_200_report_absent_for_unconfigured_clones() {
    let (addr_404, _) = spawn_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntok1".into(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found".into(),
        ),
    ]);
    let mut client = AliyunImdsClient::new(addr_404, Duration::from_secs(2));
    assert_eq!(client.fetch_user_data(), MetadataFetch::Absent);

    let (addr_empty, _) = spawn_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntok2".into(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\r\n".into(),
        ),
    ]);
    let mut client2 = AliyunImdsClient::new(addr_empty, Duration::from_secs(2));
    assert_eq!(client2.fetch_user_data(), MetadataFetch::Absent);
}

#[test]
fn imds_handles_chunked_encoding_401_refresh_and_transient_vs_permanent_errors() {
    // 401 on cached token -> refreshes IMDSv2 token and succeeds with chunked response.
    let (addr_refresh, _) = spawn_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ntok_a".into(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".into(),
        ),
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ntok_b".into(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                .into(),
        ),
    ]);
    let mut client = AliyunImdsClient::new(addr_refresh, Duration::from_secs(2));
    assert_eq!(
        client.fetch_user_data(),
        MetadataFetch::Present("hello world".into())
    );

    // Truncated Content-Length -> TransientError (never misclassified as corrupt envelope!)
    let (addr_trunc, _) = spawn_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntok3".into(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".into(),
        ),
    ]);
    let mut client_trunc = AliyunImdsClient::new(addr_trunc, Duration::from_secs(2));
    assert!(matches!(
        client_trunc.fetch_user_data(),
        MetadataFetch::TransientError(_)
    ));

    // HTTP 503 -> TransientError
    let (addr_503, _) = spawn_imds_server(vec![(
        "PUT /latest/api/token HTTP/1.1",
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".into(),
    )]);
    let mut client_503 = AliyunImdsClient::new(addr_503, Duration::from_secs(2));
    assert!(matches!(
        client_503.fetch_user_data(),
        MetadataFetch::TransientError(_)
    ));

    // HTTP 404 or 405 on token PUT -> ChannelUnavailable (no IMDSv1 downgrade, never poisons Vminit!)
    for status_line in [
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (addr_unavail, seen_unavail) =
            spawn_imds_server(vec![("PUT /latest/api/token HTTP/1.1", status_line.into())]);
        let mut client_unavail = AliyunImdsClient::new(addr_unavail, Duration::from_secs(2));
        assert!(matches!(
            client_unavail.fetch_user_data(),
            MetadataFetch::ChannelUnavailable(_)
        ));
        assert_eq!(
            seen_unavail.lock().unwrap().len(),
            1,
            "must never downgrade to IMDSv1 GET after token refusal"
        );
    }

    // Oversized body > 64 KiB -> PermanentError
    let huge = "X".repeat(70 * 1024);
    let addr_big = spawn_custom_server(
        Box::new(move |req| {
            if req.starts_with("PUT ") {
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntok9".into()
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    huge.len(),
                    huge
                )
            }
        }),
        2,
    );
    let mut client_big = AliyunImdsClient::new(addr_big, Duration::from_secs(2));
    assert!(matches!(
        client_big.fetch_user_data(),
        MetadataFetch::PermanentError(_)
    ));
}

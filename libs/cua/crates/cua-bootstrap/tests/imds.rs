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

fn spawn_raw_imds_server(
    responses: Vec<(&'static str, Vec<u8>)>,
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
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
            if queue_bg.lock().unwrap().is_empty() {
                break;
            }
        }
    });

    (addr, seen)
}

fn spawn_imds_server(
    responses: Vec<(&'static str, String)>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    spawn_raw_imds_server(
        responses
            .into_iter()
            .map(|(prefix, resp)| (prefix, resp.into_bytes()))
            .collect(),
    )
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

#[test]
fn imds_framed_empty_or_whitespace_token_reports_channel_unavailable_without_downgrade() {
    for (label, resp) in [
        (
            "content_length_zero",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            "chunked_empty",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        ),
        (
            "framed_whitespace_only",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n \r\n\t",
        ),
        (
            "chunked_whitespace_only",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n \n\r\n0\r\n\r\n",
        ),
        (
            "unframed_whitespace_only",
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n  \r\n",
        ),
    ] {
        let (addr, seen) =
            spawn_imds_server(vec![("PUT /latest/api/token HTTP/1.1", resp.to_string())]);
        let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
        assert_eq!(
            client.fetch_user_data(),
            MetadataFetch::ChannelUnavailable("imds_token_empty".into()),
            "case {label} must report ChannelUnavailable(imds_token_empty)"
        );
        let reqs = seen.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "case {label} must never downgrade to IMDSv1 GET after empty token"
        );
        assert!(
            reqs[0].starts_with("PUT /latest/api/token HTTP/1.1"),
            "unexpected request: {}",
            reqs[0]
        );
    }
}

#[test]
fn imds_invalid_control_or_framed_non_utf8_token_reports_channel_unavailable() {
    for (label, resp, expected_reason) in [
        (
            "framed_non_utf8",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\xfe".to_vec(),
            "imds_token_non_utf8",
        ),
        (
            "chunked_non_utf8",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n\xff\xfe\r\n0\r\n\r\n".to_vec(),
            "imds_token_non_utf8",
        ),
        (
            "framed_ascii_nul_control",
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntok\x00en".to_vec(),
            "imds_token_invalid",
        ),
        (
            "framed_crlf_injection",
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\ntok\r\nX-Evil: 1".to_vec(),
            "imds_token_invalid",
        ),
        (
            "framed_ascii_del_control",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntok\x7f".to_vec(),
            "imds_token_invalid",
        ),
        (
            "framed_unicode_c1_control",
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntok\u{009b}en"
                .as_bytes()
                .to_vec(),
            "imds_token_invalid",
        ),
        (
            "unframed_ascii_control",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntok\x00en".to_vec(),
            "imds_token_invalid",
        ),
    ] {
        let (addr, seen) =
            spawn_raw_imds_server(vec![("PUT /latest/api/token HTTP/1.1", resp)]);
        let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
        assert_eq!(
            client.fetch_user_data(),
            MetadataFetch::ChannelUnavailable(expected_reason.into()),
            "case {label} must report ChannelUnavailable({expected_reason})"
        );
        let reqs = seen.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "case {label} must never downgrade to IMDSv1 GET"
        );
    }
}

#[test]
fn imds_error_pages_do_not_override_status_classification() {
    let (addr, _) = spawn_imds_server(vec![(
        "PUT /latest/api/token",
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 8192\r\n\r\n".into(),
    )]);
    let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
    assert_eq!(
        client.fetch_user_data(),
        MetadataFetch::TransientError("imds_token_http_429".into())
    );

    for (status, expected) in [
        (
            302,
            MetadataFetch::ChannelUnavailable("imds_redirect_forbidden_http_302".into()),
        ),
        (
            503,
            MetadataFetch::TransientError("imds_userdata_http_503".into()),
        ),
    ] {
        let (addr, seen) = spawn_imds_server(vec![
            (
                "PUT /latest/api/token",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntok".into(),
            ),
            (
                "GET /latest/user-data",
                format!("HTTP/1.1 {status} Error\r\nContent-Length: 70000\r\n\r\n"),
            ),
        ]);
        let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
        assert_eq!(client.fetch_user_data(), expected);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}

#[test]
fn imds_token_redirect_reports_channel_unavailable_without_downgrade() {
    for status in [301u16, 302, 307, 308] {
        let resp = format!(
            "HTTP/1.1 {status} Redirect\r\nLocation: http://127.0.0.1/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (addr, seen) = spawn_imds_server(vec![("PUT /latest/api/token HTTP/1.1", resp)]);
        let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
        assert_eq!(
            client.fetch_user_data(),
            MetadataFetch::ChannelUnavailable(format!("imds_redirect_forbidden_http_{status}")),
            "HTTP {status} redirect on token PUT must report ChannelUnavailable"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "HTTP {status} redirect on token PUT must never follow redirect or downgrade to IMDSv1"
        );
    }
}

#[test]
fn imds_unframed_eof_truncated_and_rate_limited_token_stay_transient() {
    for (label, resp, expected_reason) in [
        (
            "unframed_zero_byte_eof",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec(),
            "imds_token_empty",
        ),
        (
            "unframed_non_utf8",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n\xff\xfe".to_vec(),
            "imds_token_non_utf8",
        ),
        (
            "truncated_content_length",
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\npart".to_vec(),
            "imds_truncated_body",
        ),
        (
            "truncated_chunk_header",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            "imds_truncated_chunk_header",
        ),
        (
            "truncated_chunk_body",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe".to_vec(),
            "imds_truncated_chunk_body",
        ),
        (
            "eof_in_headers",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4".to_vec(),
            "imds_eof_in_headers",
        ),
        (
            "http_429_rate_limited",
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
            "imds_token_http_429",
        ),
    ] {
        let (addr, seen) = spawn_raw_imds_server(vec![("PUT /latest/api/token HTTP/1.1", resp)]);
        let mut client = AliyunImdsClient::new(addr, Duration::from_secs(2));
        assert_eq!(
            client.fetch_user_data(),
            MetadataFetch::TransientError(expected_reason.into()),
            "case {label} must remain TransientError({expected_reason})"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "case {label} must not send GET /latest/user-data"
        );
    }

    // Valid token with trailing CRLF + non-UTF-8 user-data -> PermanentError(imds_userdata_non_utf8).
    let (addr_bad_ud, seen_bad_ud) = spawn_raw_imds_server(vec![
        (
            "PUT /latest/api/token HTTP/1.1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntok_ok_1\r\n"
                .to_vec(),
        ),
        (
            "GET /latest/user-data HTTP/1.1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\xfe".to_vec(),
        ),
    ]);
    let mut client_bad_ud = AliyunImdsClient::new(addr_bad_ud, Duration::from_secs(2));
    assert_eq!(
        client_bad_ud.fetch_user_data(),
        MetadataFetch::PermanentError("imds_userdata_non_utf8".into())
    );
    let reqs = seen_bad_ud.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[1].contains("X-aliyun-ecs-metadata-token: tok_ok_1\r\n"),
        "trimmed token must be sent cleanly: {}",
        reqs[1]
    );
}

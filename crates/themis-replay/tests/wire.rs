use std::sync::Arc;

use themis_core::{Request, Requests};
use themis_replay::fault::FaultServer;
use themis_replay::{Client, EncodeError, Endpoint, Framing, Order, ReplayConfig, RunOptions, encode};

fn wire(req: &Request, host: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode(&req.as_ref(), host.as_bytes(), &mut out).unwrap();
    out
}

fn refused(req: &Request) -> EncodeError {
    let mut out = b"kept".to_vec();
    let err = encode(&req.as_ref(), b"h", &mut out).unwrap_err();
    assert_eq!(out, b"kept", "a refused row must leave the buffer as it was");
    err
}

#[test]
fn get_carries_host_and_no_length() {
    let r = Request::new("GET", "/allow?a=1").with_header("User-Agent", "probe").with_header("accept", "*/*");
    assert_eq!(
        wire(&r, "127.0.0.1:8080"),
        b"GET /allow?a=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: probe\r\naccept: */*\r\n\r\n"
    );
}

#[test]
fn content_length_follows_the_body_and_the_method() {
    let cases: [(&str, &[u8], Option<&str>); 8] = [
        ("GET", b"", None),
        ("HEAD", b"", None),
        ("GET", b"hello", Some("5")),
        ("HEAD", b"x", Some("1")),
        ("POST", b"", Some("0")),
        ("OPTIONS", b"", Some("0")),
        ("DELETE", b"", Some("0")),
        ("PUT", b"hello", Some("5")),
    ];
    for (method, body, length) in cases {
        let r = Request::new(method, "/x").with_body(body.to_vec());
        let mut expected = format!("{method} /x HTTP/1.1\r\nHost: h\r\n").into_bytes();
        if let Some(l) = length {
            expected.extend_from_slice(format!("Content-Length: {l}\r\n").as_bytes());
        }
        expected.extend_from_slice(b"\r\n");
        expected.extend_from_slice(body);
        assert_eq!(wire(&r, "h"), expected, "{method} with {} body bytes", body.len());
    }
}

#[test]
fn a_binary_body_goes_out_untouched() {
    let body: Vec<u8> = (0..=255u8).chain(0..=255u8).collect();
    let r =
        Request::new("POST", "/upload").with_header("Content-Type", "application/octet-stream").with_body(body.clone());
    let out = wire(&r, "h");
    let head =
        b"POST /upload HTTP/1.1\r\nHost: h\r\nContent-Type: application/octet-stream\r\nContent-Length: 512\r\n\r\n";
    assert_eq!(&out[..head.len()], head);
    assert_eq!(&out[head.len()..], body.as_slice());
}

#[test]
fn host_field_rows_keep_their_own_host_where_it_was() {
    let r =
        Request::new("GET", "/").with_header("Accept", "*/*").with_header("host", "shop.test").with_header("X-B", "2");
    assert!(r.as_ref().host_field());
    assert_eq!(wire(&r, "127.0.0.1:9"), b"GET / HTTP/1.1\r\nAccept: */*\r\nhost: shop.test\r\nX-B: 2\r\n\r\n");
}

#[test]
fn case_order_and_duplicates_are_kept() {
    let r = Request::new("GET", "/")
        .with_header("x-a", "1")
        .with_header("X-A", "2")
        .with_header("cOnTeNt-TyPe", "text/plain")
        .with_header("x-a", "3")
        .with_header("Empty", "")
        .with_header("Tabbed", "a\tb")
        .with_header("Latin", b"caf\xe9".to_vec());
    let mut expected =
        b"GET / HTTP/1.1\r\nHost: h\r\nx-a: 1\r\nX-A: 2\r\ncOnTeNt-TyPe: text/plain\r\nx-a: 3\r\nEmpty: \r\n".to_vec();
    expected.extend_from_slice(b"Tabbed: a\tb\r\nLatin: caf\xe9\r\n\r\n");
    assert_eq!(wire(&r, "h"), expected);
}

#[test]
fn framing_says_head_and_close() {
    let mut out = Vec::new();
    let f = encode(&Request::new("HEAD", "/").as_ref(), b"h", &mut out).unwrap();
    assert_eq!(f, Framing { head: true, close: false });
    let r = Request::new("GET", "/").with_header("connection", "keep-alive, Close");
    assert_eq!(encode(&r.as_ref(), b"h", &mut out).unwrap(), Framing { head: false, close: true });
}

#[test]
fn unsendable_rows_are_refused() {
    for bad in [&b"a\rb"[..], b"a\nb", b"a\0b", b"a\x01b", b"a\x7fb", b"\x1b"] {
        let r = Request::new("GET", "/").with_header("Ok", "fine").with_header("X", bad.to_vec());
        assert_eq!(refused(&r), EncodeError::ControlByte { index: 1 });
    }
    for name in ["Content-Length", "content-length", "Transfer-Encoding", "TRANSFER-ENCODING"] {
        let r = Request::new("POST", "/").with_header(name, "3").with_body(b"abc".to_vec());
        assert!(matches!(refused(&r), EncodeError::FramingHeader { index: 0, .. }), "{name}");
    }
    assert_eq!(refused(&Request::new("GET", "/").with_header("Bad Name", "x")), EncodeError::HeaderName { index: 0 });
    assert_eq!(refused(&Request::new("GET", "/").with_header("", "x")), EncodeError::HeaderName { index: 0 });
    assert!(matches!(refused(&Request::new("G T", "/")), EncodeError::Method(_)));
    for target in [&b""[..], b"/a b", b"/\x7f", b"/\x80"] {
        assert_eq!(refused(&Request::new("GET", target.to_vec())), EncodeError::Target);
    }
}

#[test]
fn the_default_port_leaves_the_host() {
    let e = Endpoint::new("127.0.0.1:80".parse().unwrap());
    assert_eq!(e.authority, "localhost");
    let e = Endpoint::new("127.0.0.1:8080".parse().unwrap());
    assert_eq!(e.authority, "localhost:8080");
}

fn quick() -> ReplayConfig {
    ReplayConfig {
        timeout_ms: 2_000,
        connect_timeout_ms: 2_000,
        repair_pause_ms: 10,
        breaker_pause_ms: 10,
        ..ReplayConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_receives_exactly_the_encoded_bytes() {
    let server = FaultServer::paths().await.unwrap();
    let rows: Vec<Request> = (0..300)
        .map(|i| {
            let r = Request::new(if i % 3 == 0 { "POST" } else { "GET" }, format!("/allow?i={i}"))
                .with_header(if i % 2 == 0 { "user-agent" } else { "User-Agent" }, format!("probe {i}"))
                .with_header("X-Dup", "1")
                .with_header("x-dup", "2");
            match i % 5 {
                0 => r.with_body((0..=255u8).collect::<Vec<u8>>()),
                1 => r.with_header("Host", format!("site{i}.test")),
                _ => r,
            }
        })
        .collect();
    let requests: Requests = rows.iter().cloned().collect();
    let cfg = ReplayConfig { concurrency: Some(6), ..quick() };
    let client = Client::new(server.endpoint(), cfg, None).unwrap();
    let replay = client.replay(Arc::new(requests), (0..300).collect(), RunOptions::default()).await;
    assert_eq!(replay.stats.allowed, 300);

    let seen = server.seen();
    assert_eq!(seen.len(), 300);
    let authority = server.endpoint().authority;
    for s in &seen {
        let i: usize = String::from_utf8_lossy(&s.target).rsplit('=').next().unwrap().parse().unwrap();
        assert_eq!(s.raw, wire(&rows[i], &authority), "row {i}");
        assert_eq!(s.header_values("host").len(), 1, "row {i} must carry exactly one Host");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_without_a_host_reaches_an_ip_url_as_localhost() {
    let server = FaultServer::paths().await.unwrap();
    let port = server.endpoint().addr.port();
    let url = format!("http://127.0.0.1:{port}");
    let requests: Requests = [Request::new("GET", "/allow")].into_iter().collect();
    let cfg = ReplayConfig { order: Order::Stored, concurrency: Some(1), ..quick() };
    let client = Client::new(Endpoint::parse(&url).unwrap(), cfg, None).unwrap();
    client.replay(Arc::new(requests), vec![0], RunOptions::default()).await;
    let seen = server.seen();
    assert_eq!(seen[0].header_values("host"), vec![format!("localhost:{port}").as_bytes()]);
    assert!(!String::from_utf8_lossy(&seen[0].raw).contains("127.0.0.1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_override_and_host_field_rows() {
    let server = FaultServer::paths().await.unwrap();
    let requests: Requests = [
        Request::new("GET", "/allow"),
        Request::new("GET", "/allow").with_header("Accept", "*/*").with_header("HOST", "own.test"),
    ]
    .into_iter()
    .collect();
    let cfg = ReplayConfig { host: Some("shop.test".into()), order: Order::Stored, concurrency: Some(1), ..quick() };
    let client = Client::new(server.endpoint(), cfg, None).unwrap();
    assert_eq!(client.endpoint().authority, "shop.test");
    client.replay(Arc::new(requests), vec![0, 1], RunOptions::default()).await;
    let seen = server.seen();
    assert_eq!(seen[0].raw, b"GET /allow HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    assert_eq!(seen[1].raw, b"GET /allow HTTP/1.1\r\nAccept: */*\r\nHOST: own.test\r\n\r\n");
}

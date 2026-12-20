use std::sync::Arc;
use std::time::Duration;

use themis_core::{Request, Requests, Unanswered, Verdict};
use themis_replay::cascade::{self, Combine, Stage, pipeline};
use themis_replay::fault::{FaultOptions, FaultServer, flagger};
use themis_replay::{Answer, AnswerReader, Client, Endpoint, Order, ReadOptions, ReplayConfig, RunOptions, encode};

fn cfg() -> ReplayConfig {
    ReplayConfig {
        timeout_ms: 2_000,
        connect_timeout_ms: 2_000,
        repair_pause_ms: 10,
        breaker_pause_ms: 10,
        concurrency: Some(4),
        ..ReplayConfig::default()
    }
}

async fn front(f: &FaultServer, d: &FaultServer) -> Endpoint {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = Endpoint::new(listener.local_addr().unwrap());
    let stage = |s: &FaultServer| Stage::new(&s.endpoint(), &cfg()).unwrap();
    tokio::spawn(cascade::serve(listener, stage(f), stage(d)));
    ep
}

fn small_set() -> Vec<Request> {
    let mut rows = vec![
        Request::new("GET", "/a"),
        Request::new("GET", "/flag"),
        Request::new("GET", "/flag/block"),
        Request::new("GET", "/block"),
        Request::new("GET", "/flag/d-reject"),
        Request::new("GET", "/f-reject"),
        Request::new("POST", "/flag/block?post").with_body(b"hello".to_vec()),
        Request::new("HEAD", "/flag?head"),
        Request::new("GET", "/flag?close").with_header("Connection", "close"),
        Request::new("GET", "/flag/block?own").with_header("Host", "own.test"),
    ];
    for i in 0..90 {
        let path = ["/x", "/flag/x", "/flag/block/x"][i % 3];
        rows.push(Request::new("GET", format!("{path}?i={i}")).with_header("User-Agent", "probe"));
    }
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_live_front_agrees_with_the_client_side_pipeline() {
    let (f, d) = (FaultServer::flagger().await.unwrap(), FaultServer::decider().await.unwrap());
    let set = small_set();
    let n = set.len() as u32;
    let requests: Arc<Requests> = Arc::new(set.iter().cloned().collect());
    let rows: Vec<u32> = (0..n).collect();

    let f_client = Client::new(f.endpoint(), cfg(), None).unwrap();
    let d_client = Client::new(d.endpoint(), cfg(), None).unwrap();
    let composed =
        pipeline(&f_client, &d_client, requests.clone(), rows.clone(), Combine::And, RunOptions::default()).await;
    assert_eq!(composed.rows.len(), set.len());
    assert_eq!(composed.forwarded, 7 + 60);

    f.clear();
    d.clear();
    let front_ep = front(&f, &d).await;
    let live = Client::new(front_ep.clone(), cfg(), None).unwrap().replay(requests, rows, RunOptions::default()).await;

    let pair = |o: &themis_core::Outcome| (o.verdict, o.status);
    for (i, (c, l)) in composed.rows.iter().zip(&live.outcomes).enumerate() {
        assert_eq!(pair(&c.outcome), pair(l), "row {i} {:?}", String::from_utf8_lossy(&set[i].target));
    }
    let first: Vec<_> = composed.rows[..6].iter().map(|r| pair(&r.outcome)).collect();
    use Verdict::*;
    assert_eq!(
        first,
        vec![
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Blocked, Some(403)),
            (Allowed, Some(200)),
            (Rejected, Some(413)),
            (Rejected, Some(400)),
        ]
    );

    // each stage got the exact bytes the client wrote to the front
    for s in f.seen().iter().chain(d.seen().iter()) {
        let i = set.iter().position(|r| r.target == s.target).unwrap();
        let mut sent = Vec::new();
        encode(&set[i].as_ref(), front_ep.authority.as_bytes(), &mut sent).unwrap();
        assert_eq!(s.raw, sent, "row {i}");
    }
    assert_eq!(f.seen().len(), set.len());
    assert_eq!(d.seen().len(), composed.forwarded);
}

fn exchange(ep: &Endpoint, req: &Request) -> Answer {
    use std::io::Write;
    let mut bytes = Vec::new();
    let framing = encode(&req.as_ref(), ep.authority.as_bytes(), &mut bytes).unwrap();
    let mut s = std::net::TcpStream::connect(ep.addr).unwrap();
    s.write_all(&bytes).unwrap();
    let mut answer = Answer::default();
    AnswerReader::new().read(&mut s, ReadOptions { head: framing.head, marker: None }, &mut answer).unwrap();
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_front_marks_its_answers() {
    let (f, d) = (FaultServer::flagger().await.unwrap(), FaultServer::decider().await.unwrap());
    let ep = front(&f, &d).await;
    tokio::task::block_in_place(|| {
        let a = exchange(&ep, &Request::new("GET", "/a"));
        assert_eq!((a.status, a.stage(), a.rejected_by(), a.stage_error()), (200, None, None, None));
        assert!(matches!(a.stage_times(), (Some(_), None)));

        let a = exchange(&ep, &Request::new("GET", "/flag"));
        assert_eq!((a.status, a.stage()), (200, Some(&b"d"[..])));
        assert!(matches!(a.stage_times(), (Some(f), Some(d)) if f > 0 && d > 0));

        let a = exchange(&ep, &Request::new("GET", "/flag/block"));
        assert_eq!((a.status, a.stage()), (403, None));

        let a = exchange(&ep, &Request::new("GET", "/f-reject"));
        assert_eq!((a.status, a.rejected_by()), (400, Some(&b"f"[..])));
        let a = exchange(&ep, &Request::new("GET", "/flag/d-reject"));
        assert_eq!((a.status, a.rejected_by()), (413, Some(&b"d"[..])));

        let a = exchange(&ep, &Request::new("GET", "/f-down"));
        assert_eq!((a.status, a.stage_error()), (502, Some(&b"first"[..])));
        let a = exchange(&ep, &Request::new("GET", "/flag/d-down"));
        assert_eq!((a.status, a.stage_error()), (502, Some(&b"second"[..])));
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_stage_is_unanswered_never_allowed() {
    let (f, d) = (FaultServer::flagger().await.unwrap(), FaultServer::decider().await.unwrap());
    let ep = front(&f, &d).await;
    let requests: Arc<Requests> =
        Arc::new(["/f-down", "/flag/d-down", "/a"].iter().map(|p| Request::new("GET", *p)).collect());
    let live = Client::new(ep, ReplayConfig { order: Order::Stored, ..cfg() }, None)
        .unwrap()
        .replay(requests.clone(), vec![0, 1, 2], RunOptions::default())
        .await;
    let got: Vec<_> = live.outcomes.iter().map(|o| (o.verdict, o.reason, o.status)).collect();
    assert_eq!(
        got,
        vec![
            (Verdict::Unanswered, Some(Unanswered::Stage), Some(502)),
            (Verdict::Unanswered, Some(Unanswered::Stage), Some(502)),
            (Verdict::Allowed, None, Some(200)),
        ]
    );

    let f_client = Client::new(f.endpoint(), cfg(), None).unwrap();
    let d_client = Client::new(d.endpoint(), cfg(), None).unwrap();
    let p = pipeline(&f_client, &d_client, requests, vec![0, 1, 2], Combine::And, RunOptions::default()).await;
    assert_eq!(p.rows[0].outcome.reason, Some(Unanswered::Upstream));
    assert_eq!(p.rows[0].decider, None);
    assert_eq!(p.rows[1].outcome.verdict, Verdict::Unanswered);
    assert_eq!(p.rows[2].outcome.verdict, Verdict::Allowed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_stage_connections_survive_an_idle_close() {
    let options = FaultOptions { idle_close: Some(Duration::from_millis(30)) };
    let f = FaultServer::start_with(flagger, options).await.unwrap();
    let d = FaultServer::decider().await.unwrap();
    let ep = front(&f, &d).await;
    let client = Client::new(ep, cfg(), None).unwrap();
    for _ in 0..3 {
        let o = client.send(&Request::new("GET", "/a").as_ref()).await.unwrap();
        assert_eq!((o.verdict, o.attempts), (Verdict::Allowed, 1));
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert_eq!(f.connections(), 3);
    assert_eq!(f.seen().len(), 3, "a connection found closed is dialed again without a lost send");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_or_ensemble_asks_the_decider_what_the_flagger_passed() {
    let (f, d) = (FaultServer::flagger().await.unwrap(), FaultServer::decider().await.unwrap());
    let paths = ["/a", "/flag", "/block", "/f-reject/block"];
    let requests: Arc<Requests> = Arc::new(paths.iter().map(|p| Request::new("GET", *p)).collect());
    let f_client = Client::new(f.endpoint(), cfg(), None).unwrap();
    let d_client = Client::new(d.endpoint(), cfg(), None).unwrap();
    let p = pipeline(&f_client, &d_client, requests, vec![0, 1, 2, 3], Combine::Or, RunOptions::default()).await;
    let got: Vec<_> = p.rows.iter().map(|r| (r.outcome.verdict, r.outcome.status)).collect();
    use Verdict::*;
    assert_eq!(got, vec![(Allowed, Some(200)), (Blocked, Some(403)), (Blocked, Some(403)), (Blocked, Some(403))]);
    let mut asked: Vec<_> = d.seen().iter().map(|s| s.path()).collect();
    asked.sort();
    assert_eq!(asked, vec!["/a", "/block", "/f-reject/block"]);
}

#[test]
fn a_proxy_cannot_be_a_stage() {
    let proxy = ReplayConfig { mode: themis_replay::Mode::Proxy, ..ReplayConfig::default() };
    let ep = Endpoint::new("127.0.0.1:9".parse().unwrap());
    assert_eq!(Stage::new(&ep, &proxy).unwrap_err(), themis_replay::ConfigError::ProxyStage);
}

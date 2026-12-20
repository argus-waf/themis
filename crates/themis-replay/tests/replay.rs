use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use themis_core::{Outcome, Request, Requests, SeededRng, Unanswered, Verdict};
use themis_replay::fault::{Action, FaultServer, Seen, standard};
use themis_replay::origin;
use themis_replay::{
    BlockProfile, Client, Endpoint, Mode, Order, ProbeError, Probes, RepairTick, RepairWatch, Replay, ReplayConfig,
    RunOptions, StopReason,
};

fn quick() -> ReplayConfig {
    ReplayConfig {
        timeout_ms: 400,
        connect_timeout_ms: 400,
        repair_pause_ms: 10,
        breaker_pause_ms: 10,
        concurrency: Some(1),
        order: Order::Stored,
        ..ReplayConfig::default()
    }
}

fn gets(paths: &[&str]) -> Arc<Requests> {
    Arc::new(paths.iter().map(|p| Request::new("GET", *p)).collect())
}

async fn run(endpoint: Endpoint, cfg: ReplayConfig, paths: &[&str]) -> Replay {
    let client = Client::new(endpoint, cfg, None).unwrap();
    client.replay(gets(paths), (0..paths.len() as u32).collect(), RunOptions::default()).await
}

fn shape(o: &Outcome) -> (Verdict, Option<Unanswered>, Option<u16>, u8) {
    (o.verdict, o.reason, o.status, o.attempts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verdicts_rejections_and_stage_errors() {
    let server = FaultServer::paths().await.unwrap();
    let paths = ["/allow", "/block", "/status/400", "/status/413", "/status/414", "/status/502", "/stage-error/first"];
    let r = run(server.endpoint(), quick(), &paths).await;
    let got: Vec<_> = r.outcomes.iter().map(shape).collect();
    assert_eq!(
        got,
        vec![
            (Verdict::Allowed, None, Some(200), 1),
            (Verdict::Blocked, None, Some(403), 1),
            (Verdict::Rejected, None, Some(400), 1),
            (Verdict::Rejected, None, Some(413), 1),
            (Verdict::Rejected, None, Some(414), 1),
            (Verdict::Rejected, None, Some(502), 1),
            (Verdict::Unanswered, Some(Unanswered::Stage), Some(502), 2),
        ]
    );
    assert!(r.outcomes[0].latency_ns.is_some_and(|ns| ns > 0));
    let s = &r.stats;
    assert_eq!((s.allowed, s.blocked, s.rejected, s.unanswered_total()), (1, 1, 4, 1));
    assert_eq!(s.rejected_by_status, [(400, 1), (413, 1), (414, 1), (502, 1)].into_iter().collect());
    assert_eq!(s.statuses[&502], 2);
    assert_eq!((s.connections, s.resends, s.repair_sent, s.repair_recovered), (2, 0, 1, 0));
    assert!((s.unanswered_share() - 1.0 / 7.0).abs() < 1e-12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_framings_are_all_read() {
    let server = FaultServer::paths().await.unwrap();
    let paths = [
        "/continue",
        "/chunked",
        "/status/204",
        "/status/304",
        "/big",
        "/eof",
        "/http10",
        "/conn-close",
        "/extra",
        "/allow",
    ];
    let mut requests: Vec<Request> = paths.iter().map(|p| Request::new("GET", *p)).collect();
    requests.push(Request::new("HEAD", "/allow"));
    requests.push(Request::new("HEAD", "/big"));
    requests.push(Request::new("GET", "/allow"));
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let n = requests.len() as u32;
    let r = client.replay(Arc::new(requests.into_iter().collect()), (0..n).collect(), RunOptions::default()).await;
    let statuses: Vec<_> = r.outcomes.iter().map(|o| (o.verdict, o.status)).collect();
    use Verdict::*;
    assert_eq!(
        statuses,
        vec![
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Rejected, Some(204)),
            (Rejected, Some(304)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
            (Allowed, Some(200)),
        ]
    );
    assert!(r.outcomes.iter().all(|o| o.attempts == 1));
    // the close-delimited - HTTP/1.0 - Connection: close and over-long answers each end their connection
    assert_eq!(r.stats.connections, 5);
    assert_eq!(server.connections(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodies_get_their_length_and_host_field_rows_one_host() {
    let server = FaultServer::paths().await.unwrap();
    let requests: Requests = [
        Request::new("POST", "/allow").with_body(b"hello".to_vec()),
        Request::new("POST", "/allow"),
        Request::new("GET", "/allow").with_header("Host", "own.test"),
        Request::new("POST", "/allow").with_header("Content-Length", "99").with_body(b"stale".to_vec()),
        Request::new("GET", "/allow").with_header("X", "a\x01b"),
    ]
    .into_iter()
    .collect();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let r = client.replay(Arc::new(requests), (0..5).collect(), RunOptions::default()).await;
    let got: Vec<_> = r.outcomes.iter().map(shape).collect();
    assert_eq!(got[..3], [(Verdict::Allowed, None, Some(200), 1); 3]);
    assert_eq!(got[3..], [(Verdict::Unanswered, Some(Unanswered::Unsendable), None, 0); 2]);
    let seen = server.seen();
    assert_eq!(seen.len(), 3, "unsendable rows never reach the subject");
    assert_eq!(seen[0].body, b"hello");
    assert_eq!(seen[1].header_values("content-length"), vec![&b"0"[..]]);
    assert_eq!(seen[2].header_values("host"), vec![&b"own.test"[..]]);
    assert_eq!(r.stats.unanswered[&Unanswered::Unsendable], 2);
    assert_eq!(r.stats.repair_sent, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_error_kinds_and_their_attempts() {
    let server = FaultServer::paths().await.unwrap();
    // each row alone on a fresh connection - so a dropped connection reads as reset rather than stale
    for (path, kind, attempts) in [
        ("/reset", Unanswered::Reset, 2),
        ("/close", Unanswered::Reset, 2),
        ("/partial", Unanswered::Reset, 2),
        ("/partial-body", Unanswered::Reset, 2),
        ("/garbage", Unanswered::BadAnswer, 2),
        ("/slow/3000", Unanswered::Timeout, 2),
    ] {
        let r = run(server.endpoint(), quick(), &[path]).await;
        assert_eq!(shape(&r.outcomes[0]), (Verdict::Unanswered, Some(kind), None, attempts), "{path}");
        assert_eq!(r.stats.resends, 0, "{path} is never re-sent in the pass");
        assert_eq!((r.stats.repair_sent, r.stats.repair_recovered), (1, 0), "{path}");
    }
    let before = server.seen().len();
    run(server.endpoint(), quick(), &["/reset"]).await;
    assert_eq!(server.seen().len() - before, 2, "the pass and the repair pass, nothing more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_connection_is_retried_once_then_repaired() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let r = run(Endpoint::new(addr), quick(), &["/allow", "/block"]).await;
    for o in &r.outcomes {
        assert_eq!(shape(o), (Verdict::Unanswered, Some(Unanswered::Connect), None, 0));
    }
    assert_eq!((r.stats.resends, r.stats.connections, r.stats.sent, r.stats.writes), (2, 0, 0, 0));
    assert_eq!(r.stats.repair_sent, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_connection_is_resent_once_on_a_fresh_one() {
    let server = FaultServer::paths().await.unwrap();
    let r = run(server.endpoint(), quick(), &["/allow", "/drop-reused", "/allow"]).await;
    let got: Vec<_> = r.outcomes.iter().map(shape).collect();
    assert_eq!(
        got,
        vec![
            (Verdict::Allowed, None, Some(200), 1),
            (Verdict::Allowed, None, Some(200), 2),
            (Verdict::Allowed, None, Some(200), 1),
        ]
    );
    assert_eq!((r.stats.resends, r.stats.connections, r.stats.repair_sent), (1, 2, 0));

    // stale - then the re-send on a fresh connection fails too - reset with no second re-send
    let r = run(server.endpoint(), quick(), &["/allow", "/close"]).await;
    assert_eq!(shape(&r.outcomes[1]), (Verdict::Unanswered, Some(Unanswered::Reset), None, 3));
    assert_eq!((r.stats.resends, r.stats.repair_sent), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_repair_pass_recovers_what_failed_once() {
    let first: Mutex<HashMap<Vec<u8>, usize>> = Mutex::new(HashMap::new());
    let server = FaultServer::start(move |s: &Seen| {
        let mut m = first.lock().unwrap();
        let n = m.entry(s.target.clone()).or_default();
        *n += 1;
        if *n == 1 && s.target_has("flaky") { Action::Reset } else { standard(s) }
    })
    .await
    .unwrap();
    // the failing rows come first on fresh connections - a reset on a reused one would read as stale
    let r = run(server.endpoint(), quick(), &["/allow?flaky=1", "/block?flaky=2", "/allow"]).await;
    let got: Vec<_> = r.outcomes.iter().map(shape).collect();
    assert_eq!(
        got,
        vec![
            (Verdict::Allowed, None, Some(200), 2),
            (Verdict::Blocked, None, Some(403), 2),
            (Verdict::Allowed, None, Some(200), 1),
        ]
    );
    assert_eq!((r.stats.repair_sent, r.stats.repair_recovered, r.stats.unanswered_total()), (2, 2, 0));
    assert_eq!((r.stats.writes, r.stats.resends), (5, 0));
}

fn watched() -> (RepairWatch, Arc<Mutex<Vec<RepairTick>>>) {
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let t = ticks.clone();
    (RepairWatch::new(move |x| t.lock().unwrap().push(x)), ticks)
}

#[test]
fn a_stage_watch_marks_its_ticks() {
    let (watch, ticks) = watched();
    (watch.stage("decider").0)(RepairTick { done: 1, pending: 2, ..RepairTick::default() });
    assert_eq!(ticks.lock().unwrap()[0], RepairTick { stage: "decider", done: 1, pending: 2, ..RepairTick::default() });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_repair_pass_tells_its_start_and_every_row() {
    let first: Mutex<HashMap<Vec<u8>, usize>> = Mutex::new(HashMap::new());
    let server = FaultServer::start(move |s: &Seen| {
        let mut m = first.lock().unwrap();
        let n = m.entry(s.target.clone()).or_default();
        *n += 1;
        if *n == 1 && s.target_has("flaky") { Action::Reset } else { standard(s) }
    })
    .await
    .unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let (watch, ticks) = watched();
    let paths = ["/allow?flaky=1", "/block?flaky=2", "/allow"];
    let opts = RunOptions { repair: Some(watch), ..RunOptions::default() };
    let r = client.replay(gets(&paths), (0..3).collect(), opts).await;
    assert_eq!(r.stats.repair_recovered, 2);
    let got: Vec<(usize, usize, usize)> =
        ticks.lock().unwrap().iter().map(|t| (t.done, t.pending, t.recovered)).collect();
    assert_eq!(got, vec![(0, 2, 0), (1, 2, 1), (2, 2, 2)]);

    let (watch, ticks) = watched();
    let opts = RunOptions { repair: Some(watch), ..RunOptions::default() };
    client.replay(gets(&["/allow", "/block"]), vec![0, 1], opts).await;
    assert!(ticks.lock().unwrap().is_empty(), "no repair pass, no ticks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_pass_that_gives_up_says_how_many_it_left() {
    let paths = vec!["/close"; 120];
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let (watch, ticks) = watched();
    let opts = RunOptions { repair: Some(watch), ..RunOptions::default() };
    let r = client.replay(gets(&paths), (0..120).collect(), opts).await;
    let ticks = ticks.lock().unwrap();
    let last = ticks.last().unwrap();
    assert_eq!((last.done, last.pending, last.abandoned), (51, 120, r.stats.repair_abandoned));
    assert_eq!(ticks.first().unwrap().pending, 120);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_breaker_stops_a_dead_subject_and_leaves_rows_unsent() {
    let served = AtomicUsize::new(0);
    let server =
        FaultServer::start(
            move |s: &Seen| {
                if served.fetch_add(1, Ordering::SeqCst) < 100 { standard(s) } else { Action::Close }
            },
        )
        .await
        .unwrap();
    let paths: Vec<String> = (0..3000).map(|i| format!("/allow?i={i}")).collect();
    let requests: Requests = paths.iter().map(|p| Request::new("GET", p.as_str())).collect();
    let progress = Arc::new(AtomicUsize::new(0));
    let cfg = ReplayConfig { concurrency: Some(4), order: Order::Shuffled, ..quick() };
    let client = Client::new(server.endpoint(), cfg, None).unwrap();
    let opts = RunOptions {
        progress: Some(progress.clone()),
        breaker_probe: Some(Request::new("GET", "/allow")),
        breaker_any_answer: false,
        declared: Default::default(),
        repair: None,
    };
    let r = client.replay(Arc::new(requests), (0..3000).collect(), opts).await;
    assert_eq!(r.outcomes.len(), 3000);
    assert_eq!(r.stats.stop, Some(StopReason::SubjectDown));
    assert_eq!(r.stats.breaker_trips, 1);
    assert_eq!(r.stats.allowed, 100);
    let not_sent = r.stats.unanswered[&Unanswered::NotSent];
    assert!(not_sent > 2000, "{not_sent} rows unsent");
    assert!(r.outcomes.iter().filter(|o| o.reason == Some(Unanswered::NotSent)).all(|o| o.attempts == 0));
    assert_eq!(r.stats.repair_sent, 0, "no repair pass once the subject is down");
    assert_eq!(progress.load(Ordering::SeqCst), 3000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_breaker_goes_on_when_the_probe_passes() {
    let mut paths = vec!["/close"; 60];
    paths.extend(["/allow"; 200]);
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let opts = RunOptions {
        progress: None,
        breaker_probe: Some(Request::new("GET", "/allow")),
        breaker_any_answer: false,
        declared: Default::default(),
        repair: None,
    };
    let r = client.replay(gets(&paths), (0..260).collect(), opts).await;
    assert_eq!(r.stats.breaker_trips, 1);
    assert_eq!(r.stats.stop, None);
    assert_eq!(r.stats.allowed, 200);
    assert_eq!(r.stats.unanswered[&Unanswered::Reset], 60);
    assert_eq!(r.stats.repair_sent, 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_reset_is_an_answer_never_repaired_or_tripping_the_breaker() {
    let mut paths = vec!["/reset"; 60];
    paths.extend(["/allow"; 200]);
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let opts = RunOptions {
        progress: None,
        breaker_probe: Some(Request::new("GET", "/allow")),
        breaker_any_answer: false,
        declared: themis_core::Declared { statuses: vec![], reset: true },
        repair: None,
    };
    let r = client.replay(gets(&paths), (0..260).collect(), opts).await;
    assert_eq!(r.stats.breaker_trips, 0);
    assert_eq!(r.stats.unanswered[&Unanswered::Reset], 60);
    assert_eq!(r.stats.repair_sent, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undeclared_gateway_status_mid_run_trips_the_breaker() {
    let mut paths = vec!["/status/503"; 60];
    paths.extend(["/allow"; 200]);
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let opts = RunOptions { breaker_probe: Some(Request::new("GET", "/allow")), ..RunOptions::default() };
    let r = client.replay(gets(&paths), (0..260).collect(), opts).await;
    assert_eq!(r.stats.breaker_trips, 1);
    assert_eq!(r.stats.stop, None);
    assert_eq!(r.stats.rejected, 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_repair_pass_gives_up_after_a_breaker_limit_of_failures() {
    let paths = vec!["/close"; 120];
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let r = client.replay(gets(&paths), (0..120).collect(), RunOptions::default()).await;
    assert_eq!(r.stats.repair_sent, 51);
    assert_eq!(r.stats.repair_abandoned, 69);
    assert_eq!(r.stats.unanswered[&Unanswered::Reset], 120);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_row_gets_its_own_outcome_under_concurrency() {
    let server = FaultServer::paths().await.unwrap();
    let kinds = ["/allow", "/block", "/status/404", "/status/400"];
    let paths: Vec<String> = (0..5000).map(|i| format!("{}?i={i}", kinds[i % 4])).collect();
    let requests: Arc<Requests> = Arc::new(paths.iter().map(|p| Request::new("GET", p.as_str())).collect());
    let rows: Vec<u32> = (0..5000).rev().collect();
    let progress = Arc::new(AtomicUsize::new(0));
    let cfg = ReplayConfig { concurrency: Some(16), order: Order::Shuffled, seed: "order-check".into(), ..quick() };
    let client = Client::new(server.endpoint(), cfg, None).unwrap();
    let opts = RunOptions {
        progress: Some(progress.clone()),
        breaker_probe: Some(Request::new("GET", "/allow")),
        breaker_any_answer: false,
        declared: Default::default(),
        repair: None,
    };
    let r = client.replay(requests, rows.clone(), opts).await;
    assert_eq!(r.outcomes.len(), rows.len());
    for (o, &row) in r.outcomes.iter().zip(&rows) {
        let expected = match row % 4 {
            0 => (Verdict::Allowed, Some(200)),
            1 => (Verdict::Blocked, Some(403)),
            2 => (Verdict::Rejected, Some(404)),
            _ => (Verdict::Rejected, Some(400)),
        };
        assert_eq!((o.verdict, o.status), expected, "row {row}");
    }
    let perm = SeededRng::from_seed_str("order-check").permutation(rows.len());
    assert_eq!(r.order, perm.iter().map(|&j| rows[j as usize]).collect::<Vec<_>>());
    assert_eq!(progress.load(Ordering::SeqCst), 5000);
    assert_eq!(r.stats.workers, 16);
    assert!(r.stats.connections <= 16);
    assert_eq!(r.stats.sent, 5000);
    assert_eq!(r.stats.seed.as_deref(), Some("order-check"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_marker_is_part_of_the_block() {
    let server = FaultServer::paths().await.unwrap();
    let cfg = ReplayConfig {
        block: BlockProfile { status: vec![403], body_contains: Some("blocked by policy".into()) },
        ..quick()
    };
    let r = run(server.endpoint(), cfg, &["/block-marked", "/block"]).await;
    assert_eq!((r.outcomes[0].verdict, r.outcomes[1].verdict), (Verdict::Blocked, Verdict::Rejected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_mode_allows_only_what_reached_the_origin() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_ep = Endpoint::new(listener.local_addr().unwrap());
    let nonce = origin::fresh_nonce();
    tokio::spawn(origin::serve(listener, nonce.clone()));
    let cfg = ReplayConfig { mode: Mode::Proxy, ..quick() };
    assert!(Client::new(origin_ep.clone(), cfg.clone(), None).is_err(), "proxy mode needs the nonce");

    let client = Client::new(origin_ep.clone(), cfg.clone(), Some(&nonce)).unwrap();
    let r = client.replay(gets(&["/anything", "/block"]), vec![0, 1], RunOptions::default()).await;
    assert!(r.outcomes.iter().all(|o| o.verdict == Verdict::Allowed));

    let checked = ReplayConfig { check_origin_digest: true, ..cfg.clone() };
    let r = Client::new(origin_ep.clone(), checked, Some(&nonce))
        .unwrap()
        .replay(gets(&["/a", "/b"]), vec![0, 1], RunOptions::default())
        .await;
    assert_eq!((r.stats.allowed, r.stats.origin_changed), (2, 0), "straight to the origin nothing changes");
    let stamp = nonce.clone();
    let rewriting = FaultServer::start(move |_: &Seen| {
        Action::Reply(themis_replay::fault::Reply::new(200).header("X-Themis-Origin", &stamp).body("0".repeat(64)))
    })
    .await
    .unwrap();
    let checked = ReplayConfig { check_origin_digest: true, ..cfg.clone() };
    let r = Client::new(rewriting.endpoint(), checked, Some(&nonce))
        .unwrap()
        .replay(gets(&["/a"]), vec![0], RunOptions::default())
        .await;
    assert_eq!((r.stats.allowed, r.stats.origin_changed), (1, 1));

    let other = Client::new(origin_ep, cfg.clone(), Some("another-run")).unwrap();
    let r = other.replay(gets(&["/anything"]), vec![0], RunOptions::default()).await;
    assert_eq!((r.outcomes[0].verdict, r.outcomes[0].status), (Verdict::Rejected, Some(200)));

    let server = FaultServer::paths().await.unwrap();
    let waf = Client::new(server.endpoint(), cfg, Some(&nonce)).unwrap();
    let r = waf.replay(gets(&["/block", "/allow", "/status/414"]), vec![0, 1, 2], RunOptions::default()).await;
    let got: Vec<_> = r.outcomes.iter().map(|o| (o.verdict, o.status)).collect();
    assert_eq!(
        got,
        vec![(Verdict::Blocked, Some(403)), (Verdict::Rejected, Some(200)), (Verdict::Rejected, Some(414))]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_origin_answers_with_the_digest_of_what_it_received() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = Endpoint::new(listener.local_addr().unwrap());
    tokio::spawn(origin::serve(listener, "n".into()));
    let req = Request::new("POST", "/form").with_header("A", "1").with_body(b"hello".to_vec());
    let mut sent = Vec::new();
    themis_replay::encode(&req.as_ref(), ep.authority.as_bytes(), &mut sent).unwrap();

    use std::io::Write;
    let mut s = std::net::TcpStream::connect(ep.addr).unwrap();
    s.write_all(&sent).unwrap();
    let mut reader = themis_replay::AnswerReader::new();
    let mut answer = themis_replay::Answer::default();
    reader.read(&mut s, themis_replay::ReadOptions::default(), &mut answer).unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.origin(), Some(&b"n"[..]));
    assert_eq!(answer.body_prefix(), origin::digest_hex(&sent).as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_up_probes_say_which_check_failed() {
    let server = FaultServer::paths().await.unwrap();
    let client = Client::new(server.endpoint(), quick(), None).unwrap();
    let probes = |b: &str, k: &str| Probes { benign: Request::new("GET", b), blocked: Request::new("GET", k) };
    let report = client.probe(&probes("/allow", "/block")).await.unwrap();
    assert_eq!((report.benign.verdict, report.blocked.verdict), (Verdict::Allowed, Verdict::Blocked));
    assert!(matches!(client.probe(&probes("/block", "/block")).await, Err(ProbeError::Benign(_))));
    assert!(matches!(client.probe(&probes("/allow", "/allow")).await, Err(ProbeError::Blocked(_))));
    let err = client.probe(&probes("/close", "/block")).await.unwrap_err();
    assert!(err.to_string().contains("unanswered (reset)"), "{err}");
    let bad = Probes { benign: Request::new("GET", "/").with_header("X", "\n"), blocked: Request::new("GET", "/") };
    assert!(matches!(client.probe(&bad).await, Err(ProbeError::Unsendable { which: "benign", .. })));

    let proxy = ReplayConfig { mode: Mode::Proxy, ..quick() };
    let through_waf = Client::new(server.endpoint(), proxy.clone(), Some("nonce")).unwrap();
    assert!(matches!(through_waf.probe(&probes("/allow", "/block")).await, Err(ProbeError::Nonce(_))));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = Endpoint::new(listener.local_addr().unwrap());
    tokio::spawn(origin::serve(listener, "nonce".into()));
    let bare_origin = Client::new(ep, proxy, Some("nonce")).unwrap();
    assert!(matches!(bare_origin.probe(&probes("/allow", "/block")).await, Err(ProbeError::Blocked(_))));
}

#[test]
fn configs_read_with_defaults() {
    let cfg: ReplayConfig = serde_json::from_str(
        r#"{"mode": "proxy", "block": {"status": [403, 406], "body_contains": "denied"}, "host": "shop.test",
            "timeout_ms": 5000, "concurrency": 8, "order": "stored", "seed": "s1"}"#,
    )
    .unwrap();
    assert_eq!(cfg.mode, Mode::Proxy);
    assert_eq!(cfg.block.status, vec![403, 406]);
    assert_eq!(cfg.allow.status, vec![200]);
    assert_eq!((cfg.timeout_ms, cfg.connect_timeout_ms), (5000, 5000));
    assert_eq!((cfg.concurrency, cfg.order), (Some(8), Order::Stored));
    let d: ReplayConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(d, ReplayConfig::default());
    assert_eq!(d.breaker_limit(), 50);
    let back: ReplayConfig = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(back, cfg);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_run_stops_sending() {
    let server = FaultServer::paths().await.unwrap();
    let paths: Vec<String> = (0..400).map(|i| format!("/slow/20?i={i}")).collect();
    let requests: Arc<Requests> = Arc::new(paths.iter().map(|p| Request::new("GET", p.as_str())).collect());
    let client = Client::new(server.endpoint(), ReplayConfig { concurrency: Some(2), ..quick() }, None).unwrap();
    let run = client.replay(requests, (0..400).collect(), RunOptions::default());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(200), run).await.is_err());
    let at_drop = server.seen().len();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(server.seen().len() <= at_drop + 2, "{} sent after the drop", server.seen().len() - at_drop);
    assert!(at_drop < 400);
}

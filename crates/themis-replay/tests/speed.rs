use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use themis_core::{Request, Requests, Unanswered, Verdict};
use themis_replay::fault::{Action, FaultServer, Reply, Seen, standard};
use themis_replay::{
    Classifier, Moment, Pass, ReplayConfig, SpeedConfig, SpeedError, SpeedSide, cache_suspected, decisions_digest,
    session,
};

fn side(name: &str, server: &FaultServer) -> SpeedSide {
    SpeedSide::new(name, server.endpoint(), Classifier::new(&ReplayConfig::default(), None).unwrap())
}

fn suite(n: usize) -> Requests {
    (0..n).map(|i| Request::new("GET", format!("/{}?i={i}", if i % 4 == 0 { "block" } else { "allow" }))).collect()
}

fn quick() -> SpeedConfig {
    SpeedConfig { timeout_ms: 2_000, connect_timeout_ms: 2_000, ..SpeedConfig::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_run_abba_with_a_callback_around_each() {
    let a = FaultServer::paths().await.unwrap();
    let b = FaultServer::paths().await.unwrap();
    let sides = [side("reference", &a), side("subject", &b)];
    let requests = suite(40);
    let rows: Vec<u32> = (0..40).collect();
    let mut moments = Vec::new();
    let reading = tokio::task::block_in_place(|| {
        session(&requests, &rows, &sides, &quick(), |m| {
            moments.push(m);
            Ok(())
        })
    })
    .unwrap();
    use Pass::*;
    assert_eq!(
        reading.schedule,
        vec![
            (0, Timed(0)),
            (1, Timed(0)),
            (1, Timed(1)),
            (0, Timed(1)),
            (0, Timed(2)),
            (1, Timed(2)),
            (1, Timed(3)),
            (0, Timed(3))
        ]
    );
    assert_eq!(moments.len(), 2 * (2 + 8));
    assert_eq!(moments[0], Moment::Before { side: 0, pass: Warmup });
    assert_eq!(moments[3], Moment::After { side: 1, pass: Warmup });
    assert_eq!(moments[4], Moment::Before { side: 0, pass: Timed(0) });
    assert_eq!(moments.last(), Some(&Moment::After { side: 0, pass: Timed(3) }));
    assert_eq!(reading.stopped, None);
    #[cfg(target_os = "macos")]
    assert_eq!(reading.thread, "qos user-interactive");

    for s in &reading.sides {
        assert_eq!(s.timed.len(), 4);
        assert!(s.mismatched.is_empty());
        for p in std::iter::once(&s.warmup).chain(&s.timed) {
            assert_eq!(p.outcomes.len(), 40);
            assert_eq!(p.digest, s.warmup.digest);
            assert_eq!(p.connect_ns.len(), 1, "one connection per pass");
            assert!(p.outcomes.iter().all(|o| o.attempts == 1 && o.latency_ns.is_some()));
        }
        assert_eq!(s.warmup.outcomes[0].verdict, Verdict::Blocked);
        assert_eq!(s.warmup.outcomes[1].verdict, Verdict::Allowed);
        for (i, m) in s.median_ns.iter().enumerate() {
            let mut v: Vec<u64> = s.timed.iter().map(|p| p.outcomes[i].latency_ns.unwrap()).collect();
            v.sort_unstable();
            assert_eq!(*m, Some((v[1] + v[2]) / 2));
        }
    }
    // 5 passes of 40 rows on each side - each pass on its own connection
    assert_eq!((a.seen().len(), a.connections()), (200, 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memoizing_server_trips_the_cache_probe() {
    let reference = FaultServer::costly(Duration::from_micros(400)).await.unwrap();
    let memo = FaultServer::memo(Duration::from_micros(400)).await.unwrap();
    let sides = [side("reference", &reference), side("memo", &memo)];
    let requests = suite(150);
    let rows: Vec<u32> = (0..150).collect();
    let reading = tokio::task::block_in_place(|| session(&requests, &rows, &sides, &quick(), |_| Ok(()))).unwrap();
    let (r, m) = (&reading.sides[0], &reading.sides[1]);
    let ratio = |s: &themis_replay::SideReading| s.cache_ratio.iter().map(|x| x.unwrap()).collect::<Vec<_>>();
    assert!(ratio(m).iter().all(|&x| x < 0.6), "memo drops after its warm-up: {:?}", ratio(m));
    assert!(ratio(r).iter().all(|&x| x > 0.7), "the reference does not: {:?}", ratio(r));
    // a memo the warm-up fills looks like a start-up cost from here - the manifest's memo switch rules it out
    assert!(m.cache_ratio_first.iter().all(|x| x.unwrap() > 0.5), "{:?}", m.cache_ratio_first);

    let late = FaultServer::memo_after(Duration::from_micros(400), 2).await.unwrap();
    let sides = [side("reference", &reference), side("late memo", &late)];
    let reading = tokio::task::block_in_place(|| session(&requests, &rows, &sides, &quick(), |_| Ok(()))).unwrap();
    let (r, m) = (&reading.sides[0], &reading.sides[1]);
    assert!(m.cache_ratio_first.iter().all(|x| x.unwrap() < 0.6), "{:?}", m.cache_ratio_first);
    assert!(cache_suspected(m, r));
    assert!(!cache_suspected(r, m));
    assert!(!cache_suspected(r, r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trickling_answer_times_out_as_a_whole() {
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let trickle =
        FaultServer::start(move |_s: &Seen| Action::Trickle(answer.clone(), Duration::from_millis(40))).await.unwrap();
    let sides = [side("trickle", &trickle)];
    let requests = suite(1);
    let config = SpeedConfig { timeout_ms: 300, passes: 1, ..quick() };
    let t0 = std::time::Instant::now();
    let reading = tokio::task::block_in_place(|| session(&requests, &[0], &sides, &config, |_| Ok(()))).unwrap();
    let o = &reading.sides[0].warmup.outcomes[0];
    assert_eq!((o.verdict, o.reason), (Verdict::Unanswered, Some(Unanswered::Timeout)));
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_decisions_stop_the_reading() {
    let sightings = AtomicUsize::new(0);
    let fickle = FaultServer::start(move |s: &Seen| {
        if s.target_has("i=3") && sightings.fetch_add(1, Ordering::SeqCst) % 2 == 1 {
            Reply::new(403).into()
        } else {
            standard(s)
        }
    })
    .await
    .unwrap();
    let steady = FaultServer::paths().await.unwrap();
    let sides = [side("reference", &steady), side("fickle", &fickle)];
    let requests = suite(8);
    let rows: Vec<u32> = (0..8).collect();
    let reading = tokio::task::block_in_place(|| session(&requests, &rows, &sides, &quick(), |_| Ok(()))).unwrap();
    assert!(reading.stopped.as_deref().unwrap().contains("fickle"));
    assert_eq!(reading.schedule, vec![(0, Pass::Timed(0)), (1, Pass::Timed(0))]);
    assert_eq!(reading.sides[1].mismatched, vec![0]);

    let keep_going = SpeedConfig { stop_on_mismatch: false, ..quick() };
    let reading = tokio::task::block_in_place(|| session(&requests, &rows, &sides, &keep_going, |_| Ok(()))).unwrap();
    assert_eq!(reading.stopped, None);
    assert_eq!(reading.sides[1].mismatched, vec![0, 2]);
    assert!(reading.sides[0].mismatched.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_are_never_resent_in_a_pass() {
    let server =
        FaultServer::start(|s: &Seen| if s.target_has("drop") { Action::Close } else { standard(s) }).await.unwrap();
    let requests: Requests = ["/allow", "/allow?drop", "/allow"].iter().map(|p| Request::new("GET", *p)).collect();
    let sides = [side("only", &server)];
    let cfg = SpeedConfig { passes: 1, ..quick() };
    let reading = tokio::task::block_in_place(|| session(&requests, &[0, 1, 2], &sides, &cfg, |_| Ok(()))).unwrap();
    let pass = &reading.sides[0].timed[0];
    let o = pass.outcomes[1];
    assert_eq!((o.verdict, o.reason, o.attempts), (Verdict::Unanswered, Some(Unanswered::Stale), 1));
    assert_eq!(pass.outcomes[2].verdict, Verdict::Allowed);
    assert_eq!(pass.connect_ns.len(), 2, "the next row dials again off the clock");
    let drops = server.seen().iter().filter(|s| s.target_has("drop")).count();
    assert_eq!(drops, 2, "once in the warm-up and once in the timed pass");
    assert_eq!(decisions_digest(&pass.outcomes), reading.sides[0].warmup.digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_callback_can_stop_a_session() {
    let server = FaultServer::paths().await.unwrap();
    let sides = [side("a", &server), side("b", &server)];
    let requests = suite(4);
    let err = tokio::task::block_in_place(|| {
        session(&requests, &[0, 1], &sides, &quick(), |m| match m {
            Moment::Before { side: 1, pass: Pass::Timed(0) } => Err("the machine is busy".into()),
            _ => Ok(()),
        })
    })
    .unwrap_err();
    match err {
        SpeedError::Stopped { moment, reason } => {
            assert_eq!(moment, Moment::Before { side: 1, pass: Pass::Timed(0) });
            assert_eq!(reason, "the machine is busy");
        }
        other => panic!("{other}"),
    }
    assert!(matches!(session(&requests, &[0], &[], &quick(), |_| Ok(())), Err(SpeedError::Empty)));
}

use std::time::Duration;

use themis_core::{ATTACK, BENIGN, Label, Outcome, Request, Requests, UNLABELED, Unanswered};
use themis_replay::fault::FaultServer;
use themis_replay::{
    Classifier, Pass, PassReading, ReplayConfig, SideReading, SpeedConfig, SpeedReading, SpeedSide, decisions_digest,
    session,
};
use themis_speed::{Kind, Roles, SpeedInfo, SpeedReport, StatsError, StatsOptions, summarize};

fn pass(pass: Pass, ns: &[Option<u64>]) -> PassReading {
    let outcomes: Vec<Outcome> = ns
        .iter()
        .map(|n| match n {
            Some(n) => Outcome::allowed().with_status(200).with_attempts(1).with_latency_ns(*n),
            None => Outcome::unanswered(Unanswered::Timeout).with_attempts(1),
        })
        .collect();
    PassReading {
        pass,
        digest: decisions_digest(&outcomes),
        outcomes,
        connect_ns: vec![40_000],
        wall_ns: ns.iter().flatten().sum(),
    }
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    v.sort_by(f64::total_cmp);
    let m = v.len() / 2;
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[m]),
        _ => Some((v[m - 1] + v[m]) / 2.0),
    }
}

/// a side whose three timed passes take `ns` and whose warm-up takes `warm` times as long - as the session reads it
fn side(name: &str, ns: &[Option<u64>], warm: f64) -> SideReading {
    let warmup: Vec<Option<u64>> = ns.iter().map(|n| n.map(|n| (n as f64 * warm) as u64)).collect();
    let timed: Vec<PassReading> = (0..3).map(|k| pass(Pass::Timed(k), ns)).collect();
    let ratio = |a: &PassReading, b: &[Option<u64>]| {
        median(a.outcomes.iter().zip(b).filter_map(|(o, b)| Some(o.latency_ns? as f64 / (*b)? as f64)).collect())
    };
    SideReading {
        name: name.into(),
        cache_ratio: timed.iter().map(|p| ratio(p, &warmup)).collect(),
        cache_ratio_first: timed.iter().skip(1).map(|p| ratio(p, ns)).collect(),
        warmup: pass(Pass::Warmup, &warmup),
        median_ns: ns.to_vec(),
        mismatched: Vec::new(),
        timed,
    }
}

fn reading(sides: Vec<SideReading>) -> SpeedReading {
    let schedule = (0..3).flat_map(|k| (0..sides.len()).map(move |i| (i, Pass::Timed(k)))).collect();
    SpeedReading { sides, schedule, stopped: None, thread: "qos user-interactive".into() }
}

fn info() -> SpeedInfo {
    SpeedInfo {
        session: "s1".into(),
        subject_version: "v1".into(),
        suite: "toy-suite".into(),
        suite_sha256: "ab".repeat(32),
        machine: "toy machine".into(),
        fingerprint_sha256: "cd".repeat(32),
        one_core: true,
        ..SpeedInfo::default()
    }
}

fn ms(n: u64) -> Option<u64> {
    Some(n * 1_000_000)
}

/// 80 browsing rows at 1..=80 ms and 20 attack rows at 10 ms on the reference - the subject twice and three times as slow
fn toy() -> (SpeedReading, Vec<Label>) {
    let mut reference = Vec::new();
    let mut subject = Vec::new();
    let mut labels = Vec::new();
    for i in 1..=80 {
        reference.push(ms(i));
        subject.push(ms(2 * i));
        labels.push(BENIGN);
    }
    for _ in 0..20 {
        reference.push(ms(10));
        subject.push(ms(30));
        labels.push(ATTACK);
    }
    (reading(vec![side("crs-pl1", &reference, 1.05), side("titan", &subject, 1.05)]), labels)
}

#[test]
fn figures_per_kind_on_known_latencies() {
    let (reading, labels) = toy();
    let report = summarize(&reading, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    assert_eq!((report.subject.as_str(), report.reference.as_str()), ("titan", "crs-pl1"));
    assert!(!report.cache_suspected && report.notes.is_empty(), "{:?}", report.notes);

    let browsing = report.summary(Kind::Browsing).unwrap();
    let r = &browsing.reference_latency;
    assert_eq!((r.requests, r.p50_ms, r.mean_ms, r.max_ms), (80, 40.5, 40.5, 80.0));
    assert!((r.p90_ms - 72.1).abs() < 1e-9 && (r.p99_ms - 79.21).abs() < 1e-9);
    assert_eq!(browsing.subject_latency.p50_ms, 81.0);
    for figure in [browsing.ratio.p50, browsing.ratio.mean] {
        assert!((figure.value - 2.0).abs() < 1e-12);
        assert!((figure.lo.unwrap() - 2.0).abs() < 1e-12 && (figure.hi.unwrap() - 2.0).abs() < 1e-12);
    }
    assert!((browsing.ratio.p99.value - 2.0).abs() < 1e-12 && browsing.ratio.p99.lo.is_none());
    assert_eq!(browsing.ratio.per_request_median, 2.0);
    assert!(browsing.headline);
    assert_eq!(browsing.floor_p50_ms, None);

    let attack = report.summary(Kind::Attack).unwrap();
    assert!((attack.ratio.mean.value - 3.0).abs() < 1e-12);
    let all = report.kind(Kind::All).unwrap();
    assert_eq!((all.rows, all.paired), (100, 100));
    let mean = (2.0 * 3240.0 + 600.0) / (3240.0 + 200.0);
    assert!((all.ratio.as_ref().unwrap().mean.value - mean).abs() < 1e-12);
    assert_eq!(all.rounds.len(), 3);
    assert!(all.rounds.iter().all(|r| r.requests == 100 && (r.mean.unwrap() - mean).abs() < 1e-12));
    assert_eq!(report.kind(Kind::Browsing).unwrap().p99_order.len(), 2);
    assert_eq!(report.sides[0].role, "reference");
    assert_eq!(report.schedule.len(), 6);
}

#[test]
fn the_bootstrap_draws_the_same_rows_for_both_sides_and_is_seeded() {
    // per-row noise both sides share - a paired draw cancels it and an unpaired one would not
    let mut rng = themis_core::SeededRng::from_seed_str("noise");
    let base: Vec<u64> = (0..300).map(|_| 1_000_000 + rng.below(9_000_000)).collect();
    let reference: Vec<Option<u64>> = base.iter().map(|&b| Some(b)).collect();
    let subject: Vec<Option<u64>> =
        base.iter().enumerate().map(|(i, &b)| Some(b * 3 / 2 + (i as u64 % 7) * 50_000)).collect();
    let r = reading(vec![side("ref", &reference, 1.0), side("sub", &subject, 1.0)]);
    let labels = vec![BENIGN; 300];
    let options = StatsOptions { draws: 500, seed: "seed-a".into() };
    let a = summarize(&r, Roles::default(), &labels, &info(), &options).unwrap();
    let again = summarize(&r, Roles::default(), &labels, &info(), &options).unwrap();
    assert_eq!(a, again);
    assert_eq!((a.draws, a.seed.as_str()), (500, "seed-a"));

    let ratio = a.summary(Kind::Browsing).unwrap().ratio;
    for figure in [ratio.mean, ratio.p50] {
        let (lo, hi) = (figure.lo.unwrap(), figure.hi.unwrap());
        assert!(lo <= figure.value && figure.value <= hi, "{figure:?}");
        assert!(hi - lo < 0.05, "a paired draw keeps the interval tight: {figure:?}");
    }
    let other = summarize(&r, Roles::default(), &labels, &info(), &StatsOptions { draws: 500, seed: "seed-b".into() })
        .unwrap()
        .summary(Kind::Browsing)
        .unwrap()
        .ratio;
    assert_ne!(ratio.mean.lo, other.mean.lo);
    assert_eq!(ratio.mean.value, other.mean.value);
}

#[test]
fn what_keeps_a_reading_from_a_headline() {
    let (r, labels) = toy();
    let busy = SpeedInfo { busy: true, ..info() };
    let report = summarize(&r, Roles::default(), &labels, &busy, &StatsOptions::default()).unwrap();
    assert!(report.summaries().iter().all(|s| s.busy && !s.headline));

    let as_served = SpeedInfo { one_core: false, translated: true, ..info() };
    let report = summarize(&r, Roles::default(), &labels, &as_served, &StatsOptions::default()).unwrap();
    assert_eq!(report.notes.len(), 2);
    assert!(report.summaries().iter().all(|s| !s.headline && s.translated));

    let mut stopped = r.clone();
    stopped.stopped = Some("titan's decisions in round 1 differ from its warm-up".into());
    stopped.sides[1].mismatched = vec![1];
    let report = summarize(&stopped, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    assert!(report.kinds.iter().all(|k| !k.headline));

    // one browsing row the subject never answered - browsing and all lose the headline but attack keeps it
    let mut gap = r.clone();
    gap.sides[1].median_ns[3] = None;
    let report = summarize(&gap, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    let browsing = report.kind(Kind::Browsing).unwrap();
    assert_eq!((browsing.rows, browsing.paired, browsing.headline), (80, 79, false));
    assert!(report.kind(Kind::Attack).unwrap().headline);
    assert!(!report.kind(Kind::All).unwrap().headline);
    assert_eq!(report.sides[1].untimed, 1);
}

#[test]
fn a_memo_across_passes_marks_the_cache_and_a_missing_kind_has_no_summary() {
    let rows: Vec<Option<u64>> = (1..=50).map(ms).collect();
    let labels = vec![BENIGN; 50];
    // a slow warm-up alone is a start-up cost - a gpu capturing graphs - and never a cache
    let r = reading(vec![side("ref", &rows, 1.05), side("gpu", &rows, 4.0)]);
    let report = summarize(&r, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    assert!(!report.cache_suspected);

    let mut memo = side("memo", &rows, 1.05);
    memo.cache_ratio_first = vec![Some(0.25), Some(0.25)];
    let r = reading(vec![side("ref", &rows, 1.05), memo]);
    let report = summarize(&r, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    assert!(report.cache_suspected);
    let browsing = report.summary(Kind::Browsing).unwrap();
    assert!(browsing.cache_suspected && !browsing.headline);
    assert!(report.summary(Kind::Attack).is_none());
    assert_eq!(report.kind(Kind::Attack).unwrap().rows, 0);
    assert_eq!(report.summaries().len(), 2);

    let unlabeled = vec![UNLABELED; 50];
    let report = summarize(&r, Roles::default(), &unlabeled, &info(), &StatsOptions::default()).unwrap();
    assert!(report.summary(Kind::Browsing).is_none());
    assert_eq!(report.summary(Kind::All).unwrap().subject_latency.requests, 50);
}

#[test]
fn the_floor_goes_beside_every_kind() {
    let (r, labels) = toy();
    let mut sides = r.sides.clone();
    let floor: Vec<Option<u64>> = (0..100).map(|_| Some(120_000)).collect();
    sides.push(side("themis-origin", &floor, 1.0));
    let r = reading(sides);
    let roles = Roles { floor: Some(2), ..Roles::default() };
    let report = summarize(&r, roles, &labels, &info(), &StatsOptions::default()).unwrap();
    assert_eq!(report.floor.as_deref(), Some("themis-origin"));
    for s in report.summaries() {
        assert_eq!(s.floor_p50_ms, Some(0.12));
    }
    assert_eq!(report.sides[2].role, "floor");
}

#[test]
fn bad_inputs_are_refused() {
    let (r, labels) = toy();
    let options = StatsOptions::default();
    let err = summarize(&r, Roles { subject: 5, ..Roles::default() }, &labels, &info(), &options).unwrap_err();
    assert!(matches!(err, StatsError::NoSide { side: 5, sides: 2 }));
    let err = summarize(&r, Roles { subject: 0, ..Roles::default() }, &labels, &info(), &options).unwrap_err();
    assert!(matches!(err, StatsError::SameSide));
    let err = summarize(&r, Roles::default(), &labels[1..], &info(), &options).unwrap_err();
    assert!(matches!(err, StatsError::Labels { labels: 99, rows: 100 }));
    let none = StatsOptions { draws: 0, ..StatsOptions::default() };
    assert!(matches!(summarize(&r, Roles::default(), &labels, &info(), &none), Err(StatsError::NoDraws)));
}

#[test]
fn speed_json_round_trips() {
    let (r, labels) = toy();
    let report = summarize(&r, Roles::default(), &labels, &info(), &StatsOptions::default()).unwrap();
    let dir = std::env::temp_dir().join(format!("themis-speed-stats-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("speed.json");
    report.write(&path).unwrap();
    let back = SpeedReport::read(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(back, report);
    let json: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert_eq!(json["kinds"][0]["kind"], "browsing");
    assert_eq!(json["schedule"][0]["pass"], serde_json::json!({"timed": 0}));
}

fn speed_side(name: &str, server: &FaultServer) -> SpeedSide {
    SpeedSide::new(name, server.endpoint(), Classifier::new(&ReplayConfig::default(), None).unwrap())
}

fn suite(n: usize) -> Requests {
    (0..n).map(|i| Request::new("GET", format!("/{}?i={i}", if i % 4 == 0 { "block" } else { "allow" }))).collect()
}

fn quick() -> SpeedConfig {
    SpeedConfig { timeout_ms: 2_000, connect_timeout_ms: 2_000, ..SpeedConfig::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memoizing_server_is_caught_and_a_plain_one_is_not() {
    let reference = FaultServer::costly(Duration::from_micros(400)).await.unwrap();
    let plain = FaultServer::costly(Duration::from_micros(400)).await.unwrap();
    let memo = FaultServer::memo_after(Duration::from_micros(400), 2).await.unwrap();
    let requests = suite(150);
    let rows: Vec<u32> = (0..150).collect();
    let labels: Vec<Label> = (0..150).map(|i| if i % 4 == 0 { ATTACK } else { BENIGN }).collect();
    let options = StatsOptions { draws: 200, ..StatsOptions::default() };

    for (server, cached) in [(&plain, false), (&memo, true)] {
        let sides = [speed_side("reference", &reference), speed_side("subject", server)];
        let reading = tokio::task::block_in_place(|| session(&requests, &rows, &sides, &quick(), |_| Ok(()))).unwrap();
        let report = summarize(&reading, Roles::default(), &labels, &info(), &options).unwrap();
        assert_eq!(report.cache_suspected, cached, "{:?}", report.sides);
        let browsing = report.summary(Kind::Browsing).unwrap();
        assert_eq!(browsing.headline, !cached);
        assert_eq!(
            (browsing.subject_latency.requests, report.summary(Kind::Attack).unwrap().subject_latency.requests),
            (112, 38)
        );
    }
}

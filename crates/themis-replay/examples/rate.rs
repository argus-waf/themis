//! how fast the replayer goes against themis-origin on loopback - and the blocking speed client's floor
//! cargo run --release --example rate -p themis-replay -- [rows] [connections] [client threads] [origin threads]

use std::sync::Arc;
use std::time::Instant;

use themis_core::{Request, Requests, SeededRng};
use themis_replay::{Classifier, Client, Endpoint, Order, ReplayConfig, RunOptions, SpeedConfig, SpeedSide, origin};

fn arg(i: usize, default: usize) -> usize {
    std::env::args().nth(i).and_then(|a| a.parse().ok()).unwrap_or(default)
}

/// browser-shaped rows - a few hundred bytes each - one in ten a form post
fn rows(n: usize) -> Requests {
    let mut rng = SeededRng::from_seed_str("rate");
    (0..n)
        .map(|i| {
            let r = Request::new(
                if i % 10 == 0 { "POST" } else { "GET" },
                format!("/shop/item/{}?ref=list&i={i}", rng.below(5000)),
            )
            .with_header("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 probe")
            .with_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .with_header("Accept-Language", "en-US,en;q=0.9")
            .with_header("Accept-Encoding", "gzip, deflate, br")
            .with_header("Cookie", format!("session={:016x}; theme=dark", rng.next_u64()));
            if i % 10 == 0 { r.with_body(format!("name=hello&qty={}&note={}", i % 7, "x".repeat(150))) } else { r }
        })
        .collect()
}

fn percentile(sorted: &[u64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize] as f64 / 1000.0
}

fn main() {
    let n = arg(1, 400_000);
    let connections = arg(2, 8);
    let client_threads = arg(3, 4);
    let origin_threads = arg(4, 4);

    let origin_rt =
        tokio::runtime::Builder::new_multi_thread().worker_threads(origin_threads).enable_all().build().unwrap();
    let listener = origin_rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let endpoint = Endpoint::new(listener.local_addr().unwrap());
    let nonce = origin::fresh_nonce();
    origin_rt.spawn(origin::serve(listener, nonce.clone()));

    let requests = Arc::new(rows(n));
    println!(
        "{n} rows, {} bytes stored, {connections} connections, {client_threads} client and {origin_threads} origin threads",
        requests.total_bytes()
    );
    let client_rt =
        tokio::runtime::Builder::new_multi_thread().worker_threads(client_threads).enable_all().build().unwrap();
    let cfg = ReplayConfig { concurrency: Some(connections), order: Order::Shuffled, ..ReplayConfig::default() };
    let client = Client::new(endpoint.clone(), cfg, None).unwrap();
    let probe = Request::new("GET", "/probe");

    for round in 0..3 {
        let started = Instant::now();
        let replay = client_rt.block_on(client.replay(
            requests.clone(),
            (0..n as u32).collect(),
            RunOptions {
                progress: None,
                breaker_probe: Some(probe.clone()),
                breaker_any_answer: false,
                declared: Default::default(),
                repair: None,
            },
        ));
        let secs = started.elapsed().as_secs_f64();
        let mut lat: Vec<u64> = replay.outcomes.iter().filter_map(|o| o.latency_ns).collect();
        lat.sort_unstable();
        println!(
            "round {round}: {:.0} req/s over {:.2} s - allowed {} of {} - latency p50 {:.1} us p99 {:.1} us - {} connections - {:.1} MB sent",
            n as f64 / secs,
            secs,
            replay.stats.allowed,
            n,
            percentile(&lat, 0.5),
            percentile(&lat, 0.99),
            replay.stats.connections,
            replay.stats.bytes_sent as f64 / 1e6
        );
    }

    let floor_rows = 2000;
    let side = SpeedSide::new("origin", endpoint, Classifier::new(&ReplayConfig::default(), None).unwrap());
    let reading = themis_replay::session(
        &requests,
        &(0..floor_rows as u32).collect::<Vec<_>>(),
        &[side],
        &SpeedConfig::default(),
        |_| Ok(()),
    )
    .unwrap();
    let s = &reading.sides[0];
    let mut medians: Vec<u64> = s.median_ns.iter().flatten().copied().collect();
    medians.sort_unstable();
    let mean = medians.iter().sum::<u64>() as f64 / medians.len() as f64 / 1000.0;
    println!(
        "speed client floor ({}): {floor_rows} rows x 3 passes - per-request median p50 {:.1} us p90 {:.1} us p99 {:.1} us mean {:.1} us",
        reading.thread,
        percentile(&medians, 0.5),
        percentile(&medians, 0.9),
        percentile(&medians, 0.99),
        mean
    );
    println!("cache ratio vs warm-up {:?}", s.cache_ratio);
}

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use themis_core::{Declared, Outcome, Request, RequestRef, Requests, SeededRng, Unanswered, Verdict};
use tokio::sync::watch;

use crate::classify::Classifier;
use crate::config::{ConfigError, Order, ReplayConfig};
use crate::link::{Counters, Link};
use crate::wire::{EncodeError, Endpoint, Prebuilt, value_sendable};

/// why a run ended before every row was sent
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// the circuit breaker tripped and the benign probe failed after the pause
    SubjectDown,
}

/// what a run did beside its per-row outcomes
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplayStats {
    pub rows: usize,
    /// rows written to the subject at least once
    pub sent: usize,
    /// writes across every row - re-sends and the repair pass included
    pub writes: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub rejected: usize,
    pub unanswered: BTreeMap<Unanswered, usize>,
    /// the status of every row's final answer - stage errors included
    pub statuses: BTreeMap<u16, usize>,
    pub rejected_by_status: BTreeMap<u16, usize>,
    pub workers: usize,
    pub connections: usize,
    /// kept-alive connections found closed before reuse and dialed again without a send
    pub idle_closed: usize,
    /// re-sends in the pass after a connect or stale failure
    pub resends: usize,
    pub repair_sent: usize,
    pub repair_recovered: usize,
    /// rows the repair pass gave up on after a run of failures as long as the breaker's limit
    pub repair_abandoned: usize,
    pub breaker_trips: usize,
    /// allowed rows whose bytes reached themis-origin changed - counted only when `check_origin_digest` is on
    pub origin_changed: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub wall_ns: u64,
    pub order: Order,
    /// the shuffle's seed when the rows were shuffled
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop: Option<StopReason>,
}

impl ReplayStats {
    pub fn unanswered_total(&self) -> usize {
        self.unanswered.values().sum()
    }

    /// the share of rows left unanswered - above 0.001 a run is degraded
    pub fn unanswered_share(&self) -> f64 {
        if self.rows == 0 { 0.0 } else { self.unanswered_total() as f64 / self.rows as f64 }
    }

    fn count(&mut self, outcomes: &[Outcome]) {
        for o in outcomes {
            self.sent += (o.attempts > 0) as usize;
            self.writes += o.attempts as usize;
            if let Some(s) = o.status {
                *self.statuses.entry(s).or_default() += 1;
            }
            match o.verdict {
                Verdict::Allowed => self.allowed += 1,
                Verdict::Blocked => self.blocked += 1,
                Verdict::Rejected => {
                    self.rejected += 1;
                    *self.rejected_by_status.entry(o.status.unwrap_or(0)).or_default() += 1;
                }
                Verdict::Unanswered => {
                    *self.unanswered.entry(o.reason.unwrap_or(Unanswered::NotSent)).or_default() += 1;
                }
            }
        }
    }

    fn take(&mut self, c: &Counters) {
        self.connections += c.connections;
        self.idle_closed += c.idle_closed;
        self.resends += c.resends;
        self.bytes_sent += c.bytes_sent;
        self.bytes_received += c.bytes_received;
        self.origin_changed += c.origin_changed;
    }
}

/// a finished run
#[derive(Clone, Debug)]
pub struct Replay {
    /// one outcome per row asked for - in the order the rows were given
    pub outcomes: Vec<Outcome>,
    /// the row numbers in the order they went out
    pub order: Vec<u32>,
    pub stats: ReplayStats,
}

/// where the repair pass stands - told once as it starts and again after every row it sends
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairTick {
    /// the pipeline stage it belongs to - empty for one subject
    pub stage: &'static str,
    pub done: usize,
    pub pending: usize,
    pub recovered: usize,
    /// set on the last tick when the pass gave up because the subject stopped answering
    pub abandoned: usize,
}

/// called with each RepairTick - a repair pass sends one row at a time and can run long, so a caller wants to hear it
#[derive(Clone)]
pub struct RepairWatch(pub Arc<dyn Fn(RepairTick) + Send + Sync>);

impl std::fmt::Debug for RepairWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairWatch")
    }
}

impl RepairWatch {
    pub fn new(f: impl Fn(RepairTick) + Send + Sync + 'static) -> Self {
        RepairWatch(Arc::new(f))
    }

    /// the same watch with every tick marked as this stage's
    pub fn stage(&self, stage: &'static str) -> Self {
        let inner = self.0.clone();
        RepairWatch(Arc::new(move |t| inner(RepairTick { stage, ..t })))
    }
}

/// what a run takes besides its rows
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    /// bumped once per row as the main pass finishes it - so it ends at the number of rows
    pub progress: Option<Arc<AtomicUsize>>,
    pub repair: Option<RepairWatch>,
    /// the benign request the circuit breaker re-sends before it lets a run go on - without one the breaker is off
    pub breaker_probe: Option<Request>,
    /// a flag on the breaker's probe shows the subject is up as well as a pass - for a flagger, which may flag a
    /// benign request
    pub breaker_any_answer: bool,
    /// the answers the subject's manifest declares blocks - a declared reset is its answer, never repaired or held
    /// against it, and an undeclared 502, 503 or 504 counts toward the breaker
    pub declared: Declared,
}

/// the two requests every run starts with - picked by id from a set file so no payload lives in code
#[derive(Clone, Debug)]
pub struct Probes {
    pub benign: Request,
    pub blocked: Request,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProbeReport {
    pub benign: Outcome,
    pub blocked: Outcome,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ProbeError {
    #[error("the {which} probe cannot be sent: {error}")]
    Unsendable { which: &'static str, error: EncodeError },
    #[error("the benign probe must come back allowed, and came back {}", describe(.0))]
    Benign(Outcome),
    #[error("the benign probe's answer ({} {}) does not carry the run nonce - the request never reached themis-origin", describe(.0), .0.status.unwrap_or(0))]
    Nonce(Outcome),
    #[error("the known-blocked probe must come back blocked, and came back {}", describe(.0))]
    Blocked(Outcome),
}

fn describe(o: &Outcome) -> String {
    match (o.verdict, o.reason, o.status) {
        (Verdict::Unanswered, Some(r), _) => format!("unanswered ({r})"),
        (v, _, Some(s)) => format!("{v} ({s})"),
        (v, _, None) => v.to_string(),
    }
}

/// one subject as the replayer reaches it - where it listens - how its answers read - the run settings
#[derive(Clone, Debug)]
pub struct Client {
    endpoint: Endpoint,
    config: ReplayConfig,
    classifier: Classifier,
}

impl Client {
    /// applies the config's `host` override to the endpoint - and needs the run nonce in proxy mode
    pub fn new(endpoint: Endpoint, config: ReplayConfig, nonce: Option<&str>) -> Result<Client, ConfigError> {
        let classifier = Classifier::new(&config, nonce)?;
        let mut endpoint = endpoint;
        if let Some(h) = &config.host {
            if h.is_empty() || !value_sendable(h.as_bytes()) {
                return Err(ConfigError::Host(h.clone()));
            }
            endpoint.authority = h.clone();
        }
        Ok(Client { endpoint, config, classifier })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn config(&self) -> &ReplayConfig {
        &self.config
    }

    pub fn classifier(&self) -> &Classifier {
        &self.classifier
    }

    fn link(&self) -> Link {
        Link::new(
            self.endpoint.addr,
            Duration::from_millis(self.config.timeout_ms),
            Duration::from_millis(self.config.connect_timeout_ms),
        )
        .checking_origin_digest(self.config.mode == crate::config::Mode::Proxy && self.config.check_origin_digest)
    }

    /// one request on its own connection with the in-pass re-send rule
    pub async fn send(&self, request: &RequestRef<'_>) -> Result<Outcome, EncodeError> {
        let built = Prebuilt::single(request, self.endpoint.authority.as_bytes())?;
        let (bytes, framing) = built.get(0).expect("one request built");
        Ok(self.link().send(bytes, framing, &self.classifier).await)
    }

    /// the start-up probes - the benign row must come back allowed (in proxy mode that means with the run nonce) and
    /// the known-blocked row blocked
    pub async fn probe(&self, probes: &Probes) -> Result<ProbeReport, ProbeError> {
        let benign = self
            .send(&probes.benign.as_ref())
            .await
            .map_err(|error| ProbeError::Unsendable { which: "benign", error })?;
        if benign.verdict != Verdict::Allowed {
            return Err(match self.classifier.mode() {
                crate::config::Mode::Proxy if benign.is_answered() => ProbeError::Nonce(benign),
                _ => ProbeError::Benign(benign),
            });
        }
        let blocked = self
            .send(&probes.blocked.as_ref())
            .await
            .map_err(|error| ProbeError::Unsendable { which: "known-blocked", error })?;
        if blocked.verdict != Verdict::Blocked {
            return Err(ProbeError::Blocked(blocked));
        }
        Ok(ProbeReport { benign, blocked })
    }

    /// sends the given rows and returns one outcome per row in the order given. N workers keep one connection each -
    /// a row that fails to connect or finds its kept-alive connection stale is re-sent once - and after the pass and a
    /// pause every row still unanswered is sent once more - one at a time and each on a fresh connection. panics when a
    /// row number is past the end of `requests`
    pub async fn replay(&self, requests: Arc<Requests>, rows: Vec<u32>, opts: RunOptions) -> Replay {
        let started = Instant::now();
        let n = rows.len();
        let authority = self.endpoint.authority.as_bytes();
        let prebuilt = Prebuilt::build(&requests, &rows, authority);
        drop(requests);
        let perm: Vec<u32> = match self.config.order {
            Order::Shuffled => SeededRng::from_seed_str(&self.config.seed).permutation(n),
            Order::Stored => (0..n as u32).collect(),
        };
        let probe = opts.breaker_probe.as_ref().and_then(|r| Prebuilt::single(&r.as_ref(), authority).ok());
        let workers = self.config.workers().min(n).max(1);
        let shared = Arc::new(Shared {
            prebuilt,
            perm,
            cursor: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            breaker: Breaker::new(&self.config, probe, opts.breaker_any_answer),
            progress: opts.progress.clone(),
            client: self.clone(),
            declared: opts.declared.clone(),
        });

        // a JoinSet aborts the workers if this future is dropped - so a cancelled run stops sending
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..workers {
            tasks.spawn(work(shared.clone()));
        }
        let mut outcomes: Vec<Option<Outcome>> = vec![None; n];
        let mut stats = ReplayStats { rows: n, workers, order: self.config.order, ..ReplayStats::default() };
        if self.config.order == Order::Shuffled {
            stats.seed = Some(self.config.seed.clone());
        }
        while let Some(done) = tasks.join_next().await {
            let done = done.expect("a replay worker panicked");
            for (job, outcome) in done.outcomes {
                outcomes[job as usize] = Some(outcome);
            }
            stats.take(&done.counters);
        }
        stats.breaker_trips = shared.breaker.trips.load(Ordering::Relaxed);
        if shared.breaker.state() == STOPPED {
            stats.stop = Some(StopReason::SubjectDown);
        }
        let mut outcomes: Vec<Outcome> = outcomes
            .into_iter()
            .map(|o| {
                o.unwrap_or_else(|| {
                    if let Some(p) = &opts.progress {
                        p.fetch_add(1, Ordering::Relaxed);
                    }
                    Outcome::unanswered(Unanswered::NotSent)
                })
            })
            .collect();

        if stats.stop.is_none() {
            let pending: Vec<usize> = shared
                .perm
                .iter()
                .map(|&j| j as usize)
                .filter(|&j| {
                    outcomes[j].reason.is_some_and(repairable) && !declared_answer(&outcomes[j], &opts.declared)
                })
                .collect();
            if !pending.is_empty() {
                let tell = |t: RepairTick| {
                    if let Some(w) = &opts.repair {
                        (w.0)(t)
                    }
                };
                tell(RepairTick { pending: pending.len(), ..RepairTick::default() });
                tokio::time::sleep(Duration::from_millis(self.config.repair_pause_ms)).await;
                let mut link = self.link();
                // after a run of failed repairs as long as the breaker's limit the probe decides - a subject that is gone
                // leaves the rest unanswered rather than costing a timeout each, one at a time
                let mut failing = 0;
                for (k, &job) in pending.iter().enumerate() {
                    if failing > self.config.breaker_limit() {
                        if !shared.breaker.alive(&mut link, &self.classifier).await {
                            stats.repair_abandoned = pending.len() - k;
                            tell(RepairTick {
                                done: k,
                                pending: pending.len(),
                                recovered: stats.repair_recovered,
                                abandoned: stats.repair_abandoned,
                                ..RepairTick::default()
                            });
                            break;
                        }
                        failing = 0;
                    }
                    let (bytes, framing) = shared.prebuilt.get(job).expect("only sent rows are repaired");
                    let again = link.send_fresh_once(bytes, framing, &self.classifier).await;
                    let before = outcomes[job].attempts;
                    stats.repair_sent += 1;
                    stats.repair_recovered += again.is_answered() as usize;
                    failing = if again.is_answered() { 0 } else { failing + 1 };
                    outcomes[job] = again.with_attempts(before.saturating_add(again.attempts));
                    tell(RepairTick {
                        done: k + 1,
                        pending: pending.len(),
                        recovered: stats.repair_recovered,
                        ..RepairTick::default()
                    });
                }
                link.close();
                stats.take(&link.counters);
            }
        }

        stats.count(&outcomes);
        stats.wall_ns = started.elapsed().as_nanos() as u64;
        let order = shared.perm.iter().map(|&j| rows[j as usize]).collect();
        Replay { outcomes, order, stats }
    }
}

/// what the repair pass sends again - never a row that cannot be framed nor one the breaker left unsent
fn repairable(kind: Unanswered) -> bool {
    matches!(
        kind,
        Unanswered::Connect
            | Unanswered::Stale
            | Unanswered::Reset
            | Unanswered::Timeout
            | Unanswered::BadAnswer
            | Unanswered::Stage
    )
}

struct Shared {
    prebuilt: Prebuilt,
    perm: Vec<u32>,
    cursor: AtomicUsize,
    in_flight: AtomicUsize,
    breaker: Breaker,
    progress: Option<Arc<AtomicUsize>>,
    client: Client,
    declared: Declared,
}

fn declared_answer(o: &Outcome, declared: &Declared) -> bool {
    declared.reset && o.reason == Some(Unanswered::Reset)
}

/// what the breaker holds against a subject - no answer, or a gateway status it does not declare
fn failed(o: &Outcome, declared: &Declared) -> bool {
    let gateway = o.verdict == Verdict::Rejected
        && o.status.is_some_and(|s| (502..=504).contains(&s) && !declared.statuses.contains(&s));
    (!o.is_answered() && !declared_answer(o, declared)) || gateway
}

struct Done {
    outcomes: Vec<(u32, Outcome)>,
    counters: Counters,
}

async fn work(shared: Arc<Shared>) -> Done {
    let client = &shared.client;
    let mut link = client.link();
    let mut outcomes = Vec::new();
    loop {
        if !shared.breaker.wait_running().await {
            break;
        }
        let i = shared.cursor.fetch_add(1, Ordering::Relaxed);
        let Some(&job) = shared.perm.get(i) else { break };
        let outcome = match shared.prebuilt.get(job as usize) {
            None => Outcome::unanswered(Unanswered::Unsendable),
            Some((bytes, framing)) => {
                shared.in_flight.fetch_add(1, Ordering::AcqRel);
                let o = link.send(bytes, framing, &client.classifier).await;
                shared.in_flight.fetch_sub(1, Ordering::AcqRel);
                if shared.breaker.record(failed(&o, &shared.declared)) {
                    shared.breaker.trip(&shared, &mut link).await;
                }
                o
            }
        };
        outcomes.push((job, outcome));
        if let Some(p) = &shared.progress {
            p.fetch_add(1, Ordering::Relaxed);
        }
    }
    link.close();
    Done { outcomes, counters: link.counters }
}

const RUNNING: u8 = 0;
const PAUSED: u8 = 1;
const STOPPED: u8 = 2;

/// trips when more than a share of the last rows failed - then everyone waits while one worker re-sends the benign
/// probe after a pause - and the run either goes on with a clean window or stops with the subject down
struct Breaker {
    probe: Option<Prebuilt>,
    any_answer: bool,
    window: Mutex<Window>,
    state: AtomicU8,
    tx: watch::Sender<u8>,
    pause: Duration,
    settle: Duration,
    trips: AtomicUsize,
}

struct Window {
    ring: VecDeque<bool>,
    size: usize,
    limit: usize,
    fails: usize,
}

impl Breaker {
    fn new(config: &ReplayConfig, probe: Option<Prebuilt>, any_answer: bool) -> Breaker {
        let (tx, _) = watch::channel(RUNNING);
        Breaker {
            probe,
            any_answer,
            window: Mutex::new(Window {
                ring: VecDeque::with_capacity(config.breaker_window),
                size: config.breaker_window,
                limit: config.breaker_limit(),
                fails: 0,
            }),
            state: AtomicU8::new(RUNNING),
            tx,
            pause: Duration::from_millis(config.breaker_pause_ms),
            settle: Duration::from_millis(config.timeout_ms + config.connect_timeout_ms),
            trips: AtomicUsize::new(0),
        }
    }

    fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn set(&self, state: u8) {
        self.state.store(state, Ordering::Release);
        self.tx.send_replace(state);
    }

    /// whether workers may take another row - waiting out a pause
    async fn wait_running(&self) -> bool {
        if self.state() == RUNNING {
            return true;
        }
        // subscribe before looking again so a resume between the look and the wait still wakes us
        let mut rx = self.tx.subscribe();
        loop {
            match self.state() {
                RUNNING => return true,
                STOPPED => return false,
                _ => {}
            }
            if rx.changed().await.is_err() {
                return false;
            }
        }
    }

    /// records one finished row and says whether this one tripped the breaker
    fn record(&self, failed: bool) -> bool {
        if self.probe.is_none() {
            return false;
        }
        let mut w = self.window.lock().expect("breaker window poisoned");
        if w.ring.len() == w.size && w.ring.pop_front() == Some(true) {
            w.fails -= 1;
        }
        w.ring.push_back(failed);
        w.fails += failed as usize;
        w.fails > w.limit && self.state.compare_exchange(RUNNING, PAUSED, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// the probe on a fresh connection - false without a probe
    async fn alive(&self, link: &mut Link, classifier: &Classifier) -> bool {
        let Some((bytes, framing)) = self.probe.as_ref().and_then(|p| p.get(0)) else { return false };
        link.close();
        let o = link.send(bytes, framing, classifier).await;
        o.verdict == Verdict::Allowed || (self.any_answer && o.verdict == Verdict::Blocked)
    }

    async fn trip(&self, shared: &Shared, link: &mut Link) {
        self.trips.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.pause).await;
        let settle_by = Instant::now() + self.settle;
        while shared.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < settle_by {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if self.alive(link, &shared.client.classifier).await {
            let mut w = self.window.lock().expect("breaker window poisoned");
            w.ring.clear();
            w.fails = 0;
            drop(w);
            self.set(RUNNING);
        } else {
            self.set(STOPPED);
        }
    }
}

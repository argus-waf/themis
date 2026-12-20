//! the cascade - a flagger (Hermes) judges the whole request and a decider (Titan) judges the same bytes when the
//! flagger flags it. [`pipeline`] composes it on the client from two live replays - [`serve`] is the live front
//! (themis-cascade) - and [`compose`] is the one rule both use so they cannot drift apart

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use themis_core::{Outcome, Requests, Unanswered, Verdict};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use crate::classify::Classifier;
use crate::config::{ConfigError, Mode, ReplayConfig};
use crate::link::Link;
use crate::replay::{Client, ReplayStats, RunOptions};
use crate::server::{Next, RequestReader, reason};
use crate::wire::{Endpoint, Framing, push_decimal};

/// how the two stages' answers combine
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Combine {
    /// a block needs both - the flagger's pass is final and only what it flags reaches the decider
    #[default]
    And,
    /// either one blocks - for ensembles. the decider sees every row the flagger does not block - a block from either
    /// side wins - then a rejection from either - then a row either left unanswered (the flagger's kind first)
    Or,
}

/// whether the decider has to see a row after the flagger's outcome
pub fn forwards(flagger: &Outcome, combine: Combine) -> bool {
    match combine {
        Combine::And => flagger.verdict == Verdict::Blocked,
        Combine::Or => flagger.verdict != Verdict::Blocked,
    }
}

/// a row's outcome through both stages - the same rule themis-decisions composes decision files with. under And an
/// unanswered flagger leaves the row unanswered (upstream) and a flagger's rejection stands - neither ever becomes a
/// pass - and a flagged row takes the decider's outcome. the outcome carries both stages' attempts and latencies added
/// up - a forwarded row with no decider outcome has no decision
pub fn compose(flagger: &Outcome, decider: Option<&Outcome>, combine: Combine) -> Outcome {
    let f = flagger;
    match (combine, f.verdict) {
        (Combine::And, Verdict::Unanswered) => {
            return Outcome::unanswered(Unanswered::Upstream).with_attempts(f.attempts);
        }
        (Combine::And, Verdict::Allowed | Verdict::Rejected) | (Combine::Or, Verdict::Blocked) => return *f,
        _ => {}
    }
    let Some(d) = decider else {
        return Outcome::unanswered(Unanswered::NoDecision).with_attempts(f.attempts);
    };
    let pick = match combine {
        Combine::And => d,
        Combine::Or => [d, f, d, f, d]
            .into_iter()
            .zip([Verdict::Blocked, Verdict::Rejected, Verdict::Rejected, Verdict::Unanswered, Verdict::Unanswered])
            .find(|(o, v)| o.verdict == *v)
            .map_or(d, |(o, _)| o),
    };
    Outcome {
        attempts: f.attempts.saturating_add(d.attempts),
        latency_ns: f.latency_ns.zip(d.latency_ns).map(|(f, d)| f + d),
        ..*pick
    }
}

/// one row through the client-side pipeline
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PipelineRow {
    pub flagger: Outcome,
    /// None when the flagger's outcome did not forward the row
    pub decider: Option<Outcome>,
    pub outcome: Outcome,
}

#[derive(Clone, Debug)]
pub struct Pipeline {
    /// one per row asked for - in the order the rows were given
    pub rows: Vec<PipelineRow>,
    pub flagger: ReplayStats,
    pub decider: ReplayStats,
    pub flagger_order: Vec<u32>,
    pub decider_order: Vec<u32>,
    pub forwarded: usize,
}

/// the pipeline on the client - every row to the flagger as one replay and then the forwarded rows to the decider as
/// a second one - so both stages get the full re-send, repair and breaker rules. progress counts the flagger's pass
pub async fn pipeline(
    flagger: &Client,
    decider: &Client,
    requests: Arc<Requests>,
    rows: Vec<u32>,
    combine: Combine,
    opts: RunOptions,
) -> Pipeline {
    let f = flagger
        .replay(
            requests.clone(),
            rows.clone(),
            RunOptions {
                breaker_any_answer: true,
                declared: Default::default(),
                repair: opts.repair.as_ref().map(|w| w.stage("flagger")),
                ..opts.clone()
            },
        )
        .await;
    let forwarded: Vec<usize> = (0..rows.len()).filter(|&j| forwards(&f.outcomes[j], combine)).collect();
    let d_rows = forwarded.iter().map(|&j| rows[j]).collect();
    let repair = opts.repair.as_ref().map(|w| w.stage("decider"));
    let d = decider
        .replay(requests, d_rows, RunOptions { progress: None, breaker_any_answer: false, repair, ..opts })
        .await;
    let mut decided: Vec<Option<Outcome>> = vec![None; rows.len()];
    for (k, &j) in forwarded.iter().enumerate() {
        decided[j] = Some(d.outcomes[k]);
    }
    let rows = f
        .outcomes
        .iter()
        .zip(decided)
        .map(|(fo, dout)| PipelineRow { flagger: *fo, decider: dout, outcome: compose(fo, dout.as_ref(), combine) })
        .collect();
    Pipeline {
        rows,
        flagger: f.stats,
        decider: d.stats,
        flagger_order: f.order,
        decider_order: d.order,
        forwarded: forwarded.len(),
    }
}

/// one stage behind the live front - a server that answers for itself
#[derive(Clone, Debug)]
pub struct Stage {
    addr: SocketAddr,
    classifier: Classifier,
    timeout: Duration,
    connect_timeout: Duration,
}

impl Stage {
    pub fn new(endpoint: &Endpoint, config: &ReplayConfig) -> Result<Stage, ConfigError> {
        if config.mode == Mode::Proxy {
            return Err(ConfigError::ProxyStage);
        }
        Ok(Stage {
            addr: endpoint.addr,
            classifier: Classifier::new(config, None)?,
            timeout: Duration::from_millis(config.timeout_ms),
            connect_timeout: Duration::from_millis(config.connect_timeout_ms),
        })
    }

    pub fn from_client(client: &Client) -> Result<Stage, ConfigError> {
        Stage::new(client.endpoint(), client.config())
    }
}

struct Pool {
    stage: Stage,
    idle: Mutex<Vec<Link>>,
}

impl Pool {
    async fn ask(&self, bytes: &[u8], framing: Framing) -> Outcome {
        let taken = self.idle.lock().expect("stage pool poisoned").pop();
        let mut link =
            taken.unwrap_or_else(|| Link::new(self.stage.addr, self.stage.timeout, self.stage.connect_timeout));
        let outcome = link.send(bytes, framing, &self.stage.classifier).await;
        self.idle.lock().expect("stage pool poisoned").push(link);
        outcome
    }
}

pub const STAGE_ERROR: &str = "X-Themis-Stage-Error";
pub const STAGE: &str = "X-Themis-Stage";
pub const REJECTED_BY: &str = "X-Themis-Rejected-By";
pub const T_F: &str = "X-Themis-T-F-ns";
pub const T_D: &str = "X-Themis-T-D-ns";

/// themis-cascade - forwards each request's exact bytes to the flagger and on its block to the decider over kept-alive
/// pools - and answers 403 when both block - 200 when the flagger allows - 200 with `X-Themis-Stage: d` when the
/// decider allows - 502 with `X-Themis-Stage-Error: first|second|front` when a stage or the front's own reader fails - and any other stage answer's
/// status with `X-Themis-Rejected-By: f|d`. every answer carries the stages' times in `X-Themis-T-F-ns` and
/// `X-Themis-T-D-ns`
pub async fn serve(listener: TcpListener, flagger: Stage, decider: Stage) {
    let pools = Arc::new([
        Pool { stage: flagger, idle: Mutex::new(Vec::new()) },
        Pool { stage: decider, idle: Mutex::new(Vec::new()) },
    ]);
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                tokio::spawn(front(stream, pools.clone()));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}

async fn front(mut stream: TcpStream, pools: Arc<[Pool; 2]>) {
    let mut reader = RequestReader::new();
    let mut out = Vec::with_capacity(256);
    loop {
        let inc = match reader.next(&mut stream, false).await {
            Ok(Next::Request(inc)) => inc,
            Ok(Next::Bad) => {
                // the front's own reader refused it, so neither stage judged it - a stage error, never a 400 that a
                // declared status could read as a block
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nX-Themis-Stage-Error: front\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
            Ok(Next::Eof) | Err(_) => return,
        };
        let framing = Framing { head: inc.head_request, close: inc.close };
        let raw = reader.raw(&inc);
        let f = pools[0].ask(raw, framing).await;
        let d = if f.verdict == Verdict::Blocked { Some(pools[1].ask(raw, framing).await) } else { None };
        let times = (f.latency_ns, d.and_then(|d| d.latency_ns));
        out.clear();
        match (f.verdict, d) {
            (Verdict::Unanswered, _) => head(&mut out, 502, &[(STAGE_ERROR, "first")], times, inc.close),
            (Verdict::Allowed, _) => head(&mut out, 200, &[], times, inc.close),
            (Verdict::Rejected, _) => passed_back(&mut out, f.status, "f", times, inc.close),
            (_, Some(d)) => match d.verdict {
                Verdict::Blocked => head(&mut out, 403, &[], times, inc.close),
                Verdict::Allowed => head(&mut out, 200, &[(STAGE, "d")], times, inc.close),
                Verdict::Rejected => passed_back(&mut out, d.status, "d", times, inc.close),
                Verdict::Unanswered => head(&mut out, 502, &[(STAGE_ERROR, "second")], times, inc.close),
            },
            (_, None) => unreachable!("a flagged row always goes to the decider"),
        }
        reader.consume(&inc);
        if stream.write_all(&out).await.is_err() {
            return;
        }
        if inc.close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

/// a stage's own status goes back as it was - a 1xx cannot so it goes back as a 502 marked the same way
fn passed_back(out: &mut Vec<u8>, status: Option<u16>, by: &str, times: (Option<u64>, Option<u64>), close: bool) {
    let status = status.filter(|&s| s >= 200).unwrap_or(502);
    head(out, status, &[(REJECTED_BY, by)], times, close);
}

fn head(out: &mut Vec<u8>, status: u16, extra: &[(&str, &str)], times: (Option<u64>, Option<u64>), close: bool) {
    out.extend_from_slice(b"HTTP/1.1 ");
    push_decimal(out, status as u64);
    out.push(b' ');
    out.extend_from_slice(reason(status).as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in extra {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for (name, t) in [(T_F, times.0), (T_D, times.1)] {
        if let Some(t) = t {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            push_decimal(out, t);
            out.extend_from_slice(b"\r\n");
        }
    }
    if status != 204 && status != 304 {
        out.extend_from_slice(b"Content-Length: 0\r\n");
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lat(o: Outcome, ns: u64) -> Outcome {
        o.with_latency_ns(ns).with_attempts(1)
    }

    #[test]
    fn and_composes_a_block_only_when_both_block() {
        let fb = lat(Outcome::blocked().with_status(403), 10);
        let fa = lat(Outcome::allowed().with_status(200), 10);
        let db = lat(Outcome::blocked().with_status(403), 100);
        let da = lat(Outcome::allowed().with_status(200), 100);
        assert_eq!(compose(&fa, None, Combine::And), fa);
        let both = compose(&fb, Some(&db), Combine::And);
        assert_eq!(
            (both.verdict, both.status, both.latency_ns, both.attempts),
            (Verdict::Blocked, Some(403), Some(110), 2)
        );
        assert_eq!(compose(&fb, Some(&da), Combine::And).verdict, Verdict::Allowed);
        let dr = lat(Outcome::rejected(413), 5);
        assert_eq!(compose(&fb, Some(&dr), Combine::And).status, Some(413));
        let du = Outcome::unanswered(Unanswered::Timeout).with_attempts(2);
        let lost = compose(&fb, Some(&du), Combine::And);
        assert_eq!((lost.reason, lost.attempts, lost.latency_ns), (Some(Unanswered::Timeout), 3, None));
        assert_eq!(compose(&fb, None, Combine::And).reason, Some(Unanswered::NoDecision));
    }

    #[test]
    fn a_flagger_failure_or_rejection_never_passes() {
        let fu = Outcome::unanswered(Unanswered::Reset).with_attempts(1);
        assert_eq!(compose(&fu, None, Combine::And).reason, Some(Unanswered::Upstream));
        let fr = Outcome::rejected(400);
        assert_eq!(compose(&fr, None, Combine::And), fr);
        assert_eq!(compose(&fu, None, Combine::Or).reason, Some(Unanswered::NoDecision));
    }

    #[test]
    fn or_blocks_when_either_blocks() {
        let (fb, fa, fr) = (Outcome::blocked(), Outcome::allowed(), Outcome::rejected(400));
        let fu = Outcome::unanswered(Unanswered::Reset);
        assert!(!forwards(&fb, Combine::Or) && forwards(&fa, Combine::Or) && forwards(&fr, Combine::Or));
        let or = |f: &Outcome, d: &Outcome| {
            let o = compose(f, Some(d), Combine::Or);
            (o.verdict, o.reason, o.status)
        };
        assert_eq!(compose(&fb, None, Combine::Or).verdict, Verdict::Blocked);
        assert_eq!(or(&fa, &Outcome::blocked()).0, Verdict::Blocked);
        assert_eq!(or(&fa, &Outcome::allowed()).0, Verdict::Allowed);
        assert_eq!(or(&fr, &Outcome::blocked()).0, Verdict::Blocked);
        assert_eq!(or(&fu, &Outcome::blocked()).0, Verdict::Blocked);
        assert_eq!(or(&fu, &Outcome::rejected(413)), (Verdict::Rejected, None, Some(413)));
        assert_eq!(or(&fr, &Outcome::rejected(413)), (Verdict::Rejected, None, Some(400)));
        assert_eq!(or(&fu, &Outcome::unanswered(Unanswered::Timeout)).1, Some(Unanswered::Reset));
        assert_eq!(or(&fa, &Outcome::unanswered(Unanswered::Timeout)).1, Some(Unanswered::Timeout));
    }
}

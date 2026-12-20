//! the blocking speed client - one connection with one request in flight on a dedicated OS thread with blocking
//! sockets. a session times a reference and a subject (and the origin floor when asked) on the same rows - one untimed
//! warm-up pass each - then R timed passes each interleaved ABBA so drift cancels. statistics are the caller's

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::{Outcome, Requests, Unanswered, Verdict};

use crate::answer::{Answer, AnswerReader};
use crate::classify::Classifier;
use crate::link::failure;
use crate::net;
use crate::replay::Client;
use crate::wire::{Endpoint, Framing, Prebuilt};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpeedConfig {
    /// timed passes per side
    pub passes: usize,
    pub timeout_ms: u64,
    pub connect_timeout_ms: u64,
    /// end the session at the first timed pass whose decisions differ from its warm-up
    pub stop_on_mismatch: bool,
    /// the core the timing thread is pinned to - Linux only (macOS gets the user-interactive QoS instead)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_cpu: Option<usize>,
}

impl Default for SpeedConfig {
    fn default() -> Self {
        SpeedConfig { passes: 4, timeout_ms: 30_000, connect_timeout_ms: 5_000, stop_on_mismatch: true, pin_cpu: None }
    }
}

/// one server a session times
#[derive(Clone, Debug)]
pub struct SpeedSide {
    pub name: String,
    pub endpoint: Endpoint,
    pub classifier: Classifier,
}

impl SpeedSide {
    pub fn new(name: impl Into<String>, endpoint: Endpoint, classifier: Classifier) -> SpeedSide {
        SpeedSide { name: name.into(), endpoint, classifier }
    }

    /// the side a replay client reaches - same endpoint (Host override applied) and same classification
    pub fn from_client(name: impl Into<String>, client: &Client) -> SpeedSide {
        SpeedSide::new(name, client.endpoint().clone(), client.classifier().clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pass {
    Warmup,
    /// the round from 0
    Timed(usize),
}

/// where the session stands when it calls back - before and after every pass (warm-ups included) so the caller can
/// check the machine is quiet and sample the server's CPU time over each pass
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moment {
    Before { side: usize, pass: Pass },
    After { side: usize, pass: Pass },
}

#[derive(Clone, Debug)]
pub struct PassReading {
    pub pass: Pass,
    /// one per row in the order given - latency from the first byte written to the last byte read - attempts always 1
    pub outcomes: Vec<Outcome>,
    /// [`decisions_digest`] of the outcomes
    pub digest: String,
    /// the time each dial took in this pass - kept off the clock
    pub connect_ns: Vec<u64>,
    pub wall_ns: u64,
}

#[derive(Clone, Debug)]
pub struct SideReading {
    pub name: String,
    /// timed like the rest but never part of a median - it is the first time the server sees each request
    pub warmup: PassReading,
    pub timed: Vec<PassReading>,
    /// each row's median over the timed passes that answered it
    pub median_ns: Vec<Option<u64>>,
    /// timed passes (by round) whose decisions differ from the warm-up's
    pub mismatched: Vec<usize>,
    /// per round - the median over rows of the timed latency over the warm-up latency. a memo filled by the warm-up
    /// shows here and nowhere else
    pub cache_ratio: Vec<Option<f64>>,
    /// per round from the second on - the median over rows of the timed latency over the first timed pass's
    pub cache_ratio_first: Vec<Option<f64>>,
}

#[derive(Clone, Debug)]
pub struct SpeedReading {
    /// in the order the sides were given - the reference first
    pub sides: Vec<SideReading>,
    /// the timed passes in the order they ran
    pub schedule: Vec<(usize, Pass)>,
    /// why the session ended early
    pub stopped: Option<String>,
    /// how the timing thread was placed
    pub thread: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SpeedError {
    #[error("a speed session needs at least one side and one timed pass")]
    Empty,
    #[error("the timing thread could not start: {0}")]
    Thread(String),
    #[error("stopped at {moment:?}: {reason}")]
    Stopped { moment: Moment, reason: String },
}

/// sha256 over each row's verdict, status and unanswered kind in order - two passes agree on it only when every row
/// got the same answer
pub fn decisions_digest(outcomes: &[Outcome]) -> String {
    let mut h = Sha256::new();
    for o in outcomes {
        let verdict = match o.verdict {
            Verdict::Allowed => 1u8,
            Verdict::Blocked => 2,
            Verdict::Rejected => 3,
            Verdict::Unanswered => 4,
        };
        let status = o.status.unwrap_or(0).to_le_bytes();
        h.update([verdict, status[0], status[1], o.reason.map_or(0, Unanswered::code)]);
    }
    hex::encode(h.finalize())
}

/// whether the subject's later timed passes drop against its first more than 10% further than the reference's do - a
/// reading flagged so can never be a headline. the first timed pass is the base, not the warm-up, so a subject's one-off
/// start-up cost (a gpu capturing graphs on first sight of a shape) is never read as a cache - a memo the warm-up fills
/// is the manifest's to rule out, with its memo switch and the /info record
pub fn cache_suspected(subject: &SideReading, reference: &SideReading) -> bool {
    let mean = |r: &[Option<f64>]| {
        let v: Vec<f64> = r.iter().flatten().copied().collect();
        (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
    };
    match (mean(&subject.cache_ratio_first), mean(&reference.cache_ratio_first)) {
        (Some(s), Some(r)) => s < 0.9 * r,
        _ => false,
    }
}

/// times every side on the same rows from one dedicated thread - warm-ups first in side order - then the timed rounds
/// forward on even rounds and backward on odd ones. `on` runs before and after every pass and stops the session by
/// returning an error. no request is ever re-sent inside a pass
pub fn session(
    requests: &Requests,
    rows: &[u32],
    sides: &[SpeedSide],
    config: &SpeedConfig,
    mut on: impl FnMut(Moment) -> Result<(), String> + Send,
) -> Result<SpeedReading, SpeedError> {
    if sides.is_empty() || config.passes == 0 {
        return Err(SpeedError::Empty);
    }
    let built: Vec<Prebuilt> =
        sides.iter().map(|s| Prebuilt::build(requests, rows, s.endpoint.authority.as_bytes())).collect();
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("themis-speed".into())
            .spawn_scoped(scope, || timing_thread(&built, sides, config, &mut on))
            .map_err(|e| SpeedError::Thread(e.to_string()))?
            .join()
            .map_err(|_| SpeedError::Thread("the timing thread panicked".into()))?
    })
}

fn timing_thread(
    built: &[Prebuilt],
    sides: &[SpeedSide],
    config: &SpeedConfig,
    on: &mut impl FnMut(Moment) -> Result<(), String>,
) -> Result<SpeedReading, SpeedError> {
    let thread = place_thread(config.pin_cpu);
    let timeout = Duration::from_millis(config.timeout_ms);
    let connect_timeout = Duration::from_millis(config.connect_timeout_ms);
    let mut links: Vec<SyncLink> =
        sides.iter().map(|s| SyncLink::new(s.endpoint.addr, timeout, connect_timeout)).collect();
    let mut call = |moment: Moment| on(moment).map_err(|reason| SpeedError::Stopped { moment, reason });

    let mut warmups = Vec::with_capacity(sides.len());
    for (i, side) in sides.iter().enumerate() {
        call(Moment::Before { side: i, pass: Pass::Warmup })?;
        warmups.push(links[i].pass(&built[i], &side.classifier, Pass::Warmup));
        call(Moment::After { side: i, pass: Pass::Warmup })?;
    }

    let mut timed: Vec<Vec<PassReading>> = vec![Vec::new(); sides.len()];
    let mut schedule = Vec::new();
    let mut stopped = None;
    'rounds: for round in 0..config.passes {
        let order: Vec<usize> =
            if round % 2 == 0 { (0..sides.len()).collect() } else { (0..sides.len()).rev().collect() };
        for i in order {
            let pass = Pass::Timed(round);
            call(Moment::Before { side: i, pass })?;
            let reading = links[i].pass(&built[i], &sides[i].classifier, pass);
            call(Moment::After { side: i, pass })?;
            schedule.push((i, pass));
            let differs = reading.digest != warmups[i].digest;
            timed[i].push(reading);
            if differs && config.stop_on_mismatch {
                stopped = Some(format!("{}'s decisions in round {round} differ from its warm-up", sides[i].name));
                break 'rounds;
            }
        }
    }

    let sides = sides
        .iter()
        .zip(warmups)
        .zip(timed)
        .map(|((side, warmup), timed)| summarize(side.name.clone(), warmup, timed))
        .collect();
    Ok(SpeedReading { sides, schedule, stopped, thread })
}

fn summarize(name: String, warmup: PassReading, timed: Vec<PassReading>) -> SideReading {
    let rows = warmup.outcomes.len();
    let median_ns = (0..rows)
        .map(|i| {
            let mut v: Vec<u64> = timed.iter().filter_map(|p| p.outcomes[i].latency_ns).collect();
            median_u64(&mut v)
        })
        .collect();
    let mismatched = timed.iter().enumerate().filter(|(_, p)| p.digest != warmup.digest).map(|(k, _)| k).collect();
    let cache_ratio = timed.iter().map(|p| median_ratio(&p.outcomes, &warmup.outcomes)).collect();
    let cache_ratio_first = timed
        .iter()
        .skip(1)
        .map(|p| timed.first().and_then(|first| median_ratio(&p.outcomes, &first.outcomes)))
        .collect();
    SideReading { name, warmup, timed, median_ns, mismatched, cache_ratio, cache_ratio_first }
}

fn median_u64(v: &mut [u64]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let mid = v.len() / 2;
    Some(if v.len() % 2 == 1 { v[mid] } else { (v[mid - 1] + v[mid]) / 2 })
}

fn median_ratio(top: &[Outcome], bottom: &[Outcome]) -> Option<f64> {
    let mut r: Vec<f64> = top
        .iter()
        .zip(bottom)
        .filter_map(|(t, b)| match (t.latency_ns, b.latency_ns) {
            (Some(t), Some(b)) if b > 0 => Some(t as f64 / b as f64),
            _ => None,
        })
        .collect();
    if r.is_empty() {
        return None;
    }
    r.sort_unstable_by(f64::total_cmp);
    let mid = r.len() / 2;
    Some(if r.len() % 2 == 1 { r[mid] } else { (r[mid - 1] + r[mid]) / 2.0 })
}

#[cfg(target_os = "macos")]
fn place_thread(_pin: Option<usize>) -> String {
    // SAFETY: sets the calling thread's own QoS class - no pointers involved
    let rc = unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0) };
    if rc == 0 { "qos user-interactive".into() } else { format!("qos request failed ({rc})") }
}

#[cfg(target_os = "linux")]
fn place_thread(pin: Option<usize>) -> String {
    let Some(cpu) = pin else { return "unpinned".into() };
    // SAFETY: a zeroed cpu_set_t is the empty set - CPU_SET and sched_setaffinity only touch that local set
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set)
    };
    if rc == 0 { format!("pinned to cpu {cpu}") } else { format!("pinning to cpu {cpu} failed") }
}

#[cfg(windows)]
fn place_thread(pin: Option<usize>) -> String {
    type Handle = *mut std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> Handle;
        fn SetThreadAffinityMask(thread: Handle, mask: usize) -> usize;
        fn SetThreadPriority(thread: Handle, priority: i32) -> i32;
    }
    const THREAD_PRIORITY_HIGHEST: i32 = 2;
    // SAFETY: the pseudo handle names the calling thread and needs no closing - both calls change only that thread
    let thread = unsafe { GetCurrentThread() };
    let raised = unsafe { SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST) } != 0;
    let placed = match pin {
        // SAFETY: as above
        Some(cpu) if cpu < usize::BITS as usize && unsafe { SetThreadAffinityMask(thread, 1 << cpu) } != 0 => {
            format!("pinned to cpu {cpu}")
        }
        Some(cpu) => format!("pinning to cpu {cpu} failed"),
        None => "unpinned".into(),
    };
    format!("{placed}, priority {}", if raised { "highest" } else { "unchanged" })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn place_thread(_pin: Option<usize>) -> String {
    "default".into()
}

/// holds a whole answer to one deadline - the socket's own timeout covers one read at a time, so a subject that
/// trickles bytes would never time out. the first read keeps the timeout set at dial to spare a syscall per request
struct Deadline<'a> {
    stream: &'a mut TcpStream,
    until: Instant,
    reads: u32,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.reads > 0 {
            let left = self.until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.set_read_timeout(Some(left))?;
        }
        self.reads += 1;
        self.stream.read(buf)
    }
}

/// the blocking twin of the async link - a dial goes on its own clock and a failure is never re-sent
struct SyncLink {
    addr: SocketAddr,
    timeout: Duration,
    connect_timeout: Duration,
    conn: Option<TcpStream>,
    served: u32,
    reader: AnswerReader,
    answer: Answer,
}

impl SyncLink {
    fn new(addr: SocketAddr, timeout: Duration, connect_timeout: Duration) -> SyncLink {
        SyncLink {
            addr,
            timeout,
            connect_timeout,
            conn: None,
            served: 0,
            reader: AnswerReader::new(),
            answer: Answer::default(),
        }
    }

    fn close(&mut self) {
        self.conn = None;
        self.served = 0;
        self.reader.clear();
    }

    fn pass(&mut self, built: &Prebuilt, classifier: &Classifier, pass: Pass) -> PassReading {
        self.close();
        let started = Instant::now();
        let mut connect_ns = Vec::new();
        let outcomes: Vec<Outcome> = (0..built.len())
            .map(|job| match built.get(job) {
                Some((bytes, framing)) => self.exchange(bytes, framing, classifier, &mut connect_ns),
                None => Outcome::unanswered(Unanswered::Unsendable),
            })
            .collect();
        self.close();
        PassReading {
            pass,
            digest: decisions_digest(&outcomes),
            outcomes,
            connect_ns,
            wall_ns: started.elapsed().as_nanos() as u64,
        }
    }

    fn exchange(
        &mut self,
        bytes: &[u8],
        framing: Framing,
        classifier: &Classifier,
        connects: &mut Vec<u64>,
    ) -> Outcome {
        if let Some(conn) = &self.conn
            && self.served > 0
            && net::closed_while_idle(conn)
        {
            self.close();
        }
        if self.conn.is_none() {
            let dialed = Instant::now();
            let stream = TcpStream::connect_timeout(&self.addr, self.connect_timeout).and_then(|s| {
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(self.timeout))?;
                s.set_write_timeout(Some(self.timeout))?;
                Ok(s)
            });
            match stream {
                Ok(s) => {
                    connects.push(dialed.elapsed().as_nanos() as u64);
                    self.conn = Some(s);
                }
                Err(_) => return Outcome::unanswered(Unanswered::Connect),
            }
        }
        let fresh = self.served == 0;
        let stream = self.conn.as_mut().expect("dialed above");
        let opts = classifier.read_options(framing);
        let start = Instant::now();
        let wrote = stream.write_all(bytes).is_ok();
        let mut held = Deadline { stream, until: start + self.timeout, reads: 0 };
        let read = self.reader.read(&mut held, opts, &mut self.answer);
        let ns = start.elapsed().as_nanos() as u64;
        let unreset = held.reads > 1 && held.stream.set_read_timeout(Some(self.timeout)).is_err();
        match read {
            Ok(()) => {
                self.served += 1;
                if self.answer.close || framing.close || !wrote || unreset {
                    self.close();
                }
                classifier.classify(&self.answer).with_attempts(1).with_latency_ns(ns)
            }
            Err(e) => {
                self.close();
                Outcome::unanswered(failure(e, fresh)).with_attempts(1)
            }
        }
    }
}

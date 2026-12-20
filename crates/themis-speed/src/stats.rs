use std::fmt;
use std::io;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use themis_core::{ATTACK, BENIGN, Label, Latency, Ranged, Ratio, SeededRng, SpeedSummary};
use themis_replay::{Pass, SideReading, SpeedReading, cache_suspected};

use crate::gate::GateReading;

pub const DRAWS: usize = 2_000;
pub const DEFAULT_SEED: &str = "themis-speed";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Browsing,
    Attack,
    All,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Browsing, Kind::Attack, Kind::All];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Browsing => "browsing",
            Kind::Attack => "attack",
            Kind::All => "all",
        }
    }

    /// all holds every row - unlabeled ones too
    pub fn holds(self, label: Label) -> bool {
        match self {
            Kind::Browsing => label == BENIGN,
            Kind::Attack => label == ATTACK,
            Kind::All => true,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s).ok_or_else(|| format!("no speed kind {s:?}"))
    }
}

/// which of the reading's sides plays which part
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roles {
    pub reference: usize,
    pub subject: usize,
    /// themis-origin timed in the same session - the client-plus-loopback floor
    pub floor: Option<usize>,
}

impl Default for Roles {
    fn default() -> Self {
        Roles { reference: 0, subject: 1, floor: None }
    }
}

/// what the session knows that the reading does not
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SpeedInfo {
    pub session: String,
    pub subject_version: String,
    pub suite: String,
    pub suite_sha256: String,
    pub machine: String,
    pub fingerprint_sha256: String,
    /// both sides held to one core - the headline's budget
    pub one_core: bool,
    /// the session went on although the gate found the machine busy
    pub busy: bool,
    pub translated: bool,
    /// the gate's readings around the passes - a busy one marks the reading busy too
    pub gate: Vec<GateReading>,
    pub notes: Vec<String>,
    pub servers: Vec<ServerRecord>,
}

/// one server a reading timed - how it was started and what it was asked for
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerRecord {
    /// the subjects it served - one coraza process serves every CRS level and libinjection
    pub subjects: Vec<String>,
    /// "started by themis speed" from the manifest, or "started by hand" for --use-running
    pub started: String,
    /// "speed" or "start" - the manifest block its arguments came from - empty when started by hand
    pub settings: String,
    pub url: String,
    pub argv: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub cwd: String,
    /// what /info confirmed - "checked", "unchecked (no /info)" or the confirmed fields
    pub info: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsOptions {
    pub draws: usize,
    pub seed: String,
}

impl Default for StatsOptions {
    fn default() -> Self {
        StatsOptions { draws: DRAWS, seed: DEFAULT_SEED.into() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    #[error("side {side} is not in the reading - it has {sides}")]
    NoSide { side: usize, sides: usize },
    #[error("the subject and the reference are the same side")]
    SameSide,
    #[error("{labels} labels for {rows} rows")]
    Labels { labels: usize, rows: usize },
    #[error("a bootstrap needs at least one draw")]
    NoDraws,
}

/// one of the order statistics a percentile interpolates - rank 1 is the largest value
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrderStat {
    pub rank: u64,
    pub weight: f64,
}

/// the k-th timed pass of the subject over the k-th of the reference - drift inside the session shows here
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoundRatio {
    pub round: usize,
    pub requests: u64,
    pub p50: Option<f64>,
    pub mean: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KindReading {
    pub kind: Kind,
    /// rows of this kind in the session
    pub rows: u64,
    /// rows timed on both sides - every figure but the floor is read on these
    pub paired: u64,
    pub subject: Option<Latency>,
    pub reference: Option<Latency>,
    /// over the floor's own timed rows of this kind
    pub floor: Option<Latency>,
    pub ratio: Option<Ratio>,
    /// what both p99s interpolate - p99 gets no interval since on a few hundred rows it is two order statistics
    pub p99_order: Vec<OrderStat>,
    pub rounds: Vec<RoundRatio>,
    pub headline: bool,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SideFacts {
    pub name: String,
    /// reference, subject, floor or other
    pub role: String,
    pub warmup_wall_ms: f64,
    pub wall_ms: Vec<f64>,
    pub dials: u64,
    pub connect_p50_ms: Option<f64>,
    /// rows no timed pass answered
    pub untimed: u64,
    pub cache_ratio: Vec<Option<f64>>,
    pub cache_ratio_first: Vec<Option<f64>>,
    pub mismatched: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScheduledPass {
    pub side: String,
    pub pass: Pass,
}

/// speed.json - one session's reading with its statistics per kind
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpeedReport {
    pub session: String,
    pub subject: String,
    pub subject_version: String,
    pub reference: String,
    pub floor: Option<String>,
    pub suite: String,
    pub suite_sha256: String,
    pub machine: String,
    pub fingerprint_sha256: String,
    pub one_core: bool,
    pub busy: bool,
    pub translated: bool,
    pub cache_suspected: bool,
    pub stopped: Option<String>,
    pub thread: String,
    pub draws: usize,
    /// each kind draws from "{seed}/{kind}"
    pub seed: String,
    pub sides: Vec<SideFacts>,
    pub schedule: Vec<ScheduledPass>,
    pub kinds: Vec<KindReading>,
    pub gate: Vec<GateReading>,
    /// why no kind can be a headline - then the session's own notes
    pub notes: Vec<String>,
    #[serde(default)]
    pub servers: Vec<ServerRecord>,
    /// the themis build that timed it - a -dirty one only under --allow-dirty
    #[serde(default)]
    pub themis_commit: String,
    #[serde(default)]
    pub allow_dirty: bool,
}

impl SpeedReport {
    pub fn kind(&self, kind: Kind) -> Option<&KindReading> {
        self.kinds.iter().find(|k| k.kind == kind)
    }

    /// none when no row of the kind was timed on both sides
    pub fn summary(&self, kind: Kind) -> Option<SpeedSummary> {
        let k = self.kind(kind)?;
        Some(SpeedSummary {
            session: self.session.clone(),
            subject: self.subject.clone(),
            subject_version: self.subject_version.clone(),
            reference: self.reference.clone(),
            suite: self.suite.clone(),
            suite_sha256: self.suite_sha256.clone(),
            machine: self.machine.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            kind: kind.as_str().into(),
            subject_latency: k.subject.clone()?,
            reference_latency: k.reference.clone()?,
            ratio: k.ratio.clone()?,
            floor_p50_ms: k.floor.as_ref().map(|f| f.p50_ms),
            one_core: self.one_core,
            cache_suspected: self.cache_suspected,
            busy: self.busy,
            translated: self.translated,
            headline: k.headline,
            notes: self.notes.iter().chain(&k.notes).cloned().collect(),
            allow_dirty: self.allow_dirty,
        })
    }

    pub fn summaries(&self) -> Vec<SpeedSummary> {
        Kind::ALL.into_iter().filter_map(|k| self.summary(k)).collect()
    }

    pub fn write(&self, path: &Path) -> io::Result<()> {
        let mut text = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        text.push('\n');
        std::fs::write(path, text)
    }

    pub fn read(path: &Path) -> io::Result<SpeedReport> {
        serde_json::from_slice(&std::fs::read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// the subject over the reference per kind on the rows both sides answered - its bootstrap intervals draw the same
/// rows for both sides. `labels` holds one label per row in the order the session got them
pub fn summarize(
    reading: &SpeedReading,
    roles: Roles,
    labels: &[Label],
    info: &SpeedInfo,
    options: &StatsOptions,
) -> Result<SpeedReport, StatsError> {
    let sides = reading.sides.len();
    for side in [Some(roles.reference), Some(roles.subject), roles.floor].into_iter().flatten() {
        if side >= sides {
            return Err(StatsError::NoSide { side, sides });
        }
        let rows = reading.sides[side].median_ns.len();
        if rows != labels.len() {
            return Err(StatsError::Labels { labels: labels.len(), rows });
        }
    }
    if roles.reference == roles.subject {
        return Err(StatsError::SameSide);
    }
    if options.draws == 0 {
        return Err(StatsError::NoDraws);
    }
    let reference = &reading.sides[roles.reference];
    let subject = &reading.sides[roles.subject];
    let floor = roles.floor.map(|i| &reading.sides[i]);

    let cache = cache_suspected(subject, reference);
    let busy = info.busy || info.gate.iter().any(|g| !g.quiet());
    let mut notes = Vec::new();
    if cache {
        notes.push(
            "the subject's later timed passes drop against its first further than the reference's - a cache is suspected"
                .into(),
        );
    }
    if busy {
        notes.push("the machine was busy".into());
    }
    if info.translated {
        notes.push("the subject runs translated".into());
    }
    if !info.one_core {
        notes.push("timed as served - not held to one core".into());
    }
    if let Some(why) = &reading.stopped {
        notes.push(format!("the session stopped early - {why}"));
    }
    for side in [reference, subject] {
        if !side.mismatched.is_empty() {
            notes.push(format!("{}'s decisions in rounds {:?} differ from its warm-up", side.name, side.mismatched));
        }
    }
    let disqualified = !notes.is_empty();
    notes.extend(info.notes.iter().cloned());

    let kinds = Kind::ALL
        .into_iter()
        .map(|kind| read_kind(kind, labels, reference, subject, floor, options, disqualified))
        .collect();

    let role = |i: usize| match i {
        _ if i == roles.reference => "reference",
        _ if i == roles.subject => "subject",
        _ if Some(i) == roles.floor => "floor",
        _ => "other",
    };
    Ok(SpeedReport {
        session: info.session.clone(),
        subject: subject.name.clone(),
        subject_version: info.subject_version.clone(),
        reference: reference.name.clone(),
        floor: floor.map(|f| f.name.clone()),
        suite: info.suite.clone(),
        suite_sha256: info.suite_sha256.clone(),
        machine: info.machine.clone(),
        fingerprint_sha256: info.fingerprint_sha256.clone(),
        one_core: info.one_core,
        busy,
        translated: info.translated,
        cache_suspected: cache,
        stopped: reading.stopped.clone(),
        thread: reading.thread.clone(),
        draws: options.draws,
        seed: options.seed.clone(),
        sides: reading.sides.iter().enumerate().map(|(i, s)| side_facts(s, role(i))).collect(),
        schedule: reading
            .schedule
            .iter()
            .map(|&(i, pass)| ScheduledPass { side: reading.sides[i].name.clone(), pass })
            .collect(),
        kinds,
        gate: info.gate.clone(),
        notes,
        servers: info.servers.clone(),
        themis_commit: String::new(),
        allow_dirty: false,
    })
}

fn read_kind(
    kind: Kind,
    labels: &[Label],
    reference: &SideReading,
    subject: &SideReading,
    floor: Option<&SideReading>,
    options: &StatsOptions,
    disqualified: bool,
) -> KindReading {
    let rows: Vec<usize> = (0..labels.len()).filter(|&i| kind.holds(labels[i])).collect();
    let (mut s, mut r) = (Vec::new(), Vec::new());
    for &i in &rows {
        if let (Some(a), Some(b)) = (subject.median_ns[i], reference.median_ns[i]) {
            s.push(ms(a));
            r.push(ms(b));
        }
    }
    let floor_ms: Vec<f64> =
        floor.map_or_else(Vec::new, |f| rows.iter().filter_map(|&i| f.median_ns[i]).map(ms).collect());

    let mut notes = Vec::new();
    if rows.is_empty() {
        notes.push(format!("no {kind} rows in the suite"));
    } else if s.len() < rows.len() {
        notes.push(format!("{} of {} {kind} rows were not timed on both sides", rows.len() - s.len(), rows.len()));
    }
    let ratio = (!s.is_empty()).then(|| ratio(&s, &r, &options.seed, kind, options.draws)).flatten();
    if ratio.is_none() && !s.is_empty() {
        notes.push("the reference's figures are zero - no ratio".into());
    }
    let headline = !disqualified && ratio.is_some() && s.len() == rows.len();
    KindReading {
        kind,
        rows: rows.len() as u64,
        paired: s.len() as u64,
        subject: latency(&s),
        reference: latency(&r),
        floor: latency(&floor_ms),
        ratio,
        p99_order: if s.is_empty() { Vec::new() } else { order_statistic(s.len(), 99.0) },
        rounds: rounds(&rows, subject, reference),
        headline,
        notes,
    }
}

fn ratio(s: &[f64], r: &[f64], seed: &str, kind: Kind, draws: usize) -> Option<Ratio> {
    let (ss, rs) = (sorted(s), sorted(r));
    let p50 = divide(percentile(&ss, 50.0), percentile(&rs, 50.0))?;
    let mean = divide(s.iter().sum(), r.iter().sum())?;
    let p99 = divide(percentile(&ss, 99.0), percentile(&rs, 99.0))?;
    let per_request: Vec<f64> = sorted(&s.iter().zip(r).filter_map(|(&a, &b)| divide(a, b)).collect::<Vec<_>>());

    let mut rng = SeededRng::from_seed_str(&format!("{seed}/{kind}"));
    let n = s.len();
    let (mut means, mut p50s) = (Vec::with_capacity(draws), Vec::with_capacity(draws));
    let (mut da, mut db) = (vec![0.0; n], vec![0.0; n]);
    for _ in 0..draws {
        let (mut sa, mut sb) = (0.0, 0.0);
        for k in 0..n {
            let i = rng.below(n as u64) as usize;
            da[k] = s[i];
            db[k] = r[i];
            sa += s[i];
            sb += r[i];
        }
        means.extend(divide(sa, sb));
        p50s.extend(divide(select_percentile(&mut da, 50.0), select_percentile(&mut db, 50.0)));
    }
    Some(Ratio {
        p50: interval(p50, p50s),
        mean: interval(mean, means),
        p99: Ranged { value: p99, lo: None, hi: None },
        per_request_median: if per_request.is_empty() { p50 } else { percentile(&per_request, 50.0) },
    })
}

fn interval(value: f64, draws: Vec<f64>) -> Ranged {
    if draws.is_empty() {
        return Ranged { value, lo: None, hi: None };
    }
    let d = sorted(&draws);
    Ranged { value, lo: Some(percentile(&d, 2.5)), hi: Some(percentile(&d, 97.5)) }
}

fn rounds(rows: &[usize], subject: &SideReading, reference: &SideReading) -> Vec<RoundRatio> {
    subject
        .timed
        .iter()
        .zip(&reference.timed)
        .enumerate()
        .map(|(round, (a, b))| {
            let (mut s, mut r) = (Vec::new(), Vec::new());
            for &i in rows {
                if let (Some(x), Some(y)) = (a.outcomes[i].latency_ns, b.outcomes[i].latency_ns) {
                    s.push(ms(x));
                    r.push(ms(y));
                }
            }
            let some = !s.is_empty();
            RoundRatio {
                round,
                requests: s.len() as u64,
                p50: some.then(|| divide(percentile(&sorted(&s), 50.0), percentile(&sorted(&r), 50.0))).flatten(),
                mean: some.then(|| divide(s.iter().sum(), r.iter().sum())).flatten(),
            }
        })
        .collect()
}

fn side_facts(side: &SideReading, role: &str) -> SideFacts {
    let dials: Vec<f64> = side.timed.iter().flat_map(|p| p.connect_ns.iter().map(|&n| ms(n))).collect();
    SideFacts {
        name: side.name.clone(),
        role: role.into(),
        warmup_wall_ms: ms(side.warmup.wall_ns),
        wall_ms: side.timed.iter().map(|p| ms(p.wall_ns)).collect(),
        dials: dials.len() as u64,
        connect_p50_ms: (!dials.is_empty()).then(|| percentile(&sorted(&dials), 50.0)),
        untimed: side.median_ns.iter().filter(|m| m.is_none()).count() as u64,
        cache_ratio: side.cache_ratio.clone(),
        cache_ratio_first: side.cache_ratio_first.clone(),
        mismatched: side.mismatched.clone(),
    }
}

fn latency(v: &[f64]) -> Option<Latency> {
    if v.is_empty() {
        return None;
    }
    let s = sorted(v);
    Some(Latency {
        requests: s.len() as u64,
        p50_ms: percentile(&s, 50.0),
        p90_ms: percentile(&s, 90.0),
        p99_ms: percentile(&s, 99.0),
        mean_ms: s.iter().sum::<f64>() / s.len() as f64,
        max_ms: s[s.len() - 1],
    })
}

/// the order statistics numpy's q-th percentile of n values interpolates by rank from the largest and heaviest first -
/// with 120 values p99 is 0.81 of the 2nd largest and 0.19 of the 3rd
pub fn order_statistic(n: usize, q: f64) -> Vec<OrderStat> {
    if n == 0 {
        return Vec::new();
    }
    let at = (n - 1) as f64 * (q / 100.0);
    let low = at.floor() as u64;
    // rounded like speed.py so float noise never names a third rank
    let round = |x: f64| (x * 1e6).round() / 1e6;
    let frac = round(at - low as f64);
    let n = n as u64;
    let mut out =
        vec![OrderStat { rank: n - low, weight: round(1.0 - frac) }, OrderStat { rank: n - low - 1, weight: frac }];
    out.retain(|o| o.weight > 0.0);
    out.sort_by(|a, b| b.weight.total_cmp(&a.weight));
    out
}

/// numpy's default (linear) percentile of sorted values
fn percentile(sorted: &[f64], q: f64) -> f64 {
    let at = (sorted.len() - 1) as f64 * q / 100.0;
    let low = at.floor() as usize;
    let frac = at - low as f64;
    match sorted.get(low + 1) {
        Some(&high) if frac > 0.0 => sorted[low] + (high - sorted[low]) * frac,
        _ => sorted[low],
    }
}

/// the same figure as `percentile` in linear time - the order of `v` is lost
fn select_percentile(v: &mut [f64], q: f64) -> f64 {
    let at = (v.len() - 1) as f64 * q / 100.0;
    let low = at.floor() as usize;
    let frac = at - low as f64;
    let (_, &mut x, upper) = v.select_nth_unstable_by(low, f64::total_cmp);
    if frac > 0.0 && !upper.is_empty() {
        let y = upper.iter().copied().fold(f64::INFINITY, f64::min);
        x + (y - x) * frac
    } else {
        x
    }
}

fn sorted(v: &[f64]) -> Vec<f64> {
    let mut s = v.to_vec();
    s.sort_unstable_by(f64::total_cmp);
    s
}

fn divide(a: f64, b: f64) -> Option<f64> {
    (b > 0.0).then(|| a / b).filter(|x| x.is_finite())
}

fn ms(ns: u64) -> f64 {
    ns as f64 / 1e6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_match_numpy_linear() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 50.0), 50.5);
        assert!((percentile(&v, 90.0) - 90.1).abs() < 1e-9);
        assert!((percentile(&v, 99.0) - 99.01).abs() < 1e-9);
        assert_eq!(percentile(&[7.0], 99.0), 7.0);
        let mut shuffled: Vec<f64> = v.iter().rev().copied().collect();
        SeededRng::from_seed_str("p").shuffle(&mut shuffled);
        for q in [0.0, 2.5, 50.0, 97.5, 99.0, 100.0] {
            assert_eq!(select_percentile(&mut shuffled.clone(), q), percentile(&v, q), "q {q}");
        }
    }

    #[test]
    fn order_statistics_name_the_ranks_speed_py_names() {
        assert_eq!(
            order_statistic(120, 99.0),
            vec![OrderStat { rank: 2, weight: 0.81 }, OrderStat { rank: 3, weight: 0.19 }]
        );
        assert_eq!(order_statistic(101, 99.0), vec![OrderStat { rank: 2, weight: 1.0 }]);
        assert_eq!(order_statistic(1, 99.0), vec![OrderStat { rank: 1, weight: 1.0 }]);
        assert!(order_statistic(0, 99.0).is_empty());
    }

    #[test]
    fn kinds_parse_and_hold_their_labels() {
        assert_eq!("browsing".parse::<Kind>().unwrap(), Kind::Browsing);
        assert!("benign".parse::<Kind>().is_err());
        assert!(Kind::Browsing.holds(BENIGN) && !Kind::Browsing.holds(ATTACK));
        assert!(Kind::All.holds(themis_core::UNLABELED));
        assert_eq!(serde_json::to_string(&Kind::Attack).unwrap(), "\"attack\"");
    }
}

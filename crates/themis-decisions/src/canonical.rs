use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::{Bits, Declared, Outcome, Policy, Unanswered, Verdict};

use crate::DecisionsError;

pub const MAGIC: &str = "themis-decisions 1\n";
pub const EXTENSION: &str = "tdec";
const LEVEL: i32 = 19;
const NO_LATENCY: u32 = u32::MAX;
const NO_SCORE: u32 = 0x7fc0_0000;

/// one subject's decisions on one set, keyed by the set's row order - the crate docs describe the file it writes
#[derive(Clone, Debug)]
pub struct SetDecisions {
    pub set: String,
    /// the sha256 of the set file the decisions were made on - empty when unknown, as for an imported file
    pub set_sha256: String,
    pub ids_digest: String,
    pub rows: usize,
    /// the row was sent or named in the file - not present means missing
    pub present: Bits,
    /// allowed, blocked or rejected
    pub answered: Bits,
    /// blocked (for a flagger - flagged)
    pub blocked: Bits,
    /// sorted by row - every rejected row with its status
    pub rejected: Vec<(u32, u16)>,
    /// sorted by row - every present row that is not answered, with its kind
    pub unanswered: Vec<(u32, Unanswered)>,
    /// sorted by row - only rows sent more than once
    pub attempts: Vec<(u32, u8)>,
    /// u32::MAX = none
    pub latency_us: Option<Vec<u32>>,
    /// NaN = none - kept only when Keep.score, which is off by default
    pub score: Option<Vec<f32>>,
}

// scores compare by their bits, so two NaN for none are equal and the comparison is the byte one
impl PartialEq for SetDecisions {
    fn eq(&self, other: &Self) -> bool {
        let bits = |s: &Option<Vec<f32>>| s.as_ref().map(|v| v.iter().map(|x| x.to_bits()).collect::<Vec<_>>());
        self.set == other.set
            && self.ids_digest == other.ids_digest
            && self.rows == other.rows
            && self.present == other.present
            && self.answered == other.answered
            && self.blocked == other.blocked
            && self.rejected == other.rejected
            && self.unanswered == other.unanswered
            && self.attempts == other.attempts
            && self.latency_us == other.latency_us
            && bits(&self.score) == bits(&other.score)
    }
}

impl Eq for SetDecisions {}

/// which optional per-row values to keep - each is kept only when asked for and present on at least one row
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keep {
    pub latency: bool,
    pub score: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionCounts {
    pub rows: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub rejected: usize,
    /// present rows without an answer - missing rows are counted apart
    pub unanswered: usize,
    pub missing: usize,
    pub rejected_by_status: BTreeMap<u16, usize>,
    pub unanswered_by_kind: BTreeMap<String, usize>,
}

pub(crate) fn us_from_ns(ns: u64) -> u32 {
    (ns.saturating_add(500) / 1000).min(NO_LATENCY as u64 - 1) as u32
}

pub(crate) fn us_from_ms(ms: f64) -> u32 {
    let us = (ms * 1000.0).round();
    if us >= (NO_LATENCY - 1) as f64 { NO_LATENCY - 1 } else { us as u32 }
}

fn canonical_score(x: f32) -> f32 {
    if x.is_nan() { f32::from_bits(NO_SCORE) } else { x }
}

/// what an unlisted row read back has for attempts - one for a row answered or lost after it was written, none for a
/// row never written
fn default_attempts(answered: bool, kind: Option<Unanswered>) -> u8 {
    match kind {
        _ if answered => 1,
        Some(
            Unanswered::Stale | Unanswered::Reset | Unanswered::Timeout | Unanswered::BadAnswer | Unanswered::Stage,
        ) => 1,
        _ => 0,
    }
}

fn find<T>(list: &[(u32, T)], row: u32) -> Option<usize> {
    list.binary_search_by_key(&row, |e| e.0).ok()
}

/// builds a SetDecisions row by row in any order
pub(crate) struct Builder {
    d: SetDecisions,
}

impl Builder {
    pub(crate) fn new(set: &str, ids_digest: &str, rows: usize, keep: Keep) -> Self {
        Builder {
            d: SetDecisions {
                set: set.to_string(),
                set_sha256: String::new(),
                ids_digest: ids_digest.to_string(),
                rows,
                present: Bits::new(rows),
                answered: Bits::new(rows),
                blocked: Bits::new(rows),
                rejected: Vec::new(),
                unanswered: Vec::new(),
                attempts: Vec::new(),
                latency_us: keep.latency.then(|| vec![NO_LATENCY; rows]),
                score: keep.score.then(|| vec![f32::from_bits(NO_SCORE); rows]),
            },
        }
    }

    pub(crate) fn is_present(&self, row: usize) -> bool {
        self.d.present.get(row)
    }

    pub(crate) fn put(&mut self, row: usize, o: &Outcome) {
        let d = &mut self.d;
        let r = u32::try_from(row).expect("a set of more than u32::MAX rows");
        d.present.set(row, true);
        match o.verdict {
            Verdict::Allowed => d.answered.set(row, true),
            Verdict::Blocked => {
                d.answered.set(row, true);
                d.blocked.set(row, true);
            }
            Verdict::Rejected => {
                d.answered.set(row, true);
                d.rejected.push((r, o.status.unwrap_or(0)));
            }
            Verdict::Unanswered => d.unanswered.push((r, o.reason.unwrap_or(Unanswered::NoDecision))),
        }
        if o.attempts > 1 {
            d.attempts.push((r, o.attempts));
        }
        if let (Some(v), Some(ns)) = (d.latency_us.as_mut(), o.latency_ns) {
            v[row] = us_from_ns(ns);
        }
        if let (Some(v), Some(s)) = (d.score.as_mut(), o.score) {
            v[row] = canonical_score(s);
        }
    }

    pub(crate) fn put_latency_us(&mut self, row: usize, us: u32) {
        if let Some(v) = self.d.latency_us.as_mut() {
            v[row] = us;
        }
    }

    pub(crate) fn finish(mut self) -> SetDecisions {
        let d = &mut self.d;
        d.rejected.sort_unstable_by_key(|e| e.0);
        d.unanswered.sort_unstable_by_key(|e| e.0);
        d.attempts.sort_unstable_by_key(|e| e.0);
        if d.latency_us.as_ref().is_some_and(|v| v.iter().all(|&x| x == NO_LATENCY)) {
            d.latency_us = None;
        }
        if d.score.as_ref().is_some_and(|v| v.iter().all(|x| x.is_nan())) {
            d.score = None;
        }
        self.d
    }
}

impl SetDecisions {
    pub fn with_set_sha256(mut self, sha256: &str) -> Self {
        self.set_sha256 = sha256.to_string();
        self
    }

    /// a live run's outcomes, one per row in the set's order - every row present
    pub fn from_outcomes(set: &str, ids_digest: &str, outcomes: &[Outcome], keep: Keep) -> Self {
        let mut b = Builder::new(set, ids_digest, outcomes.len(), keep);
        for (row, o) in outcomes.iter().enumerate() {
            b.put(row, o);
        }
        b.finish()
    }

    /// the row's outcome, None when it is missing - status survives only on rejected rows, and attempts come back as
    /// kept, else 1 for a row answered or lost after it was written (stale, reset, timeout, bad answer, stage) and 0
    /// for one never written, so a decisions file's answered rows read back 1 rather than the 0 they began with
    pub fn outcome(&self, row: usize) -> Option<Outcome> {
        if !self.present.get(row) {
            return None;
        }
        let r = row as u32;
        let answered = self.answered.get(row);
        let (mut o, kind) = if self.blocked.get(row) {
            (Outcome::blocked(), None)
        } else if !answered {
            let kind = find(&self.unanswered, r).map_or(Unanswered::NoDecision, |i| self.unanswered[i].1);
            (Outcome::unanswered(kind), Some(kind))
        } else if let Some(i) = find(&self.rejected, r) {
            (Outcome::rejected(self.rejected[i].1), None)
        } else {
            (Outcome::allowed(), None)
        };
        o.attempts = find(&self.attempts, r).map_or_else(|| default_attempts(answered, kind), |i| self.attempts[i].1);
        o.latency_ns =
            self.latency_us.as_ref().map(|v| v[row]).filter(|&us| us != NO_LATENCY).map(|us| us as u64 * 1000);
        o.score = self.score.as_ref().map(|v| v[row]).filter(|x| !x.is_nan());
        Some(o)
    }

    pub fn counts(&self) -> DecisionCounts {
        let present = self.present.count_ones();
        let answered = self.answered.count_ones();
        let blocked = self.blocked.count_ones();
        let mut rejected_by_status = BTreeMap::new();
        for &(_, status) in &self.rejected {
            *rejected_by_status.entry(status).or_insert(0) += 1;
        }
        let mut unanswered_by_kind = BTreeMap::new();
        for &(_, kind) in &self.unanswered {
            *unanswered_by_kind.entry(kind.as_str().to_string()).or_insert(0) += 1;
        }
        DecisionCounts {
            rows: self.rows,
            allowed: answered.saturating_sub(blocked + self.rejected.len()),
            blocked,
            rejected: self.rejected.len(),
            unanswered: present.saturating_sub(answered),
            missing: self.rows.saturating_sub(present),
            rejected_by_status,
            unanswered_by_kind,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.present.all()
    }

    /// refuses decisions made for another set - its name, id digest or row count
    pub fn check_against(&self, set: &str, ids_digest: &str, rows: usize) -> Result<(), DecisionsError> {
        let mismatch = |what, expected: String, found: String| Err(DecisionsError::Mismatch { what, expected, found });
        if self.set != set {
            return mismatch("set", set.to_string(), self.set.clone());
        }
        if self.ids_digest != ids_digest {
            return mismatch("id digest", ids_digest.to_string(), self.ids_digest.clone());
        }
        if self.rows != rows {
            return mismatch("row count", rows.to_string(), self.rows.to_string());
        }
        Ok(())
    }

    /// the policy applied: (counts as blocked, counted in the denominators) - missing rows count as unanswered
    pub fn effective(&self, labels: &[u8], policy: &Policy, declared: &Declared) -> (Bits, Bits) {
        assert_eq!(labels.len(), self.rows, "{} labels for a set of {} rows", labels.len(), self.rows);
        let mut blocked = Bits::new(self.rows);
        let mut counted = Bits::new(self.rows);
        let mut rejected = self.rejected.iter().peekable();
        let mut unanswered = self.unanswered.iter().peekable();
        for (row, &label) in labels.iter().enumerate() {
            let r = row as u32;
            let outcome = if !self.present.get(row) {
                None
            } else if self.blocked.get(row) {
                Some(Outcome::blocked())
            } else if self.answered.get(row) {
                match rejected.next_if(|e| e.0 == r) {
                    Some(&(_, status)) => Some(Outcome::rejected(status)),
                    None => Some(Outcome::allowed()),
                }
            } else {
                let kind = unanswered.next_if(|e| e.0 == r).map_or(Unanswered::NoDecision, |e| e.1);
                Some(Outcome::unanswered(kind))
            };
            if let Some(b) = policy.counts_as_blocked(outcome.as_ref(), label, declared) {
                counted.set(row, true);
                blocked.set(row, b);
            }
        }
        (blocked, counted)
    }

    /// every invariant the file format promises
    fn validate(&self) -> Result<(), String> {
        let n = self.rows;
        if n > u32::MAX as usize {
            return Err(format!("{n} rows - a set holds at most u32::MAX"));
        }
        for (name, b) in [("present", &self.present), ("answered", &self.answered), ("blocked", &self.blocked)] {
            if b.len() != n {
                return Err(format!("{name} holds {} rows, not {n}", b.len()));
            }
        }
        if self.blocked.and(&self.answered.not()).count_ones() > 0 {
            return Err("a blocked row is not answered".into());
        }
        if self.answered.and(&self.present.not()).count_ones() > 0 {
            return Err("an answered row is not present".into());
        }
        let sorted = |name: &str, rows: &mut dyn Iterator<Item = u32>| -> Result<(), String> {
            let mut last = None;
            for r in rows {
                if r as usize >= n {
                    return Err(format!("{name} names row {r} of {n}"));
                }
                if last.is_some_and(|l| l >= r) {
                    return Err(format!("{name} is not sorted by row or repeats row {r}"));
                }
                last = Some(r);
            }
            Ok(())
        };
        sorted("rejected", &mut self.rejected.iter().map(|e| e.0))?;
        sorted("unanswered", &mut self.unanswered.iter().map(|e| e.0))?;
        sorted("attempts", &mut self.attempts.iter().map(|e| e.0))?;
        for &(r, _) in &self.rejected {
            if !self.answered.get(r as usize) || self.blocked.get(r as usize) {
                return Err(format!("rejected row {r} is not an answer apart from a block"));
            }
        }
        let lost = self.present.and(&self.answered.not());
        if lost.count_ones() != self.unanswered.len()
            || lost.iter_ones().zip(&self.unanswered).any(|(row, e)| row != e.0 as usize)
        {
            return Err("unanswered does not list exactly the present rows without an answer".into());
        }
        for &(r, a) in &self.attempts {
            if a < 2 || !self.present.get(r as usize) {
                return Err(format!("attempts lists row {r} with {a} - only present rows sent more than once belong"));
            }
        }
        if let Some(v) = &self.latency_us {
            if v.len() != n {
                return Err(format!("latency_us holds {} rows, not {n}", v.len()));
            }
            if self.present.not().iter_ones().any(|row| v[row] != NO_LATENCY) {
                return Err("a missing row has a latency".into());
            }
        }
        if let Some(v) = &self.score {
            if v.len() != n {
                return Err(format!("score holds {} rows, not {n}", v.len()));
            }
            if self.present.not().iter_ones().any(|row| !v[row].is_nan()) {
                return Err("a missing row has a score".into());
            }
        }
        Ok(())
    }

    fn sections(&self) -> Vec<(&'static str, Vec<u8>)> {
        let list = |count: usize, width: usize, each: &mut dyn FnMut(&mut Vec<u8>, usize)| {
            let mut out = Vec::with_capacity(4 + count * width);
            out.extend_from_slice(&(count as u32).to_le_bytes());
            for i in 0..count {
                each(&mut out, i);
            }
            out
        };
        let mut s = vec![
            ("present", self.present.to_bytes()),
            ("answered", self.answered.to_bytes()),
            ("blocked", self.blocked.to_bytes()),
            (
                "rejected",
                list(self.rejected.len(), 6, &mut |out, i| {
                    out.extend_from_slice(&self.rejected[i].0.to_le_bytes());
                    out.extend_from_slice(&self.rejected[i].1.to_le_bytes());
                }),
            ),
            (
                "unanswered",
                list(self.unanswered.len(), 5, &mut |out, i| {
                    out.extend_from_slice(&self.unanswered[i].0.to_le_bytes());
                    out.push(self.unanswered[i].1.code());
                }),
            ),
            (
                "attempts",
                list(self.attempts.len(), 5, &mut |out, i| {
                    out.extend_from_slice(&self.attempts[i].0.to_le_bytes());
                    out.push(self.attempts[i].1);
                }),
            ),
        ];
        if let Some(v) = &self.latency_us {
            s.push(("latency_us", v.iter().flat_map(|x| x.to_le_bytes()).collect()));
        }
        if let Some(v) = &self.score {
            s.push(("score", v.iter().flat_map(|&x| canonical_score(x).to_le_bytes()).collect()));
        }
        s
    }

    /// the magic line, the header line and the sections joined, before compression
    fn canonical_parts(&self) -> (Vec<u8>, Vec<u8>) {
        let sections = self.sections();
        let header = Header {
            set: self.set.clone(),
            set_sha256: self.set_sha256.clone(),
            ids_digest: self.ids_digest.clone(),
            rows: self.rows as u64,
            counts: self.counts(),
            sections: sections
                .iter()
                .map(|(name, b)| Section { name: name.to_string(), bytes: b.len() as u64 })
                .collect(),
            codec: "zstd".into(),
        };
        let mut head = MAGIC.as_bytes().to_vec();
        serde_json::to_writer(&mut head, &header).expect("a header serializes");
        head.push(b'\n');
        (head, sections.into_iter().flat_map(|(_, b)| b).collect())
    }

    /// the file's bytes - the same decisions always give the same bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>, DecisionsError> {
        self.validate().map_err(DecisionsError::Canonical)?;
        let (mut out, body) = self.canonical_parts();
        let zstd_error = |e: std::io::Error| DecisionsError::Canonical(format!("zstd: {e}"));
        let mut z = zstd::bulk::Compressor::new(LEVEL).map_err(zstd_error)?;
        z.include_checksum(true).map_err(zstd_error)?;
        z.include_contentsize(true).map_err(zstd_error)?;
        out.extend(z.compress(&body).map_err(zstd_error)?);
        Ok(out)
    }

    /// sha256 of the canonical bytes before compression - what a budgeted set's run keeps instead of its per-row file
    pub fn digest(&self) -> String {
        let (head, body) = self.canonical_parts();
        let mut h = Sha256::new();
        h.update(&head);
        h.update(&body);
        hex::encode(h.finalize())
    }

    /// writes the canonical file, through a temporary file renamed into place
    pub fn write(&self, path: &Path) -> Result<(), DecisionsError> {
        let bytes = self.to_bytes()?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let io = |source| DecisionsError::Io { path: path.to_path_buf(), source };
        std::fs::write(&tmp, &bytes).map_err(io)?;
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io(e)
        })
    }

    pub fn read(path: &Path) -> Result<Self, DecisionsError> {
        let bytes = std::fs::read(path).map_err(|source| DecisionsError::Io { path: path.to_path_buf(), source })?;
        Self::from_bytes(&bytes).map_err(|e| match e {
            DecisionsError::Canonical(m) => DecisionsError::Canonical(format!("{}: {m}", path.display())),
            e => e,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecisionsError> {
        decode(bytes).map_err(DecisionsError::Canonical)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    set: String,
    #[serde(default)]
    set_sha256: String,
    ids_digest: String,
    rows: u64,
    counts: DecisionCounts,
    sections: Vec<Section>,
    codec: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    name: String,
    bytes: u64,
}

// a counted list - u32 count, then count entries of a u32 row and width - 4 more bytes
fn list<T>(
    name: &str,
    b: &[u8],
    width: usize,
    entry: impl Fn(u32, &[u8]) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let count = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
    if 4 + count * width != b.len() {
        return Err(format!("{name} counts {count} entries in {} bytes", b.len()));
    }
    b[4..].chunks_exact(width).map(|e| entry(u32::from_le_bytes(e[..4].try_into().unwrap()), &e[4..])).collect()
}

fn decode(bytes: &[u8]) -> Result<SetDecisions, String> {
    let rest = bytes.strip_prefix(MAGIC.as_bytes()).ok_or("it does not start with the line \"themis-decisions 1\"")?;
    let end = rest.iter().position(|&b| b == b'\n').ok_or("no header line")?;
    let header: Header = serde_json::from_slice(&rest[..end]).map_err(|e| format!("the header: {e}"))?;
    let frame = &rest[end + 1..];
    if header.codec != "zstd" {
        return Err(format!("codec {:?} - only zstd is written", header.codec));
    }
    let n = usize::try_from(header.rows).ok().filter(|&n| n <= u32::MAX as usize).ok_or("too many rows")?;
    let names: Vec<&str> = header.sections.iter().map(|s| s.name.as_str()).collect();
    let fixed = ["present", "answered", "blocked", "rejected", "unanswered", "attempts"];
    let (latency, score) = match names.get(fixed.len()..) {
        _ if names.len() < fixed.len() || names[..fixed.len()] != fixed => {
            return Err(format!("sections {names:?} - the first six are {fixed:?}"));
        }
        Some([]) => (false, false),
        Some(["latency_us"]) => (true, false),
        Some(["score"]) => (false, true),
        Some(["latency_us", "score"]) => (true, true),
        _ => return Err(format!("sections {names:?} - only latency_us then score may follow the first six")),
    };
    let bitset = n.div_ceil(8) as u64;
    let c = &header.counts;
    if c.rejected > n || c.unanswered > n {
        return Err(format!("the header counts more rejected or unanswered rows than its {n} rows"));
    }
    let mut want = vec![bitset, bitset, bitset, 4 + 6 * c.rejected as u64, 4 + 5 * c.unanswered as u64];
    let attempts_bytes = header.sections[5].bytes;
    if attempts_bytes < 4 || !(attempts_bytes - 4).is_multiple_of(5) || (attempts_bytes - 4) / 5 > n as u64 {
        return Err(format!("attempts holds {attempts_bytes} bytes"));
    }
    want.push(attempts_bytes);
    want.extend(std::iter::repeat_n(4 * n as u64, latency as usize + score as usize));
    for (s, w) in header.sections.iter().zip(&want) {
        if s.bytes != *w {
            return Err(format!("section {} holds {} bytes, not the {w} its rows and counts give", s.name, s.bytes));
        }
    }
    let total: u64 = want.iter().sum();
    let framed =
        zstd::zstd_safe::find_frame_compressed_size(frame).map_err(|_| "the zstd frame is cut short or broken")?;
    if framed != frame.len() {
        return Err(format!("{} bytes follow the zstd frame", frame.len().saturating_sub(framed)));
    }
    match zstd::zstd_safe::get_frame_content_size(frame) {
        Ok(Some(size)) if size == total => {}
        Ok(size) => return Err(format!("the frame holds {size:?} bytes, not the {total} the header lists")),
        Err(_) => return Err("the zstd frame header is broken".into()),
    }
    let body = zstd::bulk::decompress(frame, total as usize).map_err(|e| format!("zstd: {e}"))?;
    if body.len() as u64 != total {
        return Err(format!("the frame holds {} bytes, not {total}", body.len()));
    }
    let mut at = 0usize;
    let mut take = |len: u64| {
        let s = &body[at..at + len as usize];
        at += len as usize;
        s
    };
    let bits = |name: &str, b: &[u8]| Bits::from_bytes(n, b).ok_or(format!("{name} has bits set past row {n}"));
    let present = bits("present", take(want[0]))?;
    let answered = bits("answered", take(want[1]))?;
    let blocked = bits("blocked", take(want[2]))?;
    let rejected = list("rejected", take(want[3]), 6, |r, e| Ok((r, u16::from_le_bytes([e[0], e[1]]))))?;
    let unanswered = list("unanswered", take(want[4]), 5, |r, e| {
        Unanswered::from_code(e[0]).map(|k| (r, k)).ok_or(format!("unanswered kind code {}", e[0]))
    })?;
    let attempts = list("attempts", take(want[5]), 5, |r, e| Ok((r, e[0])))?;
    let latency_us =
        latency.then(|| take(4 * n as u64).as_chunks::<4>().0.iter().map(|&x| u32::from_le_bytes(x)).collect());
    let score = score.then(|| take(4 * n as u64).as_chunks::<4>().0.iter().map(|&x| f32::from_le_bytes(x)).collect());
    let d = SetDecisions {
        set: header.set,
        set_sha256: header.set_sha256,
        ids_digest: header.ids_digest,
        rows: n,
        present,
        answered,
        blocked,
        rejected,
        unanswered,
        attempts,
        latency_us,
        score,
    };
    d.validate()?;
    if d.counts() != header.counts {
        return Err("the header's counts disagree with the sections".into());
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use themis_core::policy::{RejectedAs, UnansweredAs};
    use themis_core::{ATTACK, BENIGN, UNLABELED};

    use super::*;

    pub(crate) fn sample(rows: usize, keep: Keep) -> SetDecisions {
        let outcomes: Vec<Outcome> = (0..rows)
            .map(|i| {
                let o = match i % 7 {
                    0 | 3 => Outcome::blocked(),
                    1 => Outcome::rejected(if i % 2 == 0 { 414 } else { 400 }),
                    2 => Outcome::unanswered(if i % 3 == 0 { Unanswered::Timeout } else { Unanswered::Connect }),
                    _ => Outcome::allowed(),
                };
                let o = o.with_attempts(if i % 11 == 0 { 2 } else { 1 }).with_latency_ns(1_000 * i as u64 + 499);
                if i % 5 == 0 { o.with_score(i as f32 / 10.0) } else { o }
            })
            .collect();
        SetDecisions::from_outcomes("gate", "d1", &outcomes, keep)
    }

    #[test]
    fn from_outcomes_holds_all_four_verdicts() {
        let outcomes = [
            Outcome::allowed().with_attempts(1),
            Outcome::blocked().with_attempts(1),
            Outcome::rejected(413).with_attempts(3),
            Outcome::unanswered(Unanswered::Reset).with_attempts(1),
            Outcome::unanswered(Unanswered::Unsendable),
        ];
        let d = SetDecisions::from_outcomes("gate", "d1", &outcomes, Keep::default());
        assert!(d.is_complete());
        assert_eq!(d.rejected, vec![(2, 413)]);
        assert_eq!(d.unanswered, vec![(3, Unanswered::Reset), (4, Unanswered::Unsendable)]);
        assert_eq!(d.attempts, vec![(2, 3)]);
        for (row, o) in outcomes.iter().enumerate() {
            assert_eq!(d.outcome(row).as_ref(), Some(o), "row {row}");
        }
        let c = d.counts();
        assert_eq!((c.rows, c.allowed, c.blocked, c.rejected, c.unanswered, c.missing), (5, 1, 1, 1, 2, 0));
        assert_eq!(c.rejected_by_status, BTreeMap::from([(413, 1)]));
        assert_eq!(c.unanswered_by_kind, BTreeMap::from([("reset".into(), 1), ("unsendable".into(), 1)]));
        assert_eq!((d.latency_us.as_ref(), d.score.as_ref()), (None, None));
    }

    #[test]
    fn canonical_round_trips_with_each_section() {
        for rows in [0, 1, 7, 8, 9, 64, 65, 1000] {
            for keep in [
                Keep::default(),
                Keep { latency: true, score: false },
                Keep { latency: false, score: true },
                Keep { latency: true, score: true },
            ] {
                let d = sample(rows, keep);
                assert_eq!(d.latency_us.is_some(), keep.latency && rows > 0);
                assert_eq!(d.score.is_some(), keep.score && rows > 0);
                let bytes = d.to_bytes().unwrap();
                let back = SetDecisions::from_bytes(&bytes).unwrap();
                assert_eq!(back, d, "{rows} rows, {keep:?}");
                assert_eq!(back.to_bytes().unwrap(), bytes);
                assert_eq!(back.digest(), d.digest());
                for row in 0..rows {
                    assert_eq!(back.outcome(row), d.outcome(row));
                }
            }
        }
    }

    #[test]
    fn the_file_is_written_byte_identical() {
        let d = sample(100, Keep { latency: true, score: false });
        let p = std::env::temp_dir().join(format!("themis-canonical-{}.tdec", std::process::id()));
        d.write(&p).unwrap();
        let first = std::fs::read(&p).unwrap();
        SetDecisions::read(&p).unwrap().write(&p).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), first);
        assert!(first.starts_with(MAGIC.as_bytes()));
        let header_end = first[MAGIC.len()..].iter().position(|&b| b == b'\n').unwrap();
        let header = std::str::from_utf8(&first[MAGIC.len()..MAGIC.len() + header_end]).unwrap();
        assert!(
            header.starts_with(
                "{\"set\":\"gate\",\"set_sha256\":\"\",\"ids_digest\":\"d1\",\"rows\":100,\"counts\":{\"rows\":100,"
            ),
            "{header}"
        );
        assert!(header.ends_with(",\"codec\":\"zstd\"}"), "{header}");
        std::fs::remove_file(&p).unwrap();
        let digest = d.digest();
        assert_eq!(digest.len(), 64);
        assert_ne!(digest, sample(100, Keep::default()).digest());
    }

    fn split(bytes: &[u8]) -> (Vec<u8>, serde_json::Value, Vec<u8>) {
        let end = MAGIC.len() + bytes[MAGIC.len()..].iter().position(|&b| b == b'\n').unwrap();
        let header = serde_json::from_slice(&bytes[MAGIC.len()..end]).unwrap();
        let body = zstd::bulk::decompress(&bytes[end + 1..], 1 << 20).unwrap();
        (bytes[..MAGIC.len()].to_vec(), header, body)
    }

    fn join(header: &serde_json::Value, body: &[u8]) -> Vec<u8> {
        let mut out = MAGIC.as_bytes().to_vec();
        out.extend(serde_json::to_vec(header).unwrap());
        out.push(b'\n');
        out.extend(zstd::bulk::compress(body, 3).unwrap());
        out
    }

    #[test]
    fn tampered_files_are_refused() {
        let d = sample(13, Keep::default());
        let bytes = d.to_bytes().unwrap();
        let (_, header, body) = split(&bytes);
        assert_eq!(SetDecisions::from_bytes(&join(&header, &body)).unwrap(), d);

        let mut tail = body.clone();
        tail[1] |= 0x80;
        let e = SetDecisions::from_bytes(&join(&header, &tail)).unwrap_err().to_string();
        assert!(e.contains("present has bits set past row 13"), "{e}");

        let mut long = header.clone();
        long["sections"][0]["bytes"] = 3.into();
        let e = SetDecisions::from_bytes(&join(&long, &body)).unwrap_err().to_string();
        assert!(e.contains("section present holds 3 bytes"), "{e}");

        let mut outside = body.clone();
        let blocked_at = 4;
        outside[blocked_at] |= 1 << 2;
        let e = SetDecisions::from_bytes(&join(&header, &outside)).unwrap_err().to_string();
        assert!(e.contains("blocked row is not answered"), "{e}");

        let mut huge = header.clone();
        huge["counts"]["rejected"] = u64::MAX.into();
        let e = SetDecisions::from_bytes(&join(&huge, &body)).unwrap_err().to_string();
        assert!(e.contains("more rejected or unanswered rows than its 13 rows"), "{e}");

        let mut counts = header.clone();
        counts["counts"]["allowed"] = 99.into();
        let e = SetDecisions::from_bytes(&join(&counts, &body)).unwrap_err().to_string();
        assert!(e.contains("counts disagree"), "{e}");

        let mut extra = bytes.clone();
        extra.push(0);
        assert!(SetDecisions::from_bytes(&extra).unwrap_err().to_string().contains("follow the zstd frame"));
        assert!(SetDecisions::from_bytes(&bytes[..bytes.len() - 3]).is_err());
        assert!(SetDecisions::from_bytes(b"themis-decisions 2\n{}\n").is_err());
        let mut unknown = header.clone();
        unknown["made_by"] = "hand".into();
        assert!(SetDecisions::from_bytes(&join(&unknown, &body)).unwrap_err().to_string().contains("unknown field"));
    }

    // pins the canonical form - a change here is a new format version, never an edit of version 1
    #[test]
    fn the_canonical_bytes_are_pinned() {
        let d = sample(10, Keep { latency: true, score: true });
        let (head, body) = d.canonical_parts();
        assert_eq!(
            std::str::from_utf8(&head).unwrap(),
            "themis-decisions 1\n{\"set\":\"gate\",\"set_sha256\":\"\",\"ids_digest\":\"d1\",\"rows\":10,\"counts\":{\"rows\":10,\
             \"allowed\":3,\"blocked\":3,\"rejected\":2,\"unanswered\":2,\"missing\":0,\"rejected_by_status\":{\
             \"400\":1,\"414\":1},\"unanswered_by_kind\":{\"connect\":1,\"timeout\":1}},\"sections\":[{\"name\":\
             \"present\",\"bytes\":2},{\"name\":\"answered\",\"bytes\":2},{\"name\":\"blocked\",\"bytes\":2},{\
             \"name\":\"rejected\",\"bytes\":16},{\"name\":\"unanswered\",\"bytes\":14},{\"name\":\"attempts\",\
             \"bytes\":9},{\"name\":\"latency_us\",\"bytes\":40},{\"name\":\"score\",\"bytes\":40}],\"codec\":\
             \"zstd\"}\n"
        );
        assert_eq!(&body[..6], &[0xff, 0x03, 0xfb, 0x01, 0x89, 0x00]);
        assert_eq!(d.digest(), PINNED_DIGEST);
    }

    // python3 building the same bytes from the crate docs alone gives this digest too
    const PINNED_DIGEST: &str = "2ed0bc9fb55e25a2a4f019250da6edabbaf9ebeae25130516bc4f561bbbc422b";

    #[test]
    fn check_against_refuses_another_set() {
        let d = sample(10, Keep::default());
        assert!(d.check_against("gate", "d1", 10).is_ok());
        assert!(matches!(d.check_against("gate", "d2", 10), Err(DecisionsError::Mismatch { what: "id digest", .. })));
        assert!(matches!(d.check_against("wcp", "d1", 10), Err(DecisionsError::Mismatch { what: "set", .. })));
        assert!(matches!(d.check_against("gate", "d1", 11), Err(DecisionsError::Mismatch { what: "row count", .. })));
    }

    #[test]
    fn effective_follows_the_policy() {
        let mut b = Builder::new("s", "d", 6, Keep::default());
        b.put(0, &Outcome::allowed());
        b.put(1, &Outcome::blocked());
        b.put(2, &Outcome::rejected(414));
        b.put(3, &Outcome::unanswered(Unanswered::Timeout));
        b.put(4, &Outcome::unanswered(Unanswered::Timeout));
        let d = b.finish();
        let labels = [ATTACK, ATTACK, BENIGN, ATTACK, BENIGN, BENIGN];
        let row = |bits: &Bits| bits.iter().map(u8::from).collect::<Vec<_>>();

        let none = Declared::default();
        let (blocked, counted) = d.effective(&labels, &Policy::default(), &none);
        assert_eq!(row(&blocked), vec![0, 1, 1, 0, 1, 1]);
        assert_eq!(row(&counted), vec![1, 1, 1, 1, 1, 1]);

        let wcp = Policy { rejected: RejectedAs::Allowed, unanswered: UnansweredAs::Dropped, ..Policy::default() };
        let (blocked, counted) = d.effective(&labels, &wcp, &none);
        assert_eq!(row(&blocked), vec![0, 1, 0, 0, 0, 0]);
        assert_eq!(row(&counted), vec![1, 1, 1, 0, 0, 0]);

        let (_, counted) = d.effective(&[UNLABELED; 6], &Policy::default(), &none);
        assert_eq!(row(&counted), vec![1, 1, 0, 0, 0, 0]);

        let attacks = [ATTACK; 6];
        let (blocked, _) = d.effective(&attacks, &Policy::default(), &none);
        assert_eq!(row(&blocked), vec![0, 1, 0, 0, 0, 0]);
        let declared = Declared { statuses: vec![414], reset: false };
        let (blocked, _) = d.effective(&attacks, &Policy::default(), &declared);
        assert_eq!(row(&blocked), vec![0, 1, 1, 0, 0, 0]);
    }

    #[test]
    fn writing_refuses_broken_decisions() {
        let mut d = sample(10, Keep::default());
        d.blocked.set(2, true);
        assert!(d.to_bytes().unwrap_err().to_string().contains("not answered"));
        let mut d = sample(10, Keep::default());
        d.unanswered.pop();
        assert!(d.to_bytes().is_err());
    }
}

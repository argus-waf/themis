//! decisions - what a model or WAF decided for each request of a set, read from a file or taken from a live run, held
//! in one compact canonical form and composed offline into a cascade
//!
//! # Decisions files
//!
//! [`read_decisions`] reads `.parquet`, `.csv` (with a header row) and `.jsonl` / `.ndjson` with these columns:
//! - `id` (required) - text, or an integer in JSON lines
//! - `blocked` (required), or `flagged` for a flagger - true, false, 1 or 0, as booleans, integers, exact 0.0 / 1.0
//!   floats or text in any case ("1.0" and "0.0" too) - null, empty text and NaN mean the row has no decision
//! - `status` (optional) - an integer, kept on the outcome and checked, never stored in the canonical form
//! - `latency_ms` (optional) - a float of at least 0, NaN or empty for none
//! - `reason` (optional) - for a row without a decision, the kind of [`themis_core::Unanswered`] by name; a row
//!   without a decision or reason is `no-decision`, and a row with a decision cannot carry one
//! - `score` (optional) - a finite float, kept only when asked for
//!
//! any other column is ignored. A file row is allowed, blocked or unanswered, never rejected - only a live run sees a
//! rejection - and duplicate ids, a missing column or a value that does not parse are refused with the line or row
//!
//! # The canonical file (`.tdec`)
//!
//! one run's decisions on one set, keyed by the set's row order and bound to its id digest, with no ids - small enough
//! to commit - and the same decisions always give the same bytes:
//!
//! ```text
//! themis-decisions 1\n
//! {"set":..,"ids_digest":..,"rows":N,"counts":{..},"sections":[{"name":"present","bytes":B},..],"codec":"zstd"}\n
//! one zstd frame (level 19, single thread, content size and checksum on) holding the sections in header order:
//!   present, answered, blocked   ceil(N / 8) bytes each - row i at bit i % 8 of byte i / 8, the tail bits zero
//!   rejected     u32 count, then per row: u32 row, u16 status
//!   unanswered   u32 count, then per row: u32 row, u8 kind code (Unanswered::code)
//!   attempts     u32 count, then per row sent more than once: u32 row, u8 attempts
//!   latency_us   N x u32, u32::MAX for none - only when kept
//!   score        N x f32, NaN (0x7fc00000) for none - only when kept
//! ```
//!
//! integers and floats are little-endian, lists are sorted by row with no repeats, and section lengths are before
//! compression. The header is compact JSON with its keys in the order above - `counts` is [`DecisionCounts`] in field
//! order with its maps sorted by key
//!
//! reading checks the magic line, the header, every length, the bitsets' tail bits, blocked within answered within
//! present, rejected rows answered and not blocked, unanswered covering exactly the present rows without an answer,
//! and the counts. [`SetDecisions::digest`] is the sha256 of the same bytes before compression, so it does not depend
//! on the zstd build
//!
//! # Composing a cascade
//!
//! [`compose`] joins a flagger's and a decider's decisions on the same set into the pipeline's, as Argus runs Hermes
//! then Titan, with the breakdown of what each stage did

mod bind;
mod canonical;
mod compose;
mod input;

use std::path::PathBuf;

pub use bind::{BindReport, Bound, SetBind, SetRef, bind};
pub use canonical::{DecisionCounts, EXTENSION, Keep, MAGIC, SetDecisions};
pub use compose::{CascadeBreakdown, Combine, Composed, compose};
pub use input::{InputDecision, read_decisions};

#[derive(Debug, thiserror::Error)]
pub enum DecisionsError {
    #[error("{}: {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}: {message}", .path.display())]
    File { path: PathBuf, message: String },
    #[error("{}: no {column:?} column", .path.display())]
    MissingColumn { path: PathBuf, column: &'static str },
    #[error("{}: {at}: {message}", .path.display())]
    Value { path: PathBuf, at: String, message: String },
    #[error("{count} ids appear more than once, such as {examples:?}")]
    DuplicateIds { count: usize, examples: Vec<String> },
    #[error("{count} ids are in no set, such as {examples:?}")]
    UnknownIds { count: usize, examples: Vec<String> },
    #[error("set {set}: {source}")]
    SetIds {
        set: String,
        #[source]
        source: themis_core::IdError,
    },
    #[error("set {set}: its ids hash to {found}, not the {expected} given with them")]
    IdsDigest { set: String, expected: String, found: String },
    #[error("not a canonical decisions file: {0}")]
    Canonical(String),
    #[error("the decisions are for {what} {found}, not {expected}")]
    Mismatch { what: &'static str, expected: String, found: String },
    #[error("cannot compose: {0}")]
    Compose(String),
}

const EXAMPLES: usize = 5;

// FxHash's rotate and multiply for maps keyed by ids - cheaper than SipHash, and the ids are the benchmark's own data,
// so nobody is flooding a map with colliding keys
#[derive(Clone, Copy, Default)]
struct IdHasher(u64);

impl std::hash::Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for &w in words {
            self.add(u64::from_le_bytes(w));
        }
        let mut tail = [0u8; 8];
        tail[..rest.len()].copy_from_slice(rest);
        self.add(u64::from_le_bytes(tail) ^ rest.len() as u64);
    }

    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl IdHasher {
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

type IdMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<IdHasher>>;

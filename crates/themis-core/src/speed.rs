use serde::{Deserialize, Serialize};

/// a figure with its 95% interval, when it has one
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ranged {
    pub value: f64,
    pub lo: Option<f64>,
    pub hi: Option<f64>,
}

/// one side's latency over a kind of request, in milliseconds
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    pub requests: u64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub mean_ms: f64,
    pub max_ms: f64,
}

/// the subject over the reference, on the same requests in one session - lower is faster
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ratio {
    pub p50: Ranged,
    pub mean: Ranged,
    pub p99: Ranged,
    /// the median of the per-request ratios
    pub per_request_median: f64,
}

/// the speed reading a report shows beside a score - written by `themis speed` as speed.json's summary and read by
/// every report, so both sides agree on one shape
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpeedSummary {
    pub session: String,
    pub subject: String,
    pub subject_version: String,
    pub reference: String,
    pub suite: String,
    pub suite_sha256: String,
    /// a short human name for the machine, such as "Apple M5, 10 cores, 24 GB, macOS 26.6"
    pub machine: String,
    pub fingerprint_sha256: String,
    /// browsing, attack or all
    pub kind: String,
    pub subject_latency: Latency,
    pub reference_latency: Latency,
    pub ratio: Ratio,
    /// the client-plus-loopback floor, timed against themis-origin in the same session
    pub floor_p50_ms: Option<f64>,
    pub one_core: bool,
    pub cache_suspected: bool,
    pub busy: bool,
    pub translated: bool,
    /// true only when nothing above disqualifies the reading from a headline
    pub headline: bool,
    pub notes: Vec<String>,
    /// timed by a build with uncommitted changes, under --allow-dirty
    #[serde(default)]
    pub allow_dirty: bool,
}

/// proof that a look at a budgeted or sealed set was written to the ledger before the set is opened
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookPermit {
    pub set: String,
    pub sha256: String,
    /// the hash of the ledger line that records the look
    pub entry: String,
}

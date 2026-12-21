use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use themis_core::{Declared, Policy, Role, SetClass};
use themis_decisions::CascadeBreakdown;
use themis_metrics::{Rate, StratifiedMean};

/// score.json's own version - a reader refuses a schema it does not know
pub const SCHEMA: u32 = 1;
pub const FORMULA_ID: &str = "ts-1";
pub const FORMULA_VERSION: u32 = 1;
/// the weight on false alarms in TS-1
pub const LAMBDA: f64 = 10.0;
/// every number today is read on public data - a sealed set comes later
pub const OPEN: &str = "open";
pub const LOCATIONS: [&str; 7] = ["query", "form", "cookie", "header", "user_agent", "json", "path"];
pub const REPS: usize = 2000;
pub const CONFIDENCE: f64 = 0.95;
/// a set with more than this share of its rows unanswered is degraded - and so is the run when the score reads it
pub const DEGRADED_ABOVE: f64 = 0.001;
pub const PLACED_EVAL: &str = "placed-eval";
pub const CRAWL3_CHECK: &str = "crawl3-check";
pub const WCP_DIAG: &str = "wcp-diag";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectRef {
    pub name: String,
    pub version: String,
    pub role: Role,
    /// titan, hermes, argus, crs, libinjection, open-appsec, check-point or any other
    pub family: String,
}

/// a pipeline's two stages, when the run knows them
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Components {
    pub flagger: SubjectRef,
    pub decider: SubjectRef,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Formula {
    pub id: String,
    pub version: u32,
    pub lambda: f64,
    pub text: String,
}

impl Formula {
    pub fn ts1() -> Formula {
        Formula {
            id: FORMULA_ID.into(),
            version: FORMULA_VERSION,
            lambda: LAMBDA,
            text: "TS-1 = 100 x R / (1 + 10 F)".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// every set the score reads is here and answered - the Themis score is printed
    Scored,
    /// placed-eval or crawl3-check is missing - plain numbers only
    Partial,
    /// placed-eval or crawl3-check has more than 0.1% of its rows unanswered - plain numbers only, marked. Any other set
    /// over the limit is marked degraded on its own and leaves the status alone
    Degraded,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Scored => "scored",
            Status::Partial => "partial",
            Status::Degraded => "degraded",
        }
    }
}

/// whether a run's rates count blocks or a flagger's flags
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RatesAre {
    Blocks,
    Flags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kept {
    /// the run keeps every row's decision
    Decisions,
    /// a budgeted or sealed set - the run keeps these aggregates and the decision vector's sha256, nothing per row
    Aggregates,
}

/// a number made of rates, with its 95% interval
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Figure {
    pub value: Option<f64>,
    pub lo: Option<f64>,
    pub hi: Option<f64>,
    pub method: String,
    pub approximate: bool,
}

impl Figure {
    pub fn none(method: impl Into<String>) -> Figure {
        Figure { value: None, lo: None, hi: None, method: method.into(), approximate: false }
    }
}

/// one row of a breakdown - a class, a location, a family or a flag value
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cell {
    pub key: String,
    pub rate: Rate,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Split {
    /// class, location, family, group, natives-by-class, body_encoded, long_target, third_party
    pub by: String,
    /// attack or benign - the rows the cells count
    pub label: String,
    pub cells: Vec<Cell>,
}

/// how the rows ended, after the repair pass
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Answers {
    /// rows without a complete answer, missing rows included and resets the subject declares as blocks left out
    pub unanswered: u64,
    pub unanswered_share: f64,
    pub missing: u64,
    pub unanswered_by_kind: BTreeMap<String, u64>,
    pub rejected: u64,
    /// rejections whose status the subject does not declare as a block - wrong both ways
    pub rejected_unresolved: u64,
    /// rejections and resets the subject declares as blocks
    pub declared_blocks: u64,
    pub rejected_by_status: BTreeMap<u16, u64>,
    pub degraded: bool,
}

/// one set's plain numbers - every row pooled per request, never paired
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetScore {
    pub name: String,
    pub class: SetClass,
    pub sha256: String,
    /// placed-eval and crawl3-check - the sets the Themis score reads
    pub in_score: bool,
    pub kept: Kept,
    pub decisions_sha256: String,
    pub rows: u64,
    pub benign: u64,
    pub attack: u64,
    pub answers: Answers,
    pub tpr: Rate,
    pub fpr: Rate,
    pub tnr: Rate,
    pub ba: Figure,
    pub splits: Vec<Split>,
    /// gate's attack families each counted the same
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_mean: Option<StratifiedMean>,
    /// what each row's cluster is - site, payload, carrier, group, field or row
    pub clusters: String,
}

/// R - placed-eval's paired recall
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairedRecall {
    /// the plain mean over the seven locations of each location's share of placements stopped
    pub value: Figure,
    /// stopped out of placements at each location, payloads pooled
    pub by_location: Vec<Cell>,
    /// stopped out of placements of each class, locations pooled
    pub by_class: Vec<Cell>,
    /// the plain mean over classes - a thin class weighs as much as a large one
    pub class_balanced: Figure,
    pub worst_location: Option<String>,
    pub placements: u64,
    pub stopped: u64,
    /// placements blocked, whatever their carrier did
    pub blocked: u64,
    /// blocked placements whose carrier sent alone is blocked too - the paired rule takes them out
    pub voided_by_carrier: u64,
    pub carriers: u64,
    pub carriers_blocking_alone: u64,
    /// blocked out of the placements whose carrier passes
    pub carrier_free: Rate,
    /// placements left out of R - not counted, or their carrier not counted, under the run's policy
    pub excluded: u64,
    /// locations outside the seven, left out of R
    pub other_locations: Vec<String>,
    pub seed: String,
}

/// F - crawl3-check's false alarms, each distinct request counted once per site
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FalseAlarms {
    /// distinct requests with a blocked copy, out of distinct requests per site
    pub value: Rate,
    /// every request, repeats included
    pub raw: Rate,
    pub sites: u64,
    pub sites_with_false_alarm: u64,
    /// sites by their own distinct false-alarm rate - counts only
    pub histogram: Vec<Bin>,
    /// first-party and third-party rows apart, when the set carries third_party
    pub by_party: Vec<Cell>,
    pub seed: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bin {
    pub label: String,
    pub sites: u64,
}

/// the score's own sets pooled per request - every attack row and every benign row, not paired
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Overall {
    pub sets: Vec<String>,
    pub tpr: Rate,
    pub fpr: Rate,
    pub tnr: Rate,
    pub ba: Figure,
    pub seed: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Headline {
    /// TS-1 in points from 0 to 100
    pub ts: Figure,
    pub r: f64,
    pub f: f64,
    /// 100 (R - F) - the reading that weighs both errors the same
    pub r_minus_f: f64,
    pub note: Option<String>,
}

/// a flagger's figures - what it lets through and what it forwards. Its rates are flag rates
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlaggerCard {
    /// placements not flagged - no paired rule, since a flagged carrier only means the decider sees it
    pub let_through: Option<Rate>,
    pub let_through_by_location: Vec<Cell>,
    pub let_through_by_class: Vec<Cell>,
    pub natives_let_through: Option<Rate>,
    pub natives_by_class: Vec<Cell>,
    /// crawl3-check requests flagged
    pub forwarded: Option<Rate>,
    pub forwarded_distinct: Option<Rate>,
    /// placed-eval's carriers flagged
    pub carriers_forwarded: Option<Rate>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PipelineNumbers {
    pub breakdown: Option<CascadeBreakdown>,
    pub components: Option<Components>,
}

/// a set read through a look, whose decisions are gone once the look ends - the intervals that needed them, with
/// what they were drawn from
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Joint {
    pub formula: String,
    pub version: u32,
    pub partners: Vec<Partner>,
    pub ts: Option<[f64; 2]>,
    pub overall_fpr: Option<[f64; 2]>,
    pub overall_ba: Option<[f64; 2]>,
    /// drawn with the budgeted set's clusters in the same draws, so it moves without them too
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_tpr: Option<[f64; 2]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Partner {
    pub set: String,
    pub sha256: String,
    pub decisions_sha256: String,
}

/// all a run keeps of a budgeted or sealed set - aggregates and the decision vector's sha256, nothing per row or per
/// site
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BudgetedAggregates {
    pub set: String,
    pub class: SetClass,
    pub sha256: String,
    pub decisions_sha256: String,
    pub policy: Policy,
    pub declared: Declared,
    pub numbers: SetScore,
    pub false_alarms: Option<FalseAlarms>,
    pub joint: Option<Joint>,
}

pub const WCP_TITLE: &str = "WCP, diagnosis half (541,434 requests)";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WcpClassRecall {
    pub class: String,
    pub requests: u64,
    pub payloads: u64,
    pub recall: Figure,
}

/// wcp-diag under Themis's rules - every row counted, a rejection wrong both ways - with browsing resampled by site
/// and attacks by payload within class, as v10's metrics.compute did
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WcpThemisView {
    pub ba: Figure,
    pub tpr: Figure,
    pub tnr: Figure,
    pub fpr: Figure,
    pub attacks: u64,
    pub browsing: u64,
    pub classes: Vec<WcpClassRecall>,
}

/// wcp-diag under the WCP's own rule - answered rows only, and anything but a block is a pass
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WcpView {
    pub answered: u64,
    pub unanswered: u64,
    pub attacks: u64,
    pub attacks_blocked: u64,
    pub browsing: u64,
    pub browsing_blocked: u64,
    pub tpr: Option<f64>,
    pub tnr: Option<f64>,
    pub fpr: Option<f64>,
    pub ba: Option<f64>,
}

/// the block every score carries under the Themis score - `run` false when the run left wcp-diag out
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WcpBlock {
    pub title: String,
    pub run: bool,
    pub themis: Option<WcpThemisView>,
    pub wcp: Option<WcpView>,
}

impl Default for WcpBlock {
    fn default() -> Self {
        WcpBlock { title: WCP_TITLE.into(), run: false, themis: None, wcp: None }
    }
}

/// score.json - everything a report shows, from one run's decisions
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Score {
    pub schema: u32,
    pub themis_version: String,
    pub formula: Formula,
    /// "open" on every number
    pub label: String,
    pub subject: SubjectRef,
    pub data_version: String,
    pub policy: Policy,
    pub declared: Declared,
    pub status: Status,
    pub notes: Vec<String>,
    pub rates_are: RatesAre,
    pub headline: Option<Headline>,
    pub recall: Option<PairedRecall>,
    pub false_alarms: Option<FalseAlarms>,
    pub overall: Option<Overall>,
    /// BA on wcp-diag per request, the reading closest to the WCP's own
    pub wcp_view: Option<Figure>,
    #[serde(default)]
    pub wcp: WcpBlock,
    pub sets: Vec<SetScore>,
    pub flagger: Option<FlaggerCard>,
    pub pipeline: Option<PipelineNumbers>,
    pub stored: Vec<BudgetedAggregates>,
}

impl Score {
    pub fn set(&self, name: &str) -> Option<&SetScore> {
        self.sets.iter().find(|s| s.name == name)
    }

    /// the overall row only when it pools both placed-eval and crawl3-check - with one of them missing it would
    /// read a single set's rates as the whole run's
    pub fn pooled(&self) -> Option<&Overall> {
        self.overall.as_ref().filter(|o| [PLACED_EVAL, CRAWL3_CHECK].iter().all(|n| o.sets.iter().any(|s| s == n)))
    }

    /// the Themis score in points, when the run has one
    pub fn ts(&self) -> Option<f64> {
        self.headline.as_ref().and_then(|h| h.ts.value)
    }

    /// sets over the unanswered limit that the score does not read - each marked degraded while the run keeps its status
    pub fn degraded_beside(&self) -> Vec<&str> {
        self.sets
            .iter()
            .chain(self.stored.iter().map(|s| &s.numbers))
            .filter(|s| s.answers.degraded && !s.in_score)
            .map(|s| s.name.as_str())
            .collect()
    }
}

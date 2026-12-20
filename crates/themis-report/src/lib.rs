//! Reports from score.json - the scorecard and the detailed report of a run, and the stacked comparison of many, in
//! Markdown, HTML and PDF. score.json is the only source: no report recomputes a number
//!
//! the HTML is self-contained (fonts, styles and charts inline) and prints to A4, so the PDF is that same page printed
//! by a headless Edge, Chrome or Chromium

mod compare;
mod doc;
mod fmt;
mod html;
mod md;
mod pdf;
mod svg;

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use themis_core::{Environment, SpeedSummary};
use themis_score::Score;

pub use compare::{Comparison, Entry, Published, PublishedWaf};
pub use fmt::{pace, pace_vs, reference_name};
pub use pdf::{PdfOutcome, find_browser};

/// one run as a report shows it
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    /// the results folder's name
    pub waf: String,
    /// the name printed on the page
    pub display: String,
    pub run_id: String,
    pub owner: String,
    /// a product Argus does not make - its pages are marked internal
    pub third_party: bool,
    pub score: Score,
    pub speed: Option<SpeedSummary>,
    pub environment: Environment,
    #[serde(default)]
    pub run: RunMeta,
}

/// what run.json says about how the run went - the report's run rows and the comparison's guards read it
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RunMeta {
    /// the run folder from the repository root
    pub path: String,
    pub runner: String,
    pub label: String,
    pub transport: String,
    pub started: String,
    pub finished: String,
    pub status: String,
    pub data_manifest_sha256: String,
    /// "run" or "not_run"
    pub wcp: String,
    pub sets_read: Vec<String>,
    /// replay workers - the run's concurrency
    pub workers: Option<u64>,
    pub notes: Vec<String>,
    /// a pipeline's decider release, v9 or v10 - empty for anything else
    #[serde(default)]
    pub decider_release: String,
    /// seconds one request's answer could take, with the sets sent under it - empty for runs made before --timeout
    #[serde(default)]
    pub timeouts: BTreeMap<u64, Vec<String>>,
    /// sent from a build with uncommitted changes, under --allow-dirty
    #[serde(default)]
    pub allow_dirty: bool,
    /// each stage sent to and the Host its rows without one carried
    #[serde(default)]
    pub hosts: Vec<(String, String)>,
}

/// what `themis run --timeout` defaults to, in seconds - a run with any other value is flagged in the comparison
pub const DEFAULT_TIMEOUT_S: u64 = 30;

pub fn scorecard_md(run: &RunSummary) -> String {
    md::scorecard(run)
}

pub fn detailed_md(run: &RunSummary) -> String {
    md::detailed(run)
}

pub fn report_html(run: &RunSummary) -> String {
    html::report(run)
}

/// one run's report printed to PDF - the same page as report.html
pub fn report_pdf(run: &RunSummary, out: &Path) -> anyhow::Result<PdfOutcome> {
    pdf::print(&html::report(run), out, find_browser())
}

/// the comparison printed to PDF - the same page as compare.html
pub fn compare_pdf(c: &Comparison, out: &Path) -> anyhow::Result<PdfOutcome> {
    pdf::print(&c.html(), out, find_browser())
}

#[cfg(test)]
mod sample_runs;
#[cfg(test)]
mod tests;

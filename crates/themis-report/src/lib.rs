//! Reports from score.json - the scorecard, the detailed and comparison reports in Markdown and HTML, and one PDF of
//! every run. score.json is the only source: no report recomputes a number
//!
//! the HTML is self-contained (fonts, styles and charts inline) and prints to A4, so the PDF is that same page printed
//! by a headless Edge, Chrome or Chromium

mod doc;
mod fmt;
mod html;
mod md;
mod pdf;
mod svg;

use std::path::Path;

use serde::{Deserialize, Serialize};
use themis_core::{Environment, SpeedSummary};
use themis_score::Score;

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
}

pub fn scorecard_md(run: &RunSummary) -> String {
    md::scorecard(run)
}

pub fn detailed_md(run: &RunSummary) -> String {
    md::detailed(run)
}

pub fn report_html(run: &RunSummary) -> String {
    html::report(run)
}

pub fn comparison_md(runs: &[RunSummary]) -> String {
    md::comparison(runs)
}

/// every run in one document - the PDF's own source
pub fn comparison_html(runs: &[RunSummary]) -> String {
    html::comparison(runs)
}

/// one PDF of every run, printed from [`comparison_html`] - when no browser is found the HTML is written beside `out`
/// and the outcome says why
pub fn pdf(runs: &[RunSummary], out: &Path) -> anyhow::Result<PdfOutcome> {
    pdf::print(&comparison_html(runs), out, find_browser())
}

#[cfg(test)]
mod sample_runs;
#[cfg(test)]
mod tests;

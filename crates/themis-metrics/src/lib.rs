//! metric primitives for Themis - counts and rates by group, Wilson intervals, the seeded cluster bootstrap and
//! paired differences, plus the trait the final score will implement
//!
//! every number must come out the same on any machine and in any later version, so:
//! - counts are integers, and a rate is one division of two of them
//! - results never follow a hash map's iteration order
//! - no float sum depends on threads - nothing here runs in parallel
//! - floats only go through IEEE operations every platform rounds the same way (+ - * / and sqrt) - the one logarithm
//!   the normal quantile needs is computed here from those, not taken from the platform's libm
//! - Themis's own randomness is [`themis_core::SeededRng`], named by its seed in every estimate's `method`. The one
//!   other stream is [`NumpyRng`], numpy's, kept only to redraw the v10 scorer's intervals

mod bootstrap;
mod counts;
mod interval;
mod numpy;
mod rate;
mod score;

pub use bootstrap::{
    Bootstrap, BootstrapConfig, PairedEstimate, cluster_bootstrap, from_replicates, paired_difference, percentile,
    percentile_interval, pooled_rate, rate_by_cluster, stratified_bootstrap, stratified_replicates,
};
pub use counts::{Counts, Discordant, balanced_accuracy, counts, counts_by_group, discordant};
pub use interval::{Estimate, Interval, normal_quantile, wilson, wilson_estimate, wilson_v10_percent, z_for};
pub use numpy::{NumpyRng, NumpySeed, pairwise_sum, seed_state};
pub use rate::{APPROXIMATE_BELOW, Rate, Spread, StratifiedMean, approximate, stratified_mean, zero_event_upper};
pub use score::{FinalScore, GroupColumn, ScoreError, ScoreInput, ScoreOutput, SetView};

/// a confidence as the percent label methods carry - 0.95 is "95" and 0.999 is "99.9"
pub(crate) fn percent_label(confidence: f64) -> String {
    let p = (confidence * 100.0 * 1e6).round() / 1e6;
    format!("{p}")
}

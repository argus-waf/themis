use serde::{Deserialize, Serialize};
use themis_core::SeededRng;

use crate::{Counts, Estimate, Interval, percent_label};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    pub reps: usize,
    pub seed: String,
    pub confidence: f64,
}

impl BootstrapConfig {
    /// 2,000 draws at 95%
    pub fn new(seed: impl Into<String>) -> Self {
        BootstrapConfig { reps: 2000, seed: seed.into(), confidence: 0.95 }
    }

    /// `"<name>-95/2000/<seed>"`
    pub fn method(&self, name: &str) -> String {
        format!("{name}-{}/{}/{}", percent_label(self.confidence), self.reps, self.seed)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bootstrap {
    pub interval: Interval,
    /// every replicate in draw order, NaN ones included - the same seed and cluster count give the same draws, so two
    /// bootstraps can be read replicate by replicate
    pub replicates: Vec<f64>,
    /// replicates whose statistic was NaN, left out of the interval
    pub dropped: usize,
}

/// resamples clusters with replacement and hands the statistic each cluster's multiplicity in the draw - replicate r
/// takes draws r n .. (r + 1) n of one [`SeededRng`] stream seeded with `cfg.seed`, each `below(n)` for n clusters, so
/// any language can redraw it - and reads the percentile interval over the replicates that are not NaN (NaN bounds
/// when every one is)
pub fn cluster_bootstrap(n_clusters: usize, cfg: &BootstrapConfig, mut stat: impl FnMut(&[u32]) -> f64) -> Bootstrap {
    let mut rng = SeededRng::from_seed_str(&cfg.seed);
    let mut weights = vec![0u32; n_clusters];
    let mut replicates = Vec::with_capacity(cfg.reps);
    for _ in 0..cfg.reps {
        weights.fill(0);
        for _ in 0..n_clusters {
            weights[rng.below(n_clusters as u64) as usize] += 1;
        }
        replicates.push(stat(&weights));
    }
    let mut kept: Vec<f64> = replicates.iter().copied().filter(|x| !x.is_nan()).collect();
    let dropped = replicates.len() - kept.len();
    kept.sort_by(f64::total_cmp);
    Bootstrap { interval: percentile_interval(&kept, cfg.confidence), replicates, dropped }
}

/// resamples clusters with replacement within each stratum and reads K statistics off the same draws - replicate r
/// takes, stratum after stratum, k draws of `below(k)` for a stratum of k clusters from one [`SeededRng`] stream
/// seeded with `cfg.seed`, and hands every statistic each cluster's multiplicity, strata laid end to end. One stratum
/// gives [`cluster_bootstrap`]'s draws, and an empty stratum draws nothing
pub fn stratified_bootstrap<const K: usize>(
    strata: &[usize],
    cfg: &BootstrapConfig,
    mut stat: impl FnMut(&[u32]) -> [f64; K],
) -> [Bootstrap; K] {
    let boots = stratified_replicates(strata, cfg, K, |w, out| out.copy_from_slice(&stat(w)));
    let mut it = boots.into_iter();
    std::array::from_fn(|_| it.next().expect("K bootstraps"))
}

/// [`stratified_bootstrap`] with the number of statistics known only at run time - `stat` fills one value for each
pub fn stratified_replicates(
    strata: &[usize],
    cfg: &BootstrapConfig,
    stats: usize,
    mut stat: impl FnMut(&[u32], &mut [f64]),
) -> Vec<Bootstrap> {
    let mut rng = SeededRng::from_seed_str(&cfg.seed);
    let mut weights = vec![0u32; strata.iter().sum()];
    let mut values = vec![f64::NAN; stats];
    let mut replicates: Vec<Vec<f64>> = (0..stats).map(|_| Vec::with_capacity(cfg.reps)).collect();
    for _ in 0..cfg.reps {
        weights.fill(0);
        let mut at = 0;
        for &k in strata {
            for _ in 0..k {
                weights[at + rng.below(k as u64) as usize] += 1;
            }
            at += k;
        }
        values.fill(f64::NAN);
        stat(&weights, &mut values);
        for (out, &x) in replicates.iter_mut().zip(&values) {
            out.push(x);
        }
    }
    replicates.into_iter().map(|r| from_replicates(r, cfg.confidence)).collect()
}

/// the percentile interval over replicates kept in draw order, NaN ones left out
pub fn from_replicates(replicates: Vec<f64>, confidence: f64) -> Bootstrap {
    let mut kept: Vec<f64> = replicates.iter().copied().filter(|x| !x.is_nan()).collect();
    let dropped = replicates.len() - kept.len();
    kept.sort_by(f64::total_cmp);
    Bootstrap { interval: percentile_interval(&kept, confidence), replicates, dropped }
}

/// the pooled rate of clusters under one draw's multiplicities - NaN when the draw holds no row
pub fn pooled_rate(per_cluster: &[Counts], weights: &[u32]) -> f64 {
    pooled(per_cluster, weights)
}

/// numpy's default (linear) percentile of sorted values, q in percent: v = (n - 1) (q / 100), then the same lerp numpy
/// takes between the two values around v - from the upper one when the fraction is 0.5 or more - NaN when empty and
/// a panic unless 0 <= q <= 100
pub fn percentile(sorted: &[f64], q: f64) -> f64 {
    assert!((0.0..=100.0).contains(&q), "percentile {q} is not inside [0, 100]");
    let n = sorted.len();
    if n == 0 {
        return f64::NAN;
    }
    let v = (n - 1) as f64 * (q / 100.0);
    let below = v.floor();
    let gamma = v - below;
    let lo = (below as usize).min(n - 1);
    let hi = (lo + 1).min(n - 1);
    let (a, b) = (sorted[lo], sorted[hi]);
    let diff = b - a;
    if gamma >= 0.5 { b - diff * (1.0 - gamma) } else { a + diff * gamma }
}

/// the central interval of sorted replicates at a confidence - the tail is rounded to 1e-9 percent first, so 95% reads
/// the 2.5th and 97.5th percentiles exactly as a Python scorer passes them to numpy
pub fn percentile_interval(sorted: &[f64], confidence: f64) -> Interval {
    assert!(confidence > 0.0 && confidence < 1.0, "confidence {confidence} is not inside (0, 1)");
    let tail = ((1.0 - confidence) * 50.0 * 1e9).round() / 1e9;
    Interval { lo: percentile(sorted, tail), hi: percentile(sorted, 100.0 - tail) }
}

fn pooled(per_cluster: &[Counts], weights: &[u32]) -> f64 {
    let (mut hits, mut n) = (0u64, 0u64);
    for (c, &w) in per_cluster.iter().zip(weights) {
        if w != 0 {
            hits += c.hits * w as u64;
            n += c.n * w as u64;
        }
    }
    if n == 0 { f64::NAN } else { hits as f64 / n as f64 }
}

/// the pooled rate (every hit over every row) with a bootstrap interval over clusters - benign requests by site and
/// attacks by payload - or None when there are no rows
pub fn rate_by_cluster(per_cluster: &[Counts], cfg: &BootstrapConfig) -> Option<Estimate> {
    let total: Counts = per_cluster.iter().copied().sum();
    let value = total.rate()?;
    let boot = cluster_bootstrap(per_cluster.len(), cfg, |w| pooled(per_cluster, w));
    Some(Estimate {
        value,
        lo: boot.interval.lo,
        hi: boot.interval.hi,
        hits: total.hits,
        n: total.n,
        method: cfg.method("cluster-bootstrap"),
    })
}

/// a - b, with both sides' pooled counts
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairedEstimate {
    pub value: f64,
    pub lo: f64,
    pub hi: f64,
    pub a: Counts,
    pub b: Counts,
    pub method: String,
}

/// the difference of two pooled rates on the same clusters (`a[i]` and `b[i]` are one cluster read by two subjects),
/// with both resampled by the same draws - None when either side has no rows
pub fn paired_difference(a: &[Counts], b: &[Counts], cfg: &BootstrapConfig) -> Option<PairedEstimate> {
    assert_eq!(a.len(), b.len(), "paired clusters must line up - {} against {}", a.len(), b.len());
    let (ta, tb): (Counts, Counts) = (a.iter().copied().sum(), b.iter().copied().sum());
    let value = ta.rate()? - tb.rate()?;
    let boot = cluster_bootstrap(a.len(), cfg, |w| pooled(a, w) - pooled(b, w));
    Some(PairedEstimate {
        value,
        lo: boot.interval.lo,
        hi: boot.interval.hi,
        a: ta,
        b: tb,
        method: cfg.method("paired-cluster-bootstrap"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(seed: &str) -> BootstrapConfig {
        BootstrapConfig::new(seed)
    }

    #[test]
    fn percentile_follows_numpy_linear() {
        // values from numpy_compat.percentile, checked against numpy 2.5.3's np.percentile
        let x = [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0];
        for (q, want) in [(0.0, 0.5), (2.5, 0.575), (25.0, 1.5), (50.0, 4.0), (97.5, 29.599999999999994), (100.0, 32.0)]
        {
            assert_eq!(percentile(&x, q), want, "q {q}");
        }
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), 2.5);
        assert_eq!(percentile(&[3.0], 97.5), 3.0);
        assert!(percentile(&[], 50.0).is_nan());
        let i = percentile_interval(&(0..2000).map(|i| i as f64).collect::<Vec<_>>(), 0.95);
        assert_eq!((i.lo, i.hi), (49.975, 1949.0249999999999));
    }

    #[test]
    fn draws_follow_the_documented_stream() {
        let mut seen = Vec::new();
        let c = BootstrapConfig { reps: 3, seed: "pin".into(), confidence: 0.95 };
        cluster_bootstrap(5, &c, |w| {
            seen.push(w.to_vec());
            0.0
        });
        let mut rng = SeededRng::from_seed_str("pin");
        for draw in &seen {
            let mut want = vec![0u32; 5];
            for _ in 0..5 {
                want[rng.below(5) as usize] += 1;
            }
            assert_eq!(draw, &want);
            assert_eq!(draw.iter().sum::<u32>(), 5);
        }
    }

    #[test]
    fn bootstrap_is_seeded_and_drops_nan() {
        let clusters: Vec<Counts> = (0..40).map(|i| Counts::new(i % 7, 10)).collect();
        let a = rate_by_cluster(&clusters, &cfg("same")).unwrap();
        let b = rate_by_cluster(&clusters, &cfg("same")).unwrap();
        let c = rate_by_cluster(&clusters, &cfg("other")).unwrap();
        assert_eq!(a, b);
        assert_ne!((a.lo, a.hi), (c.lo, c.hi));
        assert!(a.lo < a.value && a.value < a.hi, "{a:?}");
        assert_eq!((a.hits, a.n), (115, 400));
        assert_eq!(a.method, "cluster-bootstrap-95/2000/same");

        let mut odd = false;
        let boot = cluster_bootstrap(3, &BootstrapConfig { reps: 100, ..cfg("nan") }, |_| {
            odd = !odd;
            if odd { f64::NAN } else { 1.0 }
        });
        assert_eq!((boot.dropped, boot.replicates.len()), (50, 100));
        assert_eq!((boot.interval.lo, boot.interval.hi), (1.0, 1.0));
        let none = cluster_bootstrap(2, &BootstrapConfig { reps: 10, ..cfg("all") }, |_| f64::NAN);
        assert!(none.interval.lo.is_nan() && none.dropped == 10);
    }

    #[test]
    fn stratified_draws_stay_within_their_strata() {
        let c = BootstrapConfig { reps: 50, seed: "strata".into(), confidence: 0.95 };
        let [sums, firsts] = stratified_bootstrap(&[3, 0, 5, 1], &c, |w| {
            assert_eq!(w.len(), 9);
            assert_eq!(w[..3].iter().sum::<u32>(), 3);
            assert_eq!(w[3..8].iter().sum::<u32>(), 5);
            assert_eq!(w[8], 1);
            [w.iter().sum::<u32>() as f64, w[0] as f64]
        });
        assert_eq!((sums.interval.lo, sums.interval.hi), (9.0, 9.0));
        assert_eq!(firsts.replicates.len(), 50);

        let mut one = Vec::new();
        cluster_bootstrap(7, &BootstrapConfig { reps: 4, ..cfg("same-stream") }, |w| {
            one.push(w.to_vec());
            0.0
        });
        let mut strat = Vec::new();
        stratified_bootstrap(&[7], &BootstrapConfig { reps: 4, ..cfg("same-stream") }, |w| {
            strat.push(w.to_vec());
            [0.0]
        });
        assert_eq!(one, strat);
        let clusters = [Counts::new(1, 2), Counts::new(0, 3)];
        assert_eq!(pooled_rate(&clusters, &[2, 1]), 2.0 / 7.0);
        assert!(pooled_rate(&clusters, &[0, 0]).is_nan());
    }

    #[test]
    fn one_cluster_gives_its_own_rate() {
        let e = rate_by_cluster(&[Counts::new(3, 8)], &cfg("one")).unwrap();
        assert_eq!((e.value, e.lo, e.hi), (0.375, 0.375, 0.375));
        assert_eq!(rate_by_cluster(&[], &cfg("x")), None);
        assert_eq!(rate_by_cluster(&[Counts::default()], &cfg("x")), None);
    }

    #[test]
    fn paired_difference_of_identical_runs_is_zero() {
        let a: Vec<Counts> = (0..30).map(|i| Counts::new(i % 4, 5)).collect();
        let d = paired_difference(&a, &a, &cfg("pair")).unwrap();
        assert_eq!((d.value, d.lo, d.hi), (0.0, 0.0, 0.0));
        assert_eq!(d.method, "paired-cluster-bootstrap-95/2000/pair");

        let b: Vec<Counts> = a.iter().map(|c| Counts::new(c.hits.saturating_sub(1), c.n)).collect();
        let d = paired_difference(&a, &b, &cfg("pair")).unwrap();
        assert!(d.value > 0.0 && d.lo > 0.0 && d.lo <= d.value && d.value <= d.hi, "{d:?}");
        assert_eq!(d.a.hits - d.b.hits, a.iter().filter(|c| c.hits > 0).count() as u64);
        assert_eq!(paired_difference(&a, &vec![Counts::default(); 30], &cfg("pair")), None);
    }
}

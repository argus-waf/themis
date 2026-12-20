use serde::{Deserialize, Serialize};

use crate::{Bootstrap, Counts, wilson, z_for};

/// below this many clusters carrying an error, a percentile bootstrap covers less than its nominal confidence - the
/// review's simulation on crawl3-check's design read 50% to 84% with 1 to 4 such sites
pub const APPROXIMATE_BELOW: u64 = 20;

/// whether a clustered rate's interval is approximate - fewer than 20 clusters carry an error, or the bootstrap was
/// unusable and the rate fell back to wilson
pub fn approximate(with_error: u64, method: &str) -> bool {
    (with_error > 0 && with_error < APPROXIMATE_BELOW) || method.starts_with("wilson-")
}

/// how a clustered rate's errors spread over its clusters - false alarms for benign rows, misses for attacks
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Spread {
    /// clusters holding at least one row
    pub clusters: u64,
    /// clusters holding at least one error
    pub with_error: u64,
    /// the share of every error held by the 5 clusters with the most, None with no error
    pub top5_share: Option<f64>,
    /// fewer than 20 clusters carry an error, so the interval is approximate
    pub approximate: bool,
}

impl Spread {
    /// from each cluster's rows and errors, in any order
    pub fn of(clusters: impl IntoIterator<Item = (u64, u64)>) -> Spread {
        let mut errors = Vec::new();
        let mut with_rows = 0;
        for (rows, err) in clusters {
            if rows > 0 {
                with_rows += 1;
            }
            if err > 0 {
                errors.push(err);
            }
        }
        let total: u64 = errors.iter().sum();
        errors.sort_unstable_by(|a, b| b.cmp(a));
        let top5: u64 = errors.iter().take(5).sum();
        let with_error = errors.len() as u64;
        Spread {
            clusters: with_rows,
            with_error,
            top5_share: (total > 0).then(|| top5 as f64 / total as f64),
            approximate: with_error > 0 && with_error < APPROXIMATE_BELOW,
        }
    }
}

/// hits out of n with a 95% interval that is never a bare zero width, how the interval was made, and the clusters
/// behind it when the rows cluster
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    pub hits: u64,
    pub n: u64,
    /// hits over n, None when n is 0
    pub value: Option<f64>,
    pub lo: Option<f64>,
    pub hi: Option<f64>,
    /// `wilson-95`, `cluster-bootstrap-95/2000/<seed>`, `cluster-bound-95/<clusters>` or `none`
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spread: Option<Spread>,
}

impl Rate {
    pub fn empty() -> Rate {
        Rate { hits: 0, n: 0, value: None, lo: None, hi: None, method: "none".into(), spread: None }
    }

    pub fn misses(&self) -> u64 {
        self.n - self.hits
    }

    /// a rate whose rows are independent draws, with its Wilson interval
    pub fn wilson(c: Counts, confidence: f64) -> Rate {
        if c.n == 0 {
            return Rate::empty();
        }
        let i = wilson(c.hits, c.n, confidence).expect("n > 0");
        Rate {
            hits: c.hits,
            n: c.n,
            value: c.rate(),
            lo: Some(i.lo),
            hi: Some(i.hi),
            method: format!("wilson-{}", crate::percent_label(confidence)),
            spread: None,
        }
    }

    /// a clustered rate - the percentile interval of a cluster bootstrap of it, the spread of its errors over the
    /// clusters, and at no hit (or all hits) the Clopper-Pearson bound with each cluster as one draw, the bound under
    /// the strongest clustering, since a bootstrap cannot move off 0 or 1 - no bootstrap needs to run then
    /// `clusters` gives each cluster's rows and errors - its false alarms on benign rows, its misses on attacks
    pub fn clustered(
        c: Counts,
        clusters: impl IntoIterator<Item = (u64, u64)>,
        boot: Option<&Bootstrap>,
        method: String,
        confidence: f64,
    ) -> Rate {
        if c.n == 0 {
            return Rate::empty();
        }
        let spread = Spread::of(clusters);
        let value = c.rate();
        let (lo, hi, method) = if c.hits == 0 || c.hits == c.n {
            let bound = zero_event_upper(spread.clusters.max(1), confidence);
            let method = format!("cluster-bound-{}/{}", crate::percent_label(confidence), spread.clusters.max(1));
            if c.hits == 0 { (0.0, bound, method) } else { (1.0 - bound, 1.0, method) }
        } else if let Some(b) = boot.filter(|b| !b.interval.lo.is_nan() && b.interval.lo < b.interval.hi) {
            (b.interval.lo, b.interval.hi, method)
        } else {
            let i = wilson(c.hits, c.n, confidence).expect("n > 0");
            (i.lo, i.hi, format!("wilson-{}", crate::percent_label(confidence)))
        };
        let spread = Spread { approximate: approximate(spread.with_error, &method), ..spread };
        Rate { hits: c.hits, n: c.n, value, lo: Some(lo), hi: Some(hi), method, spread: Some(spread) }
    }
}

// (1 - p)^n by squaring, so it rounds the same everywhere
fn pow_u(base: f64, mut e: u64) -> f64 {
    let (mut b, mut r) = (base, 1.0);
    while e > 0 {
        if e & 1 == 1 {
            r *= b;
        }
        b *= b;
        e >>= 1;
    }
    r
}

/// the two-sided Clopper-Pearson upper bound at no event in n draws - the p with (1 - p)^n = (1 - confidence) / 2,
/// found by bisection with + - * / alone (0 of 446 gives 0.0082 at 95%)
pub fn zero_event_upper(n: u64, confidence: f64) -> f64 {
    assert!(n > 0, "no draws to bound");
    assert!(confidence > 0.0 && confidence < 1.0, "confidence {confidence} is not inside (0, 1)");
    let tail = (1.0 - confidence) / 2.0;
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    loop {
        let mid = 0.5 * (lo + hi);
        if mid <= lo || mid >= hi {
            return hi;
        }
        if pow_u(1.0 - mid, n) > tail {
            lo = mid;
        } else {
            hi = mid;
        }
    }
}

/// the plain mean of per-stratum rates - each family of an attack pack counted the same - with a normal interval
/// whose variance adds each stratum's Agresti-Coull variance, so a stratum at no hit or all hits still carries spread,
/// clamped to [0, 1]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StratifiedMean {
    pub value: f64,
    pub lo: f64,
    pub hi: f64,
    pub strata: usize,
    pub method: String,
}

pub fn stratified_mean(strata: &[Counts], confidence: f64) -> Option<StratifiedMean> {
    let kept: Vec<&Counts> = strata.iter().filter(|c| c.n > 0).collect();
    if kept.is_empty() {
        return None;
    }
    let k = kept.len() as f64;
    let z = z_for(confidence);
    let mut sum = 0.0;
    let mut var = 0.0;
    for c in &kept {
        sum += c.hits as f64 / c.n as f64;
        let n_adj = c.n as f64 + z * z;
        let p_adj = (c.hits as f64 + z * z / 2.0) / n_adj;
        var += p_adj * (1.0 - p_adj) / n_adj;
    }
    let value = sum / k;
    let half = z * var.sqrt() / k;
    Some(StratifiedMean {
        value,
        lo: (value - half).max(0.0),
        hi: (value + half).min(1.0),
        strata: kept.len(),
        method: format!("stratified-agresti-coull-{}", crate::percent_label(confidence)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BootstrapConfig, cluster_bootstrap};

    #[test]
    fn zero_event_bound_matches_the_closed_form() {
        // 1 - 0.025^(1/n) from python's math
        for (n, want) in [(1u64, 0.975), (446, 0.008236919304941526), (124984, 2.9514377971273653e-05)] {
            let got = zero_event_upper(n, 0.95);
            assert!((got - want).abs() <= 1e-9 * want, "{n}: {got} against {want}");
        }
        assert_eq!(zero_event_upper(446, 0.95), zero_event_upper(446, 0.95));
    }

    #[test]
    fn spread_counts_clusters_with_errors_and_the_top_five() {
        let s = Spread::of([(10, 0), (5, 3), (0, 0), (8, 1), (2, 2), (4, 1), (9, 1), (1, 2)]);
        assert_eq!((s.clusters, s.with_error), (7, 6));
        assert_eq!(s.top5_share, Some(9.0 / 10.0));
        assert!(s.approximate);
        let none = Spread::of([(10, 0), (5, 0)]);
        assert_eq!((none.with_error, none.top5_share, none.approximate), (0, None, false));
        let many = Spread::of((0..25).map(|_| (3, 1)));
        assert!(!many.approximate);
    }

    #[test]
    fn a_clustered_rate_is_never_zero_width() {
        let clusters: Vec<Counts> = (0..446).map(|i| Counts::new(0, 10 + i % 7)).collect();
        let total: Counts = clusters.iter().copied().sum();
        let cfg = BootstrapConfig::new("zero");
        let boot = cluster_bootstrap(clusters.len(), &cfg, |_| 0.0);
        let r = Rate::clustered(total, clusters.iter().map(|c| (c.n, c.hits)), Some(&boot), cfg.method("x"), 0.95);
        assert_eq!((r.value, r.lo), (Some(0.0), Some(0.0)));
        assert_eq!(r.hi, Some(zero_event_upper(446, 0.95)));
        assert_eq!(r.method, "cluster-bound-95/446");
        let all = Rate::clustered(Counts::new(5, 5), [(5, 0)], None, cfg.method("x"), 0.95);
        assert_eq!((all.lo, all.hi), (Some(1.0 - 0.975), Some(1.0)));

        let one = cluster_bootstrap(1, &cfg, |_| 0.5);
        let r = Rate::clustered(Counts::new(1, 2), [(2, 1)], Some(&one), cfg.method("x"), 0.95);
        assert_eq!(r.method, "wilson-95");
        assert!(r.lo.unwrap() < r.hi.unwrap() && r.spread.unwrap().approximate);
        assert_eq!(Rate::clustered(Counts::default(), [], None, "x".into(), 0.95), Rate::empty());
    }

    #[test]
    fn a_named_bootstrap_is_approximate_only_below_twenty_clusters_with_an_error() {
        let read = |errors: u64, name: &str| {
            let clusters: Vec<(u64, u64)> = (0..100).map(|i| (10, u64::from(i < errors))).collect();
            let total = Counts::new(1000 - errors, 1000);
            let cfg = BootstrapConfig::new("named");
            let boot = cluster_bootstrap(clusters.len(), &cfg, |w| {
                let hit: u64 = w.iter().zip(&clusters).map(|(&k, c)| u64::from(k) * (c.0 - c.1)).sum();
                let n: u64 = w.iter().zip(&clusters).map(|(&k, c)| u64::from(k) * c.0).sum();
                hit as f64 / n as f64
            });
            Rate::clustered(total, clusters.iter().copied(), Some(&boot), cfg.method(name), 0.95)
        };
        for name in ["payload-bootstrap", "site-bootstrap", "cluster-bootstrap"] {
            let many = read(25, name);
            assert!(many.method.starts_with(name), "{}", many.method);
            assert!(!many.spread.unwrap().approximate, "{name} with 25 clusters carrying an error");
            let few = read(5, name);
            assert!(few.method.starts_with(name));
            assert!(few.spread.unwrap().approximate, "{name} with 5 clusters carrying an error");
        }
    }

    #[test]
    fn stratified_mean_weighs_strata_equally_and_keeps_spread_at_the_edges() {
        let m = stratified_mean(&[Counts::new(10, 10), Counts::new(0, 2), Counts::default()], 0.95).unwrap();
        assert_eq!((m.value, m.strata), (0.5, 2));
        assert!(m.lo < 0.5 && m.hi > 0.5);
        let top = stratified_mean(&[Counts::new(66, 66), Counts::new(185, 185)], 0.95).unwrap();
        assert_eq!((top.value, top.hi), (1.0, 1.0));
        assert!(top.lo < 1.0);
        assert_eq!(stratified_mean(&[], 0.95), None);
        assert_eq!(Rate::wilson(Counts::new(0, 0), 0.95), Rate::empty());
        assert_eq!(Rate::wilson(Counts::new(81, 263), 0.95).lo, Some(0.2552885198782742));
    }
}

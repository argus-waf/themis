use std::iter::Sum;

use serde::{Deserialize, Serialize};
use themis_core::Bits;

/// hits out of n - blocked out of attacks, false alarms out of benign rows
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Counts {
    pub hits: u64,
    pub n: u64,
}

impl Counts {
    pub fn new(hits: u64, n: u64) -> Self {
        assert!(hits <= n, "{hits} hits out of {n}");
        Counts { hits, n }
    }

    /// hits over n - None when n is 0
    pub fn rate(&self) -> Option<f64> {
        (self.n > 0).then(|| self.hits as f64 / self.n as f64)
    }

    pub fn add(&mut self, hit: bool) {
        self.n += 1;
        self.hits += hit as u64;
    }

    pub fn merge(&mut self, other: Counts) {
        self.hits += other.hits;
        self.n += other.n;
    }

    pub fn misses(&self) -> u64 {
        self.n - self.hits
    }
}

impl Sum for Counts {
    fn sum<I: Iterator<Item = Counts>>(iter: I) -> Self {
        let mut total = Counts::default();
        for c in iter {
            total.merge(c);
        }
        total
    }
}

impl FromIterator<bool> for Counts {
    fn from_iter<T: IntoIterator<Item = bool>>(iter: T) -> Self {
        let mut c = Counts::default();
        for hit in iter {
            c.add(hit);
        }
        c
    }
}

/// hits among the rows the mask keeps - every row when there is no mask
pub fn counts(hits: &Bits, mask: Option<&Bits>) -> Counts {
    match mask {
        None => Counts { hits: hits.count_ones() as u64, n: hits.len() as u64 },
        Some(m) => {
            assert_eq!(m.len(), hits.len(), "mask of {} rows over {}", m.len(), hits.len());
            Counts { hits: hits.and(m).count_ones() as u64, n: m.count_ones() as u64 }
        }
    }
}

/// counts per group code, in code order - rows the mask leaves out and rows coded u32::MAX (no group) are skipped
pub fn counts_by_group(hits: &Bits, groups: &[u32], n_groups: usize, mask: Option<&Bits>) -> Vec<Counts> {
    assert_eq!(groups.len(), hits.len(), "{} group codes for {} rows", groups.len(), hits.len());
    if let Some(m) = mask {
        assert_eq!(m.len(), hits.len(), "mask of {} rows over {}", m.len(), hits.len());
    }
    let mut out = vec![Counts::default(); n_groups];
    for (row, &g) in groups.iter().enumerate() {
        if g == u32::MAX || mask.is_some_and(|m| !m.get(row)) {
            continue;
        }
        let slot = out.get_mut(g as usize).unwrap_or_else(|| panic!("group code {g} at row {row} of {n_groups}"));
        slot.add(hits.get(row));
    }
    out
}

/// how two subjects' hits split over the same rows
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Discordant {
    pub both: u64,
    pub a_only: u64,
    pub b_only: u64,
    pub neither: u64,
}

impl Discordant {
    pub fn rows(&self) -> u64 {
        self.both + self.a_only + self.b_only + self.neither
    }
}

pub fn discordant(a: &Bits, b: &Bits, mask: Option<&Bits>) -> Discordant {
    assert_eq!(a.len(), b.len(), "{} rows against {}", a.len(), b.len());
    let keep = match mask {
        Some(m) => {
            assert_eq!(m.len(), a.len(), "mask of {} rows over {}", m.len(), a.len());
            m.clone()
        }
        None => Bits::ones(a.len()),
    };
    let both = a.and(b).and(&keep).count_ones() as u64;
    let a_only = a.and(&b.not()).and(&keep).count_ones() as u64;
    let b_only = b.and(&a.not()).and(&keep).count_ones() as u64;
    let neither = keep.count_ones() as u64 - both - a_only - b_only;
    Discordant { both, a_only, b_only, neither }
}

/// the mean of the two rates
pub fn balanced_accuracy(tpr: f64, tnr: f64) -> f64 {
    0.5 * (tpr + tnr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(s: &str) -> Bits {
        s.bytes().map(|c| c == b'1').collect()
    }

    #[test]
    fn counts_with_and_without_a_mask() {
        let hits = bits("1101000011");
        assert_eq!(counts(&hits, None), Counts { hits: 5, n: 10 });
        assert_eq!(counts(&hits, Some(&bits("1111100000"))), Counts { hits: 3, n: 5 });
        assert_eq!(counts(&Bits::new(0), None).rate(), None);
        assert_eq!(Counts::new(1, 4).rate(), Some(0.25));
        let c: Counts = [true, false, true].into_iter().collect();
        assert_eq!(c, Counts { hits: 2, n: 3 });
        assert_eq!([c, Counts::new(1, 1)].into_iter().sum::<Counts>(), Counts { hits: 3, n: 4 });
        assert_eq!(c.misses(), 1);
    }

    #[test]
    fn groups_skip_masked_rows_and_null_codes() {
        let hits = bits("110100");
        let groups = [0, 1, u32::MAX, 1, 2, 0];
        assert_eq!(
            counts_by_group(&hits, &groups, 4, None),
            vec![Counts::new(1, 2), Counts::new(2, 2), Counts::new(0, 1), Counts::default()]
        );
        let mask = bits("011111");
        assert_eq!(
            counts_by_group(&hits, &groups, 3, Some(&mask)),
            vec![Counts::new(0, 1), Counts::new(2, 2), Counts::new(0, 1)]
        );
    }

    #[test]
    #[should_panic(expected = "group code 3")]
    fn a_code_past_the_groups_is_a_bug() {
        counts_by_group(&bits("1"), &[3], 3, None);
    }

    #[test]
    fn discordant_splits_rows() {
        let a = bits("110010");
        let b = bits("101011");
        let d = discordant(&a, &b, None);
        assert_eq!(d, Discordant { both: 2, a_only: 1, b_only: 2, neither: 1 });
        assert_eq!(d.rows(), 6);
        let masked = discordant(&a, &b, Some(&bits("111000")));
        assert_eq!(masked, Discordant { both: 1, a_only: 1, b_only: 1, neither: 0 });
        assert_eq!(discordant(&a, &a, None), Discordant { both: 3, a_only: 0, b_only: 0, neither: 3 });
    }

    #[test]
    fn balanced_accuracy_is_the_mean() {
        assert_eq!(balanced_accuracy(1.0, 0.5), 0.75);
        assert_eq!(balanced_accuracy(0.0, 0.0), 0.0);
    }
}

use std::collections::BTreeMap;

use themis_metrics::Rate;
use themis_score::Figure;

/// a share as a percentage - two decimals from 1% up, three significant digits below, so small false-alarm rates keep
/// their meaning
pub fn pct(x: f64) -> String {
    let p = 100.0 * x;
    if p == 0.0 {
        return "0%".into();
    }
    if p.abs() >= 1.0 {
        return format!("{p:.2}%");
    }
    let digits = (2 - p.abs().log10().floor() as i32).clamp(2, 6) as usize;
    format!("{p:.digits$}%")
}

pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// a breakdown key as printed - underscores read as spaces and the user-agent location keeps its hyphen
pub fn key(k: &str) -> String {
    let k = k.replace('_', " ");
    if k == "user agent" { "user-agent".into() } else { k }
}

pub fn approximate(r: &Rate) -> bool {
    r.spread.as_ref().is_some_and(|s| s.approximate)
}

/// a rate with its interval - never a bare zero: no events read "0 of n" with the bound
pub fn rate(r: &Rate) -> String {
    let mark = if approximate(r) { " approximate" } else { "" };
    match (r.value, r.lo, r.hi) {
        (None, ..) => "no rows".into(),
        (Some(_), _, Some(hi)) if r.hits == 0 => format!("0 of {} (at most {})", count(r.n), pct(hi)),
        (Some(_), Some(lo), _) if r.hits == r.n => format!("{} of {} (at least {})", count(r.n), count(r.n), pct(lo)),
        (Some(v), Some(lo), Some(hi)) => format!("{} [{}, {}]{mark}", pct(v), pct(lo), pct(hi)),
        (Some(v), ..) => format!("{} (no interval)", pct(v)),
    }
}

pub fn rate_short(r: &Rate) -> String {
    match r.value {
        None => "-".into(),
        Some(v) => pct(v),
    }
}

pub fn hits(r: &Rate) -> String {
    format!("{} of {}", count(r.hits), count(r.n))
}

pub fn figure_pct(f: &Figure) -> String {
    let mark = if f.approximate { " approximate" } else { "" };
    match (f.value, f.lo, f.hi) {
        (None, ..) => "-".into(),
        (Some(v), Some(lo), Some(hi)) => format!("{} [{}, {}]{mark}", pct(v), pct(lo), pct(hi)),
        (Some(v), ..) => pct(v),
    }
}

pub fn points(f: &Figure) -> String {
    let mark = if f.approximate { " approximate" } else { "" };
    match (f.value, f.lo, f.hi) {
        (None, ..) => "-".into(),
        (Some(v), Some(lo), Some(hi)) => format!("{v:.1} [{lo:.1}, {hi:.1}]{mark}"),
        (Some(v), ..) => format!("{v:.1}"),
    }
}

pub fn ms(x: f64) -> String {
    if x >= 100.0 {
        format!("{x:.0} ms")
    } else if x >= 10.0 {
        format!("{x:.1} ms")
    } else {
        format!("{x:.2} ms")
    }
}

/// a speed reference's name as a reader knows it - crs-pl1 is CRS PL1
pub fn reference_name(slug: &str) -> String {
    match slug.strip_prefix("crs-pl") {
        Some(n) => format!("CRS PL{n}"),
        None => slug.to_string(),
    }
}

/// within 2% of the reference a ratio reads as the same speed
const SAME: f64 = 0.02;

fn decimals(x: f64) -> usize {
    if x < 1.1 {
        2
    } else if x < 100.0 {
        1
    } else {
        0
    }
}

fn factor(x: f64) -> String {
    format!("{x:.*}x", decimals(x))
}

/// a p50 ratio (subject time over the reference's) as a reader says it - "8.3x faster", "1.4x slower" or "same"
pub fn pace(ratio: f64) -> String {
    if (ratio - 1.0).abs() <= SAME {
        "same".into()
    } else if ratio < 1.0 {
        format!("{} faster", factor(1.0 / ratio))
    } else {
        format!("{} slower", factor(ratio))
    }
}

/// the same, against a named reference - "8.3x faster than CRS PL1", "same as CRS PL1"
pub fn pace_vs(ratio: f64, reference: &str) -> String {
    let name = reference_name(reference);
    match pace(ratio).as_str() {
        "same" => format!("same as {name}"),
        p => format!("{p} than {name}"),
    }
}

/// a ratio's interval turned the same way as its point - a faster subject's [lo, hi] reads [1/hi, 1/lo] times faster
pub fn pace_interval(ratio: f64, lo: f64, hi: f64) -> String {
    if (ratio - 1.0).abs() <= SAME {
        format!("time ratio [{lo:.2}, {hi:.2}]")
    } else if ratio < 1.0 {
        let d = decimals(1.0 / ratio);
        format!("[{:.d$}, {:.d$}]", 1.0 / hi, 1.0 / lo)
    } else {
        let d = decimals(ratio);
        format!("[{lo:.d$}, {hi:.d$}]")
    }
}

/// each timeout a run used - with its sets named once the run used more than one
pub fn timeouts(t: &BTreeMap<u64, Vec<String>>) -> String {
    if t.len() == 1 {
        return t.keys().map(|s| format!("{s} s per request")).collect();
    }
    t.iter().map(|(s, sets)| format!("{s} s per request on {}", sets.join(", "))).collect::<Vec<_>>().join(" - ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_speed_interval_rounds_like_its_ratio() {
        assert_eq!(pace_interval(1.0 / 109.0, 1.0 / 118.4, 1.0 / 100.51), "[101, 118]");
        assert_eq!(pace_interval(1.0 / 2.2, 1.0 / 2.94, 1.0 / 1.85), "[1.9, 2.9]");
        assert_eq!(pace_interval(2.2, 2.07, 2.19), "[2.1, 2.2]");
    }

    #[test]
    fn percentages_keep_small_rates_readable() {
        assert_eq!(pct(0.97346), "97.35%");
        assert_eq!(pct(0.0033), "0.330%");
        assert_eq!(pct(0.000295), "0.0295%");
        assert_eq!(pct(0.0), "0%");
        assert_eq!(count(124984), "124,984");
        assert_eq!(count(16), "16");
    }

    #[test]
    fn speed_reads_as_times_faster_or_slower() {
        assert_eq!(pace(0.12), "8.3x faster");
        assert_eq!(pace(1.4), "1.4x slower");
        assert_eq!(pace(35.8), "35.8x slower");
        assert_eq!(pace(1.015), "same");
        assert_eq!(pace(0.97), "1.03x faster");
        assert_eq!(pace_vs(0.5, "crs-pl1"), "2.0x faster than CRS PL1");
        assert_eq!(pace_vs(1.0, "crs-pl1"), "same as CRS PL1");
        assert_eq!(pace_interval(0.5, 0.4, 0.625), "[1.6, 2.5]");
        assert_eq!(pace_interval(4.8, 4.66, 4.94), "[4.7, 4.9]");
    }
}

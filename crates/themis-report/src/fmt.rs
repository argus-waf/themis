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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentages_keep_small_rates_readable() {
        assert_eq!(pct(0.97346), "97.35%");
        assert_eq!(pct(0.0033), "0.330%");
        assert_eq!(pct(0.000295), "0.0295%");
        assert_eq!(pct(0.0), "0%");
        assert_eq!(count(124984), "124,984");
        assert_eq!(count(16), "16");
    }
}

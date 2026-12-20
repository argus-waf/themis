use serde::{Deserialize, Serialize};

use crate::percent_label;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    pub lo: f64,
    pub hi: f64,
}

impl Interval {
    pub fn contains(&self, x: f64) -> bool {
        self.lo <= x && x <= self.hi
    }

    pub fn width(&self) -> f64 {
        self.hi - self.lo
    }
}

/// a rate with its interval, the counts it came from and how the interval was made - "wilson-95", or
/// "cluster-bootstrap-95/2000/<seed>"
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Estimate {
    pub value: f64,
    pub lo: f64,
    pub hi: f64,
    pub hits: u64,
    pub n: u64,
    pub method: String,
}

impl Estimate {
    pub fn interval(&self) -> Interval {
        Interval { lo: self.lo, hi: self.hi }
    }
}

// v10's scorers use scipy's norm.ppf(0.975) for 95%, which AS241 lands 3 ulps below - returning it keeps Wilson
// intervals at 95% equal to theirs bit for bit
const Z95: f64 = 1.959963984540054;

/// the two-sided normal quantile for a confidence - z_for(0.95) is 1.959963984540054. Panics unless 0 < confidence < 1
pub fn z_for(confidence: f64) -> f64 {
    assert!(confidence > 0.0 && confidence < 1.0, "confidence {confidence} is not inside (0, 1)");
    if confidence == 0.95 {
        return Z95;
    }
    // c / 2 and (1 - c) / 2 are exact where each is used, so no digits go the way 1 - (1 + c) / 2 loses them
    let half = confidence / 2.0;
    if half <= 0.425 { as241_central(half) } else { as241_tail((1.0 - confidence) / 2.0) }
}

/// the standard normal's inverse CDF by Wichura's AS241 (PPND16), good to about 1e-16 relative - the float steps of
/// Python's statistics.NormalDist.inv_cdf, with the logarithm computed here. Panics unless 0 < p < 1
pub fn normal_quantile(p: f64) -> f64 {
    assert!(p > 0.0 && p < 1.0, "p {p} is not inside (0, 1)");
    let q = p - 0.5;
    if q.abs() <= 0.425 {
        return as241_central(q);
    }
    let z = as241_tail(if q <= 0.0 { p } else { 1.0 - p });
    if q < 0.0 { -z } else { z }
}

// the paper's digits, kept whole so they can be checked against it
#[allow(clippy::excessive_precision)]
fn as241_central(q: f64) -> f64 {
    let r = 0.180625 - q * q;
    let num = (((((((2.5090809287301226727e+3 * r + 3.3430575583588128105e+4) * r + 6.7265770927008700853e+4) * r
        + 4.5921953931549871457e+4)
        * r
        + 1.3731693765509461125e+4)
        * r
        + 1.9715909503065514427e+3)
        * r
        + 1.3314166789178437745e+2)
        * r
        + 3.3871328727963666080e+0)
        * q;
    let den = ((((((5.2264952788528545610e+3 * r + 2.8729085735721942674e+4) * r + 3.9307895800092710610e+4) * r
        + 2.1213794301586595867e+4)
        * r
        + 5.3941960214247511077e+3)
        * r
        + 6.8718700749205790830e+2)
        * r
        + 4.2313330701600911252e+1)
        * r
        + 1.0;
    num / den
}

// the upper quantile for a tail probability under 0.075
#[allow(clippy::excessive_precision)]
fn as241_tail(tail: f64) -> f64 {
    let mut r = (-ln(tail)).sqrt();
    let (num, den) = if r <= 5.0 {
        r -= 1.6;
        (
            ((((((7.74545014278341407640e-4 * r + 2.27238449892691845833e-2) * r + 2.41780725177450611770e-1) * r
                + 1.27045825245236838258e+0)
                * r
                + 3.64784832476320460504e+0)
                * r
                + 5.76949722146069140550e+0)
                * r
                + 4.63033784615654529590e+0)
                * r
                + 1.42343711074968357734e+0,
            ((((((1.05075007164441684324e-9 * r + 5.47593808499534494600e-4) * r + 1.51986665636164571966e-2) * r
                + 1.48103976427480074590e-1)
                * r
                + 6.89767334985100004550e-1)
                * r
                + 1.67638483018380384940e+0)
                * r
                + 2.05319162663775882187e+0)
                * r
                + 1.0,
        )
    } else {
        r -= 5.0;
        (
            ((((((2.01033439929228813265e-7 * r + 2.71155556874348757815e-5) * r + 1.24266094738807843860e-3) * r
                + 2.65321895265761230930e-2)
                * r
                + 2.96560571828504891230e-1)
                * r
                + 1.78482653991729133580e+0)
                * r
                + 5.46378491116411436990e+0)
                * r
                + 6.65790464350110377720e+0,
            ((((((2.04426310338993978564e-15 * r + 1.42151175831644588870e-7) * r + 1.84631831751005468180e-5) * r
                + 7.86869131145613259100e-4)
                * r
                + 1.48753612908506148525e-2)
                * r
                + 1.36929880922735805310e-1)
                * r
                + 5.99832206555887937690e-1)
                * r
                + 1.0,
        )
    };
    num / den
}

const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000);
const LN2_LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76);
const TWO_54: f64 = f64::from_bits(0x4350_0000_0000_0000);

// the natural log from + - * / alone, so it rounds the same on every machine - libm's log may differ by an ulp
// between platforms. x = m 2^k with m in (sqrt(1/2), sqrt(2)], then log(m) = 2 atanh(f / (2 + f)) with f = m - 1
// written as f - s (f - R) as fdlibm does, which keeps it within about an ulp
fn ln(x: f64) -> f64 {
    debug_assert!(x > 0.0 && x.is_finite());
    let (mut x, mut k) = (x, 0i32);
    if x < f64::MIN_POSITIVE {
        x *= TWO_54;
        k -= 54;
    }
    let bits = x.to_bits();
    k += ((bits >> 52) & 0x7ff) as i32 - 1023;
    let mut m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if m > std::f64::consts::SQRT_2 {
        m *= 0.5;
        k += 1;
    }
    let f = m - 1.0;
    let s = f / (2.0 + f);
    let z = s * s;
    let r = z
        * (2.0 / 3.0
            + z * (2.0 / 5.0
                + z * (2.0 / 7.0
                    + z * (2.0 / 9.0
                        + z * (2.0 / 11.0
                            + z * (2.0 / 13.0
                                + z * (2.0 / 15.0
                                    + z * (2.0 / 17.0
                                        + z * (2.0 / 19.0
                                            + z * (2.0 / 21.0 + z * (2.0 / 23.0 + z * (2.0 / 25.0))))))))))));
    let log_m = f - s * (f - r);
    let k = k as f64;
    k * LN2_HI + (log_m + k * LN2_LO)
}

/// the Wilson score interval for hits out of n, clamped to [0, 1] - exactly 0 below no hits and exactly 1 above all
/// hits, where the plain formula can leave a float's dust. None when n is 0
pub fn wilson(hits: u64, n: u64, confidence: f64) -> Option<Interval> {
    if n == 0 {
        return None;
    }
    assert!(hits <= n, "{hits} hits out of {n}");
    let z = z_for(confidence);
    let nf = n as f64;
    let p = hits as f64 / nf;
    let (c, h) = wilson_center_half(p, nf, z);
    let lo = if hits == 0 { 0.0 } else { (c - h).max(0.0) };
    let hi = if hits == n { 1.0 } else { (c + h).min(1.0) };
    Some(Interval { lo, hi })
}

// the float steps of the engine's metrics.wilson, kept in this order so the v10 output can match it bit for bit
fn wilson_center_half(p: f64, n: f64, z: f64) -> (f64, f64) {
    let d = 1.0 + z * z / n;
    let c = (p + z * z / (2.0 * n)) / d;
    let h = z * ((p * (1.0 - p)).max(0.0) / n + z * z / (4.0 * n * n)).sqrt() / d;
    (c, h)
}

pub fn wilson_estimate(hits: u64, n: u64, confidence: f64) -> Option<Estimate> {
    let i = wilson(hits, n, confidence)?;
    Some(Estimate {
        value: hits as f64 / n as f64,
        lo: i.lo,
        hi: i.hi,
        hits,
        n,
        method: format!("wilson-{}", percent_label(confidence)),
    })
}

/// the v10 reference scorer's Wilson, in percent, for its compatible output only: z = 1.959963984540054, the bounds
/// clamped as [100 max(0, c - h), 100 min(1, c + h)] with no exact ends, and None when n <= 0 or p is NaN
pub fn wilson_v10_percent(p: f64, n: f64) -> Option<[f64; 2]> {
    if n <= 0.0 || p.is_nan() {
        return None;
    }
    let (c, h) = wilson_center_half(p, n, Z95);
    Some([100.0 * (c - h).max(0.0), 100.0 * (c + h).min(1.0)])
}

#[cfg(test)]
#[allow(clippy::excessive_precision)]
mod tests {
    use super::*;

    #[test]
    fn z_matches_the_usual_constants() {
        assert_eq!(z_for(0.95), 1.959963984540054);
        assert!((z_for(0.9) - 1.6448536269514722).abs() < 1e-12);
        assert!((z_for(0.99) - 2.5758293035489004).abs() < 1e-12);
        // the true quantiles from mpmath at 50 digits
        for (c, truth) in [
            (0.9, 1.644853626951472714863849),
            (0.95, 1.959963984540054235524594),
            (0.99, 2.575829303548900760978577),
            (0.999, 3.290526731491894793221627),
        ] {
            assert!((z_for(c) - truth).abs() < 1e-14, "{c}");
        }
    }

    #[test]
    fn as241_off_the_table_is_accurate() {
        // mpmath at 50 digits, sqrt(2) erfinv(c) for the double c
        for (c, truth) in [
            (0.5, 0.674489750196081743202227),
            (0.6827, 1.000021713322999109977036),
            (0.97, 2.170090377584560177936245),
            (0.999999, 4.891638475692931771825297),
            (0.2, 0.2533471031357998131665731),
        ] {
            let z = z_for(c);
            assert!((z - truth).abs() <= 4.0 * f64::EPSILON * truth, "{c}: {z} against {truth}");
        }
        assert_eq!(normal_quantile(0.5), 0.0);
        assert!((normal_quantile(0.025) + normal_quantile(0.975)).abs() < 1e-15);
        assert!((normal_quantile(1e-300) + 37.0470962993612).abs() < 1e-12);
    }

    #[test]
    fn ln_is_within_an_ulp_of_libm() {
        let mut rng = themis_core::SeededRng::from_seed_str("ln");
        let mut worst = 0u64;
        for _ in 0..200_000 {
            let x = f64::from_bits(rng.below(0x7fef_ffff_ffff_ffff) + 1);
            let (a, b) = (ln(x), x.ln());
            worst = worst.max(a.to_bits().abs_diff(b.to_bits()));
        }
        for x in [1.0, 2.0, 0.5, 0.025000000000000022, 1e-17, 5e-324, f64::MAX, std::f64::consts::SQRT_2] {
            let (a, b) = (ln(x), x.ln());
            worst = worst.max(a.to_bits().abs_diff(b.to_bits()));
        }
        assert!(worst <= 1, "ln is {worst} ulps from libm");
        assert_eq!(ln(1.0), 0.0);
    }

    // python3 with plain math and the same steps gives these bits - each within 1e-16 of mpmath's exact bounds
    #[test]
    fn wilson_matches_python() {
        let cases: [(u64, u64, f64, f64); 5] = [
            (0, 10, 0.0, 0.2775327998628892),
            (5, 10, 0.236593090512564, 0.7634069094874361),
            (10, 10, 0.7224672001371107, 1.0),
            (81, 263, 0.2552885198782742, 0.36620957698280004),
            (1, 1000, 0.00017654637062607809, 0.0056425585979579355),
        ];
        for (h, n, lo, hi) in cases {
            let i = wilson(h, n, 0.95).unwrap();
            assert_eq!((i.lo, i.hi), (lo, hi), "{h}/{n}");
        }
        assert_eq!(wilson(0, 0, 0.95), None);
        let e = wilson_estimate(81, 263, 0.95).unwrap();
        assert_eq!((e.hits, e.n, e.method.as_str()), (81, 263, "wilson-95"));
        assert_eq!(e.value, 81.0 / 263.0);
        assert!(e.interval().contains(e.value));
        assert_eq!(wilson_estimate(1, 3, 0.999).unwrap().method, "wilson-99.9");
    }

    #[test]
    fn v10_wilson_matches_the_fixture() {
        // gate benign at zero false alarms on 8,760 fields, expected/case-blocked-float-0.5.json, divided by 100 there
        let ci = wilson_v10_percent(0.0, 8760.0).unwrap();
        assert_eq!([ci[0] / 100.0, ci[1] / 100.0], [0.0, 0.00043833047856288475]);
        assert_eq!(wilson_v10_percent(0.5, 0.0), None);
        assert_eq!(wilson_v10_percent(f64::NAN, 10.0), None);
    }
}

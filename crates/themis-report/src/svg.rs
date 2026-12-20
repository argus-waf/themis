//! inline SVG charts for printed pages - one series each, so marks wear the one accent and every mark is named in
//! text beside it, never by color alone

use std::fmt::Write;

use crate::html::esc;

const INK: &str = "#1d1c1a";
const MUTED: &str = "#6b665e";
const RULE: &str = "#ddd6c8";
const ACCENT: &str = "#2a5c58";
const SURFACE: &str = "#fffdf8";
const FONT: &str = "font-family=\"'Source Sans 3', system-ui, sans-serif\"";

/// one bar of a horizontal bar chart - the share or count it draws and the text at its tip
pub struct Bar {
    pub label: String,
    pub value: f64,
    pub tip: String,
    /// a 95% interval drawn as a hairline over the bar, when there is one
    pub interval: Option<(f64, f64)>,
}

/// a bar with a 4px rounded data end and a square end at the baseline
fn bar_path(x0: f64, y: f64, w: f64, h: f64) -> String {
    let r = 4f64.min(w).min(h / 2.0);
    if w <= 0.0 {
        return String::new();
    }
    format!(
        "M{x0:.1},{y:.1}H{a:.1}Q{e:.1},{y:.1} {e:.1},{b:.1}V{c:.1}Q{e:.1},{d:.1} {a:.1},{d:.1}H{x0:.1}Z",
        a = x0 + w - r,
        e = x0 + w,
        b = y + r,
        c = y + h - r,
        d = y + h
    )
}

/// horizontal bars from one baseline - `max` is the value at the right edge
pub fn bars(title: &str, rows: &[Bar], max: f64) -> String {
    let (label_w, plot_w, tip_w, row_h, bar_h) = (150.0, 340.0, 170.0, 26.0, 14.0);
    let width = label_w + plot_w + tip_w;
    let height = 28.0 + rows.len() as f64 * row_h + 8.0;
    let mut s = String::new();
    let _ = write!(
        s,
        r#"<svg class="chart" viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{t}" {FONT} font-size="12"><title>{t}</title>"#,
        t = esc(title)
    );
    let _ = write!(s, r#"<text x="0" y="14" fill="{INK}" font-weight="600">{}</text>"#, esc(title));
    let top = 28.0;
    let _ = write!(
        s,
        r#"<line x1="{label_w}" x2="{label_w}" y1="{top}" y2="{}" stroke="{RULE}" stroke-width="1"/>"#,
        top + rows.len() as f64 * row_h
    );
    for (i, b) in rows.iter().enumerate() {
        let y = top + i as f64 * row_h + (row_h - bar_h) / 2.0;
        let w = if max > 0.0 { (b.value / max).clamp(0.0, 1.0) * plot_w } else { 0.0 };
        let _ = write!(
            s,
            r#"<text x="{}" y="{}" fill="{INK}" text-anchor="end">{}</text>"#,
            label_w - 8.0,
            y + 11.0,
            esc(&b.label)
        );
        let _ = write!(s, r#"<path d="{}" fill="{ACCENT}"/>"#, bar_path(label_w, y, w, bar_h));
        if let Some((lo, hi)) = b.interval.filter(|_| max > 0.0) {
            let (x1, x2) =
                (label_w + (lo / max).clamp(0.0, 1.0) * plot_w, label_w + (hi / max).clamp(0.0, 1.0) * plot_w);
            let cy = y + bar_h + 3.0;
            let _ = write!(
                s,
                r#"<line x1="{x1:.1}" x2="{x2:.1}" y1="{cy:.1}" y2="{cy:.1}" stroke="{MUTED}" stroke-width="1"/>"#
            );
        }
        let _ = write!(s, r#"<text x="{:.1}" y="{}" fill="{INK}">{}</text>"#, label_w + w + 6.0, y + 11.0, esc(&b.tip));
    }
    s.push_str("</svg>");
    s
}

/// a decade's tick - 0.001% up to 100%
fn tick(decade: f64) -> String {
    let p = 10f64.powf(decade + 2.0);
    let digits = (-(decade + 2.0)).max(0.0) as usize;
    format!("{p:.digits$}%")
}

/// one WAF on the scatter - R and F with their intervals
pub struct Point {
    pub name: String,
    pub r: f64,
    pub r_interval: Option<(f64, f64)>,
    pub f: f64,
    pub f_interval: Option<(f64, f64)>,
}

/// attacks stopped (R) against false alarms (F, log scale), with lines of equal TS-1 as references
pub fn scatter(title: &str, points: &[Point]) -> String {
    let (left, right, top, bottom) = (56.0, 120.0, 34.0, 44.0);
    let (pw, ph) = (480.0, 300.0);
    let (width, height) = (left + pw + right, top + ph + bottom);
    let floor = 1e-5;
    let fs: Vec<f64> = points.iter().map(|p| p.f.max(floor)).collect();
    let lo_dec = fs.iter().fold(f64::INFINITY, |a, &b| a.min(b)).log10().floor().min(-3.0);
    let hi_dec = fs.iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b)).log10().ceil().max(lo_dec + 2.0).min(0.0);
    let rmin = points.iter().map(|p| p.r_interval.map_or(p.r, |i| i.0)).fold(1.0, f64::min);
    let r_lo = ((rmin * 10.0).floor() / 10.0).clamp(0.0, 0.9);
    let x = |f: f64| left + (f.max(floor).log10() - lo_dec) / (hi_dec - lo_dec) * pw;
    let y = |r: f64| top + (1.0 - (r - r_lo) / (1.0 - r_lo)) * ph;
    let mut s = String::new();
    let _ = write!(
        s,
        r#"<svg class="chart" viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{t}" {FONT} font-size="12"><title>{t}</title>"#,
        t = esc(title)
    );
    let _ = write!(s, r#"<text x="0" y="14" fill="{INK}" font-weight="600">{}</text>"#, esc(title));
    let mut d = lo_dec;
    while d <= hi_dec + 1e-9 {
        let xv = x(10f64.powf(d));
        let _ = write!(
            s,
            r#"<line x1="{xv:.1}" x2="{xv:.1}" y1="{top}" y2="{}" stroke="{RULE}" stroke-width="1"/>"#,
            top + ph
        );
        let _ = write!(
            s,
            r#"<text x="{xv:.1}" y="{}" fill="{MUTED}" text-anchor="middle">{}</text>"#,
            top + ph + 16.0,
            tick(d)
        );
        d += 1.0;
    }
    let steps = ((1.0 - r_lo) / 0.1).round() as usize;
    for i in 0..=steps {
        let r = r_lo + i as f64 * 0.1;
        let yv = y(r);
        let _ = write!(
            s,
            r#"<line x1="{left}" x2="{}" y1="{yv:.1}" y2="{yv:.1}" stroke="{RULE}" stroke-width="1"/>"#,
            left + pw
        );
        let _ = write!(
            s,
            r#"<text x="{}" y="{:.1}" fill="{MUTED}" text-anchor="end">{:.0}%</text>"#,
            left - 6.0,
            yv + 4.0,
            r * 100.0
        );
    }
    let _ = write!(
        s,
        r#"<text x="{}" y="{}" fill="{MUTED}" text-anchor="middle">F, false alarms (log scale)</text>"#,
        left + pw / 2.0,
        height - 6.0
    );
    let _ = write!(
        s,
        r#"<text transform="translate(14 {}) rotate(-90)" fill="{MUTED}" text-anchor="middle">R, attacks stopped</text>"#,
        top + ph / 2.0
    );
    for ts in [50.0, 70.0, 90.0] {
        let mut path = String::new();
        let n = 60;
        let mut last = None;
        for i in 0..=n {
            let f = 10f64.powf(lo_dec + (hi_dec - lo_dec) * i as f64 / n as f64);
            let r = ts / 100.0 * (1.0 + 10.0 * f);
            if r > 1.0 || r < r_lo {
                continue;
            }
            let _ = write!(path, "{}{:.1},{:.1}", if path.is_empty() { "M" } else { "L" }, x(f), y(r));
            last = Some((x(f), y(r)));
        }
        if let Some((lx, ly)) = last {
            let _ = write!(
                s,
                r#"<path d="{path}" fill="none" stroke="{MUTED}" stroke-width="1.5" stroke-dasharray="6 4"/><text x="{:.1}" y="{:.1}" fill="{MUTED}">TS-1 {ts:.0}</text>"#,
                lx + 4.0,
                ly + 4.0
            );
        }
    }
    let mut taken: Vec<(f64, f64, f64, f64)> = Vec::new();
    for p in points {
        let (px, py) = (x(p.f), y(p.r));
        if let Some((a, b)) = p.r_interval {
            let _ = write!(
                s,
                r#"<line x1="{px:.1}" x2="{px:.1}" y1="{:.1}" y2="{:.1}" stroke="{MUTED}" stroke-width="1"/>"#,
                y(a),
                y(b)
            );
        }
        if let Some((a, b)) = p.f_interval {
            let _ = write!(
                s,
                r#"<line x1="{:.1}" x2="{:.1}" y1="{py:.1}" y2="{py:.1}" stroke="{MUTED}" stroke-width="1"/>"#,
                x(a),
                x(b)
            );
        }
        let _ = write!(
            s,
            r#"<circle cx="{px:.1}" cy="{py:.1}" r="5" fill="{ACCENT}" stroke="{SURFACE}" stroke-width="2"/>"#
        );
        // the first free spot of four around the dot, so two close WAFs keep readable names
        let w = 6.5 * p.name.chars().count() as f64;
        let spots = [
            (px + 8.0, py - 6.0, "start"),
            (px + 8.0, py + 16.0, "start"),
            (px - 8.0, py - 6.0, "end"),
            (px - 8.0, py + 16.0, "end"),
        ];
        let boxed = |&(lx, ly, anchor): &(f64, f64, &str)| {
            let x0 = if anchor == "end" { lx - w } else { lx };
            (x0, ly - 11.0, x0 + w, ly + 3.0)
        };
        let clear = |b: &(f64, f64, f64, f64)| taken.iter().all(|t| b.2 < t.0 || b.0 > t.2 || b.3 < t.1 || b.1 > t.3);
        let spot = spots.iter().find(|sp| clear(&boxed(sp))).unwrap_or(&spots[0]);
        taken.push(boxed(spot));
        let _ = write!(
            s,
            r#"<text x="{:.1}" y="{:.1}" fill="{INK}" text-anchor="{}">{}</text>"#,
            spot.0,
            spot.1,
            spot.2,
            esc(&p.name)
        );
    }
    if points.iter().any(|p| p.f < floor) {
        let _ = write!(
            s,
            r#"<text x="{left}" y="{}" fill="{MUTED}">a WAF with no false alarm sits on the left edge</text>"#,
            top - 8.0
        );
    }
    s.push_str("</svg>");
    s
}

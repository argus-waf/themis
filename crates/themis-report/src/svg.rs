//! inline SVG charts for printed pages - every mark is named in text beside it, so color only repeats what the label
//! already says

use std::fmt::Write;

use crate::html::esc;

const INK: &str = "#1d1c1a";
const MUTED: &str = "#6b665e";
const RULE: &str = "#ddd6c8";
pub const ACCENT: &str = "#2a5c58";
const SURFACE: &str = "#fffdf8";
const FONT: &str = "font-family=\"'Source Sans 3', system-ui, sans-serif\"";

/// one bar of a horizontal bar chart - the share or count it draws and the text at its tip
pub struct Bar {
    pub label: String,
    pub value: f64,
    pub tip: String,
    /// a 95% interval drawn as a whisker under the bar, when there is one
    pub interval: Option<(f64, f64)>,
    /// the bar's fill - the report accent when none is given
    pub color: Option<String>,
}

impl Bar {
    pub fn new(label: impl Into<String>, value: f64, tip: impl Into<String>) -> Bar {
        Bar { label: label.into(), value, tip: tip.into(), interval: None, color: None }
    }
}

/// a bar with a 4px rounded data end and a square end at the baseline - `w` may be negative for a bar drawn leftward
fn bar_path(x0: f64, y: f64, w: f64, h: f64) -> String {
    if w.abs() < 0.05 {
        return String::new();
    }
    let r = 4f64.min(w.abs()).min(h / 2.0);
    let s = w.signum();
    format!(
        "M{x0:.1},{y:.1}H{a:.1}Q{e:.1},{y:.1} {e:.1},{b:.1}V{c:.1}Q{e:.1},{d:.1} {a:.1},{d:.1}H{x0:.1}Z",
        a = x0 + w - s * r,
        e = x0 + w,
        b = y + r,
        c = y + h - r,
        d = y + h
    )
}

fn open(s: &mut String, title: &str, width: f64, height: f64) {
    let _ = write!(
        s,
        r#"<svg class="chart" viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{t}" {FONT} font-size="12"><title>{t}</title>"#,
        t = esc(title)
    );
    let _ = write!(s, r#"<text x="0" y="14" fill="{INK}" font-weight="600">{}</text>"#, esc(title));
}

fn whisker(s: &mut String, x1: f64, x2: f64, cy: f64) {
    let _ = write!(
        s,
        r#"<line x1="{x1:.1}" x2="{x2:.1}" y1="{cy:.1}" y2="{cy:.1}" stroke="{INK}" stroke-width="1"/><line x1="{x1:.1}" x2="{x1:.1}" y1="{a:.1}" y2="{b:.1}" stroke="{INK}" stroke-width="1"/><line x1="{x2:.1}" x2="{x2:.1}" y1="{a:.1}" y2="{b:.1}" stroke="{INK}" stroke-width="1"/>"#,
        a = cy - 2.5,
        b = cy + 2.5
    );
}

/// horizontal bars from one baseline - `max` is the value at the right edge
pub fn bars(title: &str, rows: &[Bar], max: f64) -> String {
    let label_w = rows.iter().map(|b| b.label.chars().count()).max().unwrap_or(10).clamp(10, 56) as f64 * 6.2 + 12.0;
    let tip_w = rows.iter().map(|b| b.tip.chars().count()).max().unwrap_or(6).clamp(6, 30) as f64 * 6.4 + 16.0;
    let (plot_w, row_h, bar_h) = (660.0 - label_w - tip_w, 24.0, 13.0);
    let width = label_w + plot_w + tip_w;
    let top = 28.0;
    let height = top + rows.len() as f64 * row_h + 8.0;
    let mut s = String::new();
    open(&mut s, title, width, height);
    let _ = write!(
        s,
        r#"<line x1="{label_w}" x2="{label_w}" y1="{top}" y2="{}" stroke="{RULE}" stroke-width="1"/>"#,
        top + rows.len() as f64 * row_h
    );
    let at = |v: f64| if max > 0.0 { (v / max).clamp(0.0, 1.0) * plot_w } else { 0.0 };
    for (i, b) in rows.iter().enumerate() {
        let y = top + i as f64 * row_h + (row_h - bar_h) / 2.0 - 2.0;
        let w = at(b.value);
        let fill = b.color.as_deref().unwrap_or(ACCENT);
        let _ = write!(
            s,
            r#"<text x="{}" y="{}" fill="{INK}" text-anchor="end">{}</text>"#,
            label_w - 8.0,
            y + 10.5,
            esc(&b.label)
        );
        let _ = write!(s, r#"<path d="{}" fill="{fill}"/>"#, bar_path(label_w, y, w, bar_h));
        let mut tip_x = label_w + w + 6.0;
        if let Some((lo, hi)) = b.interval.filter(|_| max > 0.0) {
            whisker(&mut s, label_w + at(lo), label_w + at(hi), y + bar_h + 3.5);
            tip_x = tip_x.max(label_w + at(hi) + 6.0);
        }
        let _ = write!(s, r#"<text x="{tip_x:.1}" y="{}" fill="{INK}">{}</text>"#, y + 10.5, esc(&b.tip));
    }
    s.push_str("</svg>");
    s
}

/// a ratio's tick as the factor a reader says - 0.1 is 10x on the faster side, 30 is 30x on the slower side
fn ratio_tick(v: f64) -> String {
    let f = if v < 1.0 { 1.0 / v } else { v };
    format!("{}x", (f * 10.0).round() / 10.0)
}

/// bars on a log axis that grow from 1x - right for a WAF slower than the reference, left for a faster one - with
/// each side named under the axis
pub fn ratio_bars(title: &str, rows: &[Bar], reference: &str) -> String {
    let label_w = rows.iter().map(|b| b.label.chars().count()).max().unwrap_or(10).clamp(10, 34) as f64 * 6.2 + 12.0;
    let (plot_w, tip_w, row_h, bar_h) = (660.0 - label_w - 130.0, 130.0, 24.0, 13.0);
    let width = label_w + plot_w + tip_w;
    let values: Vec<f64> = rows.iter().map(|b| b.value.max(1e-3)).collect();
    let lo = values.iter().fold(1.0f64, |a, &b| a.min(b)).log10().floor().min(-1.0);
    let hi = values.iter().fold(1.0f64, |a, &b| a.max(b)).log10().ceil().max(1.0);
    let x = |v: f64| label_w + (v.max(1e-3).log10() - lo) / (hi - lo) * plot_w;
    let top = 28.0;
    let plot_h = rows.len() as f64 * row_h;
    let height = top + plot_h + 34.0;
    let mut s = String::new();
    open(&mut s, title, width, height);
    let mut ticks = Vec::new();
    let mut d = lo;
    while d <= hi + 1e-9 {
        ticks.push(10f64.powf(d));
        if d < hi - 1e-9 {
            ticks.push(if d < 0.0 { 10f64.powf(d + 1.0) / 3.0 } else { 10f64.powf(d) * 3.0 });
        }
        d += 1.0;
    }
    for v in ticks {
        let xv = x(v);
        let _ = write!(
            s,
            r#"<line x1="{xv:.1}" x2="{xv:.1}" y1="{top}" y2="{}" stroke="{RULE}" stroke-width="1"/><text x="{xv:.1}" y="{}" fill="{MUTED}" text-anchor="middle">{}</text>"#,
            top + plot_h,
            top + plot_h + 14.0,
            ratio_tick(v)
        );
    }
    let one = x(1.0);
    let name = crate::fmt::reference_name(reference);
    let _ = write!(
        s,
        r#"<line x1="{one:.1}" x2="{one:.1}" y1="{top}" y2="{}" stroke="{INK}" stroke-width="1.5"/><text x="{:.1}" y="{y:.1}" fill="{MUTED}" text-anchor="middle">faster than {n}</text><text x="{:.1}" y="{y:.1}" fill="{MUTED}" text-anchor="middle">slower than {n}</text>"#,
        top + plot_h,
        (label_w + one) / 2.0,
        (one + label_w + plot_w) / 2.0,
        y = top + plot_h + 30.0,
        n = esc(&name)
    );
    for (i, b) in rows.iter().enumerate() {
        let y = top + i as f64 * row_h + (row_h - bar_h) / 2.0;
        let w = x(b.value) - one;
        let fill = b.color.as_deref().unwrap_or(ACCENT);
        let _ = write!(
            s,
            r#"<text x="{}" y="{}" fill="{INK}" text-anchor="end">{}</text>"#,
            label_w - 8.0,
            y + 10.5,
            esc(&b.label)
        );
        let _ = write!(s, r#"<path d="{}" fill="{fill}"/>"#, bar_path(one, y, w, bar_h));
        let tx = if w >= 0.0 { one + w + 6.0 } else { one + 6.0 };
        let _ = write!(s, r#"<text x="{tx:.1}" y="{}" fill="{INK}">{}</text>"#, y + 10.5, esc(&b.tip));
    }
    s.push_str("</svg>");
    s
}

/// a decade's tick - 0.001% up to 100%
fn tick(v: f64) -> String {
    let p = v * 100.0;
    if p >= 1.0 {
        return format!("{p:.0}%");
    }
    let digits = (-p.log10()).ceil().max(0.0) as usize;
    format!("{p:.digits$}%")
}

/// one WAF on the scatter - R and F with their intervals
pub struct Point {
    pub name: String,
    pub r: f64,
    pub r_interval: Option<(f64, f64)>,
    pub f: f64,
    pub f_interval: Option<(f64, f64)>,
    pub color: Option<String>,
}

/// attacks stopped (R) against false alarms (F, log scale), with lines of equal TS-1 as references - both axes fit
/// the points and their intervals with a margin, and a WAF with no false alarm sits in a column of its own at 0
pub fn scatter(title: &str, points: &[Point]) -> String {
    let (left, right, top, bottom) = (56.0, 24.0, 30.0, 44.0);
    let (pw, ph) = (580.0, 320.0);
    let (width, height) = (left + pw + right, top + ph + bottom);
    let nonzero = |f: f64| f > 0.0;
    let zero = points.iter().any(|p| !nonzero(p.f) || p.f_interval.is_some_and(|i| !nonzero(i.0)));
    let gap = if zero { 48.0 } else { 0.0 };
    let fs: Vec<f64> = points
        .iter()
        .flat_map(|p| [Some(p.f), p.f_interval.map(|i| i.0), p.f_interval.map(|i| i.1)])
        .flatten()
        .filter(|f| nonzero(*f))
        .collect();
    let f_lo = fs.iter().copied().fold(1.0, f64::min);
    let f_hi = fs.iter().copied().fold(1e-4, f64::max);
    let mut lo_dec = (f_lo.log10() - 0.2).floor();
    let hi_dec = (f_hi.log10() + 0.2).ceil().min(0.0).max(lo_dec + 1.0);
    if hi_dec - lo_dec < 2.0 {
        lo_dec = hi_dec - 2.0;
    }
    let r_min = points.iter().map(|p| p.r_interval.map_or(p.r, |i| i.0.min(p.r))).fold(1.0, f64::min);
    let r_max = points.iter().map(|p| p.r_interval.map_or(p.r, |i| i.1.max(p.r))).fold(0.0, f64::max);
    let span = (r_max - r_min).max(0.02);
    let step = if span > 0.3 {
        0.1
    } else if span > 0.1 {
        0.05
    } else if span > 0.04 {
        0.02
    } else {
        0.01
    };
    let r_lo = (((r_min - span * 0.08) / step).floor() * step).max(0.0);
    let r_hi = (((r_max + span * 0.08) / step).ceil() * step).min(1.0).max(r_lo + step);
    let x0 = left + gap;
    let x = |f: f64| {
        if nonzero(f) {
            x0 + (f.log10().max(lo_dec) - lo_dec) / (hi_dec - lo_dec) * (pw - gap)
        } else {
            left + gap / 2.0 - 6.0
        }
    };
    let y = |r: f64| top + (1.0 - (r - r_lo) / (r_hi - r_lo)) * ph;
    let mut s = String::new();
    open(&mut s, title, width, height);
    let mut d = lo_dec;
    while d <= hi_dec + 1e-9 {
        let xv = x(10f64.powf(d));
        let _ = write!(
            s,
            r#"<line x1="{xv:.1}" x2="{xv:.1}" y1="{top}" y2="{}" stroke="{RULE}" stroke-width="1"/><text x="{xv:.1}" y="{}" fill="{MUTED}" text-anchor="middle">{}</text>"#,
            top + ph,
            top + ph + 16.0,
            tick(10f64.powf(d))
        );
        d += 1.0;
    }
    if zero {
        let _ = write!(
            s,
            r#"<line x1="{x0:.1}" x2="{x0:.1}" y1="{top}" y2="{}" stroke="{MUTED}" stroke-width="1" stroke-dasharray="2 3"/><text x="{:.1}" y="{}" fill="{MUTED}" text-anchor="middle">0</text>"#,
            top + ph,
            left + gap / 2.0 - 6.0,
            top + ph + 16.0
        );
    }
    let steps = ((r_hi - r_lo) / step).round() as usize;
    for i in 0..=steps {
        let r = r_lo + i as f64 * step;
        let yv = y(r);
        let _ = write!(
            s,
            r#"<line x1="{left}" x2="{}" y1="{yv:.1}" y2="{yv:.1}" stroke="{RULE}" stroke-width="1"/><text x="{}" y="{:.1}" fill="{MUTED}" text-anchor="end">{:.0}%</text>"#,
            left + pw,
            left - 6.0,
            yv + 4.0,
            r * 100.0
        );
    }
    let _ = write!(
        s,
        r#"<text x="{}" y="{}" fill="{MUTED}" text-anchor="middle">F, false alarms (log scale{})</text><text transform="translate(14 {}) rotate(-90)" fill="{MUTED}" text-anchor="middle">R, attacks stopped</text>"#,
        left + pw / 2.0,
        height - 6.0,
        if zero { " - no false alarm at all sits at 0" } else { "" },
        top + ph / 2.0
    );
    let mut taken: Vec<(f64, f64, f64, f64)> = Vec::new();
    for p in points {
        let (px, py) = (x(p.f), y(p.r));
        taken.push((px - 6.0, py - 6.0, px + 6.0, py + 6.0));
        if let Some((a, b)) = p.f_interval {
            taken.push((x(a), py - 1.0, x(b), py + 1.0));
        }
        if let Some((a, b)) = p.r_interval {
            taken.push((px - 1.0, y(b), px + 1.0, y(a)));
        }
    }
    let clear = |b: &(f64, f64, f64, f64), taken: &[(f64, f64, f64, f64)]| {
        taken.iter().all(|t| b.2 < t.0 || b.0 > t.2 || b.3 < t.1 || b.1 > t.3)
    };
    let mut lines: Vec<(f64, String, f64, f64)> = Vec::new();
    for ts in [30.0, 50.0, 70.0, 80.0, 90.0, 95.0, 98.0, 99.0] {
        let mut path = String::new();
        let n = 90;
        let mut last = None;
        for i in 0..=n {
            let f = 10f64.powf(lo_dec + (hi_dec - lo_dec) * i as f64 / n as f64);
            let r = ts / 100.0 * (1.0 + 10.0 * f);
            if !(r_lo..=r_hi).contains(&r) {
                continue;
            }
            let _ = write!(path, "{}{:.1},{:.1}", if path.is_empty() { "M" } else { "L" }, x(f), y(r));
            last = Some((x(f), y(r)));
        }
        if let Some((lx, ly)) = last {
            lines.push((ts, path, lx, ly));
        }
    }
    let keep = lines.len().div_ceil(4).max(1);
    for (i, (ts, path, lx, ly)) in lines.iter().enumerate() {
        if lines.len() > 4 && i % keep != 0 {
            continue;
        }
        let _ = write!(s, r#"<path d="{path}" fill="none" stroke="{MUTED}" stroke-width="1" stroke-dasharray="5 4"/>"#);
        let label = format!("TS-1 {ts:.0}");
        let w = 6.0 * label.chars().count() as f64;
        let (bx, anchor) = if *lx > left + pw - w - 6.0 { (lx - 4.0, "end") } else { (lx + 4.0, "start") };
        let by = if *ly < top + 12.0 { ly + 12.0 } else { ly - 4.0 };
        let b = if anchor == "end" { (bx - w, by - 10.0, bx, by + 2.0) } else { (bx, by - 10.0, bx + w, by + 2.0) };
        if b.1 > top && b.3 < top + ph && clear(&b, &taken) {
            taken.push(b);
            let _ = write!(
                s,
                r#"<text x="{bx:.1}" y="{by:.1}" fill="{MUTED}" font-size="11" text-anchor="{anchor}">{label}</text>"#
            );
        }
    }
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
    }
    for p in points {
        let (px, py) = (x(p.f), y(p.r));
        let fill = p.color.as_deref().unwrap_or(ACCENT);
        let _ =
            write!(s, r#"<circle cx="{px:.1}" cy="{py:.1}" r="5" fill="{fill}" stroke="{SURFACE}" stroke-width="2"/>"#);
    }
    let mut unplaced = Vec::new();
    for p in points {
        let (px, py) = (x(p.f), y(p.r));
        // the first free spot in two rings around the dot, so close WAFs keep readable names
        let w = 6.4 * p.name.chars().count() as f64;
        let mut spots = Vec::new();
        for ring in [0.0, 1.0, 2.0] {
            let d = ring * 14.0;
            spots.extend([
                (px + 9.0 + d, py + 4.0, "start"),
                (px - 9.0 - d, py + 4.0, "end"),
                (px + 8.0, py - 8.0 - d, "start"),
                (px + 8.0, py + 17.0 + d, "start"),
                (px - 8.0, py - 8.0 - d, "end"),
                (px - 8.0, py + 17.0 + d, "end"),
            ]);
        }
        let boxed = |&(lx, ly, anchor): &(f64, f64, &str)| {
            let bx = if anchor == "end" { lx - w } else { lx };
            (bx, ly - 10.0, bx + w, ly + 2.0)
        };
        let inside = |b: &(f64, f64, f64, f64)| b.0 >= 2.0 && b.2 <= width - 2.0 && b.1 >= top && b.3 <= top + ph + 2.0;
        match spots.iter().find(|sp| inside(&boxed(sp)) && clear(&boxed(sp), &taken)) {
            Some(spot) => {
                taken.push(boxed(spot));
                let _ = write!(
                    s,
                    r#"<text x="{:.1}" y="{:.1}" fill="{INK}" stroke="{SURFACE}" stroke-width="3" stroke-linejoin="round" paint-order="stroke" text-anchor="{}">{}</text>"#,
                    spot.0,
                    spot.1,
                    spot.2,
                    esc(&p.name)
                );
            }
            None => unplaced.push(p.name.clone()),
        }
    }
    s.push_str("</svg>");
    if !unplaced.is_empty() {
        let _ = write!(
            s,
            r#"<p class="note">Points too close to name on the chart: {} - their numbers are in the table above.</p>"#,
            esc(&unplaced.join(", "))
        );
    }
    s
}

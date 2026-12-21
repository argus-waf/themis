use std::fmt::Write;

use themis_core::Role;

use crate::RunSummary;
use crate::doc::{self, Block, byline};
use crate::fmt::{pace, pace_vs, pct, reference_name};
use crate::svg::{self, Bar};

// both faces are under the SIL Open Font License 1.1, which allows embedding them in documents - the licences sit
// beside the files in assets/fonts
const SERIF: &[u8] = include_bytes!("../assets/fonts/newsreader-latin-opsz-normal.woff2");
const SANS: &[u8] = include_bytes!("../assets/fonts/source-sans-3-latin-wght-normal.woff2");

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(A[(n >> shift & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn css() -> String {
    format!(
        r#"@font-face {{ font-family: 'Newsreader'; src: url(data:font/woff2;base64,{serif}) format('woff2'); font-weight: 200 800; }}
@font-face {{ font-family: 'Source Sans 3'; src: url(data:font/woff2;base64,{sans}) format('woff2'); font-weight: 200 900; }}
:root {{ --paper: #f5f2eb; --card: #fffdf8; --ink: #1d1c1a; --ink-2: #46423c; --muted: #6b665e; --rule: #ddd6c8; --accent: #2a5c58; --accent-soft: #dfe8e5; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.5 'Source Sans 3', system-ui, sans-serif; }}
main {{ max-width: 920px; margin: 0 auto; padding: 32px 28px 64px; }}
h1, h2, h3 {{ font-family: 'Newsreader', Georgia, serif; font-weight: 500; line-height: 1.2; margin: 1.4em 0 0.45em; }}
h1 {{ font-size: 34px; margin-top: 0; }}
h2 {{ font-size: 23px; border-top: 1px solid var(--rule); padding-top: 0.7em; }}
h3 {{ font-size: 18px; }}
p {{ margin: 0.5em 0; }}
.kicker {{ color: var(--accent); font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; font-size: 12px; margin: 0 0 4px; }}
.byline {{ color: var(--muted); }}
.lead {{ font-size: 17px; margin: 4px 0 10px; }}
.meta {{ color: var(--muted); font-size: 13px; }}
.callout {{ background: var(--card); border-left: 3px solid var(--accent); padding: 10px 14px; font-weight: 600; }}
.hero {{ display: grid; grid-template-columns: 1.3fr 1fr 1fr 1fr; gap: 10px; margin: 18px 0; }}
.tile {{ background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: 12px 14px; }}
.tile .label {{ color: var(--muted); font-size: 13px; }}
.tile .value {{ font-size: 26px; font-weight: 600; }}
.tile.main .value {{ font-size: 52px; line-height: 1.05; }}
.tile .sub {{ color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; }}
table {{ width: 100%; border-collapse: collapse; margin: 10px 0; background: var(--card); font-variant-numeric: tabular-nums; }}
th, td {{ text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--rule); vertical-align: top; }}
th {{ font-weight: 600; color: var(--ink-2); font-size: 13px; }}
td {{ font-size: 14px; }}
table.kv td.k {{ width: 30%; color: var(--muted); }}
table.kv td.v {{ overflow-wrap: anywhere; }}
table.kv tr.group th {{ background: var(--accent-soft); color: var(--ink); font-size: 13px; padding-top: 6px; }}
.groups {{ margin: 10px 0; }}
.groups table.kv {{ margin: 0; table-layout: fixed; }}
table.matrix td, table.matrix th {{ text-align: right; white-space: nowrap; }}
table.matrix td:first-child, table.matrix th:first-child {{ text-align: left; white-space: normal; }}
table.matrix td.best {{ font-weight: 700; }}
table.matrix td:first-child, td.nw {{ white-space: nowrap; }}
table.matrix td + td {{ border-left: 2px solid var(--card); }}
table.wide td, table.wide th {{ font-size: 12px; padding: 4px 5px; }}
.note {{ color: var(--muted); font-size: 13px; }}
dl.pairs {{ display: grid; grid-template-columns: minmax(150px, 38%) 1fr; gap: 3px 18px; margin: 10px 0; }}
dl.pairs dt {{ color: var(--muted); }}
dl.pairs dd {{ margin: 0; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }}
.chart {{ display: block; margin: 14px 0; background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: 10px; }}
.internal {{ color: #7a2e1f; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; font-size: 12px; }}
.open {{ display: inline-block; border: 1px solid var(--accent); color: var(--accent); border-radius: 4px; padding: 1px 8px; font-size: 13px; }}
.page {{ break-before: page; }}
.keep {{ break-inside: avoid; }}
@page {{ size: A4; margin: 0; }}
@media print {{
  body {{ background: var(--paper); font-size: 11.5px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  html, body {{ background: var(--paper); }}
  main {{ max-width: none; padding: 0; }}
  main > section {{ padding: 14mm 14mm; -webkit-box-decoration-break: clone; box-decoration-break: clone; }}
  h1 {{ font-size: 28px; }}
  h2 {{ font-size: 19px; break-after: avoid; }}
  h3 {{ font-size: 15px; break-after: avoid; }}
  .tile.main .value {{ font-size: 40px; }}
  .tile .value {{ font-size: 21px; }}
  table, dl.pairs, .chart, .hero, .callout {{ break-inside: avoid; }}
  table.kv, table.long {{ break-inside: auto; }}
  tr {{ break-inside: avoid; }}
  th {{ font-size: 10.5px; }}
  td {{ font-size: 10.5px; padding: 3px 6px; }}
  table.kv td {{ font-size: 10px; padding: 2px 6px; }}
  table.wide td, table.wide th {{ font-size: 9.5px; padding: 3px 4px; }}
  .note {{ font-size: 10.5px; }}
  p.note + p.note {{ margin-top: 0.2em; }}
}}"#,
        serif = base64(SERIF),
        sans = base64(SANS)
    )
}

/// an interval never breaks inside its brackets - a narrow cell puts the whole interval on the next line instead
fn unbroken_brackets(text: &str) -> String {
    let mut depth = 0;
    text.chars()
        .map(|c| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                ' ' if depth > 0 => return '\u{a0}',
                _ => {}
            }
            c
        })
        .collect()
}

fn block(s: &mut String, b: &Block) {
    match b {
        Block::Heading(level, text) => {
            let _ = write!(s, "<h{level}>{}</h{level}>", esc(text));
        }
        Block::Para(text) => {
            let _ = write!(s, "<p>{}</p>", esc(text));
        }
        Block::Callout(text) => {
            let _ = write!(s, r#"<p class="callout">{}</p>"#, esc(text));
        }
        Block::Table { head, rows, note } => {
            let long = rows.len() > 30;
            if !long {
                s.push_str(r#"<div class="keep">"#);
            }
            let _ = write!(s, r#"<table{}><thead><tr>"#, if long { r#" class="long""# } else { "" });
            for h in head {
                let _ = write!(s, "<th>{}</th>", esc(h));
            }
            s.push_str("</tr></thead><tbody>");
            let short_names = rows.iter().all(|r| r.first().is_none_or(|c| c.chars().count() <= 18));
            for row in rows {
                s.push_str("<tr>");
                for (i, c) in row.iter().enumerate() {
                    let class = if i == 0 && short_names { r#" class="nw""# } else { "" };
                    let _ = write!(s, "<td{class}>{}</td>", esc(&unbroken_brackets(c)));
                }
                s.push_str("</tr>");
            }
            s.push_str("</tbody></table>");
            if let Some(n) = note {
                let _ = write!(s, r#"<p class="note">{}</p>"#, esc(n));
            }
            if !long {
                s.push_str("</div>");
            }
        }
        Block::Chart { svg, .. } => s.push_str(svg),
        Block::Page => s.push_str(r#"</section><section class="page">"#),
        Block::Matrix { head, rows, note } => {
            let width = (22 + 10 * head.len().saturating_sub(1)).min(100);
            let _ = write!(s, r#"<div class="keep"><table class="matrix" style="width:{width}%"><thead><tr>"#);
            for h in head {
                let _ = write!(s, "<th>{}</th>", esc(h));
            }
            s.push_str("</tr></thead><tbody>");
            for (name, cells) in rows {
                let _ = write!(s, "<tr><td>{}</td>", esc(name));
                for c in cells {
                    let style = c
                        .fill
                        .as_ref()
                        .map(|(bg, ink)| format!(r#" style="background:{bg};color:{ink}""#))
                        .unwrap_or_default();
                    let _ = write!(
                        s,
                        r#"<td{}{style}>{}</td>"#,
                        if c.best { r#" class="best""# } else { "" },
                        esc(&c.text)
                    );
                }
                s.push_str("</tr>");
            }
            s.push_str("</tbody></table>");
            if let Some(n) = note {
                let _ = write!(s, r#"<p class="note">{}</p>"#, esc(n));
            }
            s.push_str("</div>");
        }
        Block::Pairs(pairs) => {
            s.push_str(r#"<dl class="pairs">"#);
            for (k, v) in pairs {
                let _ = write!(s, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(v));
            }
            s.push_str("</dl>");
        }
        Block::Groups { groups, note } => {
            let kv = |s: &mut String, rows: &[(String, String)]| {
                s.push_str(r#"<table class="kv"><tbody>"#);
                for (k, v) in rows {
                    let _ = write!(s, r#"<tr><td class="k">{}</td><td class="v">{}</td></tr>"#, esc(k), esc(v));
                }
                s.push_str("</tbody></table>");
            };
            s.push_str(r#"<div class="groups">"#);
            for (name, rows) in groups {
                // a group header never ends a page alone - it travels with its first rows, and a short group whole
                let first = if rows.len() <= GROUP_WHOLE { rows.len() } else { GROUP_HEAD };
                let _ = write!(
                    s,
                    r#"<div class="keep"><table class="kv"><tbody><tr class="group"><th colspan="2">{}</th></tr></tbody></table>"#,
                    esc(name)
                );
                kv(s, &rows[..first]);
                s.push_str("</div>");
                if first < rows.len() {
                    kv(s, &rows[first..]);
                }
            }
            s.push_str("</div>");
            if let Some(n) = note {
                let _ = write!(s, r#"<p class="note">{}</p>"#, esc(n));
            }
        }
    }
}

const GROUP_WHOLE: usize = 16;
const GROUP_HEAD: usize = 3;

/// a printed A4 page's room inside its 14 mm margins, in css px, less a little for what the estimate misses
const PAGE_ROOM: f64 = 950.0;

/// a rough printed height in css px - enough to tell a section that fits a page from one that cannot
fn height(b: &Block) -> f64 {
    let lines = |text: &str, per_line: usize| text.chars().count().div_ceil(per_line).max(1) as f64;
    let note = |n: &Option<String>| n.as_deref().map_or(0.0, |n| 16.0 * lines(n, 125) + 8.0);
    match b {
        Block::Heading(1, _) => 60.0,
        Block::Heading(2, _) => 64.0,
        Block::Heading(..) => 44.0,
        Block::Para(t) => 17.0 * lines(t, 115) + 12.0,
        Block::Callout(t) => 17.0 * lines(t, 105) + 32.0,
        Block::Table { head, rows, note: n } => {
            let per_cell = 110 / head.len().max(1);
            let row = |r: &Vec<String>| 22.0 * r.iter().map(|c| lines(c, per_cell)).fold(1.0, f64::max);
            42.0 + rows.iter().map(row).sum::<f64>() + note(n)
        }
        Block::Matrix { rows, note: n, .. } => 42.0 + 22.0 * rows.len() as f64 + note(n),
        Block::Pairs(p) => 20.0 * p.len() as f64 + 20.0,
        Block::Chart { svg, .. } => {
            let view = svg.split("viewBox=\"0 0 ").nth(1).and_then(|v| v.split('"').next()).map(|v| {
                let mut it = v.split(' ').filter_map(|x| x.parse::<f64>().ok());
                (it.next(), it.next())
            });
            match view {
                Some((Some(w), Some(h))) if w > 0.0 => h * 664.0 / w + 50.0,
                _ => 400.0,
            }
        }
        Block::Groups { .. } | Block::Page => f64::INFINITY,
    }
}

/// a level-2 heading's section runs to the next heading of level 1 or 2, or the next page turn
fn section_end(blocks: &[Block], start: usize) -> usize {
    (start + 1..blocks.len())
        .find(|&j| matches!(blocks[j], Block::Heading(1 | 2, _) | Block::Page))
        .unwrap_or(blocks.len())
}

/// a section that fits a page is printed whole - it starts on the next page rather than split. a longer one flows,
/// each heading kept with the block after it
pub fn render(blocks: &[Block]) -> String {
    let mut s = String::new();
    let mut flowing = 0;
    let mut i = 0;
    while i < blocks.len() {
        if matches!(blocks[i], Block::Heading(2, _)) {
            let end = section_end(blocks, i);
            if end > i + 1 && blocks[i..end].iter().map(height).sum::<f64>() <= PAGE_ROOM {
                s.push_str(&flow(&blocks[flowing..i]));
                s.push_str(r#"<div class="keep">"#);
                s.push_str(&flow(&blocks[i..end]));
                s.push_str("</div>");
                flowing = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    s.push_str(&flow(&blocks[flowing..]));
    s
}

/// every heading travels with the block after it, so no heading ends a printed page alone
pub(crate) fn flow(blocks: &[Block]) -> String {
    let mut s = String::new();
    let mut i = 0;
    while i < blocks.len() {
        if matches!(blocks[i], Block::Heading(..)) && i + 1 < blocks.len() {
            let mut j = i + 1;
            while j < blocks.len() && matches!(blocks[j], Block::Heading(..)) {
                j += 1;
            }
            let next = j.min(blocks.len() - 1);
            let splits = matches!(&blocks[next], Block::Groups { .. })
                || matches!(&blocks[next], Block::Table { rows, .. } if rows.len() > 30);
            if splits {
                for b in &blocks[i..j] {
                    block(&mut s, b);
                }
                i = j;
                continue;
            }
            s.push_str(r#"<div class="keep">"#);
            for b in &blocks[i..=next] {
                block(&mut s, b);
            }
            s.push_str("</div>");
            i = next + 1;
            continue;
        }
        block(&mut s, &blocks[i]);
        i += 1;
    }
    s
}

pub(crate) fn page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>{}</style></head><body><main>{body}</main></body></html>\n",
        esc(title),
        css()
    )
}

fn tile(label: &str, value: &str, sub: &str, main: bool) -> String {
    format!(
        r#"<div class="tile{}"><div class="label">{}</div><div class="value">{}</div><div class="sub">{}</div></div>"#,
        if main { " main" } else { "" },
        esc(label),
        esc(value),
        esc(sub)
    )
}

/// the first screen - the score and the three numbers beside it
fn hero(run: &RunSummary) -> String {
    let s = &run.score;
    let (ts, ts_sub) = match &s.headline {
        Some(h) => (
            h.ts.value.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()),
            h.ts.lo
                .zip(h.ts.hi)
                .map(|(a, b)| format!("95% [{a:.1}, {b:.1}] - {}", s.label))
                .unwrap_or_else(|| s.label.clone()),
        ),
        None => ("-".into(), s.status.as_str().to_string()),
    };
    let r = s.recall.as_ref().and_then(|r| r.value.value).map(pct).unwrap_or_else(|| "-".into());
    let f = s.false_alarms.as_ref().and_then(|f| f.value.value).map(pct).unwrap_or_else(|| "-".into());
    let ba = s.pooled().and_then(|o| o.ba.value).map(pct);
    let speed = run.speed.as_ref().map(|sp| {
        let name = reference_name(&sp.reference);
        match pace(sp.ratio.p50.value).as_str() {
            "same" => ("same".to_string(), format!("as {name} at p50")),
            p => (p.to_string(), format!("than {name} at p50")),
        }
    });
    let ba = ba.map_or_else(|| "No overall BA without crawl3-check.".into(), |b| format!("Overall BA {b}."));
    let line = match &run.speed {
        Some(sp) => format!("{ba} Speed: {} at p50.", pace_vs(sp.ratio.p50.value, &sp.reference)),
        None => format!("{ba} No speed reading yet."),
    };
    let (sv, ss) = speed.unwrap_or_else(|| ("-".into(), "no speed reading".into()));
    let main_label =
        if s.subject.role == Role::Flagger { "Themis score (none for a flagger)" } else { "Themis score TS-1" };
    format!(
        r#"<div class="hero">{}{}{}{}</div><p class="note">{}</p>"#,
        tile(main_label, &ts, &ts_sub, true),
        tile("R, attacks stopped", &r, "paired, mean of 7 locations", false),
        tile("F, false alarms", &f, "distinct requests per site", false),
        tile("Speed", &sv, &ss, false),
        esc(&line),
    )
}

/// R by location - the chart that opens every decider's report, right under the score
fn location_chart(run: &RunSummary) -> Option<String> {
    let r = run.score.recall.as_ref()?;
    let rows: Vec<Bar> = r
        .by_location
        .iter()
        .map(|c| Bar {
            label: crate::fmt::key(&c.key),
            value: c.rate.value.unwrap_or(0.0),
            tip: c.rate.value.map(pct).unwrap_or_default(),
            interval: c.rate.lo.zip(c.rate.hi),
            color: None,
        })
        .collect();
    Some(svg::bars("R by location - placements stopped under the paired rule, with 95% intervals", &rows, 1.0))
}

fn run_header(run: &RunSummary) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        r#"<p class="kicker">Themis report</p><h1>{}</h1><p class="byline">{}</p>"#,
        esc(&run.display),
        esc(&byline(run))
    );
    if run.third_party {
        s.push_str(r#"<p class="internal">Internal - not for publication</p>"#);
    }
    s
}

/// one run's report - its header, the score, R by location, the WCP, every detail, then the methods on a page of
/// their own
pub fn report(run: &RunSummary) -> String {
    let mut body = String::from("<section>");
    body.push_str(&run_header(run));
    body.push_str(&hero(run));
    if let Some(c) = location_chart(run) {
        body.push_str(&c);
    }
    body.push_str(&render(&doc::wcp(&run.score)));
    body.push_str(&render(&doc::detail_body(run)));
    body.push_str(r#"</section><section class="page">"#);
    body.push_str(&render(&methods()));
    body.push_str("</section>");
    page(&format!("{} - Themis report", run.display), &body)
}

/// the pipeline's cost in score points, against its decider alone on the same data
pub fn hermes_cost(runs: &[&RunSummary]) -> Vec<String> {
    let mut out = Vec::new();
    for run in runs {
        let Some(c) = run.score.pipeline.as_ref().and_then(|p| p.components.as_ref()) else { continue };
        let alone = runs.iter().find(|r| {
            r.score.subject.name == c.decider.name
                && r.score.subject.version == c.decider.version
                && r.score.data_version == run.score.data_version
                && r.score.pipeline.is_none()
        });
        if let (Some(a), Some(b)) = (run.score.ts(), alone.and_then(|r| r.score.ts())) {
            let (verb, points) = if b >= a { ("costs", b - a) } else { ("adds", a - b) };
            out.push(format!(
                "{} {verb} {points:.1} points against {} alone: {} scores {a:.1} and {} alone {b:.1}.",
                c.flagger.name, c.decider.name, run.display, c.decider.name
            ));
        }
    }
    out
}

pub fn methods() -> Vec<Block> {
    vec![
        Block::Heading(1, "Methods".into()),
        Block::Para("TS-1 = 100 x R / (1 + 10 F), from 0 to 100 points. R is placed-eval's paired recall: a placement of a payload inside a benign carrier counts as stopped only when it is blocked and its carrier sent alone is not, pooled within each of seven locations (query, form, cookie, header, user-agent, json, path) and averaged plainly over them. F is crawl3-check's false-alarm rate over benign browsing from 446 sites no model was calibrated on, each distinct request counted once per site and counted blocked when any copy is.".into()),
        Block::Para("Beside the score every report shows the plain TPR, FPR, TNR and BA, overall and per set (gate, placed-eval, placed-twin, crawl3-check, wcp-diag), each row counted on its own. Unanswered rows and rejections with a status the subject does not declare count wrong both ways. A set with more than 0.1% of its rows unanswered is marked degraded. When that set is placed-eval or crawl3-check the run is degraded, and a run without placed-eval or crawl3-check is partial: neither gets a score.".into()),
        Block::Para("Every interval is 95%. Rates resample clusters (sites, payloads, carriers, groups) 2,000 times from seeds that name the set's sha256. TS-1's interval pairs draws of R over payloads with draws of F over sites. A rate with no events prints 0 of n with an upper bound that counts clusters as the draws, and a rate with fewer than 20 clusters carrying an error is marked approximate.".into()),
        Block::Para("crawl3-check is budgeted: a subject reads it only through a logged look, and only aggregates are kept. A flagger gets no score - its rates are flag rates. A pipeline is scored as a decider, with its cascade beside it.".into()),
        Block::Para("Every number is labelled open: the sets are public, and a subject may have seen them while it was built. A sealed set comes later, and only its numbers will drop the label. The full definitions are in docs/SCORING.md.".into()),
    ]
}

use std::fmt::Write;

use themis_core::Role;

use crate::RunSummary;
use crate::doc::{self, Block, byline, role_name};
use crate::fmt::{count, pct, points};
use crate::svg::{self, Bar, Point};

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

fn css() -> String {
    format!(
        r#"@font-face {{ font-family: 'Newsreader'; src: url(data:font/woff2;base64,{serif}) format('woff2'); font-weight: 200 800; }}
@font-face {{ font-family: 'Source Sans 3'; src: url(data:font/woff2;base64,{sans}) format('woff2'); font-weight: 200 900; }}
:root {{ --paper: #f5f2eb; --card: #fffdf8; --ink: #1d1c1a; --ink-2: #46423c; --muted: #6b665e; --rule: #ddd6c8; --accent: #2a5c58; --accent-soft: #dfe8e5; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.5 'Source Sans 3', system-ui, sans-serif; }}
main {{ max-width: 920px; margin: 0 auto; padding: 32px 28px 64px; }}
h1, h2, h3 {{ font-family: 'Newsreader', Georgia, serif; font-weight: 500; line-height: 1.2; margin: 1.6em 0 0.5em; }}
h1 {{ font-size: 34px; margin-top: 0; }}
h2 {{ font-size: 23px; border-top: 1px solid var(--rule); padding-top: 0.8em; }}
h3 {{ font-size: 18px; }}
p {{ margin: 0.5em 0; }}
.byline {{ color: var(--muted); }}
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
.note {{ color: var(--muted); font-size: 13px; }}
dl.pairs {{ display: grid; grid-template-columns: max-content 1fr; gap: 3px 18px; margin: 10px 0; }}
dl.pairs dt {{ color: var(--muted); }}
dl.pairs dd {{ margin: 0; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }}
.chart {{ display: block; margin: 14px 0; background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: 10px; }}
.internal {{ color: #7a2e1f; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; font-size: 12px; }}
.cover {{ min-height: 240mm; display: flex; flex-direction: column; justify-content: center; }}
.cover h1 {{ font-size: 48px; }}
.open {{ display: inline-block; border: 1px solid var(--accent); color: var(--accent); border-radius: 4px; padding: 1px 8px; font-size: 13px; }}
.page {{ break-before: page; }}
@page {{ size: A4; margin: 0; }}
@media print {{
  body {{ background: var(--paper); font-size: 12px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  html, body {{ background: var(--paper); }}
  main {{ max-width: none; padding: 0; }}
  main > section {{ padding: 16mm 14mm; -webkit-box-decoration-break: clone; box-decoration-break: clone; }}
  .cover {{ min-height: 290mm; }}
  h2 {{ break-after: avoid; }}
  table, dl.pairs, .chart, .hero {{ break-inside: avoid; }}
  td {{ font-size: 11.5px; }}
}}"#,
        serif = base64(SERIF),
        sans = base64(SANS)
    )
}

pub fn render(blocks: &[Block]) -> String {
    let mut s = String::new();
    for b in blocks {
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
                s.push_str("<table><thead><tr>");
                for h in head {
                    let _ = write!(s, "<th>{}</th>", esc(h));
                }
                s.push_str("</tr></thead><tbody>");
                for row in rows {
                    s.push_str("<tr>");
                    for c in row {
                        let _ = write!(s, "<td>{}</td>", esc(c));
                    }
                    s.push_str("</tr>");
                }
                s.push_str("</tbody></table>");
                if let Some(n) = note {
                    let _ = write!(s, r#"<p class="note">{}</p>"#, esc(n));
                }
            }
            Block::Pairs(pairs) => {
                s.push_str(r#"<dl class="pairs">"#);
                for (k, v) in pairs {
                    let _ = write!(s, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(v));
                }
                s.push_str("</dl>");
            }
        }
    }
    s
}

fn page(title: &str, body: &str) -> String {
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
    let ba = s.overall.as_ref().and_then(|o| o.ba.value).map(pct).unwrap_or_else(|| "-".into());
    let speed =
        run.speed.as_ref().map(|sp| (format!("{:.1}x", sp.ratio.p50.value), format!("p50 against {}", sp.reference)));
    let (sv, ss) = speed.unwrap_or_else(|| ("-".into(), "no speed reading".into()));
    let main_label =
        if s.subject.role == Role::Flagger { "Themis score (none for a flagger)" } else { "Themis score TS-1" };
    format!(
        r#"<div class="hero">{}{}{}{}</div><p class="note">Overall BA {ba}. Speed {sv} {ss}.</p>"#,
        tile(main_label, &ts, &ts_sub, true),
        tile("R, attacks stopped", &r, "paired, mean of 7 locations", false),
        tile("F, false alarms", &f, "distinct requests per site", false),
        tile("Speed", &sv, &ss, false),
    )
}

fn charts(run: &RunSummary) -> String {
    let s = &run.score;
    let mut out = String::new();
    if let Some(r) = &s.recall {
        let rows: Vec<Bar> = r
            .by_location
            .iter()
            .map(|c| Bar {
                label: c.key.replace('_', "-"),
                value: c.rate.value.unwrap_or(0.0),
                tip: c.rate.value.map(pct).unwrap_or_default(),
                interval: c.rate.lo.zip(c.rate.hi),
            })
            .collect();
        out.push_str(&svg::bars("R by location - placements stopped under the paired rule", &rows, 1.0));
    }
    if let Some(f) = &s.false_alarms {
        let max = f.histogram.iter().map(|b| b.sites).max().unwrap_or(0) as f64;
        let rows: Vec<Bar> = f
            .histogram
            .iter()
            .map(|b| Bar {
                label: b.label.clone(),
                value: b.sites as f64,
                tip: format!("{} sites", count(b.sites)),
                interval: None,
            })
            .collect();
        out.push_str(&svg::bars("crawl3-check sites by their own false-alarm rate", &rows, max));
    }
    out
}

fn run_section(run: &RunSummary) -> String {
    let mut s = String::new();
    let _ = write!(s, "<h1>{}</h1><p class=\"byline\">{}</p>", esc(&run.display), esc(&byline(run)));
    if run.third_party {
        s.push_str(r#"<p class="internal">Internal - not for publication</p>"#);
    }
    s.push_str(&hero(run));
    s.push_str(&render(&doc::wcp(&run.score)));
    s.push_str(&charts(run));
    s.push_str(&render(&doc::detail_body(run)));
    s
}

pub fn report(run: &RunSummary) -> String {
    page(&format!("{} - Themis report", run.display), &format!("<section>{}</section>", run_section(run)))
}

fn ranked(runs: &[RunSummary]) -> Vec<&RunSummary> {
    let mut v: Vec<&RunSummary> = runs.iter().collect();
    v.sort_by(|a, b| {
        let (x, y) = (a.score.ts(), b.score.ts());
        y.unwrap_or(f64::NEG_INFINITY).total_cmp(&x.unwrap_or(f64::NEG_INFINITY)).then(a.display.cmp(&b.display))
    });
    v
}

pub fn ranking(runs: &[RunSummary]) -> Block {
    let rows = ranked(runs)
        .into_iter()
        .map(|run| {
            let s = &run.score;
            let o = s.overall.as_ref();
            let rate = |r: Option<&themis_metrics::Rate>| doc::rate_or_dash(r);
            vec![
                format!("{}{}", run.display, if run.third_party { " (internal)" } else { "" }),
                role_name(s.subject.role).to_string(),
                match (&s.headline, s.subject.role) {
                    (Some(h), _) => points(&h.ts),
                    (None, Role::Flagger) => "none for a flagger".into(),
                    (None, _) => format!("none - {}", s.status.as_str()),
                },
                s.recall.as_ref().and_then(|r| r.value.value).map(pct).unwrap_or_else(|| "-".into()),
                rate(s.false_alarms.as_ref().map(|f| &f.value)),
                rate(o.map(|o| &o.tpr)),
                rate(o.map(|o| &o.fpr)),
                rate(o.map(|o| &o.tnr)),
                o.and_then(|o| o.ba.value).map(pct).unwrap_or_else(|| "-".into()),
                run.speed
                    .as_ref()
                    .map(|sp| format!("{:.1}x {}", sp.ratio.p50.value, sp.reference))
                    .unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    Block::Table {
        head: ["WAF", "role", "TS-1 [95%]", "R", "F", "TPR", "FPR", "TNR", "BA", "speed p50"].map(String::from).to_vec(),
        rows,
        note: Some(
            "TS-1 = 100 R / (1 + 10 F). TPR, FPR, TNR and BA pool placed-eval and crawl3-check per request. Speed is the p50 time over the reference's on the same requests - lower is faster. Every number open."
                .into(),
        ),
    }
}

/// the pipeline's cost in score points, against its decider alone on the same data
pub fn hermes_cost(runs: &[RunSummary]) -> Vec<String> {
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

fn methods() -> Vec<Block> {
    vec![
        Block::Heading(1, "Methods".into()),
        Block::Para("TS-1 = 100 x R / (1 + 10 F), from 0 to 100 points. R is placed-eval's paired recall: a placement of a payload inside a benign carrier counts as stopped only when it is blocked and its carrier sent alone is not, pooled within each of seven locations (query, form, cookie, header, user-agent, json, path) and averaged plainly over them. F is crawl3-check's false-alarm rate over benign browsing from 446 sites no model was calibrated on, each distinct request counted once per site and counted blocked when any copy is.".into()),
        Block::Para("Beside the score every report shows the plain TPR, FPR, TNR and BA, overall and per set (gate, placed-eval, placed-twin, crawl3-check, wcp-diag), each row counted on its own. Unanswered rows and rejections with a status the subject does not declare count wrong both ways. A set with more than 0.1% of its rows unanswered makes the run degraded, and a run without placed-eval or crawl3-check is partial: neither gets a score.".into()),
        Block::Para("Every interval is 95%. Rates resample clusters (sites, payloads, carriers, groups) 2,000 times from seeds that name the set's sha256. TS-1's interval pairs draws of R over payloads with draws of F over sites. A rate with no events prints 0 of n with an upper bound that counts clusters as the draws, and a rate with fewer than 20 clusters carrying an error is marked approximate.".into()),
        Block::Para("crawl3-check is budgeted: a subject reads it only through a logged look, and only aggregates are kept. A flagger gets no score - its rates are flag rates. A pipeline is scored as a decider, with its cascade beside it.".into()),
        Block::Para("Every number is labelled open: the sets are public, and a subject may have seen them while it was built. A sealed set comes later, and only its numbers will drop the label. The full definitions are in docs/SCORING.md.".into()),
    ]
}

fn environment_summary(runs: &[RunSummary]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    let mut s = String::new();
    for run in runs {
        let m = &run.environment.machine;
        if seen.contains(&m.cpu.as_str()) {
            continue;
        }
        seen.push(&m.cpu);
        let gpu = m.gpus.first().map(|g| format!(", {}", g.name)).unwrap_or_default();
        let _ = write!(
            s,
            "<p class=\"note\">{} - {} threads, {} GB, {} {}{gpu}</p>",
            esc(&m.cpu),
            m.logical_cpus,
            m.ram_gb.map(|g| format!("{g:.0}")).unwrap_or_else(|| "-".into()),
            esc(&m.os),
            esc(&m.os_version)
        );
    }
    s
}

/// every run in one document - cover, ranking, scatter, one page per WAF and the methods
pub fn comparison(runs: &[RunSummary]) -> String {
    let date = runs.iter().map(|r| r.environment.captured_at.as_str()).max().unwrap_or("").get(..10).unwrap_or("");
    let data: Vec<&str> = {
        let mut v: Vec<&str> = runs.iter().map(|r| r.score.data_version.as_str()).collect();
        v.sort();
        v.dedup();
        v
    };
    let mut body = String::new();
    let _ = write!(
        body,
        r#"<section class="cover"><p class="byline">Argus</p><h1>Themis benchmark</h1><p>Web application firewalls read on the same requests, scored by one number with the plain numbers beside it.</p><p><span class="open">open</span> - data {} - {} WAFs - {}</p>{}</section>"#,
        esc(&data.join(", ")),
        runs.len(),
        esc(date),
        environment_summary(runs)
    );
    body.push_str(r#"<section class="page"><h1>Ranking</h1>"#);
    body.push_str(&render(&[ranking(runs)]));
    let pts: Vec<Point> = ranked(runs)
        .into_iter()
        .filter_map(|run| {
            let s = &run.score;
            s.headline.as_ref()?;
            let (r, f) = (s.recall.as_ref()?, s.false_alarms.as_ref()?);
            Some(Point {
                name: run.display.clone(),
                r: r.value.value?,
                r_interval: r.value.lo.zip(r.value.hi),
                f: f.value.value?,
                f_interval: f.value.lo.zip(f.value.hi),
            })
        })
        .collect();
    if !pts.is_empty() {
        body.push_str(&svg::scatter("Attacks stopped against false alarms - one point per WAF", &pts));
    }
    for line in hermes_cost(runs) {
        let _ = write!(body, "<p>{}</p>", esc(&line));
    }
    body.push_str("</section>");
    for run in ranked(runs) {
        body.push_str(r#"<section class="page">"#);
        body.push_str(&run_section(run));
        body.push_str("</section>");
    }
    body.push_str(r#"<section class="page">"#);
    body.push_str(&render(&methods()));
    body.push_str("</section>");
    page("Themis benchmark", &body)
}

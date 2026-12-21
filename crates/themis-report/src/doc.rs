use themis_core::Role;
use themis_metrics::Rate;
use themis_score::{Score, SetScore, Split, Status};

use crate::RunSummary;
use crate::fmt::{count, figure_pct, hits, key, ms, pace_interval, pace_vs, pct, points, rate, reference_name};
use crate::svg::{self, Bar};

/// one piece of a report - the Markdown and the HTML renderers both read these, so the two never disagree
pub enum Block {
    Heading(u8, String),
    Para(String),
    /// a line that must stand out - the score, or a warning
    Callout(String),
    Table {
        head: Vec<String>,
        rows: Vec<Vec<String>>,
        note: Option<String>,
    },
    Pairs(Vec<(String, String)>),
    /// a two-column table cut into named groups - the environment's
    Groups {
        groups: Vec<(String, Vec<(String, String)>)>,
        note: Option<String>,
    },
    /// a chart for the HTML page - the Markdown shows the table instead, when there is one
    Chart {
        svg: String,
        table: Option<Box<Block>>,
    },
    /// where a printed page turns
    Page,
    /// a table of rates whose cells are shaded by value, the best of each row in bold
    Matrix {
        head: Vec<String>,
        rows: Vec<(String, Vec<Shaded>)>,
        note: Option<String>,
    },
}

/// one matrix cell - its text, the shade (fill and ink) it is drawn in, and whether it is its row's best
#[derive(Clone, Debug, Default)]
pub struct Shaded {
    pub text: String,
    pub fill: Option<(String, &'static str)>,
    pub best: bool,
}

pub fn role_name(r: Role) -> &'static str {
    match r {
        Role::Decider => "decider",
        Role::Flagger => "flagger",
        Role::Pipeline => "pipeline",
    }
}

fn table(head: &[&str], rows: Vec<Vec<String>>) -> Block {
    Block::Table { head: head.iter().map(|h| h.to_string()).collect(), rows, note: None }
}

fn spread(r: &Rate) -> String {
    match &r.spread {
        None => "-".into(),
        Some(s) => {
            let top = s.top5_share.map(|x| format!(", top 5 hold {}", pct(x))).unwrap_or_default();
            format!("{} of {} clusters{top}", count(s.with_error), count(s.clusters))
        }
    }
}

pub fn status_line(s: &Score) -> Option<String> {
    let main: Option<String> = match (s.status, s.subject.role) {
        (_, Role::Flagger) => Some("A flagger gets no Themis score. Its rates are flag rates.".into()),
        (Status::Degraded, _) => Some("Degraded run: placed-eval or crawl3-check has more than 0.1% of its rows unanswered, so there is no Themis score. The plain numbers below are marked degraded.".into()),
        (Status::Partial, _) => Some("Partial run: placed-eval or crawl3-check is missing, so there is no Themis score.".into()),
        (Status::Scored, _) if s.headline.is_none() => Some("No Themis score: R or F has no rows.".into()),
        _ => None,
    };
    let beside = s.degraded_beside();
    let marked = match beside.as_slice() {
        [] => None,
        [one] => Some(format!(
            "{one} has more than 0.1% of its rows unanswered, so its numbers are marked degraded. The Themis score does not read it."
        )),
        many => Some(format!(
            "{} each have more than 0.1% of their rows unanswered, so their numbers are marked degraded. The Themis score reads none of them.",
            many.join(", ")
        )),
    };
    match (main, marked) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    }
}

pub fn speed_text(run: &RunSummary) -> Option<String> {
    let s = run.speed.as_ref()?;
    let r = &s.ratio.p50;
    let interval = r.lo.zip(r.hi).map(|(lo, hi)| format!(" {}", pace_interval(r.value, lo, hi))).unwrap_or_default();
    Some(format!(
        "{}{interval} at p50 - {} against {}",
        pace_vs(r.value, &s.reference),
        ms(s.subject_latency.p50_ms),
        ms(s.reference_latency.p50_ms)
    ))
}

/// the subject line under a title: version, role, data, run and the open label
pub fn byline(run: &RunSummary) -> String {
    let s = &run.score;
    format!(
        "{} {} - {} - data {} - run {} - every number {}",
        s.subject.name,
        s.subject.version,
        role_name(s.subject.role),
        s.data_version,
        run.run_id,
        s.label
    )
}

pub fn headline(run: &RunSummary) -> Vec<Block> {
    let s = &run.score;
    let mut out = Vec::new();
    if run.third_party {
        out.push(Block::Callout("Internal - a third-party product's results, not for publication.".into()));
    }
    match &s.headline {
        Some(h) => {
            out.push(Block::Callout(format!("Themis score TS-1: {} ({})", points(&h.ts), s.label)));
            let mut line = format!(
                "R, the paired recall: {}. F, false alarms with each distinct request counted once per site: {}. 100 (R - F) = {:.1}.",
                s.recall.as_ref().map(|r| figure_pct(&r.value)).unwrap_or_default(),
                s.false_alarms.as_ref().map(|f| rate(&f.value)).unwrap_or_default(),
                h.r_minus_f
            );
            if let Some(n) = &h.note {
                line.push(' ');
                line.push_str(n);
            }
            out.push(Block::Para(line));
        }
        None => {
            if let Some(l) = status_line(s) {
                out.push(Block::Callout(l));
            }
        }
    }
    out.extend(wcp(s));
    out
}

/// a rate, or which rows the set lacks for it - a benign-only set has no attack rows to read a TPR from
fn rate_of(r: &Rate, rows: &str) -> String {
    if r.n == 0 { format!("no {rows} rows") } else { rate(r) }
}

fn plain_row(name: &str, tpr: &Rate, fpr: &Rate, tnr: &Rate, ba: &themis_score::Figure) -> Vec<String> {
    vec![name.to_string(), rate_of(tpr, "attack"), rate_of(fpr, "benign"), rate_of(tnr, "benign"), figure_pct(ba)]
}

pub fn plain(s: &Score) -> Vec<Block> {
    let flags = s.subject.role == Role::Flagger;
    let (t, f) = if flags { ("flag rate on attacks", "flag rate on benign") } else { ("TPR", "FPR") };
    let mut rows = Vec::new();
    if let Some(o) = s.pooled() {
        rows.push(plain_row("overall", &o.tpr, &o.fpr, &o.tnr, &o.ba));
    }
    for set in &s.sets {
        let mut name = set.name.clone();
        if set.answers.degraded {
            name.push_str(" (degraded)");
        }
        rows.push(plain_row(&name, &set.tpr, &set.fpr, &set.tnr, &set.ba));
    }
    let out = vec![
        Block::Heading(2, "Plain numbers".into()),
        Block::Table {
            head: vec!["".into(), t.into(), f.into(), "TNR".into(), "BA".into()],
            rows,
            note: Some(format!(
                "{} Every row counted on its own, never paired, with 95% intervals. Only placed-eval and crawl3-check feed the score. All numbers {}.",
                if s.pooled().is_some() {
                    "overall pools placed-eval and crawl3-check per request."
                } else {
                    "No overall row - it needs both placed-eval and crawl3-check."
                },
                s.label
            )),
        },
    ];
    out
}

/// the WCP block - printed right under the Themis score in every report
pub fn wcp(s: &Score) -> Vec<Block> {
    let w = &s.wcp;
    let mut out = vec![Block::Heading(2, w.title.clone())];
    let (Some(t), Some(v)) = (&w.themis, &w.wcp) else {
        out.push(Block::Para("WCP: not run (--no-wcp).".into()));
        return out;
    };
    if let Some(d) = s.set("wcp-diag").filter(|d| d.answers.degraded) {
        out.push(Block::Callout(format!(
            "Degraded: {} of {} wcp-diag rows unanswered ({}), over the 0.1% limit. The Themis view counts each wrong both ways.",
            count(d.answers.unanswered),
            count(d.rows),
            pct(d.answers.unanswered_share)
        )));
    }
    let opt = |x: Option<f64>| x.map(pct).unwrap_or_else(|| "-".into());
    let (tp, fp) =
        if s.subject.role == Role::Flagger { ("flag rate on attacks", "flag rate on benign") } else { ("TPR", "FPR") };
    out.push(Block::Table {
        head: vec!["view".into(), "BA".into(), tp.into(), "TNR".into(), fp.into()],
        rows: vec![
            vec![
                "Themis view - every row, a rejection wrong both ways".into(),
                figure_pct(&t.ba),
                figure_pct(&t.tpr),
                figure_pct(&t.tnr),
                figure_pct(&t.fpr),
            ],
            vec!["WCP view - answered rows, a rejection is a pass".into(), opt(v.ba), opt(v.tpr), opt(v.tnr), opt(v.fpr)],
        ],
        note: Some(format!(
            "{} attack and {} browsing requests. The Themis view resamples browsing by site and attacks by payload within class, as v10 did. The WCP view leaves out {} unanswered rows and has no interval. Not part of the Themis score. All numbers {}.",
            count(t.attacks),
            count(t.browsing),
            count(v.unanswered),
            s.label
        )),
    });
    out.push(Block::Table {
        head: ["class", "recall", "requests", "payloads"].map(String::from).to_vec(),
        rows: t
            .classes
            .iter()
            .map(|c| vec![c.class.clone(), figure_pct(&c.recall), count(c.requests), count(c.payloads)])
            .collect(),
        note: Some("Recall by attack class on wcp-diag, Themis view, payloads resampled.".into()),
    });
    out
}

pub fn answers(s: &Score) -> Vec<Block> {
    let rows: Vec<Vec<String>> = s
        .sets
        .iter()
        .map(|x| {
            let a = &x.answers;
            let kinds: Vec<String> = a.unanswered_by_kind.iter().map(|(k, v)| format!("{k} {}", count(*v))).collect();
            vec![
                x.name.clone(),
                count(x.rows),
                format!("{} ({})", count(a.unanswered), pct(a.unanswered_share)),
                if kinds.is_empty() { "-".into() } else { kinds.join(", ") },
                count(a.rejected_unresolved),
                count(a.declared_blocks),
            ]
        })
        .collect();
    vec![
        Block::Heading(2, "How the rows ended".into()),
        Block::Table {
            head: ["set", "rows", "unanswered", "by kind", "unresolved rejections", "declared blocks"].map(String::from).to_vec(),
            rows,
            note: Some("Unanswered rows and unresolved rejections count wrong both ways. Over 0.1% unanswered marks a set degraded. Only placed-eval or crawl3-check over it withholds the Themis score.".into()),
        },
    ]
}

pub fn recall(s: &Score) -> Vec<Block> {
    let Some(r) = &s.recall else { return Vec::new() };
    let loc = r.by_location.iter().map(|c| vec![key(&c.key), rate(&c.rate), hits(&c.rate), spread(&c.rate)]).collect();
    let class = r.by_class.iter().map(|c| vec![key(&c.key), rate(&c.rate), hits(&c.rate), spread(&c.rate)]).collect();
    let mut out = vec![
        Block::Heading(2, "R - placed-eval's paired recall".into()),
        Block::Para(format!(
            "A placement counts as stopped only when it is blocked and its carrier sent alone is not. R is the plain mean over the seven locations: {}. Class-balanced R: {}.",
            figure_pct(&r.value),
            figure_pct(&r.class_balanced)
        )),
        table(&["location", "stopped", "placements", "payloads with a miss"], loc),
        table(&["class", "stopped", "placements", "payloads with a miss"], class),
        Block::Pairs(vec![
            ("placements".into(), count(r.placements)),
            ("stopped".into(), count(r.stopped)),
            ("blocked whatever the carrier did".into(), count(r.blocked)),
            ("voided by their carrier".into(), count(r.voided_by_carrier)),
            ("carriers blocked alone".into(), format!("{} of {}", count(r.carriers_blocking_alone), count(r.carriers))),
            ("carrier-free recall".into(), rate(&r.carrier_free)),
            ("worst location".into(), r.worst_location.clone().unwrap_or_else(|| "-".into())),
            ("left out (not counted)".into(), count(r.excluded)),
        ]),
    ];
    if !r.other_locations.is_empty() {
        out.push(Block::Para(format!("Locations outside the seven, left out of R: {}.", r.other_locations.join(", "))));
    }
    out
}

pub fn false_alarms(s: &Score) -> Vec<Block> {
    let Some(f) = &s.false_alarms else { return Vec::new() };
    let mut out = vec![
        Block::Heading(2, "F - crawl3-check's false alarms".into()),
        Block::Pairs(vec![
            ("F, distinct requests per site".into(), rate(&f.value)),
            ("distinct requests with a false alarm".into(), hits(&f.value)),
            ("every request, repeats included".into(), rate(&f.raw)),
            ("sites with a false alarm".into(), format!("{} of {}", count(f.sites_with_false_alarm), count(f.sites))),
            ("sites carrying an error".into(), spread(&f.value)),
        ]),
        Block::Chart {
            svg: {
                let max = f.histogram.iter().map(|b| b.sites).max().unwrap_or(0) as f64;
                let bars: Vec<Bar> = f
                    .histogram
                    .iter()
                    .map(|b| Bar::new(b.label.clone(), b.sites as f64, counted(b.sites, "site")))
                    .collect();
                svg::bars("crawl3-check sites by their own false-alarm rate", &bars, max)
            },
            table: Some(Box::new(table(
                &["sites by their own rate", "sites"],
                f.histogram.iter().map(|b| vec![b.label.clone(), count(b.sites)]).collect(),
            ))),
        },
    ];
    let privacy = "Counts only: no site is named, and no single site's rate or size is printed.".to_string();
    if f.by_party.is_empty() {
        out.push(Block::Para(privacy));
    } else {
        let rows = f.by_party.iter().map(|c| vec![party(&c.key), rate(&c.rate), hits(&c.rate)]).collect();
        out.push(Block::Table {
            head: ["requests", "F", "distinct requests with a false alarm"].map(String::from).to_vec(),
            rows,
            note: Some(privacy),
        });
    }
    out
}

/// crawl3-check's party key - older scores wrote the third-party flag as true or false
fn party(key: &str) -> String {
    match key {
        "true" => "third-party".into(),
        "false" => "first-party".into(),
        k => k.to_string(),
    }
}

/// a split's title in plain words
pub fn split_title(label: &str, by: &str) -> String {
    let what = if label == "attack" { "Attacks" } else { "Benign requests" };
    match by {
        "natives-by-class" => "Attacks sent alone, outside a carrier, by class".into(),
        "third_party" => format!("{what} by party (first or third)"),
        other => format!("{what} by {}", other.replace(['_', '-'], " ")),
    }
}

/// a benign split this long shows only its rows with a false alarm
const LONG_SPLIT: usize = 12;

fn split_table(split: &Split) -> Block {
    let shown = |k: &str| if split.by == "third_party" { party(k) } else { key(k) };
    let row = |c: &themis_score::Cell| vec![shown(&c.key), rate(&c.rate), hits(&c.rate)];
    let what = if split.label == "attack" { "blocked" } else { "false alarms" };
    let title = split_title(&split.label, &split.by);
    if split.label != "attack" && split.cells.len() > LONG_SPLIT {
        let (hit, clean): (Vec<_>, Vec<_>) = split.cells.iter().partition(|c| c.rate.hits > 0);
        return Block::Table {
            head: vec![title, what.into(), "rows".into()],
            rows: hit.into_iter().map(row).collect(),
            note: Some(format!(
                "{} other {}: no false alarm.",
                count(clean.len() as u64),
                plural(clean.len() as u64, &split.by.replace('_', " "))
            )),
        };
    }
    table(&[&title, what, "rows"], split.cells.iter().map(row).collect())
}

/// a count's noun in the right number - "1 site", "2 sites", "1 group", "3 groups"
pub fn plural(n: u64, noun: &str) -> String {
    if n == 1 {
        return noun.to_string();
    }
    match noun {
        "class" => "classes".into(),
        "family" => "families".into(),
        "party" => "parties".into(),
        n if n.ends_with('s') || n.ends_with("sh") || n.ends_with("ch") || n.ends_with('x') => format!("{n}es"),
        n => format!("{n}s"),
    }
}

/// "1 WAF", "3 WAFs", "1,204 requests"
pub fn counted(n: u64, noun: &str) -> String {
    format!("{} {}", count(n), plural(n, noun))
}

pub fn set_detail(set: &SetScore) -> Vec<Block> {
    let mut out = vec![Block::Heading(3, set.name.clone())];
    out.push(Block::Pairs(vec![
        ("rows".into(), format!("{} ({} benign, {} attack)", count(set.rows), count(set.benign), count(set.attack))),
        ("kept".into(), format!("{:?}", set.kept).to_lowercase()),
        ("clusters".into(), set.clusters.clone()),
        ("BA".into(), figure_pct(&set.ba)),
    ]));
    if let Some(m) = &set.family_mean {
        out.push(Block::Para(format!(
            "Attack families each counted the same: {} [{}, {}] over {} families.",
            pct(m.value),
            pct(m.lo),
            pct(m.hi),
            m.strata
        )));
    }
    out.extend(set.splits.iter().map(split_table));
    out
}

pub fn flagger(s: &Score) -> Vec<Block> {
    let Some(c) = &s.flagger else { return Vec::new() };
    let opt = |r: &Option<Rate>| r.as_ref().map(rate).unwrap_or_else(|| "-".into());
    let mut out = vec![
        Block::Heading(2, "Flagger figures".into()),
        Block::Pairs(vec![
            ("placements let through".into(), opt(&c.let_through)),
            ("natives let through".into(), opt(&c.natives_let_through)),
            ("crawl3-check requests forwarded".into(), opt(&c.forwarded)),
            ("crawl3-check distinct requests forwarded".into(), opt(&c.forwarded_distinct)),
            ("carriers forwarded".into(), opt(&c.carriers_forwarded)),
        ]),
    ];
    let cells = |v: &[themis_score::Cell]| v.iter().map(|x| vec![key(&x.key), rate(&x.rate), hits(&x.rate)]).collect();
    if !c.let_through_by_location.is_empty() {
        out.push(table(&["location", "let through", "placements"], cells(&c.let_through_by_location)));
    }
    if !c.let_through_by_class.is_empty() {
        out.push(table(&["class", "let through", "placements"], cells(&c.let_through_by_class)));
    }
    out
}

pub fn pipeline(s: &Score) -> Vec<Block> {
    let Some(p) = &s.pipeline else { return Vec::new() };
    let mut out = vec![Block::Heading(2, "Pipeline".into())];
    if let Some(c) = &p.components {
        out.push(Block::Para(format!(
            "Flagger {} {}, decider {} {}.",
            c.flagger.name, c.flagger.version, c.decider.name, c.decider.version
        )));
    }
    if let Some(b) = &p.breakdown {
        let share = |c: &themis_metrics::Counts| {
            if c.n == 0 {
                "-".to_string()
            } else {
                format!("{} ({} of {})", pct(c.hits as f64 / c.n as f64), count(c.hits), count(c.n))
            }
        };
        out.push(Block::Pairs(vec![
            ("forwarded to the decider".into(), share(&b.forwarded)),
            ("benign rows forwarded".into(), share(&b.forwarded_benign)),
            ("attacks the flagger missed".into(), share(&b.flagger_misses)),
            ("flagged benign rows the decider saved".into(), share(&b.decider_saves)),
            ("flagged attacks the decider let through".into(), share(&b.decider_misses)),
        ]));
    }
    out
}

pub fn speed(run: &RunSummary) -> Vec<Block> {
    let Some(sp) = &run.speed else { return Vec::new() };
    let mut pairs = vec![
        (
            "subject p50 / mean / p99".into(),
            format!(
                "{} / {} / {}",
                ms(sp.subject_latency.p50_ms),
                ms(sp.subject_latency.mean_ms),
                ms(sp.subject_latency.p99_ms)
            ),
        ),
        (
            format!("{} p50 / mean / p99", reference_name(&sp.reference)),
            format!(
                "{} / {} / {}",
                ms(sp.reference_latency.p50_ms),
                ms(sp.reference_latency.mean_ms),
                ms(sp.reference_latency.p99_ms)
            ),
        ),
        (format!("against {}", reference_name(&sp.reference)), speed_text(run).unwrap_or_default()),
        ("machine".into(), sp.machine.clone()),
        ("suite".into(), format!("{} ({} requests, {})", sp.suite, count(sp.subject_latency.requests), sp.kind)),
    ];
    let mut notes: Vec<String> = Vec::new();
    if !sp.headline {
        notes.push("not a headline reading".into());
    }
    notes.extend(sp.notes.iter().cloned());
    if !notes.is_empty() {
        pairs.push(("note".into(), notes.join("; ")));
    }
    vec![Block::Heading(2, "Speed".into()), Block::Pairs(pairs)]
}

/// a sha256 or commit inside any text, cut to its first 12 hex characters
pub fn short_hashes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 {
            out.push_str(&run[..12]);
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// a JSON value as rows of readable keys - nested objects join their keys with a space
fn flatten(prefix: &str, v: &serde_json::Value, out: &mut Vec<(String, String)>) {
    use serde_json::Value;
    let key =
        |k: &str| if prefix.is_empty() { k.replace('_', " ") } else { format!("{prefix} {}", k.replace('_', " ")) };
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                flatten(&key(k), x, out);
            }
        }
        Value::Object(_) => {}
        Value::Array(a) => {
            let items: Vec<String> =
                a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string)).collect();
            out.push((prefix.to_string(), short_hashes(&items.join(", "))));
        }
        Value::String(t) => out.push((prefix.to_string(), short_hashes(t))),
        Value::Null => out.push((prefix.to_string(), "-".into())),
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

/// what a server said about itself at /info, cut to the rows that tell two servings apart - run.json keeps every key
fn live_rows(j: &serde_json::Value) -> Vec<(String, String)> {
    use serde_json::Value;
    let get = |path: &str| -> Option<String> {
        let mut v = j;
        for p in path.split('.') {
            v = v.get(p)?;
        }
        match v {
            Value::Null => None,
            Value::String(s) if s.is_empty() => None,
            Value::String(s) => Some(short_hashes(s)),
            Value::Bool(b) => Some(b.to_string()),
            x => Some(x.to_string()),
        }
    };
    let join = |parts: &[(&str, &str)]| -> Option<String> {
        let v: Vec<String> = parts
            .iter()
            .filter_map(|(label, path)| get(path).map(|x| if label.is_empty() { x } else { format!("{label} {x}") }))
            .collect();
        (!v.is_empty()).then(|| v.join(", "))
    };
    let memo = get("memo").map(|m| if m == "true" { "memo on".to_string() } else { "memo off".to_string() });
    let device = join(&[("", "device"), ("", "gpu"), ("", "dtype"), ("threads", "threads")])
        .map(|d| memo.as_ref().map_or(d.clone(), |m| format!("{d}, {m}")));
    let engine = join(&[("release", "release"), ("engine commit", "engine_commit")]).map(|e| {
        match get("engine_dirty").as_deref() {
            Some("true") => format!("{e}, uncommitted changes"),
            Some("false") => format!("{e}, clean"),
            _ => e,
        }
    });
    let rows = [
        ("live device", device),
        (
            "live software",
            join(&[
                ("python", "python"),
                ("torch", "torch"),
                ("CUDA", "cuda"),
                ("transformers", "transformers"),
                ("tokenizers", "tokenizers"),
            ]),
        ),
        ("live engine", engine),
        ("live rule", join(&[("", "rule.name"), ("threshold", "threshold"), ("skip", "skip")])),
        ("live batching", join(&[("", "batching"), ("batch size", "batch_size"), ("forward", "runtime.forward")])),
        (
            "live server",
            join(&[("", "server"), ("started", "started_at")]).map(|v| {
                match j.get("ready_s").and_then(|x| x.as_f64()) {
                    Some(r) => format!("{v}, ready after {r:.0} s"),
                    None => v,
                }
            }),
        ),
    ];
    rows.into_iter().filter_map(|(k, v)| v.map(|v| (k.to_string(), v))).collect()
}

fn quiet_gate(q: &serde_json::Value) -> String {
    let num = |k: &str| q.get(k).and_then(|v| v.as_f64());
    let reasons: Vec<&str> = q
        .get("reasons")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let mut parts =
        vec![if reasons.is_empty() { "quiet".to_string() } else { format!("busy - {}", reasons.join(", ")) }];
    if let (Some(b), Some(n)) = (num("busy_cores"), num("logical_cpus")) {
        let over = num("window_ms").map(|w| format!(" over {:.1} s", w / 1000.0)).unwrap_or_default();
        parts.push(format!("{b:.1} of {n:.0} cores busy{over}"));
    }
    if let Some(l) = q.get("load_avg").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_f64()) {
        parts.push(format!("load {l:.2}"));
    }
    if let Some(m) = num("memory_load_pct") {
        parts.push(format!("memory {m:.0}% in use"));
    }
    parts.join(", ")
}

fn minutes(from: &str, to: &str) -> Option<String> {
    let a = chrono::DateTime::parse_from_rfc3339(from).ok()?;
    let b = chrono::DateTime::parse_from_rfc3339(to).ok()?;
    let m = (b - a).num_seconds() as f64 / 60.0;
    Some(if m < 1.0 { "under a minute".into() } else { format!("{m:.0} min") })
}

/// the environment as short groups - machine, software, run, then each subject - with every hash cut to 12
/// characters; run.json keeps the full record
pub fn environment(run: &RunSummary) -> Vec<Block> {
    let e = &run.environment;
    let m = &e.machine;
    let r = &run.run;
    let mut machine = vec![
        (
            "OS".to_string(),
            format!(
                "{}{} ({})",
                if m.os_version.is_empty() { m.os.clone() } else { m.os_version.clone() },
                m.os_build.as_ref().map(|b| format!(", build {b}")).unwrap_or_default(),
                m.arch
            ),
        ),
        ("CPU".into(), {
            let cores = m.physical_cores.map(|c| format!("{c} cores, ")).unwrap_or_default();
            format!("{} - {cores}{} threads", m.cpu, m.logical_cpus)
        }),
        ("RAM".into(), m.ram_gb.map(|g| format!("{g:.0} GB")).unwrap_or_else(|| "-".into())),
    ];
    for g in &m.gpus {
        let mut v = g.name.clone();
        if let Some(mb) = g.memory_mb {
            v.push_str(&format!(", {:.0} GB", mb as f64 / 1024.0));
        }
        if let Some(d) = &g.driver {
            v.push_str(&format!(", driver {d}"));
        }
        if let Some(c) = &g.cuda {
            v.push_str(&format!(", CUDA {c}"));
        }
        machine.push(("GPU".into(), v));
    }
    if let Some(p) = &m.power {
        let plan = p.split(" (").next().unwrap_or(p);
        machine.push(("power plan".into(), plan.to_string()));
    }
    for (k, v) in &m.extra {
        machine.push((k.replace('_', " "), short_hashes(v)));
    }
    if let Some(q) = &e.quiet_gate {
        machine.push(("quiet gate".into(), quiet_gate(q)));
    }
    let mut software = vec![(
        "Themis".to_string(),
        format!(
            "{}{}",
            e.themis_version,
            e.themis_commit.as_ref().map(|c| format!(" at {}", short_hashes(c))).unwrap_or_default()
        ),
    )];
    for (k, v) in &e.tools {
        software.push((k.clone(), short_hashes(v)));
    }
    let mut data = run.score.data_version.clone();
    if !r.data_manifest_sha256.is_empty() {
        data.push_str(&format!(", manifest {}", short_hashes(&r.data_manifest_sha256)));
    }
    software.push(("data".into(), data));
    let mut groups = vec![("Machine".to_string(), machine), ("Software".to_string(), software)];
    if !r.runner.is_empty() {
        let mut rows = vec![
            ("runner".to_string(), r.runner.clone()),
            ("folder".into(), r.path.clone()),
            (
                "started - finished".into(),
                format!(
                    "{} - {}{}",
                    r.started,
                    r.finished,
                    minutes(&r.started, &r.finished).map(|m| format!(" ({m})")).unwrap_or_default()
                ),
            ),
            ("status".into(), r.status.clone()),
            ("transport".into(), r.transport.clone()),
            ("sets read".into(), r.sets_read.join(", ")),
            ("WCP".into(), if r.wcp == "run" { "run".into() } else { "not run (--no-wcp)".into() }),
        ];
        if let Some(w) = r.workers {
            rows.push(("concurrency".into(), format!("{w} workers")));
        }
        if !r.timeouts.is_empty() {
            rows.push(("timeout".into(), crate::fmt::timeouts(&r.timeouts)));
        }
        match r.hosts.as_slice() {
            [] => {}
            [(_, h)] => rows.push(("Host sent".into(), format!("{h} - on rows without their own"))),
            many => rows.push((
                "Host sent".into(),
                format!(
                    "{} - on rows without their own",
                    many.iter().map(|(n, h)| format!("{n} {h}")).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
        if r.allow_dirty {
            rows.push(("build".into(), "uncommitted changes, run under --allow-dirty - not an official run".into()));
        }
        groups.push(("Run".to_string(), rows));
    }
    for sub in &e.subjects {
        let mut rows =
            vec![("version".to_string(), sub.version.clone()), ("manifest".into(), short_hashes(&sub.manifest_sha256))];
        for (k, v) in &sub.facts {
            match serde_json::from_str::<serde_json::Value>(v) {
                Ok(j) if j.is_object() && k == "live_info" => rows.extend(live_rows(&j)),
                Ok(j) if j.is_object() => flatten(&k.replace('_', " "), &j, &mut rows),
                _ => rows.push((k.replace('_', " "), short_hashes(v))),
            }
        }
        groups.push((format!("Subject - {}", sub.name), rows));
    }
    vec![
        Block::Heading(2, "Environment".into()),
        Block::Groups {
            groups,
            note: Some(
                "Hashes show their first 12 hex characters, and a server's live /info is cut to the rows that tell two servings apart. The run folder's run.json keeps the full record.".into(),
            ),
        },
    ]
}

/// the score's notes, then run.json's own
pub fn notes(run: &RunSummary) -> Vec<Block> {
    let mut all: Vec<String> = Vec::new();
    for n in run.score.notes.iter().chain(&run.run.notes) {
        if !all.contains(n) {
            all.push(n.clone());
        }
    }
    if all.is_empty() {
        return Vec::new();
    }
    vec![
        Block::Heading(2, "Notes".into()),
        Block::Table { head: vec!["note".into()], rows: all.into_iter().map(|n| vec![n]).collect(), note: None },
    ]
}

pub fn kept(s: &Score) -> Vec<Block> {
    if s.stored.is_empty() {
        return Vec::new();
    }
    let rows = s
        .stored
        .iter()
        .map(|b| {
            let joint = match &b.joint {
                Some(j) if j.ts.is_some() => "TS-1 interval kept",
                Some(_) => "no TS-1 interval",
                None => "-",
            };
            vec![
                b.set.clone(),
                format!("{:?}", b.class).to_lowercase(),
                b.decisions_sha256.chars().take(16).collect(),
                joint.to_string(),
            ]
        })
        .collect();
    vec![
        Block::Heading(2, "Budgeted sets".into()),
        Block::Table {
            head: ["set", "class", "decisions sha256", "joint"].map(String::from).to_vec(),
            rows,
            note: Some("Read through a logged look. Only aggregates and the decisions' sha256 are kept.".into()),
        },
    ]
}

/// the score card - the score, the plain numbers and speed
pub fn card(run: &RunSummary) -> Vec<Block> {
    let mut out = headline(run);
    out.extend(plain(&run.score));
    if let (Some(t), Some(sp)) = (speed_text(run), &run.speed) {
        out.push(Block::Para(format!("Speed: {t} - on {}.", sp.machine)));
    }
    out.extend(notes(run));
    out
}

/// everything a run's score holds
pub fn detail(run: &RunSummary) -> Vec<Block> {
    let mut out = headline(run);
    out.extend(detail_body(run));
    out
}

/// everything after the headline - the HTML page shows the headline as its first screen instead
pub fn detail_body(run: &RunSummary) -> Vec<Block> {
    let s = &run.score;
    let mut out = Vec::new();
    if let Some(n) = s.headline.as_ref().and_then(|h| h.note.as_ref()) {
        out.push(Block::Para(n.clone()));
    }
    if let Some(l) = status_line(s) {
        out.push(Block::Callout(l));
    }
    out.extend(plain(s));
    out.extend(recall(s));
    out.extend(false_alarms(s));
    out.extend(flagger(s));
    out.extend(pipeline(s));
    out.extend(speed(run));
    out.extend(answers(s));
    out.push(Block::Heading(2, "Each set".into()));
    for set in &s.sets {
        out.extend(set_detail(set));
    }
    out.extend(kept(s));
    out.extend(notes(run));
    out.extend(environment(run));
    out
}

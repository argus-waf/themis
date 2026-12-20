use themis_core::Role;
use themis_metrics::Rate;
use themis_score::{Score, SetScore, Split, Status};

use crate::RunSummary;
use crate::fmt::{count, figure_pct, hits, ms, pct, points, rate, rate_short};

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
    match (s.status, s.subject.role) {
        (_, Role::Flagger) => Some("A flagger gets no Themis score. Its rates are flag rates.".into()),
        (Status::Degraded, _) => Some("Degraded run: a set has more than 0.1% of its rows unanswered, so there is no Themis score. The plain numbers below are marked degraded.".into()),
        (Status::Partial, _) => Some("Partial run: placed-eval or crawl3-check is missing, so there is no Themis score.".into()),
        (Status::Scored, _) if s.headline.is_none() => Some("No Themis score: R or F has no rows.".into()),
        _ => None,
    }
}

pub fn speed_text(run: &RunSummary) -> Option<String> {
    let s = run.speed.as_ref()?;
    let r = &s.ratio.p50;
    let interval = r.lo.zip(r.hi).map(|(lo, hi)| format!(" [{lo:.2}, {hi:.2}]")).unwrap_or_default();
    Some(format!(
        "p50 {} against {} for {} - {:.2}x{interval} on {}",
        ms(s.subject_latency.p50_ms),
        ms(s.reference_latency.p50_ms),
        s.reference,
        r.value,
        s.machine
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

fn plain_row(name: &str, tpr: &Rate, fpr: &Rate, tnr: &Rate, ba: &themis_score::Figure) -> Vec<String> {
    vec![name.to_string(), rate(tpr), rate(fpr), rate(tnr), figure_pct(ba)]
}

pub fn plain(s: &Score) -> Vec<Block> {
    let flags = s.subject.role == Role::Flagger;
    let (t, f) = if flags { ("flag rate on attacks", "flag rate on benign") } else { ("TPR", "FPR") };
    let mut rows = Vec::new();
    if let Some(o) = &s.overall {
        rows.push(plain_row(&format!("overall ({})", o.sets.join(" + ")), &o.tpr, &o.fpr, &o.tnr, &o.ba));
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
                "Every row counted on its own, never paired, with 95% intervals. Only placed-eval and crawl3-check feed the score. All numbers {}.",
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
            note: Some("Unanswered rows and unresolved rejections count wrong both ways. Over 0.1% unanswered in a set makes the run degraded.".into()),
        },
    ]
}

pub fn recall(s: &Score) -> Vec<Block> {
    let Some(r) = &s.recall else { return Vec::new() };
    let loc =
        r.by_location.iter().map(|c| vec![c.key.clone(), rate(&c.rate), hits(&c.rate), spread(&c.rate)]).collect();
    let class = r.by_class.iter().map(|c| vec![c.key.clone(), rate(&c.rate), hits(&c.rate), spread(&c.rate)]).collect();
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
        table(
            &["sites by their own rate", "sites"],
            f.histogram.iter().map(|b| vec![b.label.clone(), count(b.sites)]).collect(),
        ),
    ];
    if !f.by_party.is_empty() {
        let rows = f
            .by_party
            .iter()
            .map(|c| {
                vec![
                    if c.key == "true" { "third-party" } else { "first-party" }.to_string(),
                    rate(&c.rate),
                    hits(&c.rate),
                ]
            })
            .collect();
        out.push(table(&["requests", "F", "distinct"], rows));
    }
    out.push(Block::Para("Counts only: no site is named, and no single site's rate or size is printed.".into()));
    out
}

fn split_table(split: &Split) -> Block {
    let rows = split.cells.iter().map(|c| vec![c.key.clone(), rate(&c.rate), hits(&c.rate)]).collect();
    let what = if split.label == "attack" { "blocked of attacks" } else { "blocked of benign" };
    table(&[&format!("{} by {}", split.label, split.by.replace('_', " ")), what, "rows"], rows)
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
    let cells =
        |v: &[themis_score::Cell]| v.iter().map(|x| vec![x.key.clone(), rate(&x.rate), hits(&x.rate)]).collect();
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
            format!("{} p50 / mean / p99", sp.reference),
            format!(
                "{} / {} / {}",
                ms(sp.reference_latency.p50_ms),
                ms(sp.reference_latency.mean_ms),
                ms(sp.reference_latency.p99_ms)
            ),
        ),
        (format!("ratio to {}", sp.reference), speed_text(run).unwrap_or_default()),
        ("machine".into(), sp.machine.clone()),
        ("suite".into(), format!("{} ({} requests, {})", sp.suite, count(sp.subject_latency.requests), sp.kind)),
    ];
    if !sp.headline {
        pairs.push(("note".into(), "not a headline reading - see the notes".into()));
    }
    let mut out = vec![Block::Heading(2, "Speed".into()), Block::Pairs(pairs)];
    if !sp.notes.is_empty() {
        out.push(Block::Para(sp.notes.join(" ")));
    }
    out
}

pub fn environment(run: &RunSummary) -> Vec<Block> {
    let e = &run.environment;
    let m = &e.machine;
    let mut pairs = vec![
        ("captured".to_string(), e.captured_at.clone()),
        ("CPU".into(), {
            let cores = m.physical_cores.map(|c| format!("{c} cores, ")).unwrap_or_default();
            format!("{} ({cores}{} threads)", m.cpu, m.logical_cpus)
        }),
        ("RAM".into(), m.ram_gb.map(|g| format!("{g:.0} GB")).unwrap_or_else(|| "-".into())),
        (
            "OS".into(),
            format!(
                "{} {}{} ({})",
                m.os,
                m.os_version,
                m.os_build.as_ref().map(|b| format!(" build {b}")).unwrap_or_default(),
                m.arch
            ),
        ),
    ];
    for g in &m.gpus {
        let mut v = g.name.clone();
        if let Some(d) = &g.driver {
            v.push_str(&format!(", driver {d}"));
        }
        if let Some(c) = &g.cuda {
            v.push_str(&format!(", CUDA {c}"));
        }
        pairs.push(("GPU".into(), v));
    }
    if let Some(p) = &m.power {
        pairs.push(("power plan".into(), p.clone()));
    }
    if let Some(q) = &e.quiet_gate {
        let passed = q.get("passed").and_then(|v| v.as_bool()).map(|b| if b { "passed" } else { "failed" });
        pairs.push(("quiet gate".into(), passed.map(str::to_string).unwrap_or_else(|| q.to_string())));
    }
    for (k, v) in &m.extra {
        pairs.push((k.clone(), v.clone()));
    }
    for (k, v) in &e.tools {
        pairs.push((k.clone(), v.clone()));
    }
    pairs.push((
        "Themis".into(),
        format!("{}{}", e.themis_version, e.themis_commit.as_ref().map(|c| format!(" at {c}")).unwrap_or_default()),
    ));
    for s in &e.subjects {
        pairs.push((format!("{} {} manifest", s.name, s.version), s.manifest_sha256.clone()));
        for (k, v) in &s.facts {
            pairs.push((format!("{} {k}", s.name), v.clone()));
        }
    }
    vec![Block::Heading(2, "Environment".into()), Block::Pairs(pairs)]
}

pub fn notes(s: &Score) -> Vec<Block> {
    if s.notes.is_empty() {
        return Vec::new();
    }
    vec![
        Block::Heading(2, "Notes".into()),
        Block::Table { head: vec!["note".into()], rows: s.notes.iter().map(|n| vec![n.clone()]).collect(), note: None },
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
    if let Some(t) = speed_text(run) {
        out.push(Block::Para(format!("Speed: {t}.")));
    }
    out.extend(notes(&run.score));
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
    out.extend(notes(s));
    out.extend(environment(run));
    out
}

pub fn rate_or_dash(r: Option<&Rate>) -> String {
    r.map(rate_short).unwrap_or_else(|| "-".into())
}

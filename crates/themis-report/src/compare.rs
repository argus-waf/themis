//! the stacked comparison - every WAF of a lineup on the same pages, read only from stored runs, with what makes two
//! rows unlike said in plain words beside them

use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};
use themis_core::Role;
use themis_metrics::Rate;
use themis_score::{Figure, SetScore, Status};

use crate::RunSummary;
use crate::doc::{Block, Shaded, counted, short_hashes};
use crate::fmt::{figure_pct, ms, pace, pace_interval, pace_vs, pct, points, rate_short, reference_name};
use crate::html::{self, esc};
use crate::svg::{self, Bar, Dot, Point, Wing};

/// the validated categorical order - a group keeps its place in the lineup, so its color never moves when a run
/// lands or a WAF is left out
pub const PALETTE: [&str; 10] =
    ["#00897b", "#257de0", "#f47230", "#6a4ce2", "#f2a600", "#ee7fac", "#008a17", "#ec4647", "#00b894", "#b8651b"];
const NEUTRAL: &str = "#8a857c";
const INK: &str = "#1d1c1a";
/// the sets every complete run reads, in the order the matrices print them
pub const OPEN_SETS: [&str; 4] = ["placed-eval", "crawl3-check", "gate", "placed-twin"];
const WCP_SET: &str = "wcp-diag";
/// a matrix wider than this many WAFs is cut into tables of this width, so A4 portrait still holds it
pub const COLUMNS: usize = 8;

/// one slot of the comparison - a WAF of the lineup, with its run when one is stored
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub waf: String,
    pub group: String,
    /// the name printed on the page
    pub label: String,
    #[serde(default)]
    pub note: String,
    /// the run the lineup or --waf pinned, by its folder name
    #[serde(default)]
    pub pinned: Option<String>,
    #[serde(skip)]
    pub run: Option<RunSummary>,
    /// what makes this row unlike the others, in plain words
    #[serde(default)]
    pub flags: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PublishedWaf {
    pub name: String,
    pub tpr: f64,
    pub tnr: f64,
    pub ba: f64,
}

/// the WCP authors' own published table - never run by Themis, so it is shown beside and never ranked with ours
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Published {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_commit: String,
    #[serde(default)]
    pub edition: String,
    pub wafs: Vec<PublishedWaf>,
}

pub struct Comparison {
    /// the lineup's groups in order - a group's color is its place here
    pub groups: Vec<String>,
    pub entries: Vec<Entry>,
    pub published: Option<Published>,
    /// the day the comparison was written
    pub generated: String,
}

/// `n` columns cut into the fewest tables of at most `max`, as even as they go - 9 is 5 and 4, never 8 and 1
pub fn balanced(n: usize, max: usize) -> Vec<(usize, usize)> {
    let parts = n.div_ceil(max.max(1)).max(1);
    let (base, extra) = (n / parts, n % parts);
    let mut start = 0;
    (0..parts)
        .map(|i| {
            let len = base + usize::from(i < extra);
            let cut = (start, len);
            start += len;
            cut
        })
        .collect()
}

/// the headline's speed cell - against CRS PL1 it needs no name, against any other reference it says which
/// the WAF every speed column is read against - its own row says so rather than showing no reading
const SPEED_REFERENCE: &str = "crs-pl1";
/// the subjects Argus builds - every other family is an outside WAF
const ARGUS_FAMILY: [&str; 4] = ["argus", "argus-served", "titan", "hermes"];

fn speed_cell(e: &Entry, r: &RunSummary) -> String {
    match &r.speed {
        None if e.waf == SPEED_REFERENCE => "reference".into(),
        None => "-".into(),
        Some(sp) if reference_name(&sp.reference) == "CRS PL1" => pace(sp.ratio.p50.value),
        Some(sp) => pace_vs(sp.ratio.p50.value, &sp.reference),
    }
}

fn most_common<'a>(values: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    for v in values.filter(|v| !v.is_empty()) {
        *n.entry(v).or_default() += 1;
    }
    n.into_iter().max_by_key(|(_, c)| *c).map(|(v, _)| v)
}

/// a run's start as a utc date and minute that never wraps - "2026-12-20 22:01Z"
fn started(at: &str) -> String {
    match at.get(..16) {
        _ if at.is_empty() => "-".into(),
        Some(t) if at.ends_with('Z') => unbroken(&format!("{}Z", t.replacen('T', " ", 1))),
        _ => unbroken(at),
    }
}

/// no line break inside - word joiners hold every hyphen and the space turns non-breaking
fn unbroken(text: &str) -> String {
    text.replace('-', "\u{2060}-\u{2060}").replace(' ', "\u{a0}")
}

/// a folder path that breaks only after a slash
fn breaks_at_slash(path: &str) -> String {
    path.split('/').map(unbroken).collect::<Vec<_>>().join("/\u{200b}")
}

/// "Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz" as "Intel Core i7-8700K"
fn short_cpu(cpu: &str) -> String {
    let cpu = cpu.replace("(R)", "").replace("(TM)", "");
    let cut = cpu.find(" CPU").or_else(|| cpu.find(" @")).unwrap_or(cpu.len());
    cpu[..cut].split_whitespace().collect::<Vec<_>>().join(" ")
}

fn short_gpu(gpu: &str) -> String {
    gpu.replace("NVIDIA ", "").replace("GeForce ", "").trim().to_string()
}

/// a speed reading's machine line cut to its processor and graphics card
pub(crate) fn short_machine(machine: &str) -> String {
    let mut parts = machine.split(", ");
    let cpu = short_cpu(parts.next().unwrap_or(machine));
    let gpu = parts.find(|p| ["NVIDIA", "GeForce", "Radeon", "GPU"].iter().any(|k| p.contains(k))).map(short_gpu);
    std::iter::once(cpu).chain(gpu).collect::<Vec<_>>().join(", ")
}

/// a published WAF's name short enough to sit beside its dot - "open-appsec critical", "ModSecurity CRS"
pub(crate) fn short_name(name: &str) -> String {
    let setting = name.rsplit(" - ").next().and_then(|t| t.split_whitespace().next()).unwrap_or("").to_lowercase();
    if name.contains("ModSecurity") && name.contains("CRS") {
        return "ModSecurity CRS".into();
    }
    let product = if name.contains("open-appsec") { "open-appsec" } else { name.split(" - ").next().unwrap_or(name) };
    if setting.is_empty() || !name.contains(" - ") { product.to_string() } else { format!("{product} {setting}") }
}

fn has_set(run: &RunSummary, name: &str) -> bool {
    run.score.set(name).is_some() || run.score.stored.iter().any(|b| b.set == name)
}

fn set_of<'a>(run: &'a RunSummary, name: &str) -> Option<&'a SetScore> {
    run.score.set(name).or_else(|| run.score.stored.iter().find(|b| b.set == name).map(|b| &b.numbers))
}

/// each entry's comparability flags, against what most of the stored runs share
pub fn flag(entries: &mut [Entry]) {
    let runs: Vec<&RunSummary> = entries.iter().filter_map(|e| e.run.as_ref()).collect();
    let manifest = most_common(runs.iter().map(|r| r.run.data_manifest_sha256.as_str())).map(str::to_string);
    let data = most_common(runs.iter().map(|r| r.score.data_version.as_str())).map(str::to_string);
    let scorer = most_common(runs.iter().map(|r| r.score.themis_version.as_str())).map(str::to_string);
    let formula = most_common(runs.iter().map(|r| r.score.formula.id.as_str())).map(str::to_string);
    let label = most_common(runs.iter().map(|r| r.score.label.as_str())).map(str::to_string);
    for e in entries.iter_mut() {
        let Some(r) = &e.run else {
            e.flags = Vec::new();
            continue;
        };
        let s = &r.score;
        let mut f = Vec::new();
        match s.status {
            Status::Degraded => f.push(
                "degraded - placed-eval or crawl3-check has over 0.1% of its rows unanswered, so no score".to_string(),
            ),
            Status::Partial => f.push("partial - placed-eval or crawl3-check is missing, so no score".to_string()),
            _ => {}
        }
        if data.as_deref().is_some_and(|d| d != s.data_version) {
            f.push(format!("other data version - {}", s.data_version));
        } else if manifest
            .as_deref()
            .is_some_and(|m| !r.run.data_manifest_sha256.is_empty() && m != r.run.data_manifest_sha256)
        {
            f.push(format!("other data manifest - {}", short_hashes(&r.run.data_manifest_sha256)));
        }
        if scorer.as_deref().is_some_and(|v| v != s.themis_version)
            || formula.as_deref().is_some_and(|v| v != s.formula.id)
        {
            f.push(format!("scored by Themis {} with {}", s.themis_version, s.formula.id));
        }
        if r.run.allow_dirty {
            f.push("built from uncommitted code (--allow-dirty) - not an official run".into());
        }
        let beside = s.degraded_beside();
        if !beside.is_empty() {
            f.push(format!(
                "{} degraded - over 0.1% of its rows unanswered, marked on its rows, the score stands",
                beside.join(" and ")
            ));
        }
        let missing: Vec<&str> = OPEN_SETS.iter().copied().filter(|n| !has_set(r, n)).collect();
        if !missing.is_empty() {
            f.push(format!("{} not read", missing.join(", ")));
        }
        if !has_set(r, WCP_SET) && s.wcp.themis.is_none() {
            f.push("WCP not run".into());
        }
        if s.headline.as_ref().is_some_and(|h| h.ts.approximate) {
            f.push("approximate TS-1 interval - fewer than 20 clusters carry an error".into());
        }
        let off: BTreeMap<u64, Vec<String>> = r
            .run
            .timeouts
            .iter()
            .filter(|(t, _)| **t != crate::DEFAULT_TIMEOUT_S)
            .map(|(t, v)| (*t, v.clone()))
            .collect();
        if !off.is_empty() {
            let all = off.len() == r.run.timeouts.len();
            let each: Vec<String> = off
                .iter()
                .map(|(t, sets)| if all { format!("{t} s") } else { format!("{t} s on {}", sets.join(", ")) })
                .collect();
            f.push(format!(
                "timeout {} per request, not the default {} s",
                each.join(" and "),
                crate::DEFAULT_TIMEOUT_S
            ));
        }
        if label.as_deref().is_some_and(|l| l != s.label) {
            f.push(format!("labelled {}", s.label));
        }
        if r.speed.as_ref().is_some_and(|sp| sp.allow_dirty) {
            f.push("speed timed by uncommitted code (--allow-dirty)".into());
        }
        if let Some(sp) = &r.speed
            && !sp.headline
        {
            let mut why = Vec::new();
            if sp.busy {
                why.push("busy machine");
            }
            if sp.cache_suspected {
                why.push("cache suspected");
            }
            if sp.translated {
                why.push("translated binary");
            }
            if !sp.one_core {
                let on = if s.subject.version.contains("cuda") { " on the GPU" } else { "" };
                f.push(format!("speed timed as served{on} - {} on one core", reference_name(&sp.reference)));
            } else if why.is_empty() {
                why.push("see its notes");
            }
            if !why.is_empty() {
                f.push(format!("speed not a headline reading - {}", why.join(", ")));
            }
        }
        e.flags = f;
    }
}

/// a rate where higher is better, shaded by its misses on a log scale so 99% and 99.9% look apart
fn shade_up(v: f64) -> f64 {
    (-(1.0 - v).max(1e-4).log10() / 3.0).clamp(0.0, 1.0)
}

/// a rate where lower is better - 0.01% is light, 10% is dark
fn shade_down(v: f64) -> f64 {
    if v <= 0.0 {
        return 0.0;
    }
    ((v.max(1e-5).log10() + 4.0) / 3.0).clamp(0.0, 1.0)
}

fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> String {
    let m = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t).round() as u8;
    format!("#{:02x}{:02x}{:02x}", m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

fn fill(t: f64, up: bool) -> (String, &'static str) {
    let (light, dark) =
        if up { ((0xee, 0xf4, 0xf2), (0x1f, 0x5a, 0x55)) } else { ((0xfb, 0xf1, 0xe7), (0x8f, 0x3f, 0x0f)) };
    (mix(light, dark, t), if t > 0.55 { "#ffffff" } else { INK })
}

impl Comparison {
    pub fn new(groups: Vec<String>, mut entries: Vec<Entry>, published: Option<Published>, generated: String) -> Self {
        flag(&mut entries);
        Comparison { groups, entries, published, generated }
    }

    pub fn color(&self, e: &Entry) -> String {
        self.groups
            .iter()
            .position(|g| g == &e.group)
            .and_then(|i| PALETTE.get(i))
            .map_or_else(|| NEUTRAL.to_string(), |c| c.to_string())
    }

    /// entries with a stored run, in lineup order
    pub fn ran(&self) -> Vec<&Entry> {
        self.entries.iter().filter(|e| e.run.is_some()).collect()
    }

    fn deciders(&self) -> Vec<(&Entry, &RunSummary)> {
        self.entries
            .iter()
            .filter_map(|e| e.run.as_ref().map(|r| (e, r)))
            .filter(|(_, r)| r.score.subject.role != Role::Flagger)
            .collect()
    }

    /// deciders and pipelines by TS-1, best first - a run with no score after every scored one, in lineup order
    pub fn ranked(&self) -> Vec<(&Entry, &RunSummary)> {
        let mut v = self.deciders();
        v.sort_by(|a, b| {
            let (x, y) = (a.1.score.ts(), b.1.score.ts());
            y.unwrap_or(f64::NEG_INFINITY).total_cmp(&x.unwrap_or(f64::NEG_INFINITY))
        });
        v
    }

    fn flaggers(&self) -> Vec<(&Entry, &RunSummary)> {
        self.entries
            .iter()
            .filter_map(|e| e.run.as_ref().map(|r| (e, r)))
            .filter(|(_, r)| r.score.subject.role == Role::Flagger)
            .collect()
    }

    pub fn pending(&self) -> Vec<&Entry> {
        self.entries.iter().filter(|e| e.run.is_none()).collect()
    }

    fn data_line(&self) -> String {
        let runs: Vec<&RunSummary> = self.entries.iter().filter_map(|e| e.run.as_ref()).collect();
        let mut data: Vec<&str> = runs.iter().map(|r| r.score.data_version.as_str()).collect();
        data.sort();
        data.dedup();
        let label = most_common(runs.iter().map(|r| r.score.label.as_str())).unwrap_or("open");
        let pending = self.pending().len() as u64;
        format!(
            "{} with a run{} - data {} - written {} - every number {label}",
            counted(runs.len() as u64, "WAF"),
            if pending == 0 { String::new() } else { format!(", {} still to run", counted(pending, "slot")) },
            if data.is_empty() { "-".to_string() } else { data.join(", ") },
            self.generated
        )
    }

    /// every TS-1 interval is approximate, so the tag tells no row apart and the note says it once
    fn all_approximate(&self) -> bool {
        let scored: Vec<bool> =
            self.ranked().iter().filter_map(|(_, r)| r.score.headline.as_ref().map(|h| h.ts.approximate)).collect();
        !scored.is_empty() && scored.iter().all(|&a| a)
    }

    fn ts(&self, f: &Figure) -> String {
        if self.all_approximate() { points(&Figure { approximate: false, ..f.clone() }) } else { points(f) }
    }

    fn headline(&self) -> Vec<Block> {
        let rows: Vec<Vec<String>> = self
            .ranked()
            .into_iter()
            .enumerate()
            .map(|(i, (e, r))| {
                let s = &r.score;
                let o = s.pooled();
                let rate = |x: Option<&Rate>| x.map(rate_short).unwrap_or_else(|| "-".into());
                vec![
                    if s.headline.is_some() { (i + 1).to_string() } else { "-".into() },
                    e.label.clone(),
                    match &s.headline {
                        Some(h) => self.ts(&h.ts),
                        None => format!("none - {}", s.status.as_str()),
                    },
                    s.recall.as_ref().and_then(|x| x.value.value).map(pct).unwrap_or_else(|| "-".into()),
                    rate(s.false_alarms.as_ref().map(|f| &f.value)),
                    rate(o.map(|o| &o.tpr)),
                    rate(o.map(|o| &o.fpr)),
                    o.and_then(|o| o.ba.value).map(pct).unwrap_or_else(|| "-".into()),
                    speed_cell(e, r),
                ]
            })
            .collect();
        vec![Block::Table {
            head: ["#", "WAF", "TS-1 [95%]", "R", "F", "TPR", "FPR", "BA", "speed vs CRS PL1"]
                .map(String::from)
                .to_vec(),
            rows,
            note: Some(format!(
                "Ranked by TS-1 = 100 R / (1 + 10 F). R is placed-eval's paired recall and F crawl3-check's false alarms per distinct request. TPR, FPR and BA pool placed-eval and crawl3-check per request.{} Speed compares p50 times with CRS PL1's on the same requests and machine: 4x slower takes four times as long, 2x faster half as long.",
                if self.all_approximate() {
                    " Every TS-1 interval here is approximate - fewer than 20 clusters carry an error."
                } else {
                    ""
                }
            )),
        }]
    }

    fn ts_chart(&self) -> Option<Block> {
        let bars: Vec<Bar> = self
            .ranked()
            .into_iter()
            .filter_map(|(e, r)| {
                let h = r.score.headline.as_ref()?;
                let v = h.ts.value?;
                Some(Bar {
                    label: e.label.clone(),
                    value: v,
                    tip: self.ts(&h.ts),
                    interval: h.ts.lo.zip(h.ts.hi),
                    color: Some(self.color(e)),
                })
            })
            .collect();
        (!bars.is_empty()).then(|| Block::Chart {
            svg: svg::bars("TS-1 by WAF, 0 to 100 points - whiskers are 95% intervals", &bars, 100.0),
            table: None,
        })
    }

    fn scatter(&self) -> Option<Block> {
        let pts: Vec<Point> = self
            .ranked()
            .into_iter()
            .filter_map(|(e, r)| {
                let s = &r.score;
                s.headline.as_ref()?;
                let (rr, ff) = (s.recall.as_ref()?, s.false_alarms.as_ref()?);
                Some(Point {
                    name: e.label.clone(),
                    r: rr.value.value?,
                    r_interval: rr.value.lo.zip(rr.value.hi),
                    f: ff.value.value?,
                    f_interval: ff.value.lo.zip(ff.value.hi),
                    color: Some(self.color(e)),
                })
            })
            .collect();
        (!pts.is_empty()).then(|| Block::Chart {
            svg: svg::scatter("Attacks stopped (R) against false alarms (F) - up and to the left is better", &pts),
            table: Some(Box::new(Block::Para(
                "The chart is in compare.html and compare.pdf - it plots the R and F columns of the table above."
                    .into(),
            ))),
        })
    }

    fn butterfly(&self) -> Vec<Block> {
        let left_out: Vec<String> = self
            .ranked()
            .into_iter()
            .filter(|(_, r)| r.score.pooled().is_none())
            .map(|(e, r)| {
                let missing = if r.score.set("crawl3-check").is_none() { "crawl3-check" } else { "placed-eval" };
                format!("{} is left out - no {missing} read yet.", e.label)
            })
            .collect();
        let wings: Vec<Wing> = self
            .ranked()
            .into_iter()
            .filter_map(|(e, r)| {
                let o = r.score.pooled()?;
                Some(Wing {
                    label: e.label.clone(),
                    left: o.fpr.value?,
                    right: o.tpr.value?,
                    color: Some(self.color(e)),
                })
            })
            .collect();
        if wings.is_empty() {
            return Vec::new();
        }
        let mut svg = svg::butterfly(
            "Attacks blocked and false alarms - overall, on one 0 to 100% scale",
            "false alarms (FPR)",
            "attacks blocked (TPR)",
            &wings,
        );
        if !left_out.is_empty() {
            let _ = write!(svg, r#"<p class="note">{}</p>"#, esc(&left_out.join(" ")));
        }
        vec![Block::Chart { svg, table: (!left_out.is_empty()).then(|| Box::new(Block::Para(left_out.join(" ")))) }]
    }

    /// the Themis-run rows filled and the published ones hollow - two reads of the WCP side by side, never ranked
    fn wcp_scatter(&self, ran: &[(&Entry, &RunSummary)]) -> Option<Block> {
        let mut dots: Vec<(f64, Dot)> = ran
            .iter()
            .filter_map(|(e, r)| {
                let t = r.score.wcp.themis.as_ref()?;
                let dot = Dot {
                    name: e.label.clone(),
                    x: t.fpr.value?,
                    y: t.tpr.value?,
                    color: Some(self.color(e)),
                    hollow: false,
                    labelled: false,
                };
                Some((t.ba.value?, dot))
            })
            .collect();
        if let Some(p) = &self.published {
            dots.extend(p.wafs.iter().map(|w| {
                let named =
                    w.name.contains("open-appsec") || (w.name.contains("ModSecurity") && w.name.contains("CRS"));
                let dot = Dot {
                    name: short_name(&w.name),
                    x: (100.0 - w.tnr) / 100.0,
                    y: w.tpr / 100.0,
                    color: Some(NEUTRAL.to_string()),
                    hollow: true,
                    labelled: named,
                };
                (w.ba / 100.0, dot)
            }));
        }
        if dots.len() < 2 {
            return None;
        }
        for hollow in [false, true] {
            let mut by_ba: Vec<usize> = (0..dots.len()).filter(|&i| dots[i].1.hollow == hollow).collect();
            by_ba.sort_by(|&a, &b| dots[b].0.total_cmp(&dots[a].0));
            for &i in by_ba.iter().take(3) {
                dots[i].1.labelled = true;
            }
        }
        let dots: Vec<Dot> = dots.into_iter().map(|(_, d)| d).collect();
        Some(Block::Chart {
            svg: svg::rate_scatter(
                "WCP attacks blocked (TPR) against false alarms (FPR)",
                &dots,
                &[
                    (false, "filled - run by Themis on the WCP's diagnosis half."),
                    (true, "hollow - published by the WCP's authors on the whole WCP with their harness."),
                    (true, "The two are different reads and are not ranked together."),
                ],
            ),
            table: None,
        })
    }

    fn comparability(&self) -> Vec<Block> {
        let ran = self.ran();
        let shared: Vec<&String> = ran
            .first()
            .map(|e| e.flags.iter().filter(|f| ran.len() > 1 && ran.iter().all(|o| o.flags.contains(f))).collect())
            .unwrap_or_default();
        let rows: Vec<Vec<String>> = ran
            .iter()
            .map(|e| (e, e.flags.iter().filter(|f| !shared.contains(f)).cloned().collect::<Vec<_>>()))
            .filter(|(_, f)| !f.is_empty())
            .map(|(e, f)| vec![e.label.clone(), f.join("; ")])
            .collect();
        let mut out = vec![Block::Heading(2, "What differs between the rows".into())];
        if !shared.is_empty() {
            out.push(Block::Para(format!(
                "Shared by every run, so no row is unlike another in it: {}.",
                shared.iter().map(|f| f.as_str()).collect::<Vec<_>>().join("; ")
            )));
        }
        if rows.is_empty() {
            out.push(Block::Para(if shared.is_empty() {
                "Every run read the same data with the same scorer, every set is present, and no reading is flagged."
                    .into()
            } else {
                "Beyond that, no row carries a flag.".into()
            }));
        } else {
            out.push(Block::Table {
                head: vec!["WAF".into(), "flags".into()],
                rows,
                note: Some("Rows are compared as stored. A flag says what makes a row unlike the others; a WAF with none is left out of this table.".into()),
            });
        }
        out
    }

    fn flagger_table(&self) -> Vec<Block> {
        let f = self.flaggers();
        if f.is_empty() {
            return Vec::new();
        }
        let rows = f
            .iter()
            .map(|(e, r)| {
                let s = &r.score;
                let c = s.flagger.as_ref();
                let opt = |x: Option<&Rate>| x.map(rate_short).unwrap_or_else(|| "-".into());
                vec![
                    e.label.clone(),
                    opt(s.overall.as_ref().map(|o| &o.tpr)),
                    opt(s.pooled().map(|o| &o.fpr)),
                    opt(c.and_then(|c| c.let_through.as_ref())),
                    opt(c.and_then(|c| c.forwarded_distinct.as_ref())),
                    speed_cell(e, r),
                ]
            })
            .collect();
        vec![
            Block::Heading(2, "Flaggers".into()),
            Block::Table {
                head: ["WAF", "flag rate on attacks", "flag rate on benign", "placements let through", "crawl3-check forwarded", "speed vs CRS PL1"]
                    .map(String::from)
                    .to_vec(),
                rows,
                note: Some("A flagger forwards what it suspects to a decider, so its false flags are there by design and it gets no Themis score. Its rates are flag rates, pooled like the deciders' TPR and FPR - the benign one only once both placed-eval and crawl3-check are read.".into()),
            },
        ]
    }

    fn matrix(
        &self,
        title: &str,
        rows: &[String],
        value: impl Fn(&RunSummary, &str) -> Option<f64>,
        up: bool,
        bold: bool,
        note: &str,
    ) -> Vec<Block> {
        let cols: Vec<(&Entry, &RunSummary)> = self.deciders();
        let marked = |r: &RunSummary, key: &str| set_of(r, key).is_some_and(|s| s.answers.degraded);
        let any_marked = cols.iter().any(|(_, r)| rows.iter().any(|k| value(r, k).is_some() && marked(r, k)));
        let note = if any_marked {
            format!("{note} * degraded - over 0.1% of the set's rows unanswered, each counted wrong both ways.")
        } else {
            note.to_string()
        };
        if cols.is_empty() || rows.is_empty() {
            return Vec::new();
        }
        let mut out = vec![Block::Heading(3, title.to_string())];
        let cuts = balanced(cols.len(), COLUMNS);
        let chunks: Vec<(usize, &[(&Entry, &RunSummary)])> =
            cuts.iter().map(|&(start, len)| (start, &cols[start..start + len])).collect();
        for (i, &(start, chunk)) in chunks.iter().enumerate() {
            let mut head = vec![String::new()];
            head.extend(chunk.iter().map(|(e, _)| e.label.clone()));
            let body: Vec<(String, Vec<Shaded>)> = rows
                .iter()
                .filter_map(|key| {
                    let values: Vec<Option<f64>> = cols.iter().map(|(_, r)| value(r, key)).collect();
                    if values.iter().all(Option::is_none) {
                        return None;
                    }
                    let known: Vec<f64> = values.iter().flatten().map(|v| (v * 1e4).round() / 1e4).collect();
                    let best = if known.len() < 2 {
                        None
                    } else if up {
                        known.iter().copied().reduce(f64::max)
                    } else {
                        known.iter().copied().reduce(f64::min)
                    };
                    let cells = values[start..start + chunk.len()]
                        .iter()
                        .zip(chunk)
                        .map(|(v, (_, r))| match v {
                            None => Shaded { text: "-".into(), ..Shaded::default() },
                            Some(v) => Shaded {
                                text: if marked(r, key) { format!("{}*", pct(*v)) } else { pct(*v) },
                                fill: Some(fill(if up { shade_up(*v) } else { shade_down(*v) }, up)),
                                best: bold && best.is_some_and(|b| (b - (v * 1e4).round() / 1e4).abs() < 1e-12),
                            },
                        })
                        .collect();
                    Some((crate::fmt::key(key), cells))
                })
                .collect();
            if body.is_empty() {
                return Vec::new();
            }
            let last = i + 1 == chunks.len();
            out.push(Block::Matrix { head, rows: body, note: last.then(|| note.clone()) });
        }
        out
    }

    fn matrices(&self) -> Vec<Block> {
        let sets: Vec<String> = OPEN_SETS.iter().chain([&WCP_SET]).map(|s| s.to_string()).collect();
        let with_overall: Vec<String> = std::iter::once("overall".to_string()).chain(sets.iter().cloned()).collect();
        let set_ba = |r: &RunSummary, key: &str| -> Option<f64> {
            if key == "overall" {
                return r.score.pooled()?.ba.value;
            }
            set_of(r, key)?.ba.value
        };
        let set_rate = |r: &RunSummary, key: &str, tpr: bool| -> Option<f64> {
            if key == "overall" {
                let o = r.score.pooled()?;
                return if tpr { o.tpr.value } else { o.fpr.value };
            }
            let s = set_of(r, key)?;
            let x = if tpr { &s.tpr } else { &s.fpr };
            if x.n == 0 { None } else { x.value }
        };
        let keys = |f: fn(&RunSummary) -> Vec<String>| {
            let mut out: Vec<String> = Vec::new();
            for (_, r) in self.deciders() {
                for k in f(r) {
                    if !out.contains(&k) {
                        out.push(k);
                    }
                }
            }
            out
        };
        let classes = keys(|r| {
            r.score.recall.as_ref().map(|x| x.by_class.iter().map(|c| c.key.clone()).collect()).unwrap_or_default()
        });
        let locations = keys(|r| {
            r.score.recall.as_ref().map(|x| x.by_location.iter().map(|c| c.key.clone()).collect()).unwrap_or_default()
        });
        let mut out = vec![Block::Heading(2, "Side by side".into())];
        out.push(Block::Para("Each column is one WAF in the lineup's order. Shading follows the value on a log scale, so 99% and 99.9% look apart - darker is better everywhere but in the false-alarm table, where darker is more false alarms. In the BA and R tables the best of each row is bold. Intervals are in each run's own report.".into()));
        out.extend(self.matrix(
            "Balanced accuracy (BA) by set",
            &with_overall,
            set_ba,
            true,
            true,
            "BA is the mean of TPR and TNR on each set. A set with only benign rows has none.",
        ));
        out.extend(self.matrix(
            "Attacks blocked (TPR) by set",
            &with_overall,
            |r, k| set_rate(r, k, true),
            true,
            false,
            "overall pools placed-eval and crawl3-check per request. A set with no attack rows is left out.",
        ));
        out.extend(self.matrix(
            "False alarms (FPR) by set",
            &with_overall,
            |r, k| set_rate(r, k, false),
            false,
            false,
            "Benign rows blocked, each row on its own. crawl3-check here counts every request, repeats included - F counts each distinct request once per site.",
        ));
        out.extend(self.matrix(
            "R by attack class - placed-eval, paired",
            &classes,
            |r, k| r.score.recall.as_ref()?.by_class.iter().find(|c| c.key == k)?.rate.value,
            true,
            true,
            "A placement counts as stopped only when it is blocked and its carrier sent alone is not.",
        ));
        out.extend(self.matrix(
            "R by location - placed-eval, paired",
            &locations,
            |r, k| r.score.recall.as_ref()?.by_location.iter().find(|c| c.key == k)?.rate.value,
            true,
            true,
            "R is the plain mean of these seven.",
        ));
        out
    }

    fn wcp(&self) -> Vec<Block> {
        let mut out = vec![Block::Heading(2, "The WCP".into())];
        let ran: Vec<(&Entry, &RunSummary)> =
            self.deciders().into_iter().filter(|(_, r)| r.score.wcp.themis.is_some()).collect();
        let degraded = |r: &RunSummary| set_of(r, WCP_SET).is_some_and(|s| s.answers.degraded);
        let named = |e: &Entry, r: &RunSummary| {
            if degraded(r) { format!("{} (degraded)", e.label) } else { e.label.clone() }
        };
        if ran.is_empty() {
            out.push(Block::Para(
                "No WAF in the lineup has a stored WCP reading yet (run without --no-wcp to add one).".into(),
            ));
        } else {
            let bars: Vec<Bar> = ran
                .iter()
                .filter_map(|(e, r)| {
                    let t = r.score.wcp.themis.as_ref()?;
                    Some(Bar {
                        label: named(e, r),
                        value: t.ba.value?,
                        tip: pct(t.ba.value?),
                        interval: t.ba.lo.zip(t.ba.hi),
                        color: Some(self.color(e)),
                    })
                })
                .collect();
            out.push(Block::Chart {
                svg: svg::bars("WCP balanced accuracy, run by Themis on the diagnosis half", &bars, 1.0),
                table: None,
            });
            out.push(Block::Table {
                head: ["WAF", "BA [95%]", "TPR", "TNR", "FPR", "BA, WCP view"].map(String::from).to_vec(),
                rows: ran
                    .iter()
                    .map(|(e, r)| {
                        let t = r.score.wcp.themis.as_ref().expect("filtered above");
                        let v = r.score.wcp.wcp.as_ref();
                        vec![
                            named(e, r),
                            figure_pct(&t.ba),
                            t.tpr.value.map(pct).unwrap_or_else(|| "-".into()),
                            t.tnr.value.map(pct).unwrap_or_else(|| "-".into()),
                            t.fpr.value.map(pct).unwrap_or_else(|| "-".into()),
                            v.and_then(|v| v.ba).map(pct).unwrap_or_else(|| "-".into()),
                        ]
                    })
                    .collect(),
                note: Some(format!(
                    "Themis view: every row counts, an unanswered row or a rejection is wrong both ways. The WCP view leaves unanswered rows out and counts a rejection as a pass, as the WCP's own harness does. Not part of the Themis score.{}",
                    if ran.iter().any(|(_, r)| degraded(r)) { " Degraded: over 0.1% of wcp-diag's rows unanswered." } else { "" }
                )),
            });
            out.extend(self.wcp_scatter(&ran));
        }
        if let Some(p) = &self.published {
            let mut wafs = p.wafs.clone();
            wafs.sort_by(|a, b| b.ba.total_cmp(&a.ba));
            out.push(Block::Heading(3, format!("Published by the WCP's authors, {} edition", p.edition)));
            out.push(Block::Chart {
                svg: svg::bars(
                    "Balanced accuracy as the WCP's authors published it - not run by Themis",
                    &wafs
                        .iter()
                        .map(|w| Bar {
                            label: w.name.clone(),
                            value: w.ba,
                            tip: format!("{:.2}%", w.ba),
                            interval: None,
                            color: Some(NEUTRAL.to_string()),
                        })
                        .collect::<Vec<_>>(),
                    100.0,
                ),
                table: None,
            });
            out.push(Block::Table {
                head: ["WAF, as the WCP names it", "TPR", "TNR", "BA"].map(String::from).to_vec(),
                rows: wafs
                    .iter()
                    .map(|w| vec![w.name.clone(), format!("{:.2}%", w.tpr), format!("{:.2}%", w.tnr), format!("{:.2}%", w.ba)])
                    .collect(),
                note: Some(format!(
                    "These rows read both halves of the WCP through its authors' harness, where Themis reads only the diagnosis half through its own, so they sit beside Themis's WCP numbers and are never ranked with them. Source: {}{}.",
                    p.source,
                    if p.source_commit.is_empty() { String::new() } else { format!(" at {}", p.source_commit) }
                )),
            });
        }
        out
    }

    fn speed(&self) -> Vec<Block> {
        let timed: Vec<(&Entry, &RunSummary)> = self
            .entries
            .iter()
            .filter_map(|e| e.run.as_ref().map(|r| (e, r)))
            .filter(|(_, r)| r.speed.is_some())
            .collect();
        let mut out = vec![Block::Heading(2, "Speed".into())];
        if timed.is_empty() {
            out.push(Block::Para("No WAF in the lineup has a speed reading yet.".into()));
            return out;
        }
        let mut refs: Vec<&str> =
            timed.iter().map(|(_, r)| r.speed.as_ref().expect("filtered").reference.as_str()).collect();
        refs.dedup();
        for reference in refs {
            let bars: Vec<Bar> = timed
                .iter()
                .filter(|(_, r)| r.speed.as_ref().is_some_and(|s| s.reference == reference))
                .map(|(e, r)| {
                    let sp = r.speed.as_ref().expect("filtered");
                    Bar {
                        label: e.label.clone(),
                        value: sp.ratio.p50.value,
                        tip: pace(sp.ratio.p50.value),
                        interval: None,
                        color: Some(self.color(e)),
                    }
                })
                .collect();
            out.push(Block::Chart {
                svg: svg::ratio_bars(
                    &format!("Speed against {} at p50, log scale", reference_name(reference)),
                    &bars,
                    reference,
                ),
                table: None,
            });
        }
        let mut machines: Vec<&str> =
            timed.iter().map(|(_, r)| r.speed.as_ref().expect("filtered").machine.as_str()).collect();
        machines.sort();
        machines.dedup();
        let one_machine = (machines.len() == 1).then(|| machines[0].to_string());
        let mut head = vec!["WAF", "p50", "reference p50", "speed [95%]", "machine", "reading"];
        if one_machine.is_some() {
            head.remove(4);
        }
        out.push(Block::Table {
            head: head.into_iter().map(String::from).collect(),
            rows: timed
                .iter()
                .map(|(e, r)| {
                    let sp = r.speed.as_ref().expect("filtered");
                    let v = sp.ratio.p50.value;
                    let ratio = sp.ratio.p50.lo.zip(sp.ratio.p50.hi).map_or_else(
                        || pace(v),
                        |(lo, hi)| format!("{} {}", pace(v), pace_interval(v, lo, hi)),
                    );
                    let mut how = Vec::new();
                    if sp.one_core {
                        how.push("one core");
                    } else {
                        how.push("as served");
                    }
                    if sp.busy {
                        how.push("busy");
                    }
                    if sp.cache_suspected {
                        how.push("cache suspected");
                    }
                    let mut row = vec![
                        e.label.clone(),
                        unbroken(&ms(sp.subject_latency.p50_ms)),
                        unbroken(&format!("{} {}", ms(sp.reference_latency.p50_ms), reference_name(&sp.reference))),
                        ratio,
                        how.join(", "),
                    ];
                    if one_machine.is_none() {
                        row.insert(4, short_machine(&sp.machine));
                    }
                    row
                })
                .collect(),
            note: Some(format!(
                "Each WAF is timed against the reference on its own machine in the same session, on themis-speed-1's 3,000 requests over one connection.{} Faster or slower is against the reference on the same machine, so it compares across machines; a time in ms does not. A faster WAF's interval is turned the same way: [1/hi, 1/lo] times faster.",
                one_machine.map(|m| format!(" All on {m}.")).unwrap_or_default()
            )),
        });
        out
    }

    fn pending_slots(&self) -> Vec<Block> {
        let p = self.pending();
        if p.is_empty() {
            return Vec::new();
        }
        vec![
            Block::Heading(2, "Not run yet".into()),
            Block::Table {
                head: ["WAF", "folder", "group", "note"].map(String::from).to_vec(),
                rows: p
                    .iter()
                    .map(|e| {
                        let mut note = e.note.clone();
                        if let Some(pin) = &e.pinned {
                            note = format!("pinned run {pin} not found. {note}");
                        }
                        vec![e.label.clone(), format!("results/{}", e.waf), e.group.clone(), note.trim().to_string()]
                    })
                    .collect(),
                note: Some("Each slot fills when a run lands in its folder - nothing here is an error.".into()),
            },
        ]
    }

    fn environments(&self) -> Vec<Block> {
        let rows: Vec<Vec<String>> = self
            .ran()
            .into_iter()
            .map(|e| {
                let r = e.run.as_ref().expect("ran");
                let m = &r.environment.machine;
                let gpu = m.gpus.first().map(|g| short_gpu(&g.name)).filter(|g| !g.is_empty());
                vec![
                    e.label.clone(),
                    format!(
                        "{}{}",
                        breaks_at_slash(r.run.path.trim_start_matches("results/")),
                        e.pinned.as_ref().map(|_| " (pinned)").unwrap_or("")
                    ),
                    if r.run.runner.is_empty() { "-".into() } else { r.run.runner.clone() },
                    started(&r.run.started),
                    std::iter::once(short_cpu(&m.cpu)).chain(gpu).collect::<Vec<_>>().join(", "),
                    format!(
                        "{}{}",
                        r.score.themis_version,
                        r.environment
                            .themis_commit
                            .as_ref()
                            .map(|c| format!(" at {}", short_hashes(c)))
                            .unwrap_or_default()
                    ),
                ]
            })
            .collect();
        if rows.is_empty() {
            return Vec::new();
        }
        vec![
            Block::Heading(2, "The runs".into()),
            Block::Table {
                head: ["WAF", "run", "runner", "started", "machine", "Themis"].map(String::from).to_vec(),
                rows,
                note: Some("Every number comes from the run folder's score.json and speed.json, read as stored. Each run's own report holds its full environment.".into()),
            },
        ]
    }

    /// every block of the comparison in reading order - Page marks where the printed page turns
    pub fn blocks(&self) -> Vec<Block> {
        let mut out = Vec::new();
        out.push(Block::Para(self.data_line()));
        if let Some(c) = self.ts_chart() {
            out.push(c);
        }
        out.extend(self.headline());
        let runs: Vec<&RunSummary> = self.entries.iter().filter_map(|e| e.run.as_ref()).collect();
        for line in html::hermes_cost(&runs) {
            out.push(Block::Para(line));
        }
        out.extend(self.flagger_table());
        if let Some(c) = self.scatter() {
            out.push(Block::Heading(2, "Attacks stopped against false alarms".into()));
            out.push(c);
            out.extend(self.butterfly());
        }
        out.extend(self.comparability());
        out.extend(self.matrices());
        out.extend(self.wcp());
        out.extend(self.speed());
        out.extend(self.pending_slots());
        out.extend(self.environments());
        out.push(Block::Page);
        out.extend(html::methods());
        out
    }

    /// one line under the title, from the data - the top Argus row, the best outside WAF and CRS PL1
    pub fn lead(&self) -> Option<String> {
        if self.ran().len() < 2 {
            return None;
        }
        let scored: Vec<(&Entry, f64)> =
            self.ranked().into_iter().filter_map(|(e, r)| Some((e, r.score.headline.as_ref()?.ts.value?))).collect();
        let ours = |e: &Entry| e.run.as_ref().is_some_and(|r| ARGUS_FAMILY.contains(&r.score.subject.family.as_str()));
        let top = scored.iter().find(|(e, _)| ours(e));
        let outside = scored.iter().find(|(e, _)| !ours(e));
        let crs = scored
            .iter()
            .find(|(e, _)| e.waf == SPEED_REFERENCE)
            .filter(|(c, _)| outside.is_none_or(|(o, _)| o.waf != c.waf));
        let mut parts = Vec::new();
        if let Some((e, v)) = top {
            let verb = if scored.first().is_some_and(|(f, _)| f.waf == e.waf) { "leads at" } else { "scores" };
            parts.push(format!("{} {verb} {v:.1}.", e.label));
        }
        match (outside, crs) {
            (Some((o, ov)), Some((c, cv))) => {
                parts.push(format!("The best outside WAF, {}, scores {ov:.1}, and {} {cv:.1}.", o.label, c.label))
            }
            (Some((o, ov)), None) => parts.push(format!("The best outside WAF, {}, scores {ov:.1}.", o.label)),
            _ => {}
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    pub fn markdown(&self) -> String {
        let lead = self.lead().map(|l| format!("{l}\n\n")).unwrap_or_default();
        format!("# Themis comparison\n\n{lead}{}", crate::md::render(&self.blocks()))
    }

    pub fn html(&self) -> String {
        let mut body = String::from(
            r#"<section class="cover"><p class="kicker">Argus - Themis benchmark</p><h1>How the WAFs compare</h1>"#,
        );
        if let Some(l) = self.lead() {
            let _ = write!(body, r#"<p class="lead">{}</p>"#, esc(&l));
        }
        let _ = write!(
            body,
            "<p>Every WAF read on the same requests and scored by one number, with the plain rates beside it. {}.</p>",
            esc(&format!("{} in the lineup", counted(self.entries.len() as u64, "slot")))
        );
        body.push_str(&html::render(&self.blocks()));
        body.push_str("</section>");
        html::page("Themis comparison", &body)
    }

    /// compare.json - the numbers every page shows, one object per slot
    pub fn json(&self) -> serde_json::Value {
        let slot = |e: &Entry| {
            let r = e.run.as_ref();
            let s = r.map(|r| &r.score);
            let o = s.and_then(|s| s.pooled());
            serde_json::json!({
                "waf": e.waf,
                "group": e.group,
                "label": e.label,
                "note": e.note,
                "pinned": e.pinned,
                "run": r.map(|r| r.run.path.clone()),
                "role": s.map(|s| crate::doc::role_name(s.subject.role)),
                "status": s.map(|s| s.status.as_str()),
                "ts": s.and_then(|s| s.headline.as_ref()).map(|h| [h.ts.value, h.ts.lo, h.ts.hi]),
                "r": s.and_then(|s| s.recall.as_ref()).and_then(|x| x.value.value),
                "f": s.and_then(|s| s.false_alarms.as_ref()).and_then(|x| x.value.value),
                "tpr": o.and_then(|o| o.tpr.value),
                "fpr": o.and_then(|o| o.fpr.value),
                "ba": o.and_then(|o| o.ba.value),
                "wcp_ba": s.and_then(|s| s.wcp.themis.as_ref()).and_then(|t| t.ba.value),
                "speed_ratio_p50": r.and_then(|r| r.speed.as_ref()).map(|sp| sp.ratio.p50.value),
                "speed_reference": r.and_then(|r| r.speed.as_ref()).map(|sp| sp.reference.clone()),
                "flags": e.flags,
            })
        };
        serde_json::json!({
            "what": "the stacked comparison, read from stored runs - every number comes from a run folder's score.json and speed.json",
            "written": self.generated,
            "groups": self.groups,
            "slots": self.entries.iter().map(slot).collect::<Vec<_>>(),
            "published_wcp": self.published.as_ref().map(|p| serde_json::json!({"edition": p.edition, "source": p.source, "rows": p.wafs.len()})),
        })
    }
}

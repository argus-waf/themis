//! The Themis score and every number beside it - TS-1, the plain rates, their intervals, roles, paired comparison
//! and the v10 parity scorer. docs/SCORING.md defines every number in plain words
//!
//! every number comes out the same on any machine: rates are divisions of integer counts, every interval is drawn
//! from a [`themis_core::SeededRng`] named in its `method`, each bootstrap runs on one thread with its own seed (so
//! bootstraps can run side by side without changing a digit), and nothing follows a hash map's order

mod carry;
mod compare;
mod model;
mod numbers;
mod prep;
mod ts1;
pub mod v10;

use std::collections::BTreeSet;

use rayon::prelude::*;
use themis_core::{Declared, Policy, Role, SetClass, SetTable};
use themis_decisions::{CascadeBreakdown, SetDecisions};
use themis_metrics::{Counts, Rate};

pub use carry::{KEPT, NEEDS_THE_LOOK, carry_kept, reflag};
pub use compare::{ComparableRun, Comparison, Delta, Flips, LocationDelta, RunRef, SetDelta, compare};
pub use model::*;
pub use ts1::ts1;

use crate::numbers::{ba_figure, complement, pooled_three};
use crate::prep::{Kind, Prepared};

/// one set as a run read it - its table and one subject's decisions on it
#[derive(Clone, Copy, Debug)]
pub struct SetInput<'a> {
    pub name: &'a str,
    pub class: SetClass,
    pub sha256: &'a str,
    pub table: &'a SetTable,
    pub decisions: &'a SetDecisions,
}

/// everything one run's score is made from - budgeted sets read at an earlier look come in as `stored`
#[derive(Clone, Debug)]
pub struct RunInput<'a> {
    pub subject: SubjectRef,
    pub data_version: &'a str,
    pub policy: Policy,
    pub declared: Declared,
    pub sets: Vec<SetInput<'a>>,
    pub stored: Vec<BudgetedAggregates>,
    pub pipeline: Option<CascadeBreakdown>,
    pub components: Option<Components>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScoreError {
    #[error("a run must score at least one set")]
    NoSets,
    #[error("set {0:?} is given more than once")]
    DuplicateSet(String),
    #[error("set {set:?}: the decisions do not fit the set - {message}")]
    Decisions { set: String, message: String },
    #[error("set {set:?} carries no {column:?} column")]
    Column { set: String, column: String },
    #[error("set {set:?}: {message}")]
    Data { set: String, message: String },
    #[error("set {set:?}'s kept aggregates: {message}")]
    Stored { set: String, message: String },
    #[error("cannot compare: {0}")]
    Mismatch(String),
}

fn rank(name: &str) -> (usize, String) {
    let order = [PLACED_EVAL, CRAWL3_CHECK, "gate", "placed-twin", WCP_DIAG];
    (order.iter().position(|n| *n == name).unwrap_or(order.len()), name.to_string())
}

fn kept(class: SetClass) -> Kept {
    if class.needs_look() { Kept::Aggregates } else { Kept::Decisions }
}

/// all a run keeps of a budgeted or sealed set read at a look - its aggregates and its decision vector's sha256
pub fn budgeted_aggregates(
    set: &SetInput<'_>,
    policy: &Policy,
    declared: &Declared,
) -> Result<BudgetedAggregates, ScoreError> {
    let p = prep::prepare(set, policy, declared)?;
    let numbers = numbers::set_score(&p, Kept::Aggregates)?;
    let false_alarms = if p.kind == Kind::Crawl { Some(ts1::false_alarms(&p)?.0) } else { None };
    Ok(BudgetedAggregates {
        set: set.name.to_string(),
        class: set.class,
        sha256: set.sha256.to_string(),
        decisions_sha256: numbers.decisions_sha256.clone(),
        policy: *policy,
        declared: declared.clone(),
        numbers,
        false_alarms,
        joint: None,
    })
}

fn partners(placed: Option<&Prepared<'_>>) -> Vec<Partner> {
    placed
        .map(|p| Partner {
            set: p.name().to_string(),
            sha256: p.input.sha256.to_string(),
            decisions_sha256: p.input.decisions.digest(),
        })
        .into_iter()
        .collect()
}

/// a kept joint interval still holds when it was drawn under this formula from these same partner decisions
fn usable<'a>(stored: &'a BudgetedAggregates, partners: &[Partner]) -> Option<&'a Joint> {
    stored.joint.as_ref().filter(|j| j.formula == FORMULA_ID && j.version == FORMULA_VERSION && j.partners == partners)
}

const NEEDS_LOOK: &str = "crawl3-check keeps no per-row decisions after its look, so this interval needs the look's \
                          decisions and is not printed";

pub fn score(input: &RunInput<'_>) -> Result<Score, ScoreError> {
    let stored_in: Vec<BudgetedAggregates> = input.stored.iter().map(reflag).collect();
    if input.sets.is_empty() && stored_in.is_empty() {
        return Err(ScoreError::NoSets);
    }
    let mut names = BTreeSet::new();
    for n in input.sets.iter().map(|s| s.name).chain(stored_in.iter().map(|s| s.set.as_str())) {
        if !names.insert(n) {
            return Err(ScoreError::DuplicateSet(n.to_string()));
        }
    }
    for s in &stored_in {
        let refuse = |message: &str| Err(ScoreError::Stored { set: s.set.clone(), message: message.into() });
        if !s.class.needs_look() {
            return refuse("an open set is scored from its decisions, never from kept aggregates");
        }
        if s.policy != input.policy || s.declared != input.declared {
            return refuse(
                "they were kept under another policy or other declared blocks - reading them under this one needs the look's decisions",
            );
        }
    }
    let prepared: Vec<Prepared<'_>> =
        input.sets.par_iter().map(|s| prep::prepare(s, &input.policy, &input.declared)).collect::<Result<_, _>>()?;
    let mut sets: Vec<SetScore> =
        prepared.par_iter().map(|p| numbers::set_score(p, kept(p.input.class))).collect::<Result<_, _>>()?;
    let placed = prepared.iter().find(|p| p.name() == PLACED_EVAL);
    let crawl = prepared.iter().find(|p| p.name() == CRAWL3_CHECK);
    let stored_crawl = stored_in.iter().find(|s| s.set == CRAWL3_CHECK);
    let (r, f) =
        rayon::join(|| placed.map(ts1::paired_recall).transpose(), || crawl.map(ts1::false_alarms).transpose());
    let (r, f) = (r?, f?);
    let false_alarms = f.as_ref().map(|x| x.0.clone()).or_else(|| stored_crawl.and_then(|s| s.false_alarms.clone()));
    if stored_crawl.is_some() && false_alarms.is_none() {
        return Err(ScoreError::Stored {
            set: CRAWL3_CHECK.into(),
            message: "they hold no false-alarm figures".into(),
        });
    }
    let role = input.subject.role;
    let mut notes = Vec::new();
    let all_sets: Vec<&SetScore> = sets.iter().chain(stored_in.iter().map(|s| &s.numbers)).collect();
    for s in all_sets.iter().filter(|s| s.answers.degraded) {
        let what = if s.in_score {
            "so the run is degraded and has no Themis score"
        } else {
            "so its own numbers are marked degraded - the Themis score does not read it"
        };
        notes.push(format!(
            "{}: {} of {} rows unanswered ({:.3}%) - over 0.1%, {what}",
            s.name,
            s.answers.unanswered,
            s.rows,
            100.0 * s.answers.unanswered_share
        ));
    }
    // only the sets the score reads can withhold it - a degraded wcp-diag or gate is marked on its own row
    let status = if all_sets.iter().any(|s| s.answers.degraded && s.in_score) {
        Status::Degraded
    } else if r.is_none() || false_alarms.is_none() {
        for (missing, set) in [(r.is_none(), PLACED_EVAL), (false_alarms.is_none(), CRAWL3_CHECK)] {
            if missing {
                notes.push(format!("no {set} - the run is partial and has no Themis score"));
            }
        }
        Status::Partial
    } else {
        Status::Scored
    };
    for s in all_sets.iter().filter(|s| s.answers.rejected_unresolved > 0) {
        notes.push(format!(
            "{}: {} rejections with a status the subject does not declare as a block - each counted wrong both ways",
            s.name, s.answers.rejected_unresolved
        ));
    }
    let partners = partners(placed);
    let joint = stored_crawl.and_then(|s| usable(s, &partners));
    let headline = match (&r, &false_alarms) {
        (Some((rec, rd)), Some(fa))
            if status == Status::Scored
                && role != Role::Flagger
                && rec.value.value.is_some()
                && fa.value.value.is_some() =>
        {
            let mut h = ts1::headline(rec, fa, f.as_ref().map(|(_, fd)| (rd.as_slice(), fd.as_slice())));
            if f.is_none() {
                match joint.and_then(|j| j.ts) {
                    Some([lo, hi]) => {
                        h.ts.lo = Some(lo);
                        h.ts.hi = Some(hi);
                        h.ts.method = KEPT.into();
                    }
                    None => {
                        h.ts.lo = None;
                        h.ts.hi = None;
                        h.ts.method = NEEDS_THE_LOOK.into();
                        h.note = Some(NEEDS_LOOK.into());
                    }
                }
            }
            Some(h)
        }
        _ => None,
    };
    let overall = overall(placed, crawl, stored_crawl, joint, &mut notes);
    let set_of = |name: &str| all_sets.iter().find(|s| s.name == name).map(|s| (*s).clone());
    let flagger = if role == Role::Flagger {
        let mut card = FlaggerCard {
            let_through: None,
            let_through_by_location: Vec::new(),
            let_through_by_class: Vec::new(),
            natives_let_through: None,
            natives_by_class: Vec::new(),
            forwarded: set_of(CRAWL3_CHECK).map(|s| s.fpr),
            forwarded_distinct: false_alarms.as_ref().map(|f| f.value.clone()),
            carriers_forwarded: set_of(PLACED_EVAL).map(|s| s.fpr),
        };
        if let Some(p) = placed {
            let lt = ts1::let_through(p)?;
            card.let_through = Some(lt.all);
            card.let_through_by_location = lt.by_location;
            card.let_through_by_class = lt.by_class;
            card.natives_let_through = lt.natives;
            card.natives_by_class = lt.natives_by_class;
        }
        Some(card)
    } else {
        None
    };
    let pipeline = (role == Role::Pipeline || input.pipeline.is_some() || input.components.is_some())
        .then(|| PipelineNumbers { breakdown: input.pipeline.clone(), components: input.components.clone() });
    let mut stored: Vec<BudgetedAggregates> = Vec::new();
    for p in prepared.iter().filter(|p| p.input.class.needs_look()) {
        let numbers = sets.iter().find(|s| s.name == p.name()).cloned().expect("scored above");
        let is_crawl = p.kind == Kind::Crawl;
        let joint = (is_crawl && placed.is_some()).then(|| Joint {
            formula: FORMULA_ID.into(),
            version: FORMULA_VERSION,
            partners: partners.clone(),
            ts: headline.as_ref().and_then(|h| h.ts.lo.zip(h.ts.hi)).map(|(a, b)| [a, b]),
            overall_fpr: overall.as_ref().and_then(|o| o.fpr.lo.zip(o.fpr.hi)).map(|(a, b)| [a, b]),
            overall_ba: overall.as_ref().and_then(|o| o.ba.lo.zip(o.ba.hi)).map(|(a, b)| [a, b]),
            overall_tpr: overall.as_ref().and_then(|o| o.tpr.lo.zip(o.tpr.hi)).map(|(a, b)| [a, b]),
        });
        stored.push(BudgetedAggregates {
            set: p.name().to_string(),
            class: p.input.class,
            sha256: p.input.sha256.to_string(),
            decisions_sha256: numbers.decisions_sha256.clone(),
            policy: input.policy,
            declared: input.declared.clone(),
            numbers,
            false_alarms: if is_crawl { f.as_ref().map(|x| x.0.clone()) } else { None },
            joint,
        });
    }
    stored.extend(stored_in.iter().cloned());
    stored.sort_by_key(|s| rank(&s.set));
    sets.extend(stored_in.iter().map(|s| s.numbers.clone()));
    sets.sort_by_key(|s| rank(&s.name));
    let wcp_view = sets.iter().find(|s| s.name == WCP_DIAG).map(|s| s.ba.clone());
    let wcp = match prepared.iter().find(|p| p.name() == WCP_DIAG) {
        Some(p) => wcp_block(p)?,
        None => WcpBlock::default(),
    };
    Ok(Score {
        schema: SCHEMA,
        themis_version: themis_core::THEMIS_VERSION.to_string(),
        formula: Formula::ts1(),
        label: OPEN.into(),
        subject: input.subject.clone(),
        data_version: input.data_version.to_string(),
        policy: input.policy,
        declared: input.declared.clone(),
        status,
        notes,
        rates_are: if role == Role::Flagger { RatesAre::Flags } else { RatesAre::Blocks },
        headline,
        recall: r.map(|x| x.0),
        false_alarms,
        overall,
        wcp_view,
        wcp,
        sets,
        flagger,
        pipeline,
        stored,
    })
}

/// an interval of percents as a figure of shares - a zero-width draw interval falls back to the binomial one
fn wcp_figure(value: f64, ci: Option<[f64; 2]>, fallback: Option<[f64; 2]>, method: &str) -> Figure {
    let (bounds, method) = match ci.filter(|c| c[0] < c[1]) {
        Some(c) => (Some(c), method.to_string()),
        None => (fallback, "binomial-95".to_string()),
    };
    Figure {
        value: Some(value / 100.0),
        lo: bounds.map(|b| (b[0] / 100.0).max(0.0)),
        hi: bounds.map(|b| (b[1] / 100.0).min(1.0)),
        method,
        approximate: false,
    }
}

fn wcp_block(p: &Prepared<'_>) -> Result<WcpBlock, ScoreError> {
    let t = p.table();
    let w = v10::wcp(t, &p.blocked)?;
    let flip = |c: Option<[f64; 2]>| c.map(|[a, b]| [100.0 - b, 100.0 - a]);
    let themis = WcpThemisView {
        ba: wcp_figure(w.ba.value, w.ba.ci, Some(w.ba.binomial), "site-and-payload-bootstrap-95"),
        tpr: wcp_figure(w.tpr.value, w.tpr.ci, w.tpr.binomial, "payload-within-class-bootstrap-95"),
        tnr: wcp_figure(w.tnr.value, w.tnr.ci, w.tnr.binomial, "site-bootstrap-95"),
        fpr: wcp_figure(100.0 - w.tnr.value, flip(w.tnr.ci), flip(w.tnr.binomial), "site-bootstrap-95"),
        attacks: w.tpr.requests,
        browsing: w.tnr.requests,
        classes: w
            .per_class
            .0
            .iter()
            .map(|(c, x)| WcpClassRecall {
                class: c.clone(),
                requests: x.requests,
                payloads: x.payloads,
                recall: wcp_figure(x.recall, x.ci, x.wilson, "payload-bootstrap-95"),
            })
            .collect(),
    };
    let d = p.input.decisions;
    let (mut ans, mut un, mut a, mut ab, mut b, mut bb) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    for (row, &label) in t.labels.iter().enumerate() {
        let Some(o) = d.outcome(row).filter(|o| o.is_answered()) else {
            un += 1;
            continue;
        };
        ans += 1;
        let blocked = o.verdict == themis_core::Verdict::Blocked;
        match label {
            themis_core::ATTACK => {
                a += 1;
                ab += blocked as u64;
            }
            themis_core::BENIGN => {
                b += 1;
                bb += blocked as u64;
            }
            _ => {}
        }
    }
    let share = |k: u64, n: u64| (n > 0).then(|| k as f64 / n as f64);
    let (tpr, fpr) = (share(ab, a), share(bb, b));
    let tnr = fpr.map(|f| 1.0 - f);
    let wcp = WcpView {
        answered: ans,
        unanswered: un,
        attacks: a,
        attacks_blocked: ab,
        browsing: b,
        browsing_blocked: bb,
        tpr,
        tnr,
        fpr,
        ba: tpr.zip(tnr).map(|(x, y)| (x + y) / 2.0),
    };
    Ok(WcpBlock { title: WCP_TITLE.into(), run: true, themis: Some(themis), wcp: Some(wcp) })
}

fn overall(
    placed: Option<&Prepared<'_>>,
    crawl: Option<&Prepared<'_>>,
    stored: Option<&BudgetedAggregates>,
    joint: Option<&Joint>,
    notes: &mut Vec<String>,
) -> Option<Overall> {
    if placed.is_none() && crawl.is_none() && stored.is_none() {
        return None;
    }
    let all = |_: usize| true;
    let samples = |p: &Prepared<'_>, label| p.sample(label, all, |r| p.blocked.get(r));
    let attack: Vec<_> = placed.iter().map(|p| samples(p, themis_core::ATTACK)).collect();
    let mut benign: Vec<_> = placed.iter().map(|p| samples(p, themis_core::BENIGN)).collect();
    benign.extend(crawl.iter().map(|p| samples(p, themis_core::BENIGN)));
    let sha = |p: Option<&Prepared<'_>>| p.map_or("-".to_string(), |p| p.input.sha256.to_string());
    let crawl_sha = crawl.map(|p| p.input.sha256.to_string()).or_else(|| stored.map(|s| s.sha256.clone()));
    let seed = format!("overall/{}/{}", sha(placed), crawl_sha.unwrap_or_else(|| "-".into()));
    let (attack, benign): (Vec<&prep::Sample>, Vec<&prep::Sample>) = (attack.iter().collect(), benign.iter().collect());
    let (mut tpr, mut fpr, mut tnr, mut ba) = pooled_three(&attack, &benign, seed.clone());
    // every overall interval came from draws over the budgeted set's clusters too - re-drawn without them it moves
    if let Some(s) = stored.filter(|_| crawl.is_none()) {
        let kept_tpr = joint.and_then(|j| j.overall_tpr);
        tpr.lo = kept_tpr.map(|i| i[0]);
        tpr.hi = kept_tpr.map(|i| i[1]);
        tpr.method = if kept_tpr.is_some() { KEPT } else { NEEDS_THE_LOOK }.into();
        let kept = Counts::new(s.numbers.fpr.hits, s.numbers.fpr.n);
        let mut c = Counts::new(fpr.hits, fpr.n);
        c.merge(kept);
        let interval = joint.and_then(|j| j.overall_fpr);
        fpr = Rate {
            hits: c.hits,
            n: c.n,
            value: c.rate(),
            lo: interval.map(|i| i[0]),
            hi: interval.map(|i| i[1]),
            method: if interval.is_some() { KEPT } else { NEEDS_THE_LOOK }.into(),
            spread: None,
        };
        tnr = complement(&fpr);
        ba = ba_figure(&tpr, &tnr, None, "none".into());
        match joint.and_then(|j| j.overall_ba) {
            Some([lo, hi]) => {
                ba.lo = Some(lo);
                ba.hi = Some(hi);
                ba.method = KEPT.into();
            }
            None => {
                ba.lo = None;
                ba.hi = None;
                ba.method = NEEDS_THE_LOOK.into();
                notes.push(format!("overall FPR and BA: {NEEDS_LOOK}"));
            }
        }
    }
    let mut names: Vec<String> = placed.iter().map(|p| p.name().to_string()).collect();
    names.extend(crawl.map(|p| p.name().to_string()).or_else(|| stored.map(|s| s.set.clone())));
    Some(Overall { sets: names, tpr, fpr, tnr, ba, seed })
}

#[cfg(test)]
mod tests;

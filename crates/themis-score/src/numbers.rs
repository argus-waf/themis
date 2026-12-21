use std::collections::BTreeSet;

use rayon::prelude::*;
use themis_core::{ATTACK, BENIGN};
use themis_metrics::{
    Bootstrap, BootstrapConfig, Counts, Interval, Rate, balanced_accuracy, pooled_rate, stratified_bootstrap,
    stratified_mean,
};

use crate::ScoreError;
use crate::model::{CONFIDENCE, CRAWL3_CHECK, Cell, Figure, Kept, LOCATIONS, PLACED_EVAL, REPS, SetScore, Split};
use crate::prep::{Kind, Prepared, Sample, values};
use crate::v10;

pub(crate) fn cfg(seed: impl Into<String>) -> BootstrapConfig {
    BootstrapConfig { reps: REPS, seed: seed.into(), confidence: CONFIDENCE }
}

/// one rate over a sample, its interval from a bootstrap of the sample's clusters within their strata
pub(crate) fn sample_rate(s: &Sample, errors_are_hits: bool, seed: String) -> Rate {
    let total = s.total();
    let c = cfg(seed);
    let boot = (total.hits > 0 && total.hits < total.n)
        .then(|| stratified_bootstrap(&s.strata, &c, |w| [pooled_rate(&s.counts, w)]))
        .map(|[b]| b);
    Rate::clustered(total, errors(s, errors_are_hits), boot.as_ref(), c.method("cluster-bootstrap"), CONFIDENCE)
}

fn errors(s: &Sample, errors_are_hits: bool) -> impl Iterator<Item = (u64, u64)> + '_ {
    s.counts.iter().map(move |c| (c.n, if errors_are_hits { c.hits } else { c.misses() }))
}

/// 1 - a false-alarm rate, its bounds mirrored
pub(crate) fn complement(r: &Rate) -> Rate {
    Rate {
        hits: r.n - r.hits,
        n: r.n,
        value: r.value.map(|v| 1.0 - v),
        lo: r.hi.map(|v| 1.0 - v),
        hi: r.lo.map(|v| 1.0 - v),
        method: r.method.clone(),
        spread: r.spread.clone(),
    }
}

/// TPR over attack samples and FPR over benign samples from one set of draws, with BA = (TPR + TNR) / 2 read off
/// the same draws - every sample keeps its own strata
pub(crate) fn pooled_three(attack: &[&Sample], benign: &[&Sample], seed: String) -> (Rate, Rate, Rate, Figure) {
    let join = |parts: &[&Sample]| {
        let mut s = Sample::default();
        for p in parts {
            s.strata.extend(&p.strata);
            s.counts.extend(&p.counts);
        }
        s
    };
    let (a, b) = (join(attack), join(benign));
    let (ta, tb) = (a.total(), b.total());
    let c = cfg(seed);
    let moves = |t: Counts| t.hits > 0 && t.hits < t.n;
    let boot = (moves(ta) || moves(tb)).then(|| {
        let strata: Vec<usize> = a.strata.iter().chain(&b.strata).copied().collect();
        let na = a.counts.len();
        stratified_bootstrap(&strata, &c, |w| {
            let tpr = pooled_rate(&a.counts, &w[..na]);
            let fpr = pooled_rate(&b.counts, &w[na..]);
            [tpr, fpr, balanced_accuracy(tpr, 1.0 - fpr)]
        })
    });
    let method = c.method("cluster-bootstrap");
    let pick = |i: usize, t: Counts| boot.as_ref().filter(|_| moves(t)).map(|b| &b[i]);
    let tpr = Rate::clustered(ta, errors(&a, false), pick(0, ta), method.clone(), CONFIDENCE);
    let fpr = Rate::clustered(tb, errors(&b, true), pick(1, tb), method.clone(), CONFIDENCE);
    let tnr = complement(&fpr);
    let ba = ba_figure(&tpr, &tnr, boot.as_ref().map(|b| &b[2]), method);
    (tpr, fpr, tnr, ba)
}

/// a draw interval in percent as the bootstrap a rate takes its bounds from
fn drawn(ci: Option<[f64; 2]>) -> Option<Bootstrap> {
    ci.map(|[lo, hi]| Bootstrap {
        interval: Interval { lo: lo / 100.0, hi: hi / 100.0 },
        replicates: Vec::new(),
        dropped: 0,
    })
}

fn drawn_rate(s: &Sample, errors_are_hits: bool, ci: Option<[f64; 2]>, method: &str) -> Rate {
    Rate::clustered(s.total(), errors(s, errors_are_hits), drawn(ci).as_ref(), method.into(), CONFIDENCE)
}

/// a wcp set's rates take their bounds from v10's own draws, which match v10 bit for bit, so the set draws nothing
/// of its own and every wcp-diag figure in a report is the same one
fn wcp_three(attack: &Sample, benign: &Sample, w: &v10::Wcp) -> (Rate, Rate, Rate, Figure) {
    let tpr = drawn_rate(attack, false, w.tpr.ci, "payload-within-class-bootstrap-95");
    let fpr = drawn_rate(benign, true, w.tnr.ci.map(|[a, b]| [100.0 - b, 100.0 - a]), "site-bootstrap-95");
    let tnr = complement(&fpr);
    let ba = ba_figure(&tpr, &tnr, drawn(w.ba.ci).as_ref(), "site-and-payload-bootstrap-95".into());
    (tpr, fpr, tnr, ba)
}

/// BA from TPR and TNR - its interval from the joint draws when they move, else the bounds of its two parts
pub(crate) fn ba_figure(tpr: &Rate, tnr: &Rate, boot: Option<&themis_metrics::Bootstrap>, method: String) -> Figure {
    let (Some(p), Some(q)) = (tpr.value, tnr.value) else {
        return Figure::none("none");
    };
    let approximate = [tpr, tnr].iter().any(|r| r.spread.as_ref().is_some_and(|s| s.approximate));
    let value = Some(balanced_accuracy(p, q));
    match boot.filter(|b| !b.interval.lo.is_nan() && b.interval.lo < b.interval.hi) {
        Some(b) => Figure { value, lo: Some(b.interval.lo), hi: Some(b.interval.hi), method, approximate },
        None => Figure {
            value,
            lo: tpr.lo.zip(tnr.lo).map(|(a, b)| balanced_accuracy(a, b)),
            hi: tpr.hi.zip(tnr.hi).map(|(a, b)| balanced_accuracy(a, b)),
            method: "part-bounds-95".into(),
            approximate,
        },
    }
}

type Key<'a> = Box<dyn Fn(usize) -> Option<&'a str> + Sync + 'a>;

pub(crate) struct Spec<'a> {
    pub by: &'static str,
    pub label: u8,
    pub key: Key<'a>,
    pub wilson: bool,
    pub ordered: bool,
}

fn role_is<'a>(p: &Prepared<'a>, role: &'static str) -> Result<impl Fn(usize) -> bool + Sync + 'a, ScoreError> {
    let c = p.require("role")?;
    Ok(move |r: usize| c.get(r) == Some(role))
}

fn keyed<'a>(col: &'a themis_core::Column, keep: impl Fn(usize) -> bool + Sync + 'a) -> Key<'a> {
    let v = values(col);
    Box::new(move |r| if keep(r) { v(r) } else { None })
}

fn flag_specs<'a>(p: &Prepared<'a>) -> Vec<Spec<'a>> {
    let mut out = Vec::new();
    for by in ["body_encoded", "long_target"] {
        let Some(col) = p.table().column(by) else { continue };
        if !col.codes.iter().any(|&c| col.values.get(c as usize).is_some_and(|v| v == "true")) {
            continue;
        }
        for label in [ATTACK, BENIGN] {
            out.push(Spec { by, label, key: keyed(col, |_| true), wilson: false, ordered: false });
        }
    }
    out
}

pub(crate) fn specs<'a>(p: &Prepared<'a>) -> Result<Vec<Spec<'a>>, ScoreError> {
    let t = p.table();
    let mut out = Vec::new();
    match p.kind {
        Kind::Crawl => {
            if let Some(col) = t.column("third_party") {
                out.push(Spec {
                    by: "third_party",
                    label: BENIGN,
                    key: keyed(col, |_| true),
                    wilson: false,
                    ordered: false,
                });
            }
        }
        Kind::Gate => {
            let group = p.require("group")?;
            let location = p.require("location")?;
            out.push(Spec { by: "family", label: ATTACK, key: keyed(group, |_| true), wilson: true, ordered: false });
            out.push(Spec {
                by: "location",
                label: ATTACK,
                key: keyed(location, |_| true),
                wilson: true,
                ordered: true,
            });
            out.push(Spec { by: "group", label: BENIGN, key: keyed(group, |_| true), wilson: true, ordered: false });
            out.push(Spec {
                by: "location",
                label: BENIGN,
                key: keyed(location, |_| true),
                wilson: false,
                ordered: true,
            });
        }
        Kind::Placed => {
            let class = p.require("attack_class")?;
            let location = p.require("location")?;
            out.push(Spec {
                by: "location",
                label: ATTACK,
                key: keyed(location, role_is(p, "placed")?),
                wilson: false,
                ordered: true,
            });
            out.push(Spec {
                by: "class",
                label: ATTACK,
                key: keyed(class, role_is(p, "placed")?),
                wilson: false,
                ordered: false,
            });
            out.push(Spec {
                by: "natives-by-class",
                label: ATTACK,
                key: keyed(class, role_is(p, "native")?),
                wilson: false,
                ordered: false,
            });
        }
        Kind::Wcp => {
            let class = p.require("attack_class")?;
            out.push(Spec { by: "class", label: ATTACK, key: keyed(class, |_| true), wilson: false, ordered: false });
        }
        Kind::Other => {}
    }
    out.extend(flag_specs(p));
    Ok(out)
}

/// the keys a breakdown shows, locations in their fixed order first
pub(crate) fn keys_of(p: &Prepared<'_>, spec: &Spec<'_>) -> Vec<String> {
    let t = p.table();
    let found: BTreeSet<&str> =
        (0..t.rows()).filter(|&r| t.labels[r] == spec.label).filter_map(|r| (spec.key)(r)).collect();
    if !spec.ordered {
        return found.into_iter().map(str::to_string).collect();
    }
    let mut keys: Vec<String> = LOCATIONS.iter().filter(|l| found.contains(**l)).map(|l| l.to_string()).collect();
    keys.extend(found.into_iter().filter(|k| !LOCATIONS.contains(k)).map(str::to_string));
    keys
}

/// every breakdown's cells for a hit rule, each cell bootstrapped on its own seed so cells run in parallel
pub(crate) fn splits(
    p: &Prepared<'_>,
    specs: &[Spec<'_>],
    seed: &str,
    hit: &(dyn Fn(usize) -> bool + Sync),
    errors_are_hits: impl Fn(u8) -> bool + Sync,
    wcp: Option<&v10::Wcp>,
) -> Vec<Split> {
    let jobs: Vec<(usize, String)> =
        specs.iter().enumerate().flat_map(|(i, s)| keys_of(p, s).into_iter().map(move |k| (i, k))).collect();
    let rates: Vec<Rate> = jobs
        .par_iter()
        .map(|(i, k)| {
            let spec = &specs[*i];
            let s = p.sample(spec.label, |r| (spec.key)(r) == Some(k.as_str()), hit);
            let drawn = wcp
                .filter(|_| spec.by == "class" && spec.label == ATTACK)
                .and_then(|w| w.per_class.0.iter().find(|(c, _)| c == k));
            if let Some((_, c)) = drawn {
                drawn_rate(&s, errors_are_hits(spec.label), c.ci, "payload-bootstrap-95")
            } else if spec.wilson {
                Rate::wilson(s.total(), CONFIDENCE)
            } else {
                let what = if spec.label == ATTACK { "attack" } else { "benign" };
                sample_rate(&s, errors_are_hits(spec.label), format!("{seed}/{what}/{}/{k}", spec.by))
            }
        })
        .collect();
    let mut out: Vec<Split> = specs
        .iter()
        .map(|s| Split {
            by: s.by.to_string(),
            label: if s.label == ATTACK { "attack".into() } else { "benign".into() },
            cells: Vec::new(),
        })
        .collect();
    for ((i, key), rate) in jobs.into_iter().zip(rates) {
        out[i].cells.push(Cell { key, rate });
    }
    out.retain(|s| !s.cells.is_empty());
    out
}

pub(crate) fn seed_of(p: &Prepared<'_>) -> String {
    format!("{}/{}", p.name(), p.input.sha256)
}

pub(crate) fn set_score(p: &Prepared<'_>, kept: Kept) -> Result<SetScore, ScoreError> {
    let seed = seed_of(p);
    let blocked = |r: usize| p.blocked.get(r);
    let specs = specs(p)?;
    let wcp = if p.kind == Kind::Wcp { Some(v10::wcp(p.table(), &p.blocked)?) } else { None };
    let ((tpr, fpr, tnr, ba), splits) = rayon::join(
        || {
            let attack = p.sample(ATTACK, |_| true, blocked);
            let benign = p.sample(BENIGN, |_| true, blocked);
            match &wcp {
                Some(w) => wcp_three(&attack, &benign, w),
                None => pooled_three(&[&attack], &[&benign], format!("{seed}/plain")),
            }
        },
        || splits(p, &specs, &seed, &blocked, |label| label == BENIGN, wcp.as_ref()),
    );
    let family_mean = (p.kind == Kind::Gate).then(|| {
        splits.iter().find(|s| s.by == "family" && s.label == "attack").and_then(|s| {
            stratified_mean(&s.cells.iter().map(|c| Counts::new(c.rate.hits, c.rate.n)).collect::<Vec<_>>(), CONFIDENCE)
        })
    });
    let t = p.table();
    let (benign, attack) = t.label_counts();
    Ok(SetScore {
        name: p.name().to_string(),
        class: p.input.class,
        sha256: p.input.sha256.to_string(),
        in_score: matches!(p.name(), PLACED_EVAL | CRAWL3_CHECK),
        kept,
        decisions_sha256: p.input.decisions.digest(),
        rows: t.rows() as u64,
        benign: benign as u64,
        attack: attack as u64,
        answers: p.answers.clone(),
        tpr,
        fpr,
        tnr,
        ba,
        splits,
        family_mean: family_mean.flatten(),
        clusters: format!("attack: {} - benign: {}", p.kind.clusters(ATTACK), p.kind.clusters(BENIGN)),
    })
}

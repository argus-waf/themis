use serde::{Deserialize, Serialize};
use themis_core::{ATTACK, BENIGN};
use themis_metrics::{Bootstrap, from_replicates, pooled_rate, stratified_replicates, z_for};

use crate::model::{CONFIDENCE, CRAWL3_CHECK, FORMULA_ID, FORMULA_VERSION, LOCATIONS, PLACED_EVAL, Score, SubjectRef};
use crate::numbers::cfg;
use crate::prep::{Prepared, Sample, prepare};
use crate::ts1::{self, Placements, stream};
use crate::{ScoreError, SetInput};

/// one run's score with the decisions it was made from - only the sets whose decisions are in memory
#[derive(Clone, Debug)]
pub struct ComparableRun<'a> {
    pub score: &'a Score,
    pub sets: Vec<SetInput<'a>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunRef {
    pub subject: SubjectRef,
    pub data_version: String,
    pub ts: Option<f64>,
}

/// a minus b, with a 95% interval - paired when both sides' decisions shared the draws, else marked unpaired
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Delta {
    pub value: Option<f64>,
    pub lo: Option<f64>,
    pub hi: Option<f64>,
    pub paired: bool,
    pub method: String,
}

impl Delta {
    fn value_only(a: Option<f64>, b: Option<f64>, method: &str) -> Delta {
        Delta { value: a.zip(b).map(|(a, b)| a - b), lo: None, hi: None, paired: false, method: method.into() }
    }
}

/// rows only one side blocks - on attacks a side stops what the other misses, on benign rows it false-alarms where
/// the other does not
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flips {
    pub attacks_a_only: u64,
    pub attacks_b_only: u64,
    pub benign_a_only: u64,
    pub benign_b_only: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetDelta {
    pub set: String,
    pub paired: bool,
    pub tpr: Delta,
    pub fpr: Delta,
    pub ba: Delta,
    pub flips: Option<Flips>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocationDelta {
    pub location: String,
    pub delta: Delta,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub a: RunRef,
    pub b: RunRef,
    pub ts: Delta,
    pub r: Delta,
    pub f: Delta,
    pub r_by_location: Vec<LocationDelta>,
    /// placements one side stops under the paired rule and the other does not
    pub r_flips: Option<Flips>,
    pub overall_tpr: Delta,
    pub overall_fpr: Delta,
    pub overall_ba: Delta,
    pub sets: Vec<SetDelta>,
    pub notes: Vec<String>,
}

fn run_ref(s: &Score) -> RunRef {
    RunRef { subject: s.subject.clone(), data_version: s.data_version.clone(), ts: s.ts() }
}

fn paired(boot: &Bootstrap, value: f64, method: String) -> Delta {
    let i = boot.interval;
    let ok = !i.lo.is_nan();
    Delta {
        value: (!value.is_nan()).then_some(value),
        lo: ok.then_some(i.lo),
        hi: ok.then_some(i.hi),
        paired: true,
        method,
    }
}

fn diff(a: &[f64], b: &[f64]) -> Bootstrap {
    from_replicates(a.iter().zip(b).map(|(x, y)| x - y).collect(), CONFIDENCE)
}

/// two unpaired readings, each interval read as a normal one - wider than a paired reading would be
fn unpaired(a: (Option<f64>, Option<f64>, Option<f64>), b: (Option<f64>, Option<f64>, Option<f64>)) -> Delta {
    let z = z_for(CONFIDENCE);
    let se = |lo: Option<f64>, hi: Option<f64>| lo.zip(hi).map(|(l, h)| (h - l) / (2.0 * z));
    let value = a.0.zip(b.0).map(|(x, y)| x - y);
    let half = se(a.1, a.2).zip(se(b.1, b.2)).map(|(x, y)| z * (x * x + y * y).sqrt());
    Delta {
        value,
        lo: value.zip(half).map(|(v, h)| v - h),
        hi: value.zip(half).map(|(v, h)| v + h),
        paired: false,
        method: "unpaired-normal-95".into(),
    }
}

fn flips(a: &Prepared<'_>, b: &Prepared<'_>) -> Flips {
    let t = a.table();
    let mut f = Flips::default();
    for r in 0..t.rows() {
        if !a.counted.get(r) || !b.counted.get(r) {
            continue;
        }
        let (x, y) = (a.blocked.get(r), b.blocked.get(r));
        match (t.labels[r], x && !y, y && !x) {
            (ATTACK, true, _) => f.attacks_a_only += 1,
            (ATTACK, _, true) => f.attacks_b_only += 1,
            (BENIGN, true, _) => f.benign_a_only += 1,
            (BENIGN, _, true) => f.benign_b_only += 1,
            _ => {}
        }
    }
    f
}

/// TPR, FPR and BA differences over shared draws of the same clusters
fn set_delta(a: &Prepared<'_>, b: &Prepared<'_>) -> SetDelta {
    let all = |_: usize| true;
    let s = |p: &Prepared<'_>, label| p.sample(label, all, |r| p.blocked.get(r));
    let (aa, ab, ba, bb) = (s(a, ATTACK), s(a, BENIGN), s(b, ATTACK), s(b, BENIGN));
    let seed = format!("compare/{}/{}", a.name(), a.input.sha256);
    let (d, point) = three(&[&aa], &[&ab], &[&ba], &[&bb], &seed);
    let method = cfg(&seed).method("paired-cluster-bootstrap");
    SetDelta {
        set: a.name().to_string(),
        paired: true,
        tpr: paired(&d[0], point[0], method.clone()),
        fpr: paired(&d[1], point[1], method.clone()),
        ba: paired(&d[2], point[2], method),
        flips: Some(flips(a, b)),
    }
}

fn join(parts: &[&Sample]) -> Sample {
    let mut s = Sample::default();
    for p in parts {
        s.strata.extend(&p.strata);
        s.counts.extend(&p.counts);
    }
    s
}

/// the paired draws of TPR, FPR and BA differences, and their point values
fn three(aa: &[&Sample], ab: &[&Sample], ba: &[&Sample], bb: &[&Sample], seed: &str) -> (Vec<Bootstrap>, [f64; 3]) {
    let (aa, ab, ba, bb) = (join(aa), join(ab), join(ba), join(bb));
    let na = aa.counts.len();
    let strata: Vec<usize> = aa.strata.iter().chain(&ab.strata).copied().collect();
    let read = |att: &Sample, ben: &Sample, w: &[u32]| {
        let tpr = pooled_rate(&att.counts, &w[..na]);
        let fpr = pooled_rate(&ben.counts, &w[na..]);
        [tpr, fpr, 0.5 * (tpr + 1.0 - fpr)]
    };
    let boots = stratified_replicates(&strata, &cfg(seed), 3, |w, out| {
        let (x, y) = (read(&aa, &ab, w), read(&ba, &bb, w));
        for i in 0..3 {
            out[i] = x[i] - y[i];
        }
    });
    let ones = vec![1u32; strata.iter().sum()];
    let (x, y) = (read(&aa, &ab, &ones), read(&ba, &bb, &ones));
    (boots, [x[0] - y[0], x[1] - y[1], x[2] - y[2]])
}

fn placement_flips(a: &Placements, b: &Placements) -> Flips {
    let mut f = Flips::default();
    let mut j = 0;
    for &(row, x) in &a.rows {
        while j < b.rows.len() && b.rows[j].0 < row {
            j += 1;
        }
        if let Some(&(r, y)) = b.rows.get(j)
            && r == row
        {
            f.attacks_a_only += (x && !y) as u64;
            f.attacks_b_only += (y && !x) as u64;
        }
    }
    f
}

fn ready<'a>(run: &'a ComparableRun<'a>) -> Result<Vec<Prepared<'a>>, ScoreError> {
    run.sets
        .iter()
        .map(|s| {
            let scored = run.score.set(s.name).ok_or_else(|| {
                ScoreError::Mismatch(format!("set {} was not in {}'s score", s.name, run.score.subject.name))
            })?;
            if scored.sha256 != s.sha256 || scored.decisions_sha256 != s.decisions.digest() {
                return Err(ScoreError::Mismatch(format!(
                    "the decisions given for {} are not the ones {}'s score was made from",
                    s.name, run.score.subject.name
                )));
            }
            prepare(s, &run.score.policy, &run.score.declared)
        })
        .collect()
}

fn find<'p, 'a>(ps: &'p [Prepared<'a>], name: &str) -> Option<&'p Prepared<'a>> {
    ps.iter().find(|p| p.name() == name)
}

/// a against b on identical data - every set both scored must have the same sha256. Sets whose decisions both runs
/// hand in are compared paired, on shared draws, with flips both ways; crawl3-check keeps no per-row decisions after
/// a look, so unless both runs hold it in memory its difference is unpaired and labelled so
pub fn compare(a: &ComparableRun<'_>, b: &ComparableRun<'_>) -> Result<Comparison, ScoreError> {
    let (sa, sb) = (a.score, b.score);
    if sa.data_version != sb.data_version {
        return Err(ScoreError::Mismatch(format!("data {} against data {}", sa.data_version, sb.data_version)));
    }
    for x in &sa.sets {
        if let Some(y) = sb.set(&x.name)
            && x.sha256 != y.sha256
        {
            return Err(ScoreError::Mismatch(format!("set {} differs - {} against {}", x.name, x.sha256, y.sha256)));
        }
    }
    let (pa, pb) = (ready(a)?, ready(b)?);
    let mut notes = Vec::new();

    let mut sets = Vec::new();
    for x in &sa.sets {
        let Some(y) = sb.set(&x.name) else { continue };
        match (find(&pa, &x.name), find(&pb, &x.name)) {
            (Some(p), Some(q)) => sets.push(set_delta(p, q)),
            _ => sets.push(SetDelta {
                set: x.name.clone(),
                paired: false,
                tpr: unpaired((x.tpr.value, x.tpr.lo, x.tpr.hi), (y.tpr.value, y.tpr.lo, y.tpr.hi)),
                fpr: unpaired((x.fpr.value, x.fpr.lo, x.fpr.hi), (y.fpr.value, y.fpr.lo, y.fpr.hi)),
                ba: unpaired((x.ba.value, x.ba.lo, x.ba.hi), (y.ba.value, y.ba.lo, y.ba.hi)),
                flips: None,
            }),
        }
    }

    let placed = find(&pa, PLACED_EVAL).zip(find(&pb, PLACED_EVAL));
    let crawl = find(&pa, CRAWL3_CHECK).zip(find(&pb, CRAWL3_CHECK));
    let mut r = Delta::value_only(
        sa.recall.as_ref().and_then(|x| x.value.value),
        sb.recall.as_ref().and_then(|x| x.value.value),
        "none",
    );
    let mut r_by_location = Vec::new();
    let mut r_flips = None;
    let mut r_draws = None;
    if let Some((p, q)) = placed {
        let (x, y) = (ts1::placements(p, &p.blocked, &p.counted)?, ts1::placements(q, &q.blocked, &q.counted)?);
        let seed = stream(p.name(), p.input.sha256);
        let (bx, by) = (x.replicates(&seed), y.replicates(&seed));
        let (px, py) = (x.point(), y.point());
        let method = format!("paired-{}", cfg(&seed).method("payload-bootstrap"));
        r = paired(&diff(&bx[0].replicates, &by[0].replicates), px[0] - py[0], method.clone());
        for (l, name) in LOCATIONS.iter().enumerate() {
            let v = px[2 + l] - py[2 + l];
            if !v.is_nan() {
                let delta = paired(&diff(&bx[2 + l].replicates, &by[2 + l].replicates), v, method.clone());
                r_by_location.push(LocationDelta { location: name.to_string(), delta });
            }
        }
        r_flips = Some(placement_flips(&x, &y));
        r_draws = Some((bx.into_iter().next().unwrap().replicates, by.into_iter().next().unwrap().replicates));
    }
    let fa = sa.false_alarms.as_ref().map(|f| (f.value.value, f.value.lo, f.value.hi));
    let fb = sb.false_alarms.as_ref().map(|f| (f.value.value, f.value.lo, f.value.hi));
    let mut f = match (fa, fb) {
        (Some(x), Some(y)) => unpaired(x, y),
        _ => Delta::value_only(None, None, "none"),
    };
    let mut f_draws = None;
    if let Some((p, q)) = crawl {
        let (x, y) =
            (ts1::sites(p, &p.blocked, &p.counted, |_| true)?, ts1::sites(q, &q.blocked, &q.counted, |_| true)?);
        let seed = stream(p.name(), p.input.sha256);
        let (bx, by) = (x.replicates(&seed), y.replicates(&seed));
        let point = |s: &ts1::Sites| {
            let mut out = [0.0; 2];
            s.draw(&vec![1; s.distinct.len()], &mut out);
            out[0]
        };
        let method = format!("paired-{}", cfg(&seed).method("site-bootstrap"));
        f = paired(&diff(&bx[0].replicates, &by[0].replicates), point(&x) - point(&y), method);
        f_draws = Some((bx.into_iter().next().unwrap().replicates, by.into_iter().next().unwrap().replicates));
    } else if fa.is_some() && fb.is_some() {
        notes.push(
            "crawl3-check keeps no per-row decisions after a look, so its difference is unpaired - each side's \
             interval read as normal"
                .into(),
        );
    }
    let ts = match (r_draws, f_draws, sa.headline.as_ref(), sb.headline.as_ref()) {
        (Some((ra, rb)), Some((fa, fb)), Some(x), Some(y)) => {
            let ta: Vec<f64> = ra.iter().zip(&fa).map(|(&r, &f)| ts1::ts1(r, f)).collect();
            let tb: Vec<f64> = rb.iter().zip(&fb).map(|(&r, &f)| ts1::ts1(r, f)).collect();
            let method = format!("paired-joint-bootstrap-95/{}/{FORMULA_ID}-{FORMULA_VERSION}", ta.len());
            paired(&diff(&ta, &tb), x.ts.value.unwrap_or(f64::NAN) - y.ts.value.unwrap_or(f64::NAN), method)
        }
        (_, _, Some(x), Some(y)) => {
            notes.push(
                "the Themis score's difference is unpaired - pairing it needs both runs' crawl3-check decisions in \
                 memory"
                    .into(),
            );
            unpaired((x.ts.value, x.ts.lo, x.ts.hi), (y.ts.value, y.ts.lo, y.ts.hi))
        }
        _ => Delta::value_only(sa.ts(), sb.ts(), "none"),
    };

    let (mut oa, mut ob) = (sa.overall.as_ref(), sb.overall.as_ref());
    if oa.zip(ob).is_some_and(|(x, y)| x.sets != y.sets) {
        notes.push("the overall numbers pool different sets on each side, so they are not compared".into());
        (oa, ob) = (None, None);
    }
    let pick = |o: Option<&crate::Overall>, f: fn(&crate::Overall) -> Option<f64>| o.and_then(f);
    let mut overall_tpr = Delta::value_only(pick(oa, |o| o.tpr.value), pick(ob, |o| o.tpr.value), "none");
    let mut overall_fpr = Delta::value_only(pick(oa, |o| o.fpr.value), pick(ob, |o| o.fpr.value), "none");
    let mut overall_ba = Delta::value_only(pick(oa, |o| o.ba.value), pick(ob, |o| o.ba.value), "none");
    let crawl_absent = sa.set(CRAWL3_CHECK).is_none() && sb.set(CRAWL3_CHECK).is_none();
    if let Some((p, q)) = placed.filter(|_| oa.is_some() && ob.is_some()) {
        let all = |_: usize| true;
        let s = |p: &Prepared<'_>, label| p.sample(label, all, |r| p.blocked.get(r));
        let (xa, ya) = (s(p, ATTACK), s(q, ATTACK));
        let (mut xb, mut yb) = (vec![s(p, BENIGN)], vec![s(q, BENIGN)]);
        if let Some((c, d)) = crawl {
            xb.push(s(c, BENIGN));
            yb.push(s(d, BENIGN));
        }
        let seed = format!("compare/overall/{}", p.input.sha256);
        let (boots, point) =
            three(&[&xa], &xb.iter().collect::<Vec<_>>(), &[&ya], &yb.iter().collect::<Vec<_>>(), &seed);
        let method = cfg(&seed).method("paired-cluster-bootstrap");
        overall_tpr = paired(&boots[0], point[0], method.clone());
        if crawl.is_some() || crawl_absent {
            overall_fpr = paired(&boots[1], point[1], method.clone());
            overall_ba = paired(&boots[2], point[2], method);
        }
    }
    Ok(Comparison {
        a: run_ref(sa),
        b: run_ref(sb),
        ts,
        r,
        f,
        r_by_location,
        r_flips,
        overall_tpr,
        overall_fpr,
        overall_ba,
        sets,
        notes,
    })
}

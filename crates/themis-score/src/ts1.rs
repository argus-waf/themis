use std::collections::HashMap;

use themis_core::{ATTACK, BENIGN, Bits, NULL_CODE};
use themis_metrics::{Bootstrap, Counts, Rate, from_replicates, pooled_rate, stratified_replicates};

use crate::ScoreError;
use crate::model::{
    Bin, CONFIDENCE, Cell, FORMULA_ID, FORMULA_VERSION, FalseAlarms, Figure, Headline, LAMBDA, LOCATIONS, PairedRecall,
};
use crate::numbers::{cfg, sample_rate};
use crate::prep::{NONE, Prepared, Sample, values};

/// the formula itself - R and F as fractions, TS in points
pub fn ts1(r: f64, f: f64) -> f64 {
    100.0 * r / (1.0 + LAMBDA * f)
}

pub(crate) fn stream(set: &str, sha256: &str) -> String {
    format!("{FORMULA_ID}/{FORMULA_VERSION}/{set}/{sha256}")
}

const L: usize = LOCATIONS.len();

/// placed-eval's placements laid out for R's draws - payloads that carry a placement, by class
pub(crate) struct Placements {
    pub strata: Vec<usize>,
    pub classes: Vec<String>,
    pub class_of: Vec<usize>,
    pub n: Vec<[u64; L]>,
    pub s: Vec<[u64; L]>,
    pub placements: u64,
    pub stopped: u64,
    pub blocked: u64,
    pub voided: u64,
    pub carriers: u64,
    pub carriers_blocking: u64,
    pub carrier_free: Sample,
    pub excluded: u64,
    pub other_locations: Vec<String>,
    /// every counted placement's row and whether it was stopped, by row
    pub rows: Vec<(u32, bool)>,
}

/// the placements with the paired rule applied under the given effective decisions - `stopped` when the placement
/// is blocked and its carrier sent alone is not
pub(crate) fn placements(p: &Prepared<'_>, blocked: &Bits, counted: &Bits) -> Result<Placements, ScoreError> {
    let t = p.table();
    let role = p.require("role")?;
    let location = values(p.require("location")?);
    let carrier_id = p.require("carrier_id")?;
    let mut carrier_row: HashMap<u32, usize> = HashMap::new();
    for r in 0..t.rows() {
        if role.get(r) == Some("carrier") && carrier_row.insert(carrier_id.codes[r], r).is_some() {
            return Err(ScoreError::Data {
                set: p.name().into(),
                message: format!("carrier {:?} has more than one row", carrier_id.get(r)),
            });
        }
    }
    let cl = &p.attack;
    let total = cl.len();
    let mut n = vec![[0u64; L]; total];
    let mut s = vec![[0u64; L]; total];
    let mut present = vec![false; total];
    let mut free = vec![Counts::default(); total];
    let mut out = Placements {
        strata: Vec::new(),
        classes: Vec::new(),
        class_of: Vec::new(),
        n: Vec::new(),
        s: Vec::new(),
        placements: 0,
        stopped: 0,
        blocked: 0,
        voided: 0,
        carriers: carrier_row.len() as u64,
        carriers_blocking: carrier_row.values().filter(|&&c| counted.get(c) && blocked.get(c)).count() as u64,
        carrier_free: Sample::default(),
        excluded: 0,
        other_locations: Vec::new(),
        rows: Vec::new(),
    };
    for r in 0..t.rows() {
        if role.get(r) != Some("placed") || t.labels[r] != ATTACK || cl.of_row[r] == NONE {
            continue;
        }
        let Some(&c) = carrier_row.get(&carrier_id.codes[r]) else {
            return Err(ScoreError::Data {
                set: p.name().into(),
                message: format!("placement row {r} names carrier {:?}, which has no row", carrier_id.get(r)),
            });
        };
        let Some(at) = location(r).and_then(|v| LOCATIONS.iter().position(|l| *l == v)) else {
            let other = location(r).unwrap_or("none").to_string();
            if !out.other_locations.contains(&other) {
                out.other_locations.push(other);
            }
            continue;
        };
        let k = cl.of_row[r] as usize;
        present[k] = true;
        if !counted.get(r) || !counted.get(c) {
            out.excluded += 1;
            continue;
        }
        let (bp, bc) = (blocked.get(r), blocked.get(c));
        n[k][at] += 1;
        s[k][at] += (bp && !bc) as u64;
        out.placements += 1;
        out.stopped += (bp && !bc) as u64;
        out.blocked += bp as u64;
        out.voided += (bp && bc) as u64;
        out.rows.push((r as u32, bp && !bc));
        if !bc {
            free[k].add(bp);
        }
    }
    out.other_locations.sort();
    out.carrier_free = Sample::compress(&cl.strata, &free, &present);
    let mut at = 0;
    for (ci, &k) in cl.strata.iter().enumerate() {
        let before = out.n.len();
        for i in at..at + k {
            if present[i] {
                out.n.push(n[i]);
                out.s.push(s[i]);
                out.class_of.push(out.classes.len());
            }
        }
        if out.n.len() > before {
            out.strata.push(out.n.len() - before);
            out.classes.push(cl.names[ci].clone());
        }
        at += k;
    }
    Ok(out)
}

impl Placements {
    pub(crate) fn location_totals(&self) -> ([u64; L], [u64; L]) {
        let (mut n, mut s) = ([0u64; L], [0u64; L]);
        for (a, b) in self.n.iter().zip(&self.s) {
            for l in 0..L {
                n[l] += a[l];
                s[l] += b[l];
            }
        }
        (n, s)
    }

    /// the locations R averages over - those holding a placement
    pub(crate) fn live(&self) -> Vec<usize> {
        let (n, _) = self.location_totals();
        (0..L).filter(|&l| n[l] > 0).collect()
    }

    /// R, the class-balanced R, then each location's and each class's stopped share, under one draw's weights
    pub(crate) fn draw(&self, w: &[u32], live: &[usize], out: &mut [f64]) {
        let k = self.classes.len();
        let (mut nl, mut sl) = ([0u64; L], [0u64; L]);
        let (mut nc, mut sc) = (vec![0u64; k], vec![0u64; k]);
        for (i, &wi) in w.iter().enumerate() {
            if wi == 0 {
                continue;
            }
            let wi = wi as u64;
            let (a, b) = (&self.n[i], &self.s[i]);
            let (mut tn, mut ts) = (0u64, 0u64);
            for l in 0..L {
                nl[l] += wi * a[l];
                sl[l] += wi * b[l];
                tn += a[l];
                ts += b[l];
            }
            nc[self.class_of[i]] += wi * tn;
            sc[self.class_of[i]] += wi * ts;
        }
        let ratio = |s: u64, n: u64| if n == 0 { f64::NAN } else { s as f64 / n as f64 };
        let mean = |xs: &mut dyn Iterator<Item = f64>| {
            let (mut sum, mut count) = (0.0, 0usize);
            for x in xs {
                sum += x;
                count += 1;
            }
            if count == 0 { f64::NAN } else { sum / count as f64 }
        };
        out[0] = mean(&mut live.iter().map(|&l| ratio(sl[l], nl[l])));
        out[1] = mean(&mut (0..k).map(|c| ratio(sc[c], nc[c])));
        for l in 0..L {
            out[2 + l] = ratio(sl[l], nl[l]);
        }
        for c in 0..k {
            out[2 + L + c] = ratio(sc[c], nc[c]);
        }
    }

    /// R and the class-balanced R at the point - no weights
    pub(crate) fn point(&self) -> Vec<f64> {
        let mut out = vec![f64::NAN; 2 + L + self.classes.len()];
        self.draw(&vec![1; self.n.len()], &self.live(), &mut out);
        out
    }

    pub(crate) fn replicates(&self, seed: &str) -> Vec<Bootstrap> {
        let live = self.live();
        stratified_replicates(&self.strata, &cfg(seed), 2 + L + self.classes.len(), |w, out| self.draw(w, &live, out))
    }
}

fn figure(value: f64, boot: &Bootstrap, method: String, parts: &[&Rate]) -> Figure {
    let approximate = parts.iter().any(|r| r.spread.as_ref().is_some_and(|s| s.approximate));
    let value = (!value.is_nan()).then_some(value);
    let i = boot.interval;
    if !i.lo.is_nan() && i.lo < i.hi {
        return Figure { value, lo: Some(i.lo), hi: Some(i.hi), method, approximate };
    }
    let mean = |f: fn(&Rate) -> Option<f64>| {
        let xs: Vec<f64> = parts.iter().filter_map(|r| f(r)).collect();
        (!xs.is_empty()).then(|| xs.iter().sum::<f64>() / xs.len() as f64)
    };
    Figure { value, lo: mean(|r| r.lo), hi: mean(|r| r.hi), method: "part-bounds-95".into(), approximate }
}

pub(crate) fn paired_recall(p: &Prepared<'_>) -> Result<(PairedRecall, Vec<f64>), ScoreError> {
    let pl = placements(p, &p.blocked, &p.counted)?;
    let seed = stream(p.name(), p.input.sha256);
    let point = pl.point();
    let boots = pl.replicates(&seed);
    let method = cfg(&seed).method("payload-bootstrap");
    let (nl, sl) = pl.location_totals();
    let by_location: Vec<Cell> = (0..L)
        .filter(|&l| nl[l] > 0)
        .map(|l| {
            let clusters = pl.n.iter().zip(&pl.s).map(move |(a, b)| (a[l], a[l] - b[l]));
            let rate =
                Rate::clustered(Counts::new(sl[l], nl[l]), clusters, Some(&boots[2 + l]), method.clone(), CONFIDENCE);
            Cell { key: LOCATIONS[l].to_string(), rate }
        })
        .collect();
    let by_class: Vec<Cell> = (0..pl.classes.len())
        .map(|c| {
            let members: Vec<usize> = (0..pl.n.len()).filter(|&i| pl.class_of[i] == c).collect();
            let tot = |v: &[u64; L]| v.iter().sum::<u64>();
            let n: u64 = members.iter().map(|&i| tot(&pl.n[i])).sum();
            let s: u64 = members.iter().map(|&i| tot(&pl.s[i])).sum();
            let clusters: Vec<(u64, u64)> =
                members.iter().map(|&i| (tot(&pl.n[i]), tot(&pl.n[i]) - tot(&pl.s[i]))).collect();
            let rate =
                Rate::clustered(Counts::new(s, n), clusters, Some(&boots[2 + L + c]), method.clone(), CONFIDENCE);
            Cell { key: pl.classes[c].clone(), rate }
        })
        .filter(|c| c.rate.n > 0)
        .collect();
    let loc_rates: Vec<&Rate> = by_location.iter().map(|c| &c.rate).collect();
    let class_rates: Vec<&Rate> = by_class.iter().map(|c| &c.rate).collect();
    let worst_location = by_location
        .iter()
        .filter(|c| c.rate.value.is_some())
        .min_by(|a, b| a.rate.value.unwrap().total_cmp(&b.rate.value.unwrap()))
        .map(|c| c.key.clone());
    let free_seed = format!("{seed}/carrier-free");
    let recall = PairedRecall {
        value: figure(point[0], &boots[0], method.clone(), &loc_rates),
        by_location,
        class_balanced: figure(point[1], &boots[1], method, &class_rates),
        by_class,
        worst_location,
        placements: pl.placements,
        stopped: pl.stopped,
        blocked: pl.blocked,
        voided_by_carrier: pl.voided,
        carriers: pl.carriers,
        carriers_blocking_alone: pl.carriers_blocking,
        carrier_free: sample_rate(&pl.carrier_free, false, free_seed),
        excluded: pl.excluded,
        other_locations: pl.other_locations.clone(),
        seed,
    };
    let draws = boots.into_iter().next().map(|b| b.replicates).unwrap_or_default();
    Ok((recall, draws))
}

/// each site's distinct requests and those with a blocked copy, and its rows and blocked rows - over the benign rows
/// a filter keeps
pub(crate) struct Sites {
    pub distinct: Vec<Counts>,
    pub raw: Vec<Counts>,
}

pub(crate) fn sites(
    p: &Prepared<'_>,
    blocked: &Bits,
    counted: &Bits,
    keep: impl Fn(usize) -> bool,
) -> Result<Sites, ScoreError> {
    let t = p.table();
    let distinct = p.require("distinct")?;
    let cl = &p.benign;
    let mut groups: HashMap<(u32, u64), (bool, bool)> = HashMap::new();
    let mut raw = vec![Counts::default(); cl.len()];
    let mut present = vec![false; cl.len()];
    for r in 0..t.rows() {
        let site = cl.of_row[r];
        if site == NONE || t.labels[r] != BENIGN || !keep(r) {
            continue;
        }
        present[site as usize] = true;
        // a row with no distinct key stands for a request of its own
        let key = if distinct.codes[r] == NULL_CODE { (1 << 32) + r as u64 } else { distinct.codes[r] as u64 };
        let g = groups.entry((site, key)).or_insert((false, false));
        if counted.get(r) {
            raw[site as usize].add(blocked.get(r));
            g.0 = true;
            g.1 |= blocked.get(r);
        }
    }
    let mut d = vec![Counts::default(); cl.len()];
    for ((site, _), (any, hit)) in groups {
        if any {
            d[site as usize].add(hit);
        }
    }
    let keep_present = |v: Vec<Counts>| v.into_iter().zip(&present).filter(|(_, p)| **p).map(|(c, _)| c).collect();
    Ok(Sites { distinct: keep_present(d), raw: keep_present(raw) })
}

impl Sites {
    /// distinct F and raw FPR under one draw's site weights
    pub(crate) fn draw(&self, w: &[u32], out: &mut [f64]) {
        out[0] = pooled_rate(&self.distinct, w);
        out[1] = pooled_rate(&self.raw, w);
    }

    pub(crate) fn replicates(&self, seed: &str) -> Vec<Bootstrap> {
        stratified_replicates(&[self.distinct.len()], &cfg(seed), 2, |w, out| self.draw(w, out))
    }
}

fn site_rate(per_site: &[Counts], boot: Option<&Bootstrap>, method: String) -> Rate {
    let total: Counts = per_site.iter().copied().sum();
    let moves = total.hits > 0 && total.hits < total.n;
    Rate::clustered(total, per_site.iter().map(|c| (c.n, c.hits)), boot.filter(|_| moves), method, CONFIDENCE)
}

fn histogram(per_site: &[Counts]) -> Vec<Bin> {
    let upper = [0.001, 0.01, 0.1];
    let mut counts = [0u64; 5];
    for c in per_site.iter().filter(|c| c.n > 0) {
        let r = c.hits as f64 / c.n as f64;
        let at = if c.hits == 0 { 0 } else { upper.iter().position(|&u| r <= u).map_or(4, |i| i + 1) };
        counts[at] += 1;
    }
    let labels = ["no false alarm", "up to 0.1%", "0.1% to 1%", "1% to 10%", "over 10%"];
    labels.iter().zip(counts).map(|(l, sites)| Bin { label: l.to_string(), sites }).collect()
}

pub(crate) fn false_alarms(p: &Prepared<'_>) -> Result<(FalseAlarms, Vec<f64>), ScoreError> {
    let s = sites(p, &p.blocked, &p.counted, |_| true)?;
    let seed = stream(p.name(), p.input.sha256);
    let boots = s.replicates(&seed);
    let method = cfg(&seed).method("site-bootstrap");
    let value = site_rate(&s.distinct, Some(&boots[0]), method.clone());
    let raw = site_rate(&s.raw, Some(&boots[1]), method);
    let mut by_party = Vec::new();
    if let Some(col) = p.table().column("third_party") {
        let v = values(col);
        let mut keys: Vec<&str> = (0..p.table().rows()).filter_map(&v).collect();
        keys.sort_unstable();
        keys.dedup();
        for key in keys {
            let part = sites(p, &p.blocked, &p.counted, |r| v(r) == Some(key))?;
            let part_seed = format!("{seed}/third_party/{key}");
            let b = part.replicates(&part_seed);
            let rate = site_rate(&part.distinct, Some(&b[0]), cfg(&part_seed).method("site-bootstrap"));
            by_party.push(Cell { key: key.to_string(), rate });
        }
    }
    let f = FalseAlarms {
        sites: s.distinct.len() as u64,
        sites_with_false_alarm: s.distinct.iter().filter(|c| c.hits > 0).count() as u64,
        histogram: histogram(&s.distinct),
        value,
        raw,
        by_party,
        seed,
    };
    let draws = boots.into_iter().next().map(|b| b.replicates).unwrap_or_default();
    Ok((f, draws))
}

/// TS-1 with its interval - from the joint draws when both sides' draws are here, else none
pub(crate) fn headline(r: &PairedRecall, f: &FalseAlarms, draws: Option<(&[f64], &[f64])>) -> Headline {
    let (rv, fv) = (r.value.value.unwrap_or(f64::NAN), f.value.value.unwrap_or(f64::NAN));
    let value = ts1(rv, fv);
    let approximate = r.value.approximate || f.value.spread.as_ref().is_some_and(|s| s.approximate);
    let ts = match draws {
        Some((rd, fd)) => {
            let reps: Vec<f64> = rd.iter().zip(fd).map(|(&a, &b)| ts1(a, b)).collect();
            let boot = from_replicates(reps, CONFIDENCE);
            let method = format!("joint-bootstrap-95/{}/{}+{}", rd.len(), r.seed, f.seed);
            if !boot.interval.lo.is_nan() && boot.interval.lo < boot.interval.hi {
                Figure {
                    value: Some(value),
                    lo: Some(boot.interval.lo),
                    hi: Some(boot.interval.hi),
                    method,
                    approximate,
                }
            } else {
                let lo = r.value.lo.zip(f.value.hi).map(|(a, b)| ts1(a, b));
                let hi = r.value.hi.zip(f.value.lo).map(|(a, b)| ts1(a, b));
                Figure { value: Some(value), lo, hi, method: "part-bounds-95".into(), approximate }
            }
        }
        None => Figure { value: Some(value), lo: None, hi: None, method: "none".into(), approximate },
    };
    Headline { ts, r: rv, f: fv, r_minus_f: 100.0 * (rv - fv), note: None }
}

pub(crate) struct LetThrough {
    pub all: Rate,
    pub by_location: Vec<Cell>,
    pub by_class: Vec<Cell>,
    pub natives: Option<Rate>,
    pub natives_by_class: Vec<Cell>,
}

/// the flagger's share of placements and natives it lets through, every location and class apart
pub(crate) fn let_through(p: &Prepared<'_>) -> Result<LetThrough, ScoreError> {
    let role = p.require("role")?;
    let rows = p.table().rows();
    let class: Vec<Option<&str>> = (0..rows).map(values(p.require("attack_class")?)).collect();
    let location: Vec<Option<&str>> = (0..rows).map(values(p.require("location")?)).collect();
    let seed = format!("{}/{}/let-through", p.name(), p.input.sha256);
    let missed = |r: usize| !p.blocked.get(r);
    let placed = |r: usize| role.get(r) == Some("placed");
    let native = |r: usize| role.get(r) == Some("native");
    let all = sample_rate(&p.sample(ATTACK, placed, missed), true, seed.clone());
    let cells = |keep: &dyn Fn(usize) -> bool, key: &[Option<&str>], keys: Vec<String>, what: &str| {
        keys.into_iter()
            .map(|k| {
                let s = p.sample(ATTACK, |r| keep(r) && key[r] == Some(k.as_str()), missed);
                Cell { rate: sample_rate(&s, true, format!("{seed}/{what}/{k}")), key: k }
            })
            .filter(|c| c.rate.n > 0)
            .collect::<Vec<_>>()
    };
    let classes = |keep: &dyn Fn(usize) -> bool| {
        let mut ks: Vec<String> = (0..rows).filter(|&r| keep(r)).filter_map(|r| class[r]).map(str::to_string).collect();
        ks.sort();
        ks.dedup();
        ks
    };
    let locs: Vec<String> = LOCATIONS.iter().map(|l| l.to_string()).collect();
    let by_location = cells(&placed, &location, locs, "location");
    let by_class = cells(&placed, &class, classes(&placed), "class");
    let natives = p.sample(ATTACK, native, missed);
    let natives_rate = (natives.total().n > 0).then(|| sample_rate(&natives, true, format!("{seed}/natives")));
    let natives_by_class = cells(&native, &class, classes(&native), "natives");
    Ok(LetThrough { all, by_location, by_class, natives: natives_rate, natives_by_class })
}

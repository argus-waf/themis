//! The v10 reference scorer (waf-ml-engine `scripts/bench_release.py score`) ported bit for bit: its numbers, its
//! draws through numpy's generator, and its float steps in their order. It reads a Themis run the way v10 read its
//! own, so a new result lines up against every v10 result
//!
//! each function takes a set's table and the rows it blocks, in table order. Missing values follow pandas: an empty
//! text counts as missing in wcp, and a missing value that becomes text reads "None" (or "<NA>" in wcp)

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::ser::{Serialize, SerializeMap, Serializer};
use themis_core::{Bits, Column, SetTable};
use themis_metrics::{NumpyRng, NumpySeed, pairwise_sum, percentile, wilson_v10_percent};

use crate::ScoreError;

pub const PLACED_SEED: &str = "v9-placed-eval-2026-10-27";
/// gate attack rows the v10 export could not send, counted as missed
pub const UNSENDABLE_ATTACKS: u64 = 16;
/// v10's assumed share of a WCP payload's repeats that add nothing new, for its effective count
pub const PHI: f64 = 0.835;
const Z95: f64 = 1.959963984540054;
pub const LOCATIONS: [&str; 7] = crate::LOCATIONS;
const CRAWL3_REPS: usize = 2000;
const PAYLOAD_REPS: usize = 1000;
const WCP_REPS: usize = 2000;

/// a JSON object that keeps the order its entries were made in
#[derive(Clone, Debug, PartialEq)]
pub struct Ordered<V>(pub Vec<(String, V)>);

impl<V> Default for Ordered<V> {
    fn default() -> Self {
        Ordered(Vec::new())
    }
}

impl<V: Serialize> Serialize for Ordered<V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            m.serialize_entry(k, v)?;
        }
        m.end()
    }
}

impl<V> Ordered<V> {
    pub fn get(&self, key: &str) -> Option<&V> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

/// every float that v10 wrote as NaN serializes as null
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Crawl3 {
    pub n: u64,
    pub fpr: f64,
    pub ci: [f64; 2],
    pub sites: u64,
    pub sites_with_block: u64,
    pub site_share: f64,
    pub worst_site_rate: f64,
    pub worst_site_requests: u64,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Share {
    pub n: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fpr: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recall: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct GateBenign {
    pub n: u64,
    pub fpr: f64,
    pub ci: [f64; 2],
    pub by_group: Ordered<Share>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct GateAttack {
    pub n: u64,
    pub recall: f64,
    pub ci: [f64; 2],
    pub by_family: Ordered<Share>,
    pub by_mode_location: Ordered<Share>,
    pub unsendable_counted_as_missed: u64,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Gate {
    pub benign: GateBenign,
    pub attack: GateAttack,
}

/// a share in percent with its payload bootstrap - the mean of the values, payloads resampled
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Boot {
    pub value: f64,
    pub ci: [f64; 2],
    pub n: u64,
    pub payloads: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_vs_base: Option<Box<Boot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier_free: Option<Box<Boot>>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Placed {
    pub base: Ordered<Boot>,
    pub by_class: Ordered<Ordered<Boot>>,
    pub by_location: Ordered<Boot>,
    pub carriers_blocking_alone: u64,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct WcpRate {
    pub value: f64,
    pub k: f64,
    pub n: f64,
    pub requests: u64,
    pub ci: Option<[f64; 2]>,
    pub binomial: Option<[f64; 2]>,
    pub deff: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct WcpBa {
    pub value: f64,
    pub ci: Option<[f64; 2]>,
    pub binomial: [f64; 2],
    pub deff: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct WcpClass {
    pub requests: u64,
    pub blocked: f64,
    pub missed: f64,
    pub payloads: u64,
    pub recall: f64,
    pub n_eff: f64,
    pub wilson: Option<[f64; 2]>,
    pub ci: Option<[f64; 2]>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Wcp {
    pub tpr: WcpRate,
    pub tnr: WcpRate,
    pub ba: WcpBa,
    pub per_class: Ordered<WcpClass>,
}

/// v10's `sets` block - the sets a run read, under v10's own names
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Sets {
    #[serde(rename = "crawl3-check", skip_serializing_if = "Option::is_none")]
    pub crawl3_check: Option<Crawl3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
    #[serde(rename = "placed-eval", skip_serializing_if = "Option::is_none")]
    pub placed_eval: Option<Placed>,
    #[serde(rename = "placed-twin", skip_serializing_if = "Option::is_none")]
    pub placed_twin: Option<Placed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wcp: Option<Wcp>,
}

fn column<'a>(t: &'a SetTable, name: &str) -> Result<&'a Column, ScoreError> {
    t.column(name).ok_or_else(|| ScoreError::Column { set: t.name.clone(), column: name.into() })
}

fn data(t: &SetTable, message: String) -> ScoreError {
    ScoreError::Data { set: t.name.clone(), message }
}

fn check_rows(t: &SetTable, blocked: &Bits) -> Result<(), ScoreError> {
    if blocked.len() != t.rows() {
        return Err(data(t, format!("{} decisions for {} rows", blocked.len(), t.rows())));
    }
    Ok(())
}

/// a value as pandas' `astype(str)` writes it - None when missing
fn text(c: &Column, r: usize) -> &str {
    c.get(r).unwrap_or("None")
}

fn interval(sorted: &[f64]) -> [f64; 2] {
    [percentile(sorted, 2.5), percentile(sorted, 97.5)]
}

fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.sort_by(f64::total_cmp);
    v
}

/// crawl3-check's request false-alarm rate with v10's site bootstrap - Generator(0), 2,000 draws of every site
pub fn crawl3(t: &SetTable, blocked: &Bits) -> Result<Crawl3, ScoreError> {
    check_rows(t, blocked)?;
    let site = column(t, "site")?;
    let names: BTreeSet<&str> = (0..t.rows()).map(|r| text(site, r)).collect();
    let at: HashMap<&str, usize> = names.iter().enumerate().map(|(i, &n)| (n, i)).collect();
    let (mut hits, mut sizes) = (vec![0u64; names.len()], vec![0u64; names.len()]);
    for r in 0..t.rows() {
        let i = at[text(site, r)];
        hits[i] += blocked.get(r) as u64;
        sizes[i] += 1;
    }
    let s = names.len() as u64;
    let mut g = NumpyRng::from_int(0);
    let mut rates = Vec::with_capacity(CRAWL3_REPS);
    for _ in 0..CRAWL3_REPS {
        let (mut h, mut n) = (0u64, 0u64);
        for _ in 0..s {
            let j = g.bounded(s) as usize;
            h += hits[j];
            n += sizes[j];
        }
        rates.push(h as f64 / (n as f64).max(1.0));
    }
    let rate: Vec<f64> = hits.iter().zip(&sizes).map(|(&h, &n)| h as f64 / n.max(1) as f64).collect();
    let worst = (0..names.len())
        .min_by(|&a, &b| rate[b].total_cmp(&rate[a]).then(sizes[b].cmp(&sizes[a])).then(a.cmp(&b)))
        .unwrap_or(0);
    let with_block = hits.iter().filter(|&&h| h > 0).count() as u64;
    let n = t.rows() as u64;
    Ok(Crawl3 {
        n,
        fpr: blocked.count_ones() as f64 / n as f64,
        ci: interval(&sorted(rates)),
        sites: s,
        sites_with_block: with_block,
        site_share: with_block as f64 / s as f64,
        worst_site_rate: rate.get(worst).copied().unwrap_or(f64::NAN),
        worst_site_requests: sizes.get(worst).copied().unwrap_or(0),
    })
}

fn rates_by(rows: &[usize], blocked: &Bits, key: impl Fn(usize) -> String, recall: bool) -> Ordered<Share> {
    let mut groups: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for &r in rows {
        let g = groups.entry(key(r)).or_default();
        g.0 += 1;
        g.1 += blocked.get(r) as u64;
    }
    Ordered(
        groups
            .into_iter()
            .map(|(k, (n, b))| {
                let p = b as f64 / n as f64;
                let share = if recall {
                    Share { n, fpr: None, recall: Some(p) }
                } else {
                    Share { n, fpr: Some(p), recall: None }
                };
                (k, share)
            })
            .collect(),
    )
}

fn gate_ci(p: f64, n: u64) -> [f64; 2] {
    let ci = wilson_v10_percent(p, n as f64).unwrap_or([f64::NAN; 2]);
    [ci[0] / 100.0, ci[1] / 100.0]
}

/// gate's recall and false-alarm rate with Wilson intervals - the 16 unsendable attacks count as missed
pub fn gate(t: &SetTable, blocked: &Bits) -> Result<Gate, ScoreError> {
    check_rows(t, blocked)?;
    let (pack, group, location, mode) =
        (column(t, "pack")?, column(t, "group")?, column(t, "location")?, column(t, "mode")?);
    let of = |p: &str| (0..t.rows()).filter(|&r| pack.get(r) == Some(p)).collect::<Vec<_>>();
    let (benign, attack) = (of("benign"), of("attack"));
    let hits = |rows: &[usize]| rows.iter().filter(|&&r| blocked.get(r)).count() as u64;
    let n = benign.len() as u64;
    let fpr = hits(&benign) as f64 / n as f64;
    let na = attack.len() as u64 + UNSENDABLE_ATTACKS;
    let recall = hits(&attack) as f64 / na as f64;
    Ok(Gate {
        benign: GateBenign {
            n,
            fpr,
            ci: gate_ci(fpr, n),
            by_group: rates_by(&benign, blocked, |r| text(group, r).to_string(), false),
        },
        attack: GateAttack {
            n: na,
            recall,
            ci: gate_ci(recall, na),
            by_family: rates_by(&attack, blocked, |r| text(group, r).to_string(), true),
            by_mode_location: rates_by(&attack, blocked, |r| format!("{}/{}", text(mode, r), text(location, r)), true),
            unsendable_counted_as_missed: UNSENDABLE_ATTACKS,
        },
    })
}

/// v10's payload bootstrap: the mean of `values` in percent, with 1,000 draws of the payloads `groups` name - the
/// groups sorted as numbers, each draw `integers(0, n, n)`
fn payload_boot(values: &[i64], groups: &[u64], rng: &mut NumpyRng) -> Boot {
    if values.is_empty() {
        return Boot { value: f64::NAN, ci: [f64::NAN; 2], n: 0, payloads: 0, delta_vs_base: None, carrier_free: None };
    }
    let uniq: BTreeSet<u64> = groups.iter().copied().collect();
    let at: HashMap<u64, usize> = uniq.iter().enumerate().map(|(i, &g)| (g, i)).collect();
    let (mut sums, mut counts) = (vec![0i64; uniq.len()], vec![0u64; uniq.len()]);
    for (&v, g) in values.iter().zip(groups) {
        sums[at[g]] += v;
        counts[at[g]] += 1;
    }
    let n = uniq.len() as u64;
    let mut draws = Vec::with_capacity(PAYLOAD_REPS);
    for _ in 0..PAYLOAD_REPS {
        let (mut s, mut c) = (0i64, 0u64);
        for _ in 0..n {
            let j = rng.bounded(n) as usize;
            s += sums[j];
            c += counts[j];
        }
        draws.push(s as f64 / c as f64);
    }
    let total: i64 = values.iter().sum();
    let [lo, hi] = interval(&sorted(draws));
    Boot {
        value: total as f64 / values.len() as f64 * 100.0,
        ci: [lo * 100.0, hi * 100.0],
        n: values.len() as u64,
        payloads: n,
        delta_vs_base: None,
        carrier_free: None,
    }
}

struct PlacedRow {
    class: usize,
    payload: u64,
    location: usize,
    blocked: i64,
    carrier_blocked: bool,
}

fn cell(got: &[&PlacedRow], ids: &[u64], native: &[i64], rng: &mut NumpyRng, free_rng: &mut NumpyRng) -> Boot {
    let b: Vec<i64> = got.iter().map(|r| r.blocked).collect();
    let delta: Vec<i64> = b.iter().zip(native).map(|(x, y)| x - y).collect();
    let mut out = payload_boot(&b, ids, rng);
    out.delta_vs_base = Some(Box::new(payload_boot(&delta, ids, rng)));
    let keep: Vec<usize> = (0..got.len()).filter(|&i| !got[i].carrier_blocked).collect();
    let pick = |v: &[i64]| keep.iter().map(|&i| v[i]).collect::<Vec<_>>();
    let kept_ids: Vec<u64> = keep.iter().map(|&i| ids[i]).collect();
    let mut free = payload_boot(&pick(&b), &kept_ids, free_rng);
    free.delta_vs_base = Some(Box::new(payload_boot(&pick(&delta), &kept_ids, free_rng)));
    out.carrier_free = Some(Box::new(free));
    out
}

fn parse_id(t: &SetTable, c: &Column, r: usize, what: &str) -> Result<u64, ScoreError> {
    let v = c.get(r).ok_or_else(|| data(t, format!("row {r} has no {what}")))?;
    let x: f64 = v.parse().map_err(|_| data(t, format!("row {r}'s {what} is not a number")))?;
    if x < 0.0 || x.fract() != 0.0 {
        return Err(data(t, format!("row {r}'s {what} is not a whole number")));
    }
    Ok(x as u64)
}

/// placed-eval or placed-twin as v10 read it: natives as the base, each class at each location and each location over
/// classes, with the carrier-free view and the change against the base - `which` is the manifest's placed_eval_set
/// and `payloads` its payload count per class
pub fn placed(
    t: &SetTable,
    blocked: &Bits,
    which: &str,
    payloads: &BTreeMap<String, usize>,
) -> Result<Placed, ScoreError> {
    check_rows(t, blocked)?;
    let (role, class, payload, location, carrier) = (
        column(t, "role")?,
        column(t, "attack_class")?,
        column(t, "payload_id")?,
        column(t, "location")?,
        column(t, "carrier_id")?,
    );
    let classes: Vec<&String> = payloads.keys().collect();
    let class_at = |r: usize| -> Result<usize, ScoreError> {
        let c = class.get(r).unwrap_or("None");
        classes
            .iter()
            .position(|k| k.as_str() == c)
            .ok_or_else(|| data(t, format!("row {r}'s class is not in the manifest")))
    };
    let mut carriers: HashMap<u64, bool> = HashMap::new();
    for r in (0..t.rows()).filter(|&r| role.get(r) == Some("carrier")) {
        carriers.insert(parse_id(t, carrier, r, "carrier_id")?, blocked.get(r));
    }
    let mut base: Vec<Vec<i64>> = payloads.values().map(|&n| vec![0; n]).collect();
    for r in (0..t.rows()).filter(|&r| role.get(r) == Some("native")) {
        let (c, p) = (class_at(r)?, parse_id(t, payload, r, "payload_id")? as usize);
        let slot = base[c].get_mut(p).ok_or_else(|| data(t, format!("row {r}'s payload is past its class's count")))?;
        *slot = blocked.get(r) as i64;
    }
    let mut rows = Vec::new();
    for r in (0..t.rows()).filter(|&r| role.get(r) == Some("placed")) {
        let cid = parse_id(t, carrier, r, "carrier_id")?;
        let carrier_blocked = *carriers.get(&cid).ok_or_else(|| data(t, format!("row {r}'s carrier has no row")))?;
        let loc = location.get(r).unwrap_or("None");
        rows.push(PlacedRow {
            class: class_at(r)?,
            payload: parse_id(t, payload, r, "payload_id")?,
            location: LOCATIONS.iter().position(|l| *l == loc).unwrap_or(LOCATIONS.len()),
            blocked: blocked.get(r) as i64,
            carrier_blocked,
        });
    }
    let seed = |kind: &str| format!("{PLACED_SEED}/{kind}/{which}");
    let mut rng = NumpyRng::new(NumpySeed::Bytes(seed("boot").as_bytes()));
    let mut free_rng = NumpyRng::new(NumpySeed::Bytes(seed("boot-carrier-free").as_bytes()));
    // cells keep the order their (class, location) first shows up in, as v10's dict did
    let mut cells: Vec<((usize, usize), Vec<&PlacedRow>)> = Vec::new();
    for row in &rows {
        let key = (row.class, row.location);
        match cells.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(row),
            None => cells.push((key, vec![row])),
        }
    }
    let mut out = Placed {
        base: Ordered::default(),
        by_class: Ordered::default(),
        by_location: Ordered::default(),
        carriers_blocking_alone: 0,
    };
    for (c, name) in classes.iter().enumerate() {
        let ids: Vec<u64> = (0..base[c].len() as u64).collect();
        out.base.0.push((name.to_string(), payload_boot(&base[c], &ids, &mut rng)));
    }
    for (c, name) in classes.iter().enumerate() {
        let mut by_loc = Ordered::default();
        for (l, loc) in LOCATIONS.iter().enumerate() {
            let Some((_, got)) = cells.iter().find(|(k, _)| *k == (c, l)) else { continue };
            let ids: Vec<u64> = got.iter().map(|r| r.payload).collect();
            let native: Vec<i64> = got.iter().map(|r| base[c][r.payload as usize]).collect();
            by_loc.0.push((loc.to_string(), cell(got, &ids, &native, &mut rng, &mut free_rng)));
        }
        out.by_class.0.push((name.to_string(), by_loc));
    }
    let mut gid: HashMap<(usize, u64), u64> = HashMap::new();
    for (l, loc) in LOCATIONS.iter().enumerate() {
        let got: Vec<&PlacedRow> =
            cells.iter().filter(|((_, lo), _)| *lo == l).flat_map(|(_, rs)| rs.iter().copied()).collect();
        if got.is_empty() {
            continue;
        }
        let ids: Vec<u64> = got
            .iter()
            .map(|r| {
                let next = gid.len() as u64;
                *gid.entry((r.class, r.payload)).or_insert(next)
            })
            .collect();
        let native: Vec<i64> = got.iter().map(|r| base[r.class][r.payload as usize]).collect();
        out.by_location.0.push((loc.to_string(), cell(&got, &ids, &native, &mut rng, &mut free_rng)));
    }
    out.carriers_blocking_alone = carriers.values().filter(|&&b| b).count() as u64;
    Ok(out)
}

/// pandas' `_text`: a value, with an empty text read as missing
fn present(c: &Column, r: usize) -> Option<&str> {
    c.get(r).filter(|v| !v.is_empty())
}

fn deff(ci: Option<[f64; 2]>, binom: Option<[f64; 2]>) -> Option<f64> {
    let (ci, binom) = (ci?, binom?);
    let w = binom[1] - binom[0];
    if w <= 0.0 {
        return None;
    }
    let x = (ci[1] - ci[0]) / w;
    Some(x * x)
}

/// 100 times the 2.5th and 97.5th percentiles of the draws that are not NaN
fn draw_interval(d: &[f64]) -> Option<[f64; 2]> {
    let kept = sorted(d.iter().copied().filter(|x| !x.is_nan()).collect());
    if kept.is_empty() {
        return None;
    }
    let [lo, hi] = interval(&kept);
    Some([100.0 * lo, 100.0 * hi])
}

/// `rng.integers(0, len, size=(2000, len))` over clusters, each draw's sizes and counts summed
fn resample(rng: &mut NumpyRng, n: &[f64], k: &[f64]) -> (Vec<f64>, Vec<f64>) {
    let len = n.len() as u64;
    let (mut bn, mut bk) = (Vec::with_capacity(WCP_REPS), Vec::with_capacity(WCP_REPS));
    for _ in 0..WCP_REPS {
        let (mut sn, mut sk) = (0.0, 0.0);
        for _ in 0..len {
            let j = rng.bounded(len) as usize;
            sn += n[j];
            sk += k[j];
        }
        bn.push(sn);
        bk.push(sk);
    }
    (bn, bk)
}

fn ratio(k: f64, n: f64) -> f64 {
    if n > 0.0 { k / n } else { f64::NAN }
}

/// grouped sizes and sums by name, names sorted
fn grouped<'a>(units: impl Iterator<Item = (String, bool)> + 'a) -> (Vec<String>, Vec<f64>, Vec<f64>) {
    let mut g: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (u, b) in units {
        let e = g.entry(u).or_default();
        e.0 += 1;
        e.1 += b as u64;
    }
    let names = g.keys().cloned().collect();
    let (n, k) = g.values().map(|&(n, k)| (n as f64, k as f64)).unzip();
    (names, n, k)
}

fn wcp_rate(k: f64, n: f64, count: u64, ci: Option<[f64; 2]>) -> WcpRate {
    let p = k / n;
    let binomial = wilson_v10_percent(p, count as f64);
    WcpRate { value: 100.0 * p, k, n, requests: count, ci, binomial, deff: deff(ci, binomial) }
}

/// wcp-diag as v10 read it: browsing requests by site (else session, else test), attack requests by payload within
/// class, Generator(0) drawing the sites first and then each class in turn
pub fn wcp(t: &SetTable, blocked: &Bits) -> Result<Wcp, ScoreError> {
    check_rows(t, blocked)?;
    let (kind, site, session, test_name, test_id, class, payload_key) = (
        column(t, "kind")?,
        column(t, "site")?,
        column(t, "session")?,
        column(t, "test_name")?,
        column(t, "test_id")?,
        column(t, "attack_class")?,
        column(t, "payload_key")?,
    );
    let ben = |r: usize| kind.get(r) == Some("browsing");
    let mut rng = NumpyRng::from_int(0);
    let site_of = |r: usize| {
        present(site, r).or_else(|| present(session, r)).or_else(|| present(test_name, r)).unwrap_or("<NA>").to_string()
    };
    let (_, sn, sfa) = grouped((0..t.rows()).filter(|&r| ben(r)).map(|r| (site_of(r), blocked.get(r))));
    let (bn, bfa) = resample(&mut rng, &sn, &sfa);
    let tnr_draws: Vec<f64> = bn.iter().zip(&bfa).map(|(&n, &k)| 1.0 - ratio(k, n)).collect();
    let unit_of = |r: usize| {
        let cls = present(class, r).or_else(|| present(test_name, r)).unwrap_or("unknown");
        let own = test_id.get(r).map(|id| format!("{}#{id}", present(test_name, r).unwrap_or("")));
        match present(payload_key, r).map(str::to_string).or(own) {
            Some(key) => format!("{cls}|{key}"),
            None => "<NA>".to_string(),
        }
    };
    let (names, pn, pk) = grouped((0..t.rows()).filter(|&r| !ben(r)).map(|r| (unit_of(r), blocked.get(r))));
    let pcls: Vec<&str> = names.iter().map(|u| u.split_once('|').map_or(u.as_str(), |(c, _)| c)).collect();
    let class_names: BTreeSet<&str> = pcls.iter().copied().collect();
    let (mut an, mut ak) = (vec![0.0; WCP_REPS], vec![0.0; WCP_REPS]);
    let mut per_draws = Vec::new();
    for &c in &class_names {
        let m: Vec<usize> = (0..names.len()).filter(|&i| pcls[i] == c).collect();
        let (cn, ck) = resample(
            &mut rng,
            &m.iter().map(|&i| pn[i]).collect::<Vec<_>>(),
            &m.iter().map(|&i| pk[i]).collect::<Vec<_>>(),
        );
        for i in 0..WCP_REPS {
            an[i] += cn[i];
            ak[i] += ck[i];
        }
        per_draws.push((c, m, cn, ck));
    }
    let tpr_draws: Vec<f64> = an.iter().zip(&ak).map(|(&n, &k)| ratio(k, n)).collect();
    let attacks = (0..t.rows()).filter(|&r| !ben(r)).count() as u64;
    let browsing = t.rows() as u64 - attacks;
    let (sum_pn, sum_pk) = (pairwise_sum(&pn), pairwise_sum(&pk));
    let (sum_sn, sum_sfa) = (pairwise_sum(&sn), pairwise_sum(&sfa));
    let tpr = wcp_rate(sum_pk, sum_pn, attacks, draw_interval(&tpr_draws));
    let tnr = wcp_rate(sum_sn - sum_sfa, sum_sn, browsing, draw_interval(&tnr_draws));
    let (p1, p2) = (tpr.value / 100.0, tnr.value / 100.0);
    let var = p1 * (1.0 - p1) / tpr.requests.max(1) as f64 + p2 * (1.0 - p2) / tnr.requests.max(1) as f64;
    let value = 50.0 * (p1 + p2);
    let h = 50.0 * Z95 * var.sqrt();
    let ba_draws: Vec<f64> = tpr_draws.iter().zip(&tnr_draws).map(|(&a, &b)| 0.5 * (a + b)).collect();
    let ci = draw_interval(&ba_draws);
    let binomial = [value - h, value + h];
    let ba = WcpBa { value, ci, binomial, deff: deff(ci, Some(binomial)) };
    let mut per_class = Ordered::default();
    for (c, m, cn, ck) in per_draws {
        let (mn, mk): (Vec<f64>, Vec<f64>) = m.iter().map(|&i| (pn[i], pk[i])).unzip();
        let (k, n) = (pairwise_sum(&mk), pairwise_sum(&mn));
        let p = k / n;
        let weights: Vec<f64> = mn.iter().map(|&x| x / (1.0 + (x - 1.0) * PHI)).collect();
        let n_eff = pairwise_sum(&weights);
        let r: Vec<f64> = cn.iter().zip(&ck).map(|(&n, &k)| ratio(k, n)).collect();
        per_class.0.push((
            c.to_string(),
            WcpClass {
                requests: n as u64,
                blocked: k,
                missed: n - k,
                payloads: m.len() as u64,
                recall: 100.0 * p,
                n_eff,
                wilson: wilson_v10_percent(p, n_eff),
                ci: draw_interval(&r),
            },
        ));
    }
    Ok(Wcp { tpr, tnr, ba, per_class })
}

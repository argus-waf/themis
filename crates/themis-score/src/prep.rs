use std::collections::{BTreeMap, BTreeSet, HashMap};

use themis_core::{ATTACK, BENIGN, Bits, Column, Declared, NULL_CODE, Policy, SetTable, Unanswered};
use themis_decisions::SetDecisions;
use themis_metrics::Counts;

use crate::model::{Answers, CRAWL3_CHECK, DEGRADED_ABOVE, PLACED_EVAL, WCP_DIAG};
use crate::{ScoreError, SetInput};

pub(crate) const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Crawl,
    Gate,
    Placed,
    Wcp,
    Other,
}

impl Kind {
    pub(crate) fn of(name: &str) -> Kind {
        match name {
            CRAWL3_CHECK => Kind::Crawl,
            "gate" => Kind::Gate,
            PLACED_EVAL | "placed-twin" => Kind::Placed,
            WCP_DIAG | "wcp" | "wcp-heldout" => Kind::Wcp,
            _ => Kind::Other,
        }
    }

    pub(crate) fn clusters(self, label: u8) -> &'static str {
        match (self, label) {
            (Kind::Crawl, BENIGN) => "site",
            (Kind::Gate, BENIGN) => "group",
            (Kind::Gate, _) => "row within family",
            (Kind::Placed, BENIGN) => "carrier",
            (Kind::Placed, _) => "payload within class",
            (Kind::Wcp, BENIGN) => "site",
            (Kind::Wcp, _) => "payload within class",
            (Kind::Crawl | Kind::Other, _) => "row",
        }
    }
}

/// the clusters of one label's rows, strata laid end to end - cluster i of stratum s is at offset s + i
#[derive(Clone, Debug, Default)]
pub(crate) struct Clusters {
    pub of_row: Vec<u32>,
    pub strata: Vec<usize>,
    pub names: Vec<String>,
}

impl Clusters {
    pub(crate) fn len(&self) -> usize {
        self.strata.iter().sum()
    }
}

/// rows of one label as (row, stratum, cluster key) - strata sort by name, clusters keep first-seen order
fn build(rows: usize, keyed: Vec<(u32, &str, (u32, u32, u32))>) -> Clusters {
    let names: BTreeSet<&str> = keyed.iter().map(|k| k.1).collect();
    let at: HashMap<&str, usize> = names.iter().enumerate().map(|(i, &n)| (n, i)).collect();
    let mut local: Vec<HashMap<(u32, u32, u32), u32>> = vec![HashMap::new(); names.len()];
    let mut assigned = Vec::with_capacity(keyed.len());
    for &(row, stratum, key) in &keyed {
        let s = at[stratum];
        let next = local[s].len() as u32;
        let c = *local[s].entry(key).or_insert(next);
        assigned.push((row, s, c));
    }
    let strata: Vec<usize> = local.iter().map(HashMap::len).collect();
    let mut offset = vec![0usize; strata.len()];
    for s in 1..strata.len() {
        offset[s] = offset[s - 1] + strata[s - 1];
    }
    let mut of_row = vec![NONE; rows];
    for (row, s, c) in assigned {
        of_row[row as usize] = (offset[s] + c as usize) as u32;
    }
    Clusters { of_row, strata, names: names.into_iter().map(str::to_string).collect() }
}

fn text(c: &Column, row: usize) -> Option<&str> {
    c.get(row).filter(|v| !v.is_empty())
}

fn code(c: &Column, row: usize) -> u32 {
    c.codes[row]
}

/// a set ready to score - the policy applied, how its rows ended, and its clusters
pub(crate) struct Prepared<'a> {
    pub input: &'a SetInput<'a>,
    pub kind: Kind,
    pub blocked: Bits,
    pub counted: Bits,
    pub answers: Answers,
    pub attack: Clusters,
    pub benign: Clusters,
}

impl<'a> Prepared<'a> {
    pub(crate) fn table(&self) -> &'a SetTable {
        self.input.table
    }

    pub(crate) fn name(&self) -> &'a str {
        self.input.name
    }

    pub(crate) fn require(&self, column: &str) -> Result<&'a Column, ScoreError> {
        self.input
            .table
            .column(column)
            .ok_or_else(|| ScoreError::Column { set: self.name().to_string(), column: column.to_string() })
    }

    pub(crate) fn clusters(&self, label: u8) -> &Clusters {
        if label == ATTACK { &self.attack } else { &self.benign }
    }

    /// counted rows' hits per cluster over the rows a filter keeps - the clusters are every cluster holding a kept
    /// row of the table, counted or not, so two runs on one table always draw the same layout
    pub(crate) fn sample(&self, label: u8, keep: impl Fn(usize) -> bool, hit: impl Fn(usize) -> bool) -> Sample {
        let cl = self.clusters(label);
        let mut counts = vec![Counts::default(); cl.len()];
        let mut present = vec![false; cl.len()];
        for (row, &c) in cl.of_row.iter().enumerate() {
            if c == NONE || !keep(row) {
                continue;
            }
            present[c as usize] = true;
            if self.counted.get(row) {
                counts[c as usize].add(hit(row));
            }
        }
        Sample::compress(&cl.strata, &counts, &present)
    }
}

/// per-cluster counts with the strata they are drawn in, clusters without a kept row dropped
#[derive(Clone, Debug, Default)]
pub(crate) struct Sample {
    pub strata: Vec<usize>,
    pub counts: Vec<Counts>,
}

impl Sample {
    pub(crate) fn compress(strata: &[usize], counts: &[Counts], present: &[bool]) -> Sample {
        let mut out = Sample::default();
        let mut at = 0;
        for &k in strata {
            let before = out.counts.len();
            for c in at..at + k {
                if present[c] {
                    out.counts.push(counts[c]);
                }
            }
            if out.counts.len() > before {
                out.strata.push(out.counts.len() - before);
            }
            at += k;
        }
        out
    }

    pub(crate) fn total(&self) -> Counts {
        self.counts.iter().copied().sum()
    }
}

pub(crate) fn answers(d: &SetDecisions, declared: &Declared) -> Answers {
    let counts = d.counts();
    let mut a = Answers { missing: counts.missing as u64, ..Answers::default() };
    if a.missing > 0 {
        a.unanswered_by_kind.insert("missing".into(), a.missing);
    }
    for &(_, kind) in &d.unanswered {
        if declared.reset && kind == Unanswered::Reset {
            a.declared_blocks += 1;
            continue;
        }
        *a.unanswered_by_kind.entry(kind.as_str().to_string()).or_insert(0) += 1;
    }
    let unlisted = counts.unanswered.saturating_sub(d.unanswered.len()) as u64;
    if unlisted > 0 {
        *a.unanswered_by_kind.entry(Unanswered::NoDecision.as_str().to_string()).or_insert(0) += unlisted;
    }
    a.unanswered = a.unanswered_by_kind.values().sum();
    let mut by_status = BTreeMap::new();
    for &(_, status) in &d.rejected {
        a.rejected += 1;
        if declared.statuses.contains(&status) {
            a.declared_blocks += 1;
        } else {
            a.rejected_unresolved += 1;
        }
        *by_status.entry(status).or_insert(0) += 1;
    }
    a.rejected_by_status = by_status;
    a.unanswered_share = if d.rows == 0 { 0.0 } else { a.unanswered as f64 / d.rows as f64 };
    a.degraded = a.unanswered_share > DEGRADED_ABOVE;
    a
}

pub(crate) fn prepare<'a>(
    input: &'a SetInput<'a>,
    policy: &Policy,
    declared: &Declared,
) -> Result<Prepared<'a>, ScoreError> {
    let t = input.table;
    let d = input.decisions;
    let refuse = |message: String| Err(ScoreError::Decisions { set: input.name.to_string(), message });
    if t.labels.len() != t.ids.len() {
        return refuse(format!("the table holds {} ids and {} labels", t.ids.len(), t.labels.len()));
    }
    if let Err(e) = d.check_against(input.name, &t.ids.digest(), t.rows()) {
        return refuse(e.to_string());
    }
    if let Some(row) = t.labels.iter().position(|&l| l != ATTACK && l != BENIGN) {
        return refuse(format!("row {row} carries no benign or attack label"));
    }
    let (blocked, counted) = d.effective(&t.labels, policy, declared);
    let kind = Kind::of(input.name);
    let mut p = Prepared {
        input,
        kind,
        blocked,
        counted,
        answers: answers(d, declared),
        attack: Clusters::default(),
        benign: Clusters::default(),
    };
    let (attack, benign) = cluster(&p)?;
    p.attack = attack;
    p.benign = benign;
    Ok(p)
}

fn per_row(t: &SetTable, label: u8) -> Vec<(u32, &'static str, (u32, u32, u32))> {
    (0..t.rows()).filter(|&r| t.labels[r] == label).map(|r| (r as u32, "", (0, r as u32, 0))).collect()
}

fn cluster(p: &Prepared<'_>) -> Result<(Clusters, Clusters), ScoreError> {
    let t = p.table();
    let rows = t.rows();
    let of = |label: u8| (0..rows).filter(move |&r| t.labels[r] == label);
    Ok(match p.kind {
        Kind::Crawl => {
            let site = p.require("site")?;
            let benign = of(BENIGN).map(|r| (r as u32, "", (0, code(site, r), 0))).collect();
            (build(rows, per_row(t, ATTACK)), build(rows, benign))
        }
        Kind::Gate => {
            let group = p.require("group")?;
            let benign = of(BENIGN).map(|r| (r as u32, "", (0, code(group, r), 0))).collect();
            let attack = of(ATTACK).map(|r| (r as u32, group.get(r).unwrap_or(""), (0, r as u32, 0))).collect();
            (build(rows, attack), build(rows, benign))
        }
        Kind::Placed => {
            let class = p.require("attack_class")?;
            let payload = p.require("payload_id")?;
            let carrier = p.require("carrier_id")?;
            let attack = of(ATTACK)
                .map(|r| (r as u32, class.get(r).unwrap_or(""), (0, code(class, r), code(payload, r))))
                .collect();
            let benign = of(BENIGN).map(|r| (r as u32, "", (0, code(carrier, r), 0))).collect();
            (build(rows, attack), build(rows, benign))
        }
        Kind::Wcp => {
            let site = p.require("site")?;
            let session = p.require("session")?;
            let test_name = p.require("test_name")?;
            let test_id = p.require("test_id")?;
            let class = p.require("attack_class")?;
            let payload = p.require("payload_key")?;
            let benign = of(BENIGN)
                .map(|r| {
                    let key = if text(site, r).is_some() {
                        (0, code(site, r), 0)
                    } else if text(session, r).is_some() {
                        (1, code(session, r), 0)
                    } else {
                        (2, code(test_name, r), 0)
                    };
                    (r as u32, "", key)
                })
                .collect();
            let attack = of(ATTACK)
                .map(|r| {
                    let stratum = text(class, r).or_else(|| text(test_name, r)).unwrap_or("unknown");
                    let key = if text(payload, r).is_some() {
                        (0, code(payload, r), 0)
                    } else {
                        (1, code(test_name, r), code(test_id, r))
                    };
                    (r as u32, stratum, key)
                })
                .collect();
            (build(rows, attack), build(rows, benign))
        }
        Kind::Other => (build(rows, per_row(t, ATTACK)), build(rows, per_row(t, BENIGN))),
    })
}

/// a column's value per row, None for no value - a breakdown's key
pub(crate) fn values<'c>(c: &'c Column) -> impl Fn(usize) -> Option<&'c str> + Sync + 'c {
    move |r| if c.codes[r] == NULL_CODE { None } else { Some(c.values[c.codes[r] as usize].as_str()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strata_sort_and_clusters_keep_first_seen_order() {
        let keyed = vec![(0, "xss", (0, 5, 0)), (1, "sqli", (0, 9, 0)), (2, "xss", (0, 3, 0)), (3, "xss", (0, 5, 0))];
        let c = build(5, keyed);
        assert_eq!(c.names, ["sqli", "xss"]);
        assert_eq!(c.strata, [1, 2]);
        assert_eq!(c.of_row, [1, 0, 2, 1, NONE]);
    }

    #[test]
    fn samples_drop_clusters_without_kept_rows() {
        let counts = [Counts::new(1, 2), Counts::default(), Counts::new(0, 1), Counts::new(1, 1)];
        let s = Sample::compress(&[2, 2], &counts, &[true, false, false, true]);
        assert_eq!(s.strata, [1, 1]);
        assert_eq!(s.counts, [Counts::new(1, 2), Counts::new(1, 1)]);
        assert_eq!(s.total(), Counts::new(2, 3));
    }
}

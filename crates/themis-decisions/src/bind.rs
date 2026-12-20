use std::collections::HashSet;
use std::collections::hash_map::Entry;

use serde::{Deserialize, Serialize};
use themis_core::{IdError, Ids};

use crate::canonical::{Builder, us_from_ms};
use crate::{DecisionCounts, DecisionsError, EXAMPLES, IdMap, InputDecision, Keep, SetDecisions};

/// a set's ids in row order with their digest, as the data layer loaded them
#[derive(Clone, Copy, Debug)]
pub struct SetRef<'a> {
    pub name: &'a str,
    pub ids: &'a Ids,
    pub ids_digest: &'a str,
}

/// one SetDecisions per set holding at least one of the ids, in the order the sets were given
#[derive(Clone, Debug, PartialEq)]
pub struct Bound {
    pub sets: Vec<SetDecisions>,
    pub report: BindReport,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindReport {
    pub per_set: Vec<SetBind>,
    /// sets none of the ids belong to
    pub not_scored: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetBind {
    pub set: String,
    pub rows: usize,
    pub present: usize,
    pub missing: usize,
    /// the first five missing ids in row order
    pub missing_examples: Vec<String>,
    pub counts: DecisionCounts,
}

enum Place {
    One(u32, u32),
    /// an id more than one set holds - the speed suite's rows are WCP rows, for one
    Many(Vec<(u32, u32)>),
}

/// places each decision on its set's row. An id in several sets decides it in each. Ids in no set and an id decided
/// twice are refused; rows the decisions leave out are reported, not refused - a missing row counts as unanswered
pub fn bind(decisions: &[InputDecision], sets: &[SetRef<'_>], keep: Keep) -> Result<Bound, DecisionsError> {
    for s in sets {
        let found = s.ids.digest();
        if found != s.ids_digest {
            return Err(DecisionsError::IdsDigest {
                set: s.name.to_string(),
                expected: s.ids_digest.to_string(),
                found,
            });
        }
    }
    let index = index(sets)?;
    let mut builders: Vec<Builder> =
        sets.iter().map(|s| Builder::new(s.name, s.ids_digest, s.ids.len(), keep)).collect();
    let (mut unknown, mut unknown_examples) = (0usize, Vec::new());
    let mut repeated: HashSet<&str> = HashSet::new();
    let mut repeated_examples = Vec::new();
    for d in decisions {
        let Some(place) = index.get(d.id.as_str()) else {
            unknown += 1;
            if unknown_examples.len() < EXAMPLES {
                unknown_examples.push(d.id.clone());
            }
            continue;
        };
        let mut o = d.outcome();
        o.latency_ns = None;
        let mut put = |set: u32, row: u32| {
            let (b, row) = (&mut builders[set as usize], row as usize);
            if b.is_present(row) {
                if repeated.insert(d.id.as_str()) && repeated_examples.len() < EXAMPLES {
                    repeated_examples.push(d.id.clone());
                }
                return;
            }
            b.put(row, &o);
            if let Some(ms) = d.latency_ms {
                b.put_latency_us(row, us_from_ms(ms));
            }
        };
        match place {
            Place::One(set, row) => put(*set, *row),
            Place::Many(places) => places.iter().for_each(|&(set, row)| put(set, row)),
        }
    }
    if !repeated.is_empty() {
        return Err(DecisionsError::DuplicateIds { count: repeated.len(), examples: repeated_examples });
    }
    if unknown > 0 {
        return Err(DecisionsError::UnknownIds { count: unknown, examples: unknown_examples });
    }
    let mut bound = Bound { sets: Vec::new(), report: BindReport::default() };
    for (s, b) in sets.iter().zip(builders) {
        let d = b.finish();
        let present = d.present.count_ones();
        if present == 0 {
            bound.report.not_scored.push(s.name.to_string());
            continue;
        }
        bound.report.per_set.push(SetBind {
            set: s.name.to_string(),
            rows: d.rows,
            present,
            missing: d.rows - present,
            missing_examples: d
                .present
                .not()
                .iter_ones()
                .take(EXAMPLES)
                .map(|row| s.ids.get(row).to_string())
                .collect(),
            counts: d.counts(),
        });
        bound.sets.push(d);
    }
    Ok(bound)
}

/// every id's rows across the sets, refusing what Ids::positions refuses within one set
fn index<'a>(sets: &[SetRef<'a>]) -> Result<IdMap<&'a str, Place>, DecisionsError> {
    let total = sets.iter().map(|s| s.ids.len()).sum();
    let mut index: IdMap<&'a str, Place> = IdMap::with_capacity_and_hasher(total, Default::default());
    for (set, s) in sets.iter().enumerate() {
        let refuse = |source| DecisionsError::SetIds { set: s.name.to_string(), source };
        if s.ids.len() > u32::MAX as usize {
            return Err(DecisionsError::Canonical(format!("set {} holds more than u32::MAX rows", s.name)));
        }
        let set = set as u32;
        for (row, id) in s.ids.iter().enumerate() {
            if id.is_empty() {
                return Err(refuse(IdError::Empty { row }));
            }
            if id.contains(['\n', '\r']) {
                return Err(refuse(IdError::LineBreak { row, id: id.to_string() }));
            }
            let here = (set, row as u32);
            match index.entry(id) {
                Entry::Vacant(v) => {
                    v.insert(Place::One(here.0, here.1));
                }
                Entry::Occupied(mut o) => {
                    let earlier = match o.get() {
                        Place::One(s0, r0) => vec![(*s0, *r0)],
                        Place::Many(places) => places.clone(),
                    };
                    if let Some(&(_, first)) = earlier.iter().find(|(s0, _)| *s0 == set) {
                        return Err(refuse(IdError::Duplicate {
                            id: id.to_string(),
                            first: first as usize,
                            again: row,
                        }));
                    }
                    let mut places = earlier;
                    places.push(here);
                    o.insert(Place::Many(places));
                }
            }
        }
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use themis_core::{Outcome, Unanswered};

    use super::*;

    fn ids(list: &[&str]) -> Ids {
        list.iter().copied().collect()
    }

    fn decided(id: &str, blocked: bool) -> InputDecision {
        InputDecision::decided(id, blocked)
    }

    fn lost(id: &str, reason: Option<Unanswered>) -> InputDecision {
        InputDecision { blocked: None, reason, ..decided(id, false) }
    }

    #[test]
    fn decisions_land_on_their_rows() {
        let gate = ids(&["gate:0", "gate:1", "gate:2", "gate:3"]);
        let wcp = ids(&["wcp:a", "wcp:b"]);
        let crawl = ids(&["crawl:0"]);
        let (gd, wd, cd) = (gate.digest(), wcp.digest(), crawl.digest());
        let sets = [
            SetRef { name: "gate", ids: &gate, ids_digest: &gd },
            SetRef { name: "wcp", ids: &wcp, ids_digest: &wd },
            SetRef { name: "crawl3-check", ids: &crawl, ids_digest: &cd },
        ];
        let decisions = vec![
            decided("wcp:b", true),
            InputDecision { latency_ms: Some(1.25), score: Some(0.5), ..decided("gate:2", true) },
            lost("gate:0", None),
            lost("gate:3", Some(Unanswered::Timeout)),
            decided("wcp:a", false),
        ];
        let bound = bind(&decisions, &sets, Keep { latency: true, score: false }).unwrap();
        assert_eq!(bound.report.not_scored, vec!["crawl3-check"]);
        assert_eq!(bound.sets.len(), 2);
        let g = &bound.sets[0];
        assert_eq!((g.set.as_str(), g.ids_digest.as_str(), g.rows), ("gate", gd.as_str(), 4));
        assert_eq!(g.outcome(1), None);
        assert_eq!(g.outcome(0), Some(Outcome::unanswered(Unanswered::NoDecision)));
        assert_eq!(g.outcome(2), Some(Outcome::blocked().with_attempts(1).with_latency_ns(1_250_000)));
        assert_eq!(g.unanswered, vec![(0, Unanswered::NoDecision), (3, Unanswered::Timeout)]);
        assert_eq!(g.score, None);
        let report = &bound.report.per_set[0];
        assert_eq!(
            (report.present, report.missing, report.missing_examples.clone()),
            (3, 1, vec!["gate:1".to_string()])
        );
        assert_eq!((report.counts.blocked, report.counts.unanswered, report.counts.missing), (1, 2, 1));
        let w = &bound.sets[1];
        assert!(w.is_complete());
        assert_eq!(w.blocked.iter().collect::<Vec<_>>(), vec![false, true]);
        assert_eq!(w.latency_us, None);
    }

    #[test]
    fn unknown_and_repeated_ids_are_refused() {
        let gate = ids(&["gate:0", "gate:1"]);
        let gd = gate.digest();
        let sets = [SetRef { name: "gate", ids: &gate, ids_digest: &gd }];
        let e = bind(&[decided("gate:0", true), decided("gate:9", true), decided("x", false)], &sets, Keep::default())
            .unwrap_err();
        assert!(matches!(&e, DecisionsError::UnknownIds { count: 2, examples } if examples == &["gate:9", "x"]));
        let e = bind(&[decided("gate:0", true), decided("gate:0", false)], &sets, Keep::default()).unwrap_err();
        assert!(matches!(&e, DecisionsError::DuplicateIds { count: 1, .. }), "{e}");
        let bad = SetRef { name: "gate", ids: &gate, ids_digest: "0000" };
        assert!(matches!(bind(&[], &[bad], Keep::default()), Err(DecisionsError::IdsDigest { .. })));
        let twice = ids(&["a", "b", "a"]);
        let td = twice.digest();
        let e = bind(&[], &[SetRef { name: "t", ids: &twice, ids_digest: &td }], Keep::default()).unwrap_err();
        assert!(matches!(e, DecisionsError::SetIds { source: IdError::Duplicate { first: 0, again: 2, .. }, .. }));
    }

    #[test]
    fn an_id_in_two_sets_decides_both() {
        let wcp = ids(&["wcp:a", "wcp:b", "wcp:c"]);
        let speed = ids(&["wcp:c", "wcp:a"]);
        let (wd, sd) = (wcp.digest(), speed.digest());
        let sets = [
            SetRef { name: "wcp", ids: &wcp, ids_digest: &wd },
            SetRef { name: "speed", ids: &speed, ids_digest: &sd },
        ];
        let bound = bind(&[decided("wcp:c", true), decided("wcp:a", false)], &sets, Keep::default()).unwrap();
        assert_eq!(bound.sets[0].blocked.iter().collect::<Vec<_>>(), vec![false, false, true]);
        assert_eq!(bound.sets[0].present.count_ones(), 2);
        assert_eq!(bound.sets[1].blocked.iter().collect::<Vec<_>>(), vec![true, false]);
        assert!(bound.sets[1].is_complete());
    }
}

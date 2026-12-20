use serde::{Deserialize, Serialize};
use themis_core::{ATTACK, BENIGN, Outcome, Unanswered, Verdict};
use themis_metrics::Counts;

use crate::{DecisionsError, Keep, SetDecisions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Combine {
    /// the cascade - blocked when the flagger flags and the decider blocks, and the decider sees only flagged rows
    And,
    /// an ensemble flag - blocked when either blocks, every row going to both
    Or,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Composed {
    pub decisions: SetDecisions,
    pub breakdown: CascadeBreakdown,
}

/// what each stage did, as counts - `.rate()` on any field gives its share
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CascadeBreakdown {
    pub combine: Combine,
    pub rows: u64,
    /// rows the flagger flagged, over every row - the traffic the decider sees
    pub forwarded: Counts,
    pub forwarded_benign: Counts,
    pub forwarded_attack: Counts,
    /// attacks the flagger did not flag, over attacks - under And the decider never sees them
    pub flagger_misses: Counts,
    /// flagged benign rows the decider allows, over flagged benign rows - false alarms the cascade clears
    pub decider_saves: Counts,
    /// flagged attacks the decider allows, over flagged attacks - attacks forwarded that still get through
    pub decider_misses: Counts,
    /// rows the flagger left unanswered, over every row - Upstream in the pipeline under And
    pub flagger_unanswered: Counts,
    /// rows the flagger rejected, over every row - rejected in the pipeline under And
    pub flagger_rejected: Counts,
    /// flagged rows the decider left unanswered, over flagged rows
    pub decider_unanswered: Counts,
    /// per-row latency was composed as t_f + flagged t_d (t_f + t_d under Or) - set only when both sides had latency,
    /// and then labelled composed, never a live reading
    pub latency_composed: bool,
}

/// the pipeline's decisions from a flagger's and a decider's on the same set, both complete
///
/// under And a row the flagger allows is allowed, a flagged row takes the decider's outcome, a row the flagger left
/// unanswered is Unanswered(Upstream) and one it rejected stays rejected with its status
///
/// under Or a block from either side blocks, then a rejection from either rejects, then a row either side left
/// unanswered is unanswered with the flagger's kind first
pub fn compose(
    flagger: &SetDecisions,
    decider: &SetDecisions,
    labels: &[u8],
    combine: Combine,
) -> Result<Composed, DecisionsError> {
    let refuse = |m: String| Err(DecisionsError::Compose(m));
    if !flagger.set_sha256.is_empty() && !decider.set_sha256.is_empty() && flagger.set_sha256 != decider.set_sha256 {
        return refuse(format!(
            "the flagger's decisions are on set file {} and the decider's on {}",
            flagger.set_sha256, decider.set_sha256
        ));
    }
    if flagger.set != decider.set || flagger.ids_digest != decider.ids_digest || flagger.rows != decider.rows {
        return refuse(format!(
            "the flagger's decisions are for {} ({} rows, ids {}) and the decider's for {} ({} rows, ids {})",
            flagger.set, flagger.rows, flagger.ids_digest, decider.set, decider.rows, decider.ids_digest
        ));
    }
    for (side, d) in [("flagger", flagger), ("decider", decider)] {
        let missing = d.rows - d.present.count_ones();
        if missing > 0 {
            return refuse(format!("the {side}'s decisions miss {missing} of {} rows", d.rows));
        }
    }
    if labels.len() != flagger.rows {
        return refuse(format!("{} labels for {} rows", labels.len(), flagger.rows));
    }
    let latency = flagger.latency_us.as_deref().zip(decider.latency_us.as_deref());
    let mut b = CascadeBreakdown {
        combine,
        rows: flagger.rows as u64,
        forwarded: Counts::default(),
        forwarded_benign: Counts::default(),
        forwarded_attack: Counts::default(),
        flagger_misses: Counts::default(),
        decider_saves: Counts::default(),
        decider_misses: Counts::default(),
        flagger_unanswered: Counts::default(),
        flagger_rejected: Counts::default(),
        decider_unanswered: Counts::default(),
        latency_composed: latency.is_some(),
    };
    let mut outcomes = Vec::with_capacity(flagger.rows);
    for (row, &label) in labels.iter().enumerate() {
        let f = flagger.outcome(row).expect("complete");
        let d = decider.outcome(row).expect("complete");
        let flagged = f.verdict == Verdict::Blocked;
        b.forwarded.add(flagged);
        b.flagger_unanswered.add(f.verdict == Verdict::Unanswered);
        b.flagger_rejected.add(f.verdict == Verdict::Rejected);
        if flagged {
            b.decider_unanswered.add(d.verdict == Verdict::Unanswered);
        }
        match label {
            BENIGN => {
                b.forwarded_benign.add(flagged);
                if flagged {
                    b.decider_saves.add(d.verdict == Verdict::Allowed);
                }
            }
            ATTACK => {
                b.forwarded_attack.add(flagged);
                b.flagger_misses.add(!flagged);
                if flagged {
                    b.decider_misses.add(d.verdict == Verdict::Allowed);
                }
            }
            _ => {}
        }
        let (mut o, both) = match combine {
            Combine::And => (cascade(&f, &d), flagged),
            Combine::Or => (ensemble(&f, &d), true),
        };
        o.attempts = if both { f.attempts.max(d.attempts) } else { f.attempts };
        o.latency_ns = latency.and_then(|(tf, td)| {
            let tf = tf[row];
            let td = if both { td[row] } else { 0 };
            (tf != u32::MAX && td != u32::MAX).then(|| (tf as u64 + td as u64) * 1000)
        });
        o.score = None;
        outcomes.push(o);
    }
    let decisions = SetDecisions::from_outcomes(
        &flagger.set,
        &flagger.ids_digest,
        &outcomes,
        Keep { latency: latency.is_some(), score: false },
    );
    Ok(Composed { decisions, breakdown: b })
}

fn cascade(f: &Outcome, d: &Outcome) -> Outcome {
    match f.verdict {
        Verdict::Allowed => Outcome::allowed(),
        Verdict::Blocked => Outcome { attempts: 0, latency_ns: None, score: None, ..*d },
        Verdict::Rejected => Outcome::rejected(f.status.unwrap_or(0)),
        Verdict::Unanswered => Outcome::unanswered(Unanswered::Upstream),
    }
}

fn ensemble(f: &Outcome, d: &Outcome) -> Outcome {
    let either = |v: Verdict| [f, d].into_iter().find(|o| o.verdict == v);
    if either(Verdict::Blocked).is_some() {
        Outcome::blocked()
    } else if let Some(r) = either(Verdict::Rejected) {
        Outcome::rejected(r.status.unwrap_or(0))
    } else if let Some(u) = either(Verdict::Unanswered) {
        Outcome::unanswered(u.reason.unwrap_or(Unanswered::NoDecision))
    } else {
        Outcome::allowed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decisions(outcomes: &[Outcome], latency: bool) -> SetDecisions {
        SetDecisions::from_outcomes("wcp", "ids", outcomes, Keep { latency, score: false })
    }

    fn verdicts(d: &SetDecisions) -> Vec<Verdict> {
        (0..d.rows).map(|r| d.outcome(r).unwrap().verdict).collect()
    }

    #[test]
    fn and_is_the_cascade() {
        use Verdict::{Allowed, Blocked, Rejected};
        let ms = |o: Outcome, us: u64| o.with_latency_ns(us * 1000);
        let flagger = decisions(
            &[
                ms(Outcome::allowed(), 10),
                ms(Outcome::blocked(), 11),
                ms(Outcome::blocked(), 12),
                ms(Outcome::blocked(), 13),
                ms(Outcome::unanswered(Unanswered::Timeout), 14),
                ms(Outcome::rejected(414), 15),
                ms(Outcome::blocked(), 16),
                ms(Outcome::allowed(), 17),
            ],
            true,
        );
        let decider = decisions(
            &[
                ms(Outcome::blocked(), 100),
                ms(Outcome::blocked(), 200),
                ms(Outcome::allowed(), 300),
                ms(Outcome::rejected(400), 400),
                ms(Outcome::blocked(), 500),
                ms(Outcome::blocked(), 600),
                ms(Outcome::unanswered(Unanswered::Reset), 700),
                ms(Outcome::allowed(), 800),
            ],
            true,
        );
        let labels = [ATTACK, ATTACK, BENIGN, ATTACK, ATTACK, BENIGN, ATTACK, BENIGN];
        let c = compose(&flagger, &decider, &labels, Combine::And).unwrap();
        assert_eq!(
            verdicts(&c.decisions),
            vec![Allowed, Blocked, Allowed, Rejected, Verdict::Unanswered, Rejected, Verdict::Unanswered, Allowed]
        );
        assert_eq!(c.decisions.rejected, vec![(3, 400), (5, 414)]);
        assert_eq!(c.decisions.unanswered, vec![(4, Unanswered::Upstream), (6, Unanswered::Reset)]);
        let us: Vec<u32> = c.decisions.latency_us.clone().unwrap();
        assert_eq!(us, vec![10, 211, 312, 413, 14, 15, 716, 17]);
        let b = &c.breakdown;
        assert!(b.latency_composed);
        assert_eq!(b.forwarded, Counts::new(4, 8));
        assert_eq!(b.forwarded_benign, Counts::new(1, 3));
        assert_eq!(b.forwarded_attack, Counts::new(3, 5));
        assert_eq!(b.flagger_misses, Counts::new(2, 5));
        assert_eq!(b.decider_saves, Counts::new(1, 1));
        assert_eq!(b.decider_misses, Counts::new(0, 3));
        assert_eq!(b.decider_unanswered, Counts::new(1, 4));
        assert_eq!((b.flagger_unanswered, b.flagger_rejected), (Counts::new(1, 8), Counts::new(1, 8)));
        assert_eq!(b.forwarded.rate(), Some(0.5));
    }

    #[test]
    fn or_blocks_when_either_does() {
        use Verdict::{Allowed, Blocked, Rejected};
        let flagger = decisions(
            &[
                Outcome::allowed(),
                Outcome::blocked(),
                Outcome::allowed(),
                Outcome::unanswered(Unanswered::Timeout),
                Outcome::rejected(413),
                Outcome::allowed(),
            ],
            false,
        );
        let decider = decisions(
            &[
                Outcome::allowed(),
                Outcome::allowed(),
                Outcome::blocked(),
                Outcome::allowed(),
                Outcome::unanswered(Unanswered::Reset),
                Outcome::unanswered(Unanswered::Connect),
            ],
            false,
        );
        let c = compose(&flagger, &decider, &[BENIGN; 6], Combine::Or).unwrap();
        assert_eq!(
            verdicts(&c.decisions),
            vec![Allowed, Blocked, Blocked, Verdict::Unanswered, Rejected, Verdict::Unanswered]
        );
        assert_eq!(c.decisions.unanswered, vec![(3, Unanswered::Timeout), (5, Unanswered::Connect)]);
        assert_eq!(c.decisions.latency_us, None);
        assert!(!c.breakdown.latency_composed);
        assert_eq!(c.breakdown.combine, Combine::Or);
    }

    #[test]
    fn incomplete_or_mismatched_sides_are_refused() {
        let full = decisions(&[Outcome::allowed(), Outcome::blocked()], false);
        let other =
            SetDecisions::from_outcomes("gate", "ids", &[Outcome::allowed(), Outcome::blocked()], Keep::default());
        assert!(matches!(compose(&full, &other, &[0, 1], Combine::And), Err(DecisionsError::Compose(_))));
        let mut partial = full.clone();
        partial.present.set(1, false);
        partial.answered.set(1, false);
        partial.blocked.set(1, false);
        let e = compose(&full, &partial, &[0, 1], Combine::And).unwrap_err().to_string();
        assert!(e.contains("decider's decisions miss 1 of 2 rows"), "{e}");
        assert!(compose(&full, &full, &[0], Combine::And).is_err());
    }
}

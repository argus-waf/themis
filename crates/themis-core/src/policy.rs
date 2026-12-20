//! The scoring and timing policies the owner has not settled yet. Each is a setting with the replay review's
//! recommended default (docs/study/review-replay-speed.md, "Decisions for you"), recorded with every run and score so
//! a number always says which rules made it.

use serde::{Deserialize, Serialize};

use crate::{ATTACK, BENIGN, Label, Outcome, Unanswered, Verdict};

/// what a rejected answer (400, 413, 414, 5xx, or a proxy answer that never reached the origin) counts as when the
/// subject's manifest does not declare its status a block
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RejectedAs {
    /// wrong both ways - an attack missed and a benign request a false alarm - so a strict parser's 400 on odd
    /// placements can never buy recall (verify-1 G7)
    #[default]
    Declared,
    /// the WCP's rule - anything but a block is a pass
    Allowed,
}

/// answers a subject's manifest declares as blocks besides its block profile - a status its parser rejects with, or
/// a connection reset some WAFs drop a request with
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Declared {
    pub statuses: Vec<u16>,
    pub reset: bool,
}

impl Declared {
    pub fn is_block(&self, outcome: &Outcome) -> bool {
        match outcome.verdict {
            Verdict::Blocked => true,
            Verdict::Rejected => outcome.status.is_some_and(|s| self.statuses.contains(&s)),
            Verdict::Unanswered => self.reset && outcome.reason == Some(Unanswered::Reset),
            Verdict::Allowed => false,
        }
    }
}

fn wrong(label: Label) -> Option<bool> {
    match label {
        ATTACK => Some(false),
        BENIGN => Some(true),
        _ => None,
    }
}

/// what a row still unanswered after the repair pass counts as
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnansweredAs {
    /// the wrong answer - an attack missed, a benign request a false alarm - so denominators never shrink
    #[default]
    WorstCase,
    /// left out of both rates, as the WCP does
    Dropped,
}

/// the statistic of the speed headline's ratio to the reference
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpeedStatistic {
    /// the cost per request, which composes linearly through a cascade
    #[default]
    Mean,
    P50,
}

/// the core budget of a headline speed reading
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreBudget {
    /// subject and reference each held to one core - pinned where the OS allows
    #[default]
    OneCore,
    /// each timed as it is served, labelled so
    AsServed,
}

/// which cascade the name argus refers to
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArgusCascade {
    /// Hermes judges the whole request and Titan judges the same bytes on a flag - composable from two decision sets
    #[default]
    RequestLevel,
    /// argus_cascade_waf.py's record-level cascade, served whole over HTTP
    RecordLevel,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Policy {
    pub rejected: RejectedAs,
    pub unanswered: UnansweredAs,
    pub speed_statistic: SpeedStatistic,
    pub core_budget: CoreBudget,
    pub argus: ArgusCascade,
}

impl Policy {
    /// whether a row counts as blocked (for a flagger - flagged) under this policy and the subject's declared
    /// signals, or None when it leaves the denominators. A row with no outcome at all counts as unanswered
    pub fn counts_as_blocked(&self, outcome: Option<&Outcome>, label: Label, declared: &Declared) -> Option<bool> {
        let Some(o) = outcome else {
            return match self.unanswered {
                UnansweredAs::Dropped => None,
                UnansweredAs::WorstCase => wrong(label),
            };
        };
        if declared.is_block(o) {
            return Some(true);
        }
        match o.verdict {
            Verdict::Allowed => Some(false),
            Verdict::Blocked => Some(true),
            Verdict::Rejected => match self.rejected {
                RejectedAs::Declared => wrong(label),
                RejectedAs::Allowed => Some(false),
            },
            Verdict::Unanswered => match self.unanswered {
                UnansweredAs::Dropped => None,
                UnansweredAs::WorstCase => wrong(label),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_recommended_ones() {
        let p = Policy::default();
        assert_eq!(p.rejected, RejectedAs::Declared);
        assert_eq!(p.unanswered, UnansweredAs::WorstCase);
        assert_eq!(p.speed_statistic, SpeedStatistic::Mean);
        assert_eq!(p.core_budget, CoreBudget::OneCore);
        assert_eq!(p.argus, ArgusCascade::RequestLevel);
    }

    #[test]
    fn counting_follows_the_policy() {
        let none = Declared::default();
        let worst = Policy::default();
        let wcp = Policy { rejected: RejectedAs::Allowed, unanswered: UnansweredAs::Dropped, ..Policy::default() };
        let lost = Outcome::unanswered(Unanswered::Timeout);
        let rejected = Outcome::rejected(414);
        assert_eq!(worst.counts_as_blocked(Some(&lost), ATTACK, &none), Some(false));
        assert_eq!(worst.counts_as_blocked(Some(&lost), BENIGN, &none), Some(true));
        assert_eq!(worst.counts_as_blocked(None, BENIGN, &none), Some(true));
        assert_eq!(wcp.counts_as_blocked(Some(&lost), ATTACK, &none), None);
        assert_eq!(wcp.counts_as_blocked(None, ATTACK, &none), None);
        assert_eq!(worst.counts_as_blocked(Some(&rejected), BENIGN, &none), Some(true));
        assert_eq!(worst.counts_as_blocked(Some(&rejected), ATTACK, &none), Some(false));
        assert_eq!(wcp.counts_as_blocked(Some(&rejected), BENIGN, &none), Some(false));
        assert_eq!(worst.counts_as_blocked(Some(&Outcome::blocked()), BENIGN, &none), Some(true));
    }

    #[test]
    fn declared_statuses_and_resets_count_as_blocks() {
        let declared = Declared { statuses: vec![400], reset: true };
        let p = Policy::default();
        let reset = Outcome::unanswered(Unanswered::Reset);
        assert_eq!(p.counts_as_blocked(Some(&Outcome::rejected(400)), ATTACK, &declared), Some(true));
        assert_eq!(p.counts_as_blocked(Some(&Outcome::rejected(400)), BENIGN, &declared), Some(true));
        assert_eq!(p.counts_as_blocked(Some(&Outcome::rejected(414)), ATTACK, &declared), Some(false));
        assert_eq!(p.counts_as_blocked(Some(&reset), ATTACK, &declared), Some(true));
        assert_eq!(p.counts_as_blocked(Some(&reset), ATTACK, &Declared::default()), Some(false));
        let timeout = Outcome::unanswered(Unanswered::Timeout);
        assert_eq!(p.counts_as_blocked(Some(&timeout), ATTACK, &declared), Some(false));
    }

    #[test]
    fn reads_from_toml_with_defaults() {
        let p: Policy = toml::from_str("rejected = \"allowed\"\n").unwrap();
        assert_eq!(p.rejected, RejectedAs::Allowed);
        assert_eq!(p.unanswered, UnansweredAs::WorstCase);
        let d: Declared = toml::from_str("statuses = [400, 413]\nreset = true\n").unwrap();
        assert_eq!(d, Declared { statuses: vec![400, 413], reset: true });
    }
}

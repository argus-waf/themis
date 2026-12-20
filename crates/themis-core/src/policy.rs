//! The scoring and timing policies the owner has not settled yet. Each is a setting with the replay review's
//! recommended default (docs/study/review-replay-speed.md, "Decisions for you"), recorded with every run and score so
//! a number always says which rules made it.

use serde::{Deserialize, Serialize};

use crate::{ATTACK, BENIGN, Label, Outcome, Verdict};

/// what a rejected answer (400, 413, 414, 5xx, or a proxy answer that never reached the origin) counts as
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RejectedAs {
    /// the request never reached the application, which is what a customer or an attacker sees
    #[default]
    Blocked,
    /// the WCP's rule - anything but a block is a pass
    Allowed,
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

/// the shape the gate pack's rows are sent in
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateShape {
    /// as exported - most rows carry no header at all, which continues v10's gate numbers
    #[default]
    Bare,
    /// every gate row inside one fixed browser-like header block, named in the set manifest
    Wrapped,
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
    pub gate_shape: GateShape,
    pub argus: ArgusCascade,
}

impl Policy {
    /// whether a row counts as blocked (for a flagger - flagged) under this policy, or None when it leaves the
    /// denominators. A row with no outcome at all counts as unanswered
    pub fn counts_as_blocked(&self, outcome: Option<&Outcome>, label: Label) -> Option<bool> {
        let verdict = outcome.map(|o| o.verdict).unwrap_or(Verdict::Unanswered);
        match verdict {
            Verdict::Allowed => Some(false),
            Verdict::Blocked => Some(true),
            Verdict::Rejected => Some(self.rejected == RejectedAs::Blocked),
            Verdict::Unanswered => match (self.unanswered, label) {
                (UnansweredAs::Dropped, _) => None,
                (UnansweredAs::WorstCase, ATTACK) => Some(false),
                (UnansweredAs::WorstCase, BENIGN) => Some(true),
                (UnansweredAs::WorstCase, _) => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Unanswered;

    #[test]
    fn defaults_are_the_recommended_ones() {
        let p = Policy::default();
        assert_eq!(p.rejected, RejectedAs::Blocked);
        assert_eq!(p.unanswered, UnansweredAs::WorstCase);
        assert_eq!(p.speed_statistic, SpeedStatistic::Mean);
        assert_eq!(p.core_budget, CoreBudget::OneCore);
        assert_eq!(p.argus, ArgusCascade::RequestLevel);
    }

    #[test]
    fn counting_follows_the_policy() {
        let worst = Policy::default();
        let wcp = Policy { rejected: RejectedAs::Allowed, unanswered: UnansweredAs::Dropped, ..Policy::default() };
        let lost = Outcome::unanswered(Unanswered::Timeout);
        let rejected = Outcome::rejected(414);
        assert_eq!(worst.counts_as_blocked(Some(&lost), ATTACK), Some(false));
        assert_eq!(worst.counts_as_blocked(Some(&lost), BENIGN), Some(true));
        assert_eq!(worst.counts_as_blocked(None, BENIGN), Some(true));
        assert_eq!(wcp.counts_as_blocked(Some(&lost), ATTACK), None);
        assert_eq!(worst.counts_as_blocked(Some(&rejected), BENIGN), Some(true));
        assert_eq!(wcp.counts_as_blocked(Some(&rejected), BENIGN), Some(false));
        assert_eq!(worst.counts_as_blocked(Some(&Outcome::blocked()), BENIGN), Some(true));
    }

    #[test]
    fn reads_from_toml_with_defaults() {
        let p: Policy = toml::from_str("rejected = \"allowed\"\n").unwrap();
        assert_eq!(p.rejected, RejectedAs::Allowed);
        assert_eq!(p.unanswered, UnansweredAs::WorstCase);
    }
}

use serde::{Deserialize, Serialize};
use themis_core::{Bits, Label, Policy, Role};

use crate::{Counts, Interval};

/// the one number a run ends on. The formula is the owner's call - this crate only fixes what it reads and returns.
/// A formula is named by its id and version, and a stored score always carries both, so a change of formula is a new
/// version that `themis rescore` can apply to every stored run
pub trait FinalScore {
    /// a stable name, such as "ts-1"
    fn id(&self) -> &str;
    fn version(&self) -> u32;
    fn score(&self, input: &ScoreInput<'_>) -> Result<ScoreOutput, ScoreError>;
}

/// one subject's decisions on every set the run holds, with the policy already applied
#[derive(Clone, Debug)]
pub struct ScoreInput<'a> {
    pub subject: &'a str,
    pub role: Role,
    pub policy: Policy,
    pub sets: Vec<SetView<'a>>,
}

impl<'a> ScoreInput<'a> {
    pub fn set(&self, name: &str) -> Option<&SetView<'a>> {
        self.sets.iter().find(|s| s.name == name)
    }

    pub fn require(&self, name: &str) -> Result<&SetView<'a>, ScoreError> {
        self.set(name).ok_or_else(|| ScoreError::MissingSet(name.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct SetView<'a> {
    pub name: &'a str,
    pub labels: &'a [u8],
    /// counts as blocked under the policy - for a flagger, flagged
    pub blocked: &'a Bits,
    /// in the denominators under the policy
    pub counted: &'a Bits,
    pub groups: Vec<GroupColumn<'a>>,
}

impl<'a> SetView<'a> {
    pub fn rows(&self) -> usize {
        self.labels.len()
    }

    pub fn group(&self, name: &str) -> Option<&GroupColumn<'a>> {
        self.groups.iter().find(|g| g.name == name)
    }

    pub fn require_group(&self, name: &str) -> Result<&GroupColumn<'a>, ScoreError> {
        self.group(name)
            .ok_or_else(|| ScoreError::MissingColumn { set: self.name.to_string(), column: name.to_string() })
    }

    /// the counted rows carrying a label
    pub fn counted_with(&self, label: Label) -> Bits {
        let with: Bits = self.labels.iter().map(|&l| l == label).collect();
        with.and(self.counted)
    }

    /// blocked among the counted rows carrying a label - attacks stopped, or benign rows blocked
    pub fn blocked_with(&self, label: Label) -> Counts {
        crate::counts(self.blocked, Some(&self.counted_with(label)))
    }
}

/// a grouping column as codes into its distinct values, u32::MAX for a row with none
#[derive(Clone, Copy, Debug)]
pub struct GroupColumn<'a> {
    pub name: &'a str,
    pub codes: &'a [u32],
    pub values: &'a [String],
}

impl<'a> GroupColumn<'a> {
    pub fn value(&self, code: u32) -> Option<&'a str> {
        self.values.get(code as usize).map(String::as_str)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScoreOutput {
    pub value: f64,
    pub interval: Option<Interval>,
    /// the components the value is made of, for the report to show beside it
    pub parts: serde_json::Value,
}

#[derive(Debug, thiserror::Error)]
pub enum ScoreError {
    #[error("the score needs set {0:?}, which the run does not hold")]
    MissingSet(String),
    #[error("the score needs set {set:?}'s {column:?} column, which it does not carry")]
    MissingColumn { set: String, column: String },
    #[error("set {set:?} has no counted {what} to score")]
    Empty { set: String, what: String },
    #[error("the score does not apply to a {0}")]
    Role(Role),
    #[error("{0}")]
    Other(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use themis_core::{ATTACK, BENIGN};

    struct Recall;

    impl FinalScore for Recall {
        fn id(&self) -> &str {
            "recall-test"
        }

        fn version(&self) -> u32 {
            1
        }

        fn score(&self, input: &ScoreInput<'_>) -> Result<ScoreOutput, ScoreError> {
            let set = input.require("placed")?;
            let c = set.blocked_with(ATTACK);
            let value = c.rate().ok_or_else(|| ScoreError::Empty { set: set.name.into(), what: "attacks".into() })?;
            Ok(ScoreOutput { value, interval: None, parts: serde_json::json!({ "attacks": c }) })
        }
    }

    #[test]
    fn a_formula_reads_through_the_views() {
        let labels = [ATTACK, ATTACK, BENIGN, ATTACK];
        let blocked: Bits = [true, false, true, true].into_iter().collect();
        let counted: Bits = [true, true, true, false].into_iter().collect();
        let codes = [0, 1, u32::MAX, 0];
        let values = vec!["query".to_string(), "path".to_string()];
        let view = SetView {
            name: "placed",
            labels: &labels,
            blocked: &blocked,
            counted: &counted,
            groups: vec![GroupColumn { name: "location", codes: &codes, values: &values }],
        };
        let input = ScoreInput { subject: "toy", role: Role::Decider, policy: Policy::default(), sets: vec![view] };
        let score: &dyn FinalScore = &Recall;
        let out = score.score(&input).unwrap();
        assert_eq!(out.value, 0.5);
        assert_eq!(out.parts["attacks"]["n"], 2);
        assert_eq!(input.sets[0].blocked_with(BENIGN), Counts::new(1, 1));
        assert_eq!(input.sets[0].require_group("location").unwrap().value(1), Some("path"));
        assert!(matches!(input.sets[0].require_group("class"), Err(ScoreError::MissingColumn { .. })));
        let empty = ScoreInput { sets: vec![], ..input.clone() };
        assert!(matches!(score.score(&empty), Err(ScoreError::MissingSet(s)) if s == "placed"));
        assert_eq!(score.id(), "recall-test");
    }
}

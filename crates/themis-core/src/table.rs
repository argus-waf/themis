use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{ATTACK, BENIGN, Ids, Label};

/// a row with no value in a grouping column
pub const NULL_CODE: u32 = u32::MAX;

/// who may read a set and what a run may keep of it
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SetClass {
    /// per-row decisions may be kept and committed
    #[default]
    Open,
    /// read only through `themis look`, within the set's max_looks, and only aggregates are kept
    Budgeted,
    /// a milestone look only - not built yet
    Sealed,
}

impl SetClass {
    pub fn as_str(self) -> &'static str {
        match self {
            SetClass::Open => "open",
            SetClass::Budgeted => "budgeted",
            SetClass::Sealed => "sealed",
        }
    }

    pub fn needs_look(self) -> bool {
        self != SetClass::Open
    }
}

impl std::fmt::Display for SetClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// a grouping column - each row's code into the column's distinct values
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub codes: Vec<u32>,
    pub values: Vec<String>,
}

impl Column {
    /// interns the values in first-seen order
    pub fn from_values<I, S>(name: impl Into<String>, rows: I) -> Column
    where
        I: IntoIterator<Item = Option<S>>,
        S: AsRef<str>,
    {
        let mut at: HashMap<String, u32> = HashMap::new();
        let mut values = Vec::new();
        let codes = rows
            .into_iter()
            .map(|v| match v {
                None => NULL_CODE,
                Some(s) => {
                    let s = s.as_ref();
                    if let Some(&c) = at.get(s) {
                        c
                    } else {
                        let c = values.len() as u32;
                        values.push(s.to_string());
                        at.insert(s.to_string(), c);
                        c
                    }
                }
            })
            .collect();
        Column { name: name.into(), codes, values }
    }

    pub fn len(&self) -> usize {
        self.codes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }

    pub fn get(&self, row: usize) -> Option<&str> {
        match self.codes[row] {
            NULL_CODE => None,
            c => Some(self.values[c as usize].as_str()),
        }
    }

    /// the same column with its values sorted by code point and the codes remapped - the order the v10 scorer
    /// groups in, so per-group draws line up with it
    pub fn sorted(&self) -> Column {
        let mut order: Vec<u32> = (0..self.values.len() as u32).collect();
        order.sort_by(|&a, &b| self.values[a as usize].cmp(&self.values[b as usize]));
        let mut remap = vec![0u32; self.values.len()];
        for (new, &old) in order.iter().enumerate() {
            remap[old as usize] = new as u32;
        }
        Column {
            name: self.name.clone(),
            codes: self.codes.iter().map(|&c| if c == NULL_CODE { c } else { remap[c as usize] }).collect(),
            values: order.iter().map(|&o| self.values[o as usize].clone()).collect(),
        }
    }
}

/// one set as a scorer sees it - ids, labels and grouping columns, never the request bytes
#[derive(Clone, Debug, Default)]
pub struct SetTable {
    pub name: String,
    pub ids: Ids,
    pub labels: Vec<Label>,
    pub columns: Vec<Column>,
}

#[derive(Debug, thiserror::Error)]
pub enum TableError {
    #[error("set {set:?} carries no {column:?} column")]
    MissingColumn { set: String, column: String },
}

impl SetTable {
    pub fn rows(&self) -> usize {
        self.labels.len()
    }

    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }

    pub fn require(&self, name: &str) -> Result<&Column, TableError> {
        self.column(name).ok_or_else(|| TableError::MissingColumn { set: self.name.clone(), column: name.to_string() })
    }

    /// (benign, attack) rows
    pub fn label_counts(&self) -> (usize, usize) {
        let attack = self.labels.iter().filter(|&&l| l == ATTACK).count();
        let benign = self.labels.iter().filter(|&&l| l == BENIGN).count();
        (benign, attack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_intern_and_sort() {
        let c = Column::from_values("site", [Some("b"), None, Some("a"), Some("b")]);
        assert_eq!(c.codes, vec![0, NULL_CODE, 1, 0]);
        assert_eq!(c.get(2), Some("a"));
        assert_eq!(c.get(1), None);
        let s = c.sorted();
        assert_eq!(s.values, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(s.codes, vec![1, NULL_CODE, 0, 1]);
    }

    #[test]
    fn classes_read_kebab_case() {
        #[derive(Deserialize)]
        struct W {
            class: SetClass,
        }
        let w: W = serde_json::from_str("{\"class\":\"budgeted\"}").unwrap();
        assert_eq!(w.class, SetClass::Budgeted);
        assert!(w.class.needs_look());
        assert!(!SetClass::Open.needs_look());
    }
}

use std::collections::HashMap;

use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdError {
    #[error("row {row} has an empty id")]
    Empty { row: usize },
    #[error("id {id:?} at row {row} holds a line break")]
    LineBreak { row: usize, id: String },
    #[error("id {id:?} appears at rows {first} and {again}")]
    Duplicate { id: String, first: usize, again: usize },
}

/// a set's ids in row order, held in one string
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ids {
    text: String,
    ends: Vec<usize>,
}

impl Ids {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(rows: usize, bytes: usize) -> Self {
        Ids { text: String::with_capacity(bytes), ends: Vec::with_capacity(rows) }
    }

    pub fn push(&mut self, id: &str) {
        self.text.push_str(id);
        self.ends.push(self.text.len());
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn get(&self, i: usize) -> &str {
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.text[start..self.ends[i]]
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        (0..self.len()).map(move |i| self.get(i))
    }

    /// the set's id digest: sha256 over every id followed by a line feed, in row order - in Python,
    /// `hashlib.sha256("".join(i + "\n" for i in ids).encode()).hexdigest()`
    pub fn digest(&self) -> String {
        ids_digest(self.iter())
    }

    /// each id's row, refusing an empty id, one holding a line break or one seen twice
    pub fn positions(&self) -> Result<HashMap<&str, u32>, IdError> {
        let mut out: HashMap<&str, u32> = HashMap::with_capacity(self.len());
        for (row, id) in self.iter().enumerate() {
            if id.is_empty() {
                return Err(IdError::Empty { row });
            }
            if id.contains(['\n', '\r']) {
                return Err(IdError::LineBreak { row, id: id.to_string() });
            }
            if let Some(&first) = out.get(id) {
                return Err(IdError::Duplicate { id: id.to_string(), first: first as usize, again: row });
            }
            out.insert(id, row as u32);
        }
        Ok(out)
    }

    pub fn check(&self) -> Result<(), IdError> {
        self.positions().map(|_| ())
    }
}

impl<'a> FromIterator<&'a str> for Ids {
    fn from_iter<T: IntoIterator<Item = &'a str>>(iter: T) -> Self {
        let mut ids = Ids::new();
        for id in iter {
            ids.push(id);
        }
        ids
    }
}

pub fn ids_digest<'a>(ids: impl IntoIterator<Item = &'a str>) -> String {
    let mut h = Sha256::new();
    for id in ids {
        h.update(id.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_python() {
        let ids: Ids = ["gate:0", "gate:1"].into_iter().collect();
        assert_eq!(ids.digest(), "73f3840e6bbe4fede686e5f64084895bded138925decb405c4cc0a8e3b3fe773");
        assert_eq!(ids.get(1), "gate:1");
    }

    #[test]
    fn positions_refuse_bad_ids() {
        let dup: Ids = ["a", "b", "a"].into_iter().collect();
        assert_eq!(dup.positions().unwrap_err(), IdError::Duplicate { id: "a".into(), first: 0, again: 2 });
        let broken: Ids = ["a", "b\nc"].into_iter().collect();
        assert!(matches!(broken.positions(), Err(IdError::LineBreak { row: 1, .. })));
        let empty: Ids = ["a", ""].into_iter().collect();
        assert_eq!(empty.positions().unwrap_err(), IdError::Empty { row: 1 });
        let fine: Ids = ["x", "y"].into_iter().collect();
        assert_eq!(fine.positions().unwrap()["y"], 1);
    }
}

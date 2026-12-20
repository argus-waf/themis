//! The results folder: one folder per WAF with its WAF.toml, one folder per run with run.json, score.json, the
//! decisions and the reports, the hash-chained look ledger, and the index rebuilt from every run.

pub mod index;
pub mod ledger;
pub mod run;

pub use index::{RunEntry, build_index, runs};
pub use ledger::{Entry, EntryKind, GENESIS, Ledger, LookRequest};
pub use run::{FILES, RUN_SCHEMA, RunDir, RunRecord, RunSet, SubjectRecord, budgeted_bits};

pub fn is_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 48 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

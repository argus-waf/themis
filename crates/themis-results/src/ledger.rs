//! results/ledger.jsonl - every look at a budgeted or sealed set, append-only and hash-chained. Each line carries the
//! sha256 of the line before it and its own hash over its other fields, so an edited or dropped line breaks the chain.
//! Only our own subjects' looks land here - a WAF someone else runs reads crawl3-check without spending a look

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::LookPermit;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    /// a look taken before Themis existed, copied from the record it was logged in
    Import,
    /// a look taken through `themis run --look`
    Look,
    /// numbers derived from earlier looks' kept decisions, which spends no look
    Derived,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub kind: EntryKind,
    /// utc, rfc 3339
    pub at: String,
    pub set: String,
    pub set_sha256: String,
    pub subject: String,
    pub subject_version: String,
    pub manifest_sha256: String,
    /// the look's number on its set - none for a derived entry
    pub look: Option<u32>,
    pub max_looks: Option<u32>,
    pub reason: String,
    pub runner: String,
    /// the run folder, relative to the repo, when the look made one
    pub run: String,
    /// the looks a derived entry reads from
    pub from_looks: Vec<u32>,
    pub prev: String,
    pub hash: String,
}

impl Entry {
    fn body_hash(&self) -> String {
        let mut e = self.clone();
        e.hash = String::new();
        let mut h = Sha256::new();
        h.update(serde_json::to_vec(&e).expect("an entry serializes"));
        hex::encode(h.finalize())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Ledger {
    pub path: PathBuf,
    pub entries: Vec<Entry>,
}

/// what a new look needs to say about itself
#[derive(Clone, Debug)]
pub struct LookRequest<'a> {
    pub set: &'a str,
    pub set_sha256: &'a str,
    pub max_looks: Option<u32>,
    pub subject: &'a str,
    pub subject_version: &'a str,
    pub manifest_sha256: &'a str,
    pub reason: &'a str,
    pub runner: &'a str,
    pub run: &'a str,
}

impl Ledger {
    pub fn load(path: &Path) -> Result<Ledger> {
        let mut entries = Vec::new();
        if path.exists() {
            let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
                let e: Entry =
                    serde_json::from_str(line).with_context(|| format!("{} line {}", path.display(), i + 1))?;
                entries.push(e);
            }
        }
        let l = Ledger { path: path.to_path_buf(), entries };
        l.verify()?;
        Ok(l)
    }

    /// the chain holds - every line's prev is the line before's hash and every hash is its line's
    pub fn verify(&self) -> Result<()> {
        let mut prev = GENESIS.to_string();
        for (i, e) in self.entries.iter().enumerate() {
            ensure!(e.seq == i as u64 + 1, "ledger line {} carries seq {}", i + 1, e.seq);
            ensure!(e.prev == prev, "ledger line {} does not follow the line before it - the chain is broken", i + 1);
            ensure!(e.hash == e.body_hash(), "ledger line {} was changed after it was written", i + 1);
            prev = e.hash.clone();
        }
        Ok(())
    }

    pub fn head(&self) -> &str {
        self.entries.last().map_or(GENESIS, |e| e.hash.as_str())
    }

    /// looks spent on a set, imported ones included
    pub fn looks(&self, set: &str) -> u32 {
        self.entries.iter().filter(|e| e.set == set && e.kind != EntryKind::Derived).count() as u32
    }

    pub fn looked(&self, set: &str, subject: &str, version: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| {
            e.set == set && e.subject == subject && e.subject_version == version && e.kind != EntryKind::Derived
        })
    }

    fn append(&mut self, mut e: Entry) -> Result<Entry> {
        e.seq = self.entries.len() as u64 + 1;
        e.prev = self.head().to_string();
        e.hash = e.body_hash();
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let mut line = serde_json::to_vec(&e)?;
        line.push(b'\n');
        f.write_all(&line)?;
        f.sync_all()?;
        self.entries.push(e.clone());
        Ok(e)
    }

    /// the door - writes the look before the set is opened, and refuses a second look by the same subject version or
    /// a look past the set's budget
    pub fn look(&mut self, r: &LookRequest<'_>) -> Result<(Entry, LookPermit)> {
        if let Some(e) = self.looked(r.set, r.subject, r.subject_version) {
            bail!(
                "{} {} already looked at {} (look {} on {}) - one look per subject version",
                r.subject,
                r.subject_version,
                r.set,
                e.look.unwrap_or(0),
                e.at
            );
        }
        let spent = self.looks(r.set);
        if let Some(max) = r.max_looks {
            ensure!(spent < max, "{} has spent {spent} of its {max} looks", r.set);
        }
        ensure!(!r.reason.trim().is_empty(), "a look needs a reason");
        let e = self.append(Entry {
            seq: 0,
            kind: EntryKind::Look,
            at: now(),
            set: r.set.into(),
            set_sha256: r.set_sha256.into(),
            subject: r.subject.into(),
            subject_version: r.subject_version.into(),
            manifest_sha256: r.manifest_sha256.into(),
            look: Some(spent + 1),
            max_looks: r.max_looks,
            reason: r.reason.into(),
            runner: r.runner.into(),
            run: r.run.into(),
            from_looks: vec![],
            prev: String::new(),
            hash: String::new(),
        })?;
        let permit = LookPermit { set: r.set.into(), sha256: r.set_sha256.into(), entry: e.hash.clone() };
        Ok((e, permit))
    }

    /// numbers read off earlier looks' kept decisions - recorded so the ledger shows them, spending nothing
    pub fn derived(&mut self, r: &LookRequest<'_>, from_looks: Vec<u32>) -> Result<Entry> {
        self.append(Entry {
            seq: 0,
            kind: EntryKind::Derived,
            at: now(),
            set: r.set.into(),
            set_sha256: r.set_sha256.into(),
            subject: r.subject.into(),
            subject_version: r.subject_version.into(),
            manifest_sha256: r.manifest_sha256.into(),
            look: None,
            max_looks: r.max_looks,
            reason: r.reason.into(),
            runner: r.runner.into(),
            run: r.run.into(),
            from_looks,
            prev: String::new(),
            hash: String::new(),
        })
    }

    /// starts a ledger with the crawl3-check looks waf-ml-engine logged before Themis existed
    pub fn seed(path: &Path, frozen_sha256: &str) -> Result<Ledger> {
        let mut l = Ledger::load(path)?;
        ensure!(l.entries.is_empty(), "{} already holds lines", path.display());
        let looks: [(&str, &str); 0] = [];
        for (i, (at, version)) in looks.iter().enumerate() {
            l.append(Entry {
                seq: 0,
                kind: EntryKind::Import,
                at: (*at).into(),
                set: "crawl3-check".into(),
                set_sha256: frozen_sha256.into(),
                subject: "titan".into(),
                subject_version: (*version).into(),
                manifest_sha256: String::new(),
                look: Some(i as u32 + 1),
                max_looks: Some(16),
                reason: format!(
                    "imported from waf-ml-engine docs/v10/run-log.md, frozen set crawl3-check look {} of 16",
                    i + 1
                ),
                runner: "desktop".into(),
                run: String::new(),
                from_looks: vec![],
                prev: String::new(),
                hash: String::new(),
            })?;
        }
        Ok(l)
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("themis-ledger-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("ledger.jsonl")
    }

    fn ask<'a>(version: &'a str) -> LookRequest<'a> {
        LookRequest {
            set: "crawl3-check",
            set_sha256: "s",
            max_looks: Some(8),
            subject: "titan",
            subject_version: version,
            manifest_sha256: "m",
            reason: "first official read",
            runner: "test",
            run: "",
        }
    }

    #[test]
    fn the_door_counts_refuses_and_chains() {
        let p = temp("door");
        let mut l = Ledger::seed(&p, "f").unwrap();
        assert_eq!(l.looks("crawl3-check"), 6);
        let (e, permit) = l.look(&ask("v1")).unwrap();
        assert_eq!(e.look, Some(7));
        assert_eq!(permit.entry, e.hash);
        assert!(l.look(&ask("v1")).unwrap_err().to_string().contains("one look per subject version"));
        l.look(&ask("v2")).unwrap();
        assert!(l.look(&ask("v3")).unwrap_err().to_string().contains("8 of its 8"));
        l.derived(&ask("argus"), vec![7, 8]).unwrap();
        let back = Ledger::load(&p).unwrap();
        assert_eq!(back.entries.len(), 9);
        assert_eq!(back.looks("crawl3-check"), 8);
    }

    #[test]
    fn an_edited_line_breaks_the_chain() {
        let p = temp("edit");
        Ledger::seed(&p, "f").unwrap();
        let text = std::fs::read_to_string(&p).unwrap().replacen("look 2 of 16", "look 2 of 99", 1);
        std::fs::write(&p, text).unwrap();
        assert!(Ledger::load(&p).unwrap_err().to_string().contains("changed"));
        let text: Vec<String> = std::fs::read_to_string(&p).unwrap().lines().map(String::from).collect();
        std::fs::write(&p, text[2..].join("\n")).unwrap();
        assert!(Ledger::load(&p).is_err());
    }
}

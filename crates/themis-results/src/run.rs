use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::{Environment, Role, SetClass};

pub const RUN_SCHEMA: u32 = 1;
pub const FILES: &str = "files.sha256";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SubjectRecord {
    pub name: String,
    pub version: String,
    pub role: Option<Role>,
    pub manifest_sha256: String,
    /// where the manifest was read from, relative to the repo
    pub manifest_path: String,
    pub url: String,
    /// the Host sent with every row that carries none of its own - empty for a stage nothing was sent to
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RunSet {
    pub name: String,
    pub class: SetClass,
    pub sha256: String,
    pub rows: u64,
    /// "decisions" when the run folder keeps per-row answers, "aggregates" for a budgeted set
    pub kept: String,
    pub decisions_sha256: String,
    /// the ledger's look number when the set needed a look
    pub look: Option<u32>,
    pub ledger_entry: String,
    pub seconds: f64,
    /// the replay's own counters, per stage for a live pipeline
    pub replay: serde_json::Value,
    /// how long one request's whole answer could take when the set was sent - absent in runs made before
    /// `--timeout`, which all used 30 s
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema: u32,
    pub run_id: String,
    pub waf: String,
    pub label: String,
    pub runner: String,
    /// live (sent through the pipeline as it runs), http (one subject over http), composed (built from two runs)
    pub transport: String,
    pub started: String,
    pub finished: String,
    pub status: String,
    pub themis_version: String,
    pub themis_commit: String,
    pub subject: SubjectRecord,
    pub components: Vec<SubjectRecord>,
    pub composed_from: Vec<String>,
    pub data_version: String,
    pub data_manifest_sha256: String,
    /// "run" or "not_run"
    pub wcp: String,
    /// themis ran from a build with uncommitted changes, under --allow-dirty - never an official run
    #[serde(default)]
    pub allow_dirty: bool,
    pub sets: Vec<RunSet>,
    pub probes: serde_json::Value,
    pub environment: Environment,
    pub notes: Vec<String>,
}

/// one run's folder - results/<waf>/<date>-<label>/
#[derive(Clone, Debug)]
pub struct RunDir {
    pub path: PathBuf,
    pub id: String,
}

impl RunDir {
    /// a fresh folder for a run - a second run under the same label on the same day gets a number
    pub fn create(repo: &Path, waf: &str, date: &str, label: &str) -> Result<RunDir> {
        RunDir::create_except(repo, waf, date, label, &|_| false)
    }

    /// a fresh folder whose id `taken` doesn't claim - another machine's runs share the results repo's ids
    pub fn create_except(
        repo: &Path,
        waf: &str,
        date: &str,
        label: &str,
        taken: &dyn Fn(&str) -> bool,
    ) -> Result<RunDir> {
        ensure!(crate::is_label(label), "label {label:?} must be lowercase letters, digits and '-'");
        let base = repo.join("results").join(waf);
        std::fs::create_dir_all(&base)?;
        for n in 1..1000 {
            let id = if n == 1 { format!("{date}-{label}") } else { format!("{date}-{label}-{n}") };
            let path = base.join(&id);
            if !taken(&id) && std::fs::create_dir(&path).is_ok() {
                return Ok(RunDir { path, id });
            }
        }
        bail!("no free run folder for {label} on {date}")
    }

    pub fn open(path: &Path) -> Result<RunDir> {
        ensure!(path.join("run.json").exists(), "{} holds no run.json", path.display());
        let id = path.file_name().and_then(|s| s.to_str()).context("a run folder has a name")?.to_string();
        Ok(RunDir { path: path.to_path_buf(), id })
    }

    pub fn write_json<T: Serialize>(&self, rel: &str, value: &T) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        self.write(rel, &bytes)
    }

    pub fn write(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        let p = self.path.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, bytes).with_context(|| format!("writing {}", p.display()))
    }

    pub fn read_record(&self) -> Result<RunRecord> {
        let p = self.path.join("run.json");
        serde_json::from_slice(&std::fs::read(&p)?).with_context(|| format!("reading {}", p.display()))
    }

    /// hashes every file Themis wrote, so `themis check` can tell a folder edited by hand
    pub fn seal(&self) -> Result<()> {
        let mut lines = String::new();
        for (rel, sha) in hash_tree(&self.path)? {
            lines.push_str(&format!("{sha}  {rel}\n"));
        }
        std::fs::write(self.path.join(FILES), lines)?;
        Ok(())
    }

    /// every file listed is there with its hash, and nothing else is
    pub fn check_sealed(&self) -> Result<()> {
        let p = self.path.join(FILES);
        let text = std::fs::read_to_string(&p).with_context(|| format!("{} is missing", p.display()))?;
        let mut want = BTreeMap::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let (sha, rel) = line.split_once("  ").with_context(|| format!("{}: bad line {line:?}", p.display()))?;
            want.insert(rel.to_string(), sha.to_string());
        }
        let got = hash_tree(&self.path)?;
        for (rel, sha) in &got {
            match want.get(rel) {
                None => bail!("{}: {rel} was not written by Themis", self.path.display()),
                Some(w) if w != sha => bail!("{}: {rel} changed after Themis wrote it", self.path.display()),
                _ => {}
            }
        }
        for rel in want.keys() {
            ensure!(got.contains_key(rel), "{}: {rel} is missing", self.path.display());
        }
        Ok(())
    }
}

fn hash_tree(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir)? {
            let p = e?.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p.strip_prefix(root)?.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>();
            let rel = rel.join("/");
            if rel == FILES || rel.ends_with(".DS_Store") {
                continue;
            }
            // line endings are normalized so a windows checkout with autocrlf still checks
            let mut bytes = std::fs::read(&p)?;
            if !rel.ends_with(".tdec") {
                bytes.retain(|&b| b != b'\r');
            }
            out.insert(rel, hex::encode(Sha256::digest(&bytes)));
        }
    }
    Ok(out)
}

/// where a budgeted set's per-row decisions stay - a gitignored store on the machine that ran the look, never results/
pub fn budgeted_bits(repo: &Path, set: &str, subject: &str, version: &str) -> PathBuf {
    let safe: String =
        version.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.+".contains(c) { c } else { '_' }).collect();
    repo.join("data").join("budgeted-bits").join(set).join(format!("{subject}--{safe}.tdec"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_number_and_seal() {
        let repo = std::env::temp_dir().join(format!("themis-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo);
        let a = RunDir::create(&repo, "crs-pl1", "2026-12-20", "smoke").unwrap();
        let b = RunDir::create(&repo, "crs-pl1", "2026-12-20", "smoke").unwrap();
        assert_eq!(a.id, "2026-12-20-smoke");
        assert_eq!(b.id, "2026-12-20-smoke-2");
        a.write_json("run.json", &RunRecord::default()).unwrap();
        a.write("decisions/gate.tdec", b"x").unwrap();
        a.seal().unwrap();
        a.check_sealed().unwrap();
        a.write("decisions/gate.tdec", b"y").unwrap();
        assert!(a.check_sealed().unwrap_err().to_string().contains("changed"));
        a.write("decisions/gate.tdec", b"x").unwrap();
        a.write("extra.md", b"z").unwrap();
        assert!(a.check_sealed().unwrap_err().to_string().contains("not written"));
        assert!(RunDir::create(&repo, "crs-pl1", "2026-12-20", "Bad Label").is_err());
        std::fs::remove_dir_all(&repo).unwrap();
    }

    #[test]
    fn a_set_from_before_the_timeout_flag_reads_and_writes_back_unchanged() {
        let old = RunSet { name: "gate".into(), ..RunSet::default() };
        let text = serde_json::to_string(&old).unwrap();
        assert!(!text.contains("timeout_s"), "{text}");
        let back: RunSet = serde_json::from_str(&text).unwrap();
        assert_eq!(back.timeout_s, None);
        assert_eq!(serde_json::to_string(&back).unwrap(), text);
        let new = RunSet { timeout_s: Some(120), ..old };
        let read: RunSet = serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert_eq!(read.timeout_s, Some(120));
    }
}

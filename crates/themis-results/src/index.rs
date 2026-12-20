use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::run::{RunDir, RunRecord};

/// one run as results/index.json lists it
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunEntry {
    pub waf: String,
    pub run_id: String,
    pub path: String,
    pub label: String,
    pub status: String,
    pub transport: String,
    pub subject_version: String,
    pub finished: String,
    pub ts: Option<f64>,
    pub ts_lo: Option<f64>,
    pub ts_hi: Option<f64>,
    pub has_speed: bool,
}

/// every run folder under results/, oldest first
pub fn runs(repo: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let root = repo.join("results");
    if !root.exists() {
        return Ok(out);
    }
    for waf in std::fs::read_dir(&root)? {
        let waf = waf?.path();
        if !waf.is_dir() {
            continue;
        }
        for run in std::fs::read_dir(&waf)? {
            let run = run?.path();
            if run.join("run.json").exists() {
                out.push(run);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// results/index.json's rows - the headline read straight off each score.json
pub fn build_index(repo: &Path) -> Result<Vec<RunEntry>> {
    let mut out = Vec::new();
    for p in runs(repo)? {
        let dir = RunDir::open(&p)?;
        let r: RunRecord = dir.read_record()?;
        let score: Option<serde_json::Value> =
            std::fs::read(p.join("score.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let ts = score.as_ref().and_then(|s| s.pointer("/headline/ts"));
        let num = |k: &str| ts.and_then(|t| t.get(k)).and_then(|v| v.as_f64());
        out.push(RunEntry {
            waf: r.waf.clone(),
            run_id: r.run_id.clone(),
            path: p
                .strip_prefix(repo)
                .unwrap_or(&p)
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/"),
            label: r.label.clone(),
            status: r.status.clone(),
            transport: r.transport.clone(),
            subject_version: r.subject.version.clone(),
            finished: r.finished.clone(),
            ts: num("value"),
            ts_lo: num("lo"),
            ts_hi: num("hi"),
            has_speed: p.join("speed").join("speed.json").exists(),
        });
    }
    Ok(out)
}

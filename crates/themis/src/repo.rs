use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use themis_data::Manifest;
use themis_subjects::Loaded;

use crate::config::Config;

pub const MANIFEST: &str = "sets/data-1.toml";

/// the checkout - the given folder, else the nearest folder up from here that holds sets/data-1.toml
pub fn find(given: Option<&Path>) -> Result<PathBuf> {
    if let Some(g) = given {
        let g = g.canonicalize().with_context(|| format!("{} does not exist", g.display()))?;
        if g.join(MANIFEST).exists() {
            return Ok(g);
        }
        bail!("{} is not a Themis checkout - it holds no {MANIFEST}", g.display());
    }
    let here = std::env::current_dir()?;
    for dir in here.ancestors() {
        if dir.join(MANIFEST).exists() {
            return Ok(dir.to_path_buf());
        }
    }
    bail!("run themis from inside the argus-themis checkout - no {MANIFEST} above {}", here.display())
}

/// where a command works - the checkout holds the code, the sets and the data, the root holds results/, the ledger,
/// our own subjects/ and lineup.toml. They are one folder until `themis setup` names a results repo's clone
#[derive(Clone, Debug)]
pub struct Places {
    pub repo: PathBuf,
    pub root: PathBuf,
    /// the root is a results repo's clone set up on this machine - looks and submits need one
    pub clone: bool,
}

impl Places {
    pub fn new(repo: PathBuf, cfg: &Config) -> Result<Places> {
        let root = cfg.root(&repo)?;
        Ok(Places { repo, root, clone: cfg.results_repo.is_some() })
    }

    /// the checkout alone, as a machine with no results repo sees it
    #[cfg(test)]
    pub fn local(repo: &Path) -> Places {
        Places { repo: repo.to_path_buf(), root: repo.to_path_buf(), clone: false }
    }

    pub fn results(&self) -> PathBuf {
        self.root.join("results")
    }

    pub fn ledger(&self) -> PathBuf {
        self.results().join("ledger.jsonl")
    }

    pub fn find(&self, waf: &str) -> Result<Loaded> {
        themis_subjects::find(&self.root, &self.repo, waf)
    }

    /// the root's lineup.toml, else the checkout's, else the public default lineup
    pub fn lineup(&self) -> Option<PathBuf> {
        [self.root.join(LINEUP), self.repo.join(LINEUP), self.repo.join(DEFAULT_LINEUP)]
            .into_iter()
            .find(|p| p.exists())
    }

    /// a path as stored and shown - relative to the root, else to the checkout, else whole
    pub fn rel(&self, p: &Path) -> String {
        if p.starts_with(&self.root) { rel(&self.root, p) } else { rel(&self.repo, p) }
    }

    /// a stored relative path read back - from the root when it is there, else from the checkout
    pub fn open(&self, stored: &str) -> PathBuf {
        let at_root = self.root.join(stored);
        if at_root.exists() { at_root } else { self.repo.join(stored) }
    }
}

pub const LINEUP: &str = "lineup.toml";
pub const DEFAULT_LINEUP: &str = "default-lineup.toml";

pub fn manifest(repo: &Path) -> Result<Manifest> {
    Manifest::load(&repo.join(MANIFEST))
}

pub fn rel(repo: &Path, p: &Path) -> String {
    let Ok(inside) = p.strip_prefix(repo) else {
        return p.display().to_string();
    };
    inside.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}

/// the runner's name - from the flag, else git's user.name, never an email
pub fn runner(given: Option<&str>) -> String {
    if let Some(g) = given.filter(|g| !g.trim().is_empty()) {
        return g.trim().to_string();
    }
    std::process::Command::new("git")
        .args(["config", "user.name"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('@'))
        .unwrap_or_else(|| "unknown".into())
}

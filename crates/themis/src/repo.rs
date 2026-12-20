use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use themis_data::Manifest;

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

pub fn manifest(repo: &Path) -> Result<Manifest> {
    Manifest::load(&repo.join(MANIFEST))
}

pub fn rel(repo: &Path, p: &Path) -> String {
    let Ok(inside) = p.strip_prefix(repo) else {
        return p.display().to_string();
    };
    inside
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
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

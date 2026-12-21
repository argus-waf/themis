//! the per-machine config `themis setup` writes - where this machine's clone of the results repo is, and which repo's
//! releases carry the data. With no config every command reads and writes inside the checkout, so a public clone keeps
//! its runs in its own results/

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const RESULTS_REPO: &str = "argus-waf/themis-results";
pub const PUBLIC_REPO: &str = "argus-waf/themis";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// the results repo's clone on this machine
    pub results_repo: Option<PathBuf>,
    /// owner/repo whose releases carry the data
    pub release: Option<String>,
}

/// THEMIS_CONFIG when set, else themis/config.toml in the OS's config folder
pub fn path() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("THEMIS_CONFIG").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = if cfg!(windows) {
        var("APPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    };
    Ok(dir
        .context("this machine has no config folder - set THEMIS_CONFIG to a file path")?
        .join("themis")
        .join("config.toml"))
}

impl Config {
    pub fn load() -> Result<Config> {
        Config::read(&path()?)
    }

    pub fn read(p: &Path) -> Result<Config> {
        if !p.exists() {
            return Ok(Config::default());
        }
        let text = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        toml::from_str(&text).with_context(|| format!("{} doesn't read - run `themis setup` again", p.display()))
    }

    pub fn write(&self, p: &Path) -> Result<()> {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(p, toml::to_string(self)?).with_context(|| format!("writing {}", p.display()))
    }

    /// the folder holding results/, the ledger, our own subjects/ and lineup.toml - the results repo's clone when one
    /// is set up, else the checkout
    pub fn root(&self, repo: &Path) -> Result<PathBuf> {
        match &self.results_repo {
            Some(r) => {
                ensure!(
                    r.is_dir(),
                    "the results repo set up at {} is gone - run `themis setup --results-repo <clone>` again",
                    r.display()
                );
                Ok(r.clone())
            }
            None => Ok(repo.to_path_buf()),
        }
    }

    /// the repo `themis fetch` downloads from - the flag, else the config's, else the results repo when one is set up
    pub fn release(&self, from: Option<&str>) -> String {
        from.map(str::to_string)
            .or_else(|| self.release.clone())
            .unwrap_or_else(|| if self.results_repo.is_some() { RESULTS_REPO } else { PUBLIC_REPO }.to_string())
    }
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// canonical, without the verbatim prefix windows adds - git and other tools don't read it
fn plain(p: &Path) -> Result<PathBuf> {
    let c = p.canonicalize().with_context(|| format!("{} does not exist", p.display()))?;
    let s = c.display().to_string();
    Ok(s.strip_prefix(r"\\?\").map(PathBuf::from).unwrap_or(c))
}

/// a results repo's clone - the top of a git work tree holding results/
pub fn check_clone(clone: &Path) -> Result<PathBuf> {
    let clone = plain(clone)?;
    let top = git(&clone, &["rev-parse", "--show-toplevel"]).with_context(|| {
        format!("{} is not inside a git clone - clone {RESULTS_REPO} and point at it", clone.display())
    })?;
    ensure!(
        plain(Path::new(&top))? == clone,
        "{} is inside the clone at {top} - point at the clone's top folder",
        clone.display()
    );
    ensure!(
        clone.join("results").is_dir(),
        "{} holds no results/ folder - is it a clone of {RESULTS_REPO}?",
        clone.display()
    );
    Ok(clone)
}

pub fn setup(repo: &Path, results_repo: Option<&Path>, release: Option<&str>) -> Result<ExitCode> {
    let p = path()?;
    let mut c = Config::read(&p).unwrap_or_default();
    if let Some(r) = release {
        let ok = r.split('/').count() == 2 && r.split('/').all(|x| !x.is_empty());
        ensure!(ok, "--release takes owner/repo, not {r:?}");
        c.release = Some(r.into());
    }
    if let Some(given) = results_repo {
        let clone = check_clone(given)?;
        if git(&clone, &["remote", "get-url", "origin"]).is_none() {
            bail!("{} has no origin remote - `themis submit` pushes there", clone.display());
        }
        c.results_repo = Some(clone);
    }
    if results_repo.is_some() || release.is_some() {
        c.write(&p)?;
        println!("wrote {}", p.display());
    }
    let root = c.root(repo)?;
    match &c.results_repo {
        Some(r) => {
            println!("results repo: {}", r.display());
            if let Some(url) = git(r, &["remote", "get-url", "origin"]) {
                println!("  origin {url}");
            }
            let ledger = root.join("results").join("ledger.jsonl");
            let lines = std::fs::read_to_string(&ledger).map(|t| t.lines().filter(|l| !l.trim().is_empty()).count());
            println!("  ledger: {}", lines.map_or("none yet".to_string(), |n| format!("{n} lines")));
            let subjects = std::fs::read_dir(root.join("subjects")).map(|d| d.count()).unwrap_or(0);
            println!(
                "  subjects/: {subjects} manifests, lineup.toml {}",
                if root.join("lineup.toml").exists() { "here" } else { "absent" }
            );
            println!("runs, looks and submits now go there - `themis run` submits each run unless --no-submit");
        }
        None => println!("no results repo - runs stay in {} and are never submitted", root.join("results").display()),
    }
    println!("data release: {}", c.release(None));
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_and_release_follow_the_setup() {
        let repo = std::env::temp_dir().join(format!("themis-config-{}", std::process::id()));
        std::fs::create_dir_all(&repo).unwrap();
        let none = Config::default();
        assert_eq!(none.root(&repo).unwrap(), repo);
        assert_eq!(none.release(None), PUBLIC_REPO);
        assert_eq!(none.release(Some("someone/data")), "someone/data");
        let set = Config { results_repo: Some(repo.clone()), release: None };
        assert_eq!(set.release(None), RESULTS_REPO);
        let p = repo.join("config.toml");
        set.write(&p).unwrap();
        assert_eq!(Config::read(&p).unwrap(), set);
        let gone = Config { results_repo: Some(repo.join("gone")), release: Some("a/b".into()) };
        assert!(gone.root(&repo).unwrap_err().to_string().contains("themis setup"));
        assert_eq!(gone.release(None), "a/b");
        std::fs::remove_dir_all(&repo).unwrap();
    }
}

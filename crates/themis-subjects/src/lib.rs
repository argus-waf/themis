//! Subject manifests: what a WAF is, how to reach it, how to read its answers and how to start it. Our own subjects
//! live in `subjects/<name>.toml`, and a WAF someone else runs lives in `results/<waf>/WAF.toml` with the same schema.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::{Declared, Role};
use themis_replay::{Mode, ReplayConfig};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[default]
    Http,
    Compose,
    Decisions,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Block {
    pub status: Vec<u16>,
    pub body_contains: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Allow {
    pub status: Vec<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Http {
    pub url: String,
    pub mode: Mode,
    pub host: String,
    pub health: String,
    pub block: Block,
    pub allow: Allow,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Compose {
    pub flagger: String,
    pub decider: String,
    pub combine: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Start {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub ready_timeout_s: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Speed {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub one_core: bool,
    pub memo_off: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Subject {
    pub name: String,
    pub display: String,
    pub version: String,
    pub role: Role,
    pub family: String,
    pub kind: Kind,
    pub third_party: bool,
    pub description: String,
    pub owner: String,
    pub http: Option<Http>,
    pub declared: Declared,
    pub replay: toml::Table,
    pub compose: Option<Compose>,
    pub start: Option<Start>,
    pub speed: Option<Speed>,
    pub facts: BTreeMap<String, String>,
    /// facts the server must report in its GET /info - each fact's key to the json pointer that holds it there
    pub pins: BTreeMap<String, String>,
    /// whatever else a WAF.toml records - product settings, features off for the run
    #[serde(flatten)]
    pub other: toml::Table,
}

impl Default for Subject {
    fn default() -> Self {
        Subject {
            name: String::new(),
            display: String::new(),
            version: String::new(),
            role: Role::Decider,
            family: String::new(),
            kind: Kind::Http,
            third_party: false,
            description: String::new(),
            owner: String::new(),
            http: None,
            declared: Declared::default(),
            replay: toml::Table::new(),
            compose: None,
            start: None,
            speed: None,
            facts: BTreeMap::new(),
            pins: BTreeMap::new(),
            other: toml::Table::new(),
        }
    }
}

/// a subject as loaded, with where it came from and the sha256 of the file's bytes
#[derive(Clone, Debug)]
pub struct Loaded {
    pub subject: Subject,
    pub path: PathBuf,
    pub sha256: String,
    pub text: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

impl Subject {
    pub fn parse(text: &str) -> Result<Subject> {
        let s: Subject = toml::from_str(text)?;
        s.check()?;
        Ok(s)
    }

    pub fn check(&self) -> Result<()> {
        ensure!(is_slug(&self.name), "name {:?} is not a lowercase kebab-case slug", self.name);
        ensure!(!self.version.trim().is_empty(), "{}: version is empty", self.name);
        match self.kind {
            Kind::Http => {
                let Some(h) = &self.http else { bail!("{}: kind http needs an [http] table", self.name) };
                ensure!(!h.url.is_empty(), "{}: [http] url is empty", self.name);
                themis_replay::Endpoint::parse(&h.url).map_err(|e| anyhow::anyhow!("{}: url: {e}", self.name))?;
                if h.mode == Mode::Verdict {
                    ensure!(!h.block.status.is_empty(), "{}: verdict mode needs [http.block] status", self.name);
                }
                for s in &h.block.status {
                    ensure!(!h.allow.status.contains(s), "{}: status {s} is both a block and an allow", self.name);
                }
            }
            Kind::Compose => {
                let Some(c) = &self.compose else { bail!("{}: kind compose needs a [compose] table", self.name) };
                ensure!(is_slug(&c.flagger) && is_slug(&c.decider), "{}: [compose] names two subjects", self.name);
            }
            Kind::Decisions => {}
        }
        for (key, pointer) in &self.pins {
            ensure!(
                self.facts.contains_key(key),
                "{}: [pins] {key} names no fact - put its value in [facts]",
                self.name
            );
            ensure!(pointer.starts_with('/'), "{}: [pins] {key} is not a json pointer like /files_sha256/x", self.name);
        }
        Ok(())
    }

    pub fn display_name(&self) -> &str {
        if self.display.is_empty() { &self.name } else { &self.display }
    }

    /// the replay settings this subject is sent with
    pub fn replay_config(&self) -> Result<ReplayConfig> {
        let Some(h) = &self.http else { bail!("{} is not reached over http", self.name) };
        let mut t = toml::Table::new();
        t.insert("mode".into(), toml::Value::try_from(h.mode)?);
        if !h.host.is_empty() {
            t.insert("host".into(), h.host.clone().into());
        }
        let mut block = toml::Table::new();
        block.insert("status".into(), toml::Value::try_from(&h.block.status)?);
        if !h.block.body_contains.is_empty() {
            block.insert("body_contains".into(), h.block.body_contains.clone().into());
        }
        t.insert("block".into(), block.into());
        if !h.allow.status.is_empty() {
            let mut allow = toml::Table::new();
            allow.insert("status".into(), toml::Value::try_from(&h.allow.status)?);
            t.insert("allow".into(), allow.into());
        }
        for (k, v) in &self.replay {
            t.insert(k.clone(), v.clone());
        }
        let cfg: ReplayConfig =
            t.try_into().with_context(|| format!("{}: the replay settings don't read", self.name))?;
        Ok(cfg)
    }
}

impl Loaded {
    pub fn read(path: &Path) -> Result<Loaded> {
        let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let text = String::from_utf8(raw.clone()).with_context(|| format!("{} is not utf-8", path.display()))?;
        let subject = Subject::parse(&text).with_context(|| format!("reading {}", path.display()))?;
        Ok(Loaded { subject, path: path.to_path_buf(), sha256: sha256_hex(&raw), text })
    }
}

/// a WAF's manifest - the results root's results/<waf>/WAF.toml, then its subjects/<waf>.toml, then the checkout's own
/// subjects/<waf>.toml. With no results repo set up the root is the checkout
pub fn find(root: &Path, repo: &Path, waf: &str) -> Result<Loaded> {
    ensure!(is_slug(waf), "{waf:?} is not a lowercase kebab-case slug");
    let file = format!("{waf}.toml");
    let tried = [
        root.join("results").join(waf).join("WAF.toml"),
        root.join("subjects").join(&file),
        repo.join("subjects").join(&file),
    ];
    if let Some(p) = tried.iter().find(|p| p.exists()) {
        return Loaded::read(p);
    }
    let mut shown: Vec<String> = tried.iter().map(|p| p.display().to_string()).collect();
    shown.dedup();
    bail!("no manifest for {waf}: none of {} exists - run `themis init --waf {waf}`", shown.join(", "))
}

/// resolves the placeholders a manifest's start command may carry, innermost first
pub fn resolve(text: &str, repo: &Path, root: &Path, port: Option<u16>) -> Result<String> {
    let mut s = text.to_string();
    for _ in 0..8 {
        let Some(end) = s.find('}') else { break };
        let Some(start) = s[..end].rfind('{') else { break };
        let key = &s[start + 1..end];
        let value = placeholder(key, repo, root, port)?;
        s.replace_range(start..=end, &value);
    }
    Ok(s)
}

fn sibling(repo: &Path, var: &str, dir: &str) -> String {
    std::env::var(var)
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.parent().map(|p| p.join(dir)).unwrap_or_else(|| PathBuf::from(dir)))
        .display()
        .to_string()
}

fn placeholder(key: &str, repo: &Path, root: &Path, port: Option<u16>) -> Result<String> {
    Ok(match key {
        "repo" => repo.display().to_string(),
        "results_repo" => root.display().to_string(),
        "bin" => repo.join("bin").display().to_string(),
        "waf_ml_engine" => sibling(repo, "THEMIS_WAF_ML_ENGINE", "waf-ml-engine"),
        "hermes" => sibling(repo, "THEMIS_HERMES", "argus-dlgn-v2"),
        "wcp" => sibling(repo, "THEMIS_WCP", "waf-comparison-project"),
        "port" => port.map(|p| p.to_string()).context("{port} needs the subject's url")?,
        k if k.starts_with("python:") => {
            let dir = Path::new(&k["python:".len()..]);
            if cfg!(windows) {
                dir.join(".venv").join("Scripts").join("python.exe")
            } else {
                dir.join(".venv").join("bin").join("python")
            }
            .display()
            .to_string()
        }
        k if k.starts_with("env:") => std::env::var(&k[4..]).with_context(|| format!("{{{k}}}: not set"))?,
        other => bail!("unknown placeholder {{{other}}}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRS: &str = r#"
name = "crs-pl1"
display = "CRS PL1"
version = "crs-4.29.0-pl1"
role = "decider"
family = "crs"
kind = "http"

[http]
url = "http://127.0.0.1:9001"
mode = "verdict"

[http.block]
status = [403]

[http.allow]
status = [200]

[replay]
concurrency = 4

[declared]
statuses = [400]
reset = true

[settings]
paranoia = "1"
"#;

    #[test]
    fn reads_a_manifest_and_its_replay_settings() {
        let s = Subject::parse(CRS).unwrap();
        assert_eq!(s.role, Role::Decider);
        assert_eq!(s.declared, Declared { statuses: vec![400], reset: true });
        let cfg = s.replay_config().unwrap();
        assert_eq!(cfg.concurrency, Some(4));
        assert_eq!(cfg.block.status, vec![403]);
        assert!(s.other.contains_key("settings"));
    }

    #[test]
    fn refuses_a_status_that_is_both() {
        let bad = CRS.replace("[http.allow]\nstatus = [200]", "[http.allow]\nstatus = [403]");
        assert!(Subject::parse(&bad).is_err());
        assert!(Subject::parse(&CRS.replace("crs-pl1\"", "CRS PL1\"")).is_err());
    }

    #[test]
    fn a_pin_needs_its_fact_and_a_pointer() {
        let pinned = format!("{CRS}\n[facts]\nweights_sha256 = \"aa\"\n\n[pins]\nweights_sha256 = \"/weights\"\n");
        assert_eq!(Subject::parse(&pinned).unwrap().pins["weights_sha256"], "/weights");
        assert!(Subject::parse(&pinned.replace("= \"/weights\"", "= \"weights\"")).is_err());
        let err = Subject::parse(&pinned.replace("[pins]\nweights_sha256", "[pins]\ntable_sha256")).unwrap_err();
        assert!(format!("{err:#}").contains("names no fact"), "{err:#}");
    }

    #[test]
    fn resolves_nested_placeholders() {
        let repo = Path::new("/x/themis");
        let root = Path::new("/x/results");
        let r = resolve("{bin}/coraza --port {port}", repo, root, Some(9001)).unwrap();
        assert_eq!(r, format!("{}/coraza --port 9001", repo.join("bin").display()));
        let py = resolve("{python:{repo}}", repo, root, None).unwrap();
        assert!(py.contains(".venv"));
        assert_eq!(resolve("{results_repo}/tools/x.py", repo, root, None).unwrap(), "/x/results/tools/x.py");
        assert!(resolve("{nope}", repo, root, None).is_err());
    }

    #[test]
    fn the_results_root_is_searched_before_the_checkout() {
        let base = std::env::temp_dir().join(format!("themis-find-{}", std::process::id()));
        let (root, repo) = (base.join("results-repo"), base.join("themis"));
        for d in [root.join("results").join("alpha"), root.join("subjects"), repo.join("subjects")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let one = |version: &str| CRS.replace("crs-4.29.0-pl1", version);
        std::fs::write(repo.join("subjects").join("crs-pl1.toml"), one("checkout")).unwrap();
        assert_eq!(find(&root, &repo, "crs-pl1").unwrap().subject.version, "checkout");
        std::fs::write(root.join("subjects").join("crs-pl1.toml"), one("root")).unwrap();
        assert_eq!(find(&root, &repo, "crs-pl1").unwrap().subject.version, "root");
        std::fs::write(
            root.join("results").join("alpha").join("WAF.toml"),
            one("waf").replace("\"crs-pl1\"", "\"alpha\""),
        )
        .unwrap();
        assert_eq!(find(&root, &repo, "alpha").unwrap().subject.version, "waf");
        assert!(find(&root, &repo, "nothing").unwrap_err().to_string().contains("themis init --waf nothing"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_presets_all_read() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../subjects");
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "toml") {
                let l = Loaded::read(&p).unwrap();
                if l.subject.kind == Kind::Http {
                    l.subject.replay_config().unwrap();
                }
            }
        }
    }
}

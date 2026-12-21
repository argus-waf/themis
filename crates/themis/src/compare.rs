//! `themis compare` - the stacked comparison, read only from stored runs in the lineup's order; it never sends a request

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use themis_report::{Comparison, Entry, Published};
use themis_results::RunDir;

use crate::repo::{DEFAULT_LINEUP, LINEUP, Places};

const PUBLISHED: &str = "references/wcp-published-2025-2026.json";
const OTHER: &str = "Other";

#[derive(clap::Args, Clone, Debug, Default)]
pub struct CompareArgs {
    /// the WAFs to compare instead of the lineup, comma-separated, in that order - `waf@run` pins one run folder
    #[arg(long, value_delimiter = ',')]
    pub waf: Vec<String>,
    /// the lineup file - the results root's lineup.toml, else the checkout's, else default-lineup.toml
    #[arg(long)]
    pub lineup: Option<PathBuf>,
    /// also print compare.pdf through Edge or Chrome
    #[arg(long)]
    pub pdf: bool,
    /// the folder it writes - results/compare by default
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Deserialize)]
struct LineupFile {
    #[serde(rename = "waf", default)]
    wafs: Vec<Slot>,
}

/// one slot of the lineup - a WAF's results folder, its group, the name the pages print, and an optional pinned run
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Slot {
    pub waf: String,
    pub group: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub note: String,
}

pub fn read_lineup(path: &Path) -> Result<Vec<Slot>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let l: LineupFile = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    for (i, s) in l.wafs.iter().enumerate() {
        ensure!(!s.waf.is_empty() && !s.group.is_empty(), "{}: slot {} needs waf and group", path.display(), i + 1);
        ensure!(l.wafs.iter().filter(|o| o.waf == s.waf).count() == 1, "{}: {} is listed twice", path.display(), s.waf);
    }
    Ok(l.wafs)
}

/// the lineup's slots, or the --waf list in its own order with each WAF's group and label taken from the lineup
pub fn slots(lineup: &[Slot], wafs: &[String]) -> Vec<Slot> {
    if wafs.is_empty() {
        return lineup.to_vec();
    }
    wafs.iter()
        .map(|w| {
            let (waf, pin) = match w.split_once('@') {
                Some((a, b)) => (a.trim(), Some(b.trim().to_string())),
                None => (w.trim(), None),
            };
            let mut s = lineup.iter().find(|s| s.waf == waf).cloned().unwrap_or(Slot {
                waf: waf.to_string(),
                group: OTHER.into(),
                label: String::new(),
                run: None,
                note: String::new(),
            });
            if pin.is_some() {
                s.run = pin;
            }
            s
        })
        .collect()
}

/// the groups in the lineup's order - a group's place sets its color on every page
pub fn groups(lineup: &[Slot]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in lineup {
        if !out.contains(&s.group) {
            out.push(s.group.clone());
        }
    }
    out
}

/// the run a slot shows - its pinned folder, or the WAF's newest run by start time. `root` holds results/
pub fn find_run(root: &Path, waf: &str, pinned: Option<&str>) -> Result<Option<PathBuf>> {
    let dir = root.join("results").join(waf);
    if let Some(p) = pinned {
        let p = dir.join(p);
        return Ok(p.join("run.json").exists().then_some(p));
    }
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut best: Option<(String, PathBuf)> = None;
    for e in std::fs::read_dir(&dir)? {
        let p = e?.path();
        if !p.join("run.json").exists() {
            continue;
        }
        let started = RunDir::open(&p)?.read_record()?.started;
        if best.as_ref().is_none_or(|(s, _)| started > *s) {
            best = Some((started, p));
        }
    }
    Ok(best.map(|b| b.1))
}

pub fn compare(p: &Places, a: &CompareArgs) -> Result<ExitCode> {
    let lineup_path = a.lineup.clone().or_else(|| p.lineup());
    let lineup = match &lineup_path {
        Some(path) => read_lineup(path)?,
        None => Vec::new(),
    };
    ensure!(!lineup.is_empty() || !a.waf.is_empty(), "no {LINEUP} or {DEFAULT_LINEUP} to read - pass --waf a,b");
    let chosen = slots(&lineup, &a.waf);
    let mut groups = groups(&lineup);
    let mut entries = Vec::new();
    for s in &chosen {
        if !groups.contains(&s.group) {
            groups.push(s.group.clone());
        }
        let run = match find_run(&p.root, &s.waf, s.run.as_deref())? {
            Some(dir) => Some(crate::tools::load_summary(p, &dir).with_context(|| p.rel(&dir))?),
            None => None,
        };
        let label = match &run {
            Some(r)
                if !r.run.decider_release.is_empty()
                    && !s.label.contains(&format!("Titan {}", r.run.decider_release)) =>
            {
                r.display.clone()
            }
            _ if !s.label.is_empty() => s.label.clone(),
            Some(r) => r.display.clone(),
            None => s.waf.clone(),
        };
        entries.push(Entry {
            waf: s.waf.clone(),
            group: s.group.clone(),
            label,
            note: s.note.clone(),
            pinned: s.run.clone(),
            run,
            flags: Vec::new(),
        });
    }
    let published = match std::fs::read(p.repo.join(PUBLISHED)) {
        Ok(b) => Some(serde_json::from_slice::<Published>(&b).with_context(|| PUBLISHED.to_string())?),
        Err(_) => None,
    };
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let c = Comparison::new(groups, entries, published, today);
    let out = a.out.clone().unwrap_or_else(|| p.results().join("compare"));
    std::fs::create_dir_all(&out)?;
    let mut json = serde_json::to_vec_pretty(&c.json())?;
    json.push(b'\n');
    std::fs::write(out.join("compare.json"), json)?;
    std::fs::write(out.join("COMPARE.md"), c.markdown())?;
    std::fs::write(out.join("compare.html"), c.html())?;
    let ran = c.ran().len();
    println!(
        "{} slots, {ran} with a stored run, {} not run yet - {}",
        c.entries.len(),
        c.entries.len() - ran,
        p.rel(&out.join("compare.html"))
    );
    if a.pdf && !crate::tools::print_pdf(themis_report::compare_pdf(&c, &out.join("compare.pdf"))?) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(waf: &str, group: &str) -> Slot {
        Slot { waf: waf.into(), group: group.into(), label: String::new(), run: None, note: String::new() }
    }

    #[test]
    fn the_repo_lineups_read_and_name_each_waf_once() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let l = read_lineup(&repo.join(DEFAULT_LINEUP)).unwrap();
        assert_eq!(groups(&l)[0], "OWASP CRS");
        assert!(l.iter().any(|s| s.waf == "libinjection"));
        let full = repo.join(LINEUP);
        if full.exists() {
            assert!(!read_lineup(&full).unwrap().is_empty());
        }
    }

    #[test]
    fn the_results_root_lineup_wins_over_the_checkout() {
        let base = std::env::temp_dir().join(format!("themis-lineups-{}", std::process::id()));
        let (repo, root) = (base.join("themis"), base.join("results-repo"));
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let p = Places { repo: repo.clone(), root: root.clone(), clone: true };
        assert_eq!(p.lineup(), None);
        std::fs::write(repo.join(DEFAULT_LINEUP), "").unwrap();
        assert_eq!(p.lineup(), Some(repo.join(DEFAULT_LINEUP)));
        std::fs::write(repo.join(LINEUP), "").unwrap();
        assert_eq!(p.lineup(), Some(repo.join(LINEUP)));
        std::fs::write(root.join(LINEUP), "").unwrap();
        assert_eq!(p.lineup(), Some(root.join(LINEUP)));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_waf_list_keeps_its_order_and_pins_a_run() {
        let lineup = vec![slot("argus", "Argus"), slot("crs-pl1", "OWASP CRS")];
        let s = slots(&lineup, &["crs-pl1".into(), "argus@2026-12-20-first-read".into(), "vendor-x".into()]);
        assert_eq!(s.iter().map(|x| x.waf.as_str()).collect::<Vec<_>>(), ["crs-pl1", "argus", "vendor-x"]);
        assert_eq!(s[1].run.as_deref(), Some("2026-12-20-first-read"));
        assert_eq!(s[1].group, "Argus");
        assert_eq!(s[2].group, OTHER);
        assert_eq!(slots(&lineup, &[]), lineup);
    }

    #[test]
    fn a_slot_with_no_run_or_a_missing_pin_is_pending_not_an_error() {
        let dir = std::env::temp_dir().join(format!("themis-compare-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("results").join("x")).unwrap();
        assert_eq!(find_run(&dir, "x", None).unwrap(), None);
        assert_eq!(find_run(&dir, "nothing-here", None).unwrap(), None);
        assert_eq!(find_run(&dir, "x", Some("2026-01-01-gone")).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_lineup_that_lists_a_waf_twice_is_refused() {
        let dir = std::env::temp_dir().join(format!("themis-lineup-{}.toml", std::process::id()));
        std::fs::write(&dir, "[[waf]]\nwaf = \"a\"\ngroup = \"A\"\n[[waf]]\nwaf = \"a\"\ngroup = \"B\"\n").unwrap();
        assert!(read_lineup(&dir).unwrap_err().to_string().contains("listed twice"));
        std::fs::remove_file(dir).unwrap();
    }
}

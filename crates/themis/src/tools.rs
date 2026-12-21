use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use themis_data::wcp::{ImportOptions, import};
use themis_results::{Ledger, RunDir, RunRecord};
use themis_score::Score;
use themis_subjects::Loaded;

use crate::{repo, run};

pub const RELEASE_REPO: &str = "argus-waf/argus-themis";

pub fn convert(repo: &Path, from: &Path) -> Result<ExitCode> {
    let from = if from.is_absolute() { from.to_path_buf() } else { repo.join(from) };
    let r = themis_data::convert(&from, repo)?;
    for s in &r.sets {
        println!("{}: {} of {} rows, sha256 {}", s.name, s.rows, s.rows_in, s.sha256);
    }
    println!("manifest sha256 {} - {}", r.manifest.sha256, if r.pinned { "pinned" } else { "NOT the pinned one" });
    Ok(if r.pinned { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// the files data-1's release carries - every built set the converter makes
pub fn release_files(m: &themis_data::Manifest) -> Vec<&themis_data::SetEntry> {
    m.sets.iter().filter(|s| s.built && !s.external && s.class != themis_core::SetClass::Sealed).collect()
}

pub fn fetch(repo: &Path, tag: &str) -> Result<ExitCode> {
    let m = repo::manifest(repo)?;
    let mut bad = 0;
    for e in release_files(&m) {
        let path = e.path(repo)?;
        if path.exists() && themis_data::file_sha256(&path)? == e.sha256 {
            println!("{}: already here", e.name);
            continue;
        }
        let dir = path.parent().context("a set file has a folder")?;
        std::fs::create_dir_all(dir)?;
        let name = path.file_name().and_then(|s| s.to_str()).context("a set file has a name")?;
        let st = std::process::Command::new("gh")
            .args(["release", "download", tag, "-R", RELEASE_REPO, "-p", name, "-D"])
            .arg(dir)
            .arg("--clobber")
            .status()
            .context("running gh - install the GitHub CLI and sign in with access to argus-waf")?;
        ensure!(st.success(), "gh could not download {name} from {RELEASE_REPO} {tag}");
        let got = themis_data::file_sha256(&path)?;
        if got == e.sha256 {
            println!("{}: sha256 checked", e.name);
        } else {
            println!("{}: sha256 {got} is not the manifest's {}", e.name, e.sha256);
            bad += 1;
        }
    }
    if bad > 0 {
        bail!("{bad} files failed their sha256 - delete them and fetch again");
    }
    println!("data-1 is here - the WCP's diagnosis half is built on this machine with `themis wcp import`");
    Ok(ExitCode::SUCCESS)
}

pub fn wcp_import(repo: &Path, from: Option<PathBuf>, python: Option<PathBuf>) -> Result<ExitCode> {
    let mut opts = ImportOptions::new(repo.to_path_buf());
    opts.from = from;
    opts.python = python;
    let r = import(&opts)?;
    println!(
        "wcp-diag: {} rows, content {} - checked against data-1's manifest",
        r.wcp_diag.rows, r.wcp_diag.content_sha256
    );
    println!("themis-speed-1: {} rows, content {}", r.speed.rows, r.speed.content_sha256);
    println!("built in {:.0} s with python {}", r.millis as f64 / 1000.0, r.python);
    Ok(ExitCode::SUCCESS)
}

pub fn init(repo: &Path, waf: &str) -> Result<ExitCode> {
    ensure!(themis_subjects::is_slug(waf), "{waf:?} must be lowercase letters, digits and '-'");
    let dst = repo.join("results").join(waf).join("WAF.toml");
    ensure!(!dst.exists(), "{} already exists", repo::rel(repo, &dst));
    let dir = repo.join("templates").join("waf");
    let own = dir.join(format!("{waf}.toml"));
    let src = if own.exists() { own } else { dir.join("generic.toml") };
    let text = std::fs::read_to_string(&src).with_context(|| format!("reading {}", src.display()))?;
    let text = text.replacen("name = \"generic\"", &format!("name = \"{waf}\""), 1);
    std::fs::create_dir_all(dst.parent().expect("a parent"))?;
    std::fs::write(&dst, text)?;
    println!(
        "wrote {} from {} - fill in every value marked FILL IN, then run `themis check --waf {waf}`",
        repo::rel(repo, &dst),
        repo::rel(repo, &src)
    );
    Ok(ExitCode::SUCCESS)
}

fn check_waf(repo: &Path, path: &Path) -> Result<()> {
    let l = Loaded::read(path)?;
    l.subject.check().with_context(|| repo::rel(repo, path))?;
    let unfilled: Vec<&str> = l
        .text
        .lines()
        .filter(|x| !x.trim_start().starts_with('#') && x.contains("FILL IN"))
        .filter_map(|x| x.split('=').next().map(str::trim))
        .collect();
    ensure!(unfilled.is_empty(), "{}: still to fill in - {}", repo::rel(repo, path), unfilled.join(", "));
    ensure!(!l.subject.owner.trim().is_empty(), "{}: owner is empty - give your GitHub handle", repo::rel(repo, path));
    ensure!(
        l.subject.name == path.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).unwrap_or_default(),
        "{}: name must be the folder's slug",
        repo::rel(repo, path)
    );
    Ok(())
}

pub fn check(repo: &Path, waf: Option<&str>) -> Result<ExitCode> {
    if let Some(w) = waf {
        let p = repo.join("results").join(w).join("WAF.toml");
        check_waf(repo, &p)?;
        println!("{}: ok", repo::rel(repo, &p));
        return Ok(ExitCode::SUCCESS);
    }
    let mut bad = 0;
    let root = repo.join("results");
    if root.exists() {
        for e in std::fs::read_dir(&root)? {
            let p = e?.path().join("WAF.toml");
            if p.exists()
                && let Err(err) = check_waf(repo, &p)
            {
                println!("{err:#}");
                bad += 1;
            }
        }
    }
    for p in themis_results::runs(repo)? {
        let dir = RunDir::open(&p)?;
        let r = dir.check_sealed().and_then(|_| {
            let _: RunRecord = dir.read_record()?;
            let _: Score = serde_json::from_slice(&std::fs::read(p.join("score.json"))?).context("score.json")?;
            Ok(())
        });
        if let Err(err) = r {
            println!("{}: {err:#}", repo::rel(repo, &p));
            bad += 1;
        }
    }
    let l = Ledger::load(&root.join("ledger.jsonl"))?;
    println!("ledger: {} lines, chain holds", l.entries.len());
    println!("{}", if bad == 0 { "check: ok" } else { "check: FAILED" });
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

pub fn verify(repo: &Path, data_only: bool) -> Result<ExitCode> {
    let m = repo::manifest(repo)?;
    let mut bad = 0;
    let r = themis_data::verify(repo, &m)?;
    for s in &r.sets {
        println!("{}: {:?}", s.name, s.status);
    }
    if !r.passed() {
        bad += 1;
    }
    Ledger::load(&repo.join("results").join("ledger.jsonl"))?;
    if !data_only {
        for p in themis_results::runs(repo)? {
            let rel = repo::rel(repo, &p);
            match run::rescore_run(repo, &p) {
                Ok(r) if r.same() => {
                    println!("{rel}: re-scored, same");
                    if !r.carried.is_empty() {
                        println!(
                            "  intervals kept from the look (points checked, bounds not re-drawn): {}",
                            r.carried.join(", ")
                        );
                    }
                }
                Ok(r) => {
                    println!("{rel}: re-scored, DIFFERENT from score.json");
                    let mut at = changes(&r.old, &r.score)?;
                    if let Some(s) = &r.stage1 {
                        let stage = format!("stages/{}", s.loaded.subject.name);
                        at.extend(
                            changes(&s.old, &s.score)?.into_iter().map(|(p, a, b)| (format!("{stage}{p}"), a, b)),
                        );
                    }
                    for (path, was, now) in at.iter().take(12) {
                        println!("  {path}: {was} in score.json, {now} re-scored");
                    }
                    bad += 1;
                }
                Err(e) => {
                    println!("{rel}: {e:#}");
                    bad += 1;
                }
            }
        }
    }
    println!("{}", if bad == 0 { "verify: ok" } else { "verify: FAILED" });
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// every value that differs between two scores, by its json path
pub(crate) fn changes(old: &themis_score::Score, new: &themis_score::Score) -> Result<Vec<(String, String, String)>> {
    let mut at = Vec::new();
    differences(&serde_json::to_value(old)?, &serde_json::to_value(new)?, "", &mut at);
    Ok(at)
}

fn differences(a: &serde_json::Value, b: &serde_json::Value, path: &str, out: &mut Vec<(String, String, String)>) {
    use serde_json::Value;
    let short = |v: Option<&Value>| match v {
        None => "absent".to_string(),
        Some(v) => {
            let t = v.to_string();
            if t.len() > 80 { format!("{}...", &t[..t.floor_char_boundary(77)]) } else { t }
        }
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                let p = format!("{path}.{k}");
                match (x.get(k), y.get(k)) {
                    (Some(u), Some(v)) => differences(u, v, &p, out),
                    (u, v) => out.push((p, short(u), short(v))),
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (u, v)) in x.iter().zip(y).enumerate() {
                differences(u, v, &format!("{path}[{i}]"), out);
            }
        }
        _ if a != b => out.push((path.to_string(), short(Some(a)), short(Some(b)))),
        _ => {}
    }
}

pub fn origin(listen: &str) -> Result<ExitCode> {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("listening on {listen}"))?;
        let nonce = themis_replay::origin::fresh_nonce();
        println!("themis-origin on {listen}");
        themis_replay::origin::serve(l, nonce).await;
        anyhow::Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn load_summary(repo: &Path, path: &Path) -> Result<themis_report::RunSummary> {
    let dir = RunDir::open(path)?;
    let record = dir.read_record()?;
    let l = crate::speed::loaded_for(repo, &record)?;
    let score: Score =
        serde_json::from_slice(&std::fs::read(path.join("score.json"))?).context("reading score.json")?;
    let mut s = run::summary(&record, &l, &score);
    s.speed = crate::speed::speed_of(path);
    Ok(s)
}

/// rewrites a run's reports from its score.json and speed.json, then seals the folder again
pub fn write_reports(repo: &Path, path: &Path, pdf: bool) -> Result<()> {
    let s = load_summary(repo, path)?;
    let dir = RunDir::open(path)?;
    dir.write("scorecard.md", themis_report::scorecard_md(&s).as_bytes())?;
    dir.write("report.md", themis_report::detailed_md(&s).as_bytes())?;
    dir.write("report.html", themis_report::report_html(&s).as_bytes())?;
    if pdf {
        print_pdf(themis_report::report_pdf(&s, &path.join("report.pdf"))?);
    }
    dir.seal()
}

pub fn report(repo: &Path, path: Option<&Path>, all: bool, pdf: bool, out: Option<PathBuf>) -> Result<ExitCode> {
    if all {
        return crate::compare::compare(repo, &crate::compare::CompareArgs { pdf, out, ..Default::default() });
    }
    let path = path.context("pass --run PATH, or --all")?;
    let path = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    write_reports(repo, &path, pdf)?;
    println!("{}", repo::rel(repo, &path));
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn print_pdf(o: themis_report::PdfOutcome) {
    match o {
        themis_report::PdfOutcome::Pdf(p) => println!("pdf: {}", p.display()),
        themis_report::PdfOutcome::HtmlOnly(p, why) => println!("no pdf ({why}) - the html is at {}", p.display()),
    }
}

pub fn index(repo: &Path) -> Result<ExitCode> {
    let rows = themis_results::build_index(repo)?;
    let root = repo.join("results");
    std::fs::create_dir_all(&root)?;
    let lineup_path = repo.join(crate::compare::LINEUP);
    let order = if lineup_path.exists() { crate::compare::read_lineup(&lineup_path)? } else { Vec::new() };
    let mut rows = rows;
    rows.sort_by_key(|r| order.iter().position(|s| s.waf == r.waf).unwrap_or(usize::MAX));
    let mut bytes = serde_json::to_vec_pretty(&rows)?;
    bytes.push(b'\n');
    std::fs::write(root.join("index.json"), bytes)?;
    let lineup_path = repo.join(crate::compare::LINEUP);
    let lineup = if lineup_path.exists() { crate::compare::read_lineup(&lineup_path)? } else { Vec::new() };
    let place = |waf: &str| lineup.iter().position(|s| s.waf == waf).unwrap_or(usize::MAX);
    let mut sorted = rows.clone();
    sorted.sort_by(|a, b| place(&a.waf).cmp(&place(&b.waf)).then(a.waf.cmp(&b.waf)).then(b.run_id.cmp(&a.run_id)));
    let mut md = String::from(
        "# Leaderboard\n\nRebuilt by `themis index` from every run's score.json, in the order and groups of \
         lineup.toml, each WAF's newest run first. Every number is open: the sets are public, and our own models were \
         developed on the attack sets. `themis compare` sets the newest runs side by side.\n",
    );
    let f = |x: Option<f64>| x.map_or("-".to_string(), |v| format!("{v:.1}"));
    let references: Vec<String> =
        sorted.iter().filter_map(|r| crate::speed::speed_of(&repo.join(&r.path)).map(|sp| sp.reference)).collect();
    let mut group = None;
    for r in &sorted {
        let g = lineup.iter().find(|s| s.waf == r.waf).map_or("Other", |s| s.group.as_str());
        if group != Some(g) {
            md.push_str(&format!(
                "\n## {g}\n\n| WAF | run | status | Themis score | 95% interval | speed, p50 |\n|---|---|---|---|---|---|\n"
            ));
            group = Some(g);
        }
        let speed = match crate::speed::speed_of(&repo.join(&r.path)) {
            Some(sp) => themis_report::pace_vs(sp.ratio.p50.value, &sp.reference),
            None if references.contains(&r.waf) => "reference".into(),
            None => "-".into(),
        };
        let interval = match (r.ts_lo, r.ts_hi) {
            (Some(lo), Some(hi)) => format!("[{lo:.1}, {hi:.1}]"),
            _ => "-".into(),
        };
        md.push_str(&format!(
            "| {} | [{}]({}) | {} | {} | {interval} | {speed} |\n",
            lineup
                .iter()
                .find(|s| s.waf == r.waf)
                .filter(|s| !s.label.is_empty())
                .map_or(r.waf.as_str(), |s| s.label.as_str()),
            r.run_id,
            r.path.strip_prefix("results/").unwrap_or(&r.path),
            scoring_status(&repo.join(&r.path), &r.status),
            f(r.ts),
        ));
    }
    std::fs::write(root.join("LEADERBOARD.md"), md)?;
    println!("results/index.json and results/LEADERBOARD.md: {} runs", rows.len());
    Ok(ExitCode::SUCCESS)
}

/// what the score made of a run - "scored", "partial - no crawl3-check read", "flagger - no score" - read off its
/// score.json, with the run's own status when there is none
fn scoring_status(run: &Path, run_status: &str) -> String {
    let Some(s) =
        std::fs::read(run.join("score.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return run_status.to_string();
    };
    if s.pointer("/subject/role").and_then(|v| v.as_str()) == Some("flagger") {
        return "flagger - no score".into();
    }
    let read: Vec<&str> = s
        .get("sets")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.get("name").and_then(|n| n.as_str())).collect())
        .unwrap_or_default();
    let beside = run_status.strip_prefix("complete").unwrap_or("");
    match s.get("status").and_then(|v| v.as_str()) {
        Some("scored") => format!("scored{beside}"),
        Some("partial") => {
            let missing: Vec<&str> =
                ["placed-eval", "crawl3-check"].into_iter().filter(|n| !read.contains(n)).collect();
            format!("partial - no {} read", missing.join(" or "))
        }
        Some("degraded") => "degraded - no score".into(),
        _ => run_status.to_string(),
    }
}

pub fn ledger_verify(repo: &Path) -> Result<ExitCode> {
    let l = Ledger::load(&repo.join("results").join("ledger.jsonl"))?;
    println!("{} lines, the chain holds", l.entries.len());
    let m = repo::manifest(repo)?;
    for s in m.sets.iter().filter(|s| s.class.needs_look()) {
        println!("{}: {} of {} looks spent", s.name, l.looks(&s.name), s.max_looks.unwrap_or(0));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn ledger_seed(repo: &Path) -> Result<ExitCode> {
    let l = Ledger::seed(&repo.join("results").join("ledger.jsonl"), themis_data::convert::CRAWL3_FROZEN_SHA256)?;
    println!("results/ledger.jsonl: {} imported looks", l.entries.len());
    Ok(ExitCode::SUCCESS)
}

pub fn cascade(listen: &str, flagger: &str, decider: &str) -> Result<ExitCode> {
    let cfg = themis_replay::ReplayConfig::default();
    let stage = |url: &str| -> Result<themis_replay::Stage> {
        let e = themis_replay::Endpoint::parse(url).map_err(|e| anyhow::anyhow!("{url}: {e}"))?;
        themis_replay::Stage::new(&e, &cfg).map_err(|e| anyhow::anyhow!("{url}: {e}"))
    };
    let (f, d) = (stage(flagger)?, stage(decider)?);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("listening on {listen}"))?;
        println!("themis-cascade on {listen} - {flagger} then {decider}");
        themis_replay::cascade::serve(l, f, d).await;
        anyhow::Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_leaderboard_says_what_the_score_made_of_a_run() {
        let dir = std::env::temp_dir().join(format!("themis-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let status = |score: serde_json::Value, run: &str| {
            std::fs::write(dir.join("score.json"), score.to_string()).unwrap();
            scoring_status(&dir, run)
        };
        let set = |n: &str| serde_json::json!({ "name": n });
        let decider = serde_json::json!({ "role": "decider" });
        let partial = serde_json::json!({ "subject": decider, "status": "partial", "sets": [set("placed-eval")] });
        assert_eq!(status(partial, "complete"), "partial - no crawl3-check read");
        let flagger = serde_json::json!({ "subject": { "role": "flagger" }, "status": "partial", "sets": [] });
        assert_eq!(status(flagger, "complete"), "flagger - no score");
        let scored = serde_json::json!({ "subject": decider, "status": "scored", "sets": [] });
        assert_eq!(status(scored, "complete, wcp-diag degraded"), "scored, wcp-diag degraded");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

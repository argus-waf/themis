use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use themis_core::{
    Declared, Environment, Ids, LookPermit, Outcome, Policy, Requests, Role, SetClass, SetTable, SubjectEnv,
    Unanswered, Verdict,
};
use themis_data::{Manifest, SetEntry, read_table_entry, read_wire};
use themis_decisions::{CascadeBreakdown, Keep, SetDecisions, compose};
use themis_replay::{Client, Combine, Endpoint, Mode, Probes, RepairTick, RepairWatch, RunOptions, pipeline};
use themis_results::{Ledger, LookRequest, RunDir, RunRecord, RunSet, SubjectRecord, budgeted_bits};
use themis_score::{Components, RunInput, Score, SetInput, SubjectRef};
use themis_subjects::{Kind, Loaded};

use crate::repo::{self, Places};

pub const DEFAULT_SETS: [&str; 5] = ["placed-eval", "crawl3-check", "gate", "placed-twin", "wcp-diag"];

#[derive(clap::Args, Clone, Debug)]
pub struct Target {
    /// the WAF's slug - results/<waf>/WAF.toml, else subjects/<waf>.toml
    #[arg(long)]
    pub waf: String,
    /// where the WAF listens, when it differs from its manifest
    #[arg(long)]
    pub url: Option<String>,
    /// where themis-origin listens for a proxy-mode WAF - each command starts its own
    #[arg(long)]
    pub origin: Option<String>,
}

#[derive(clap::Args, Clone, Debug)]
pub struct RunArgs {
    #[command(flatten)]
    pub target: Target,
    /// names this configuration - part of the run folder's name
    #[arg(long, default_value = "run")]
    pub label: String,
    /// who ran it - a name or handle, never an email. defaults to git's user.name
    #[arg(long)]
    pub runner: Option<String>,
    /// the sets to send, comma separated - placed-eval, crawl3-check, gate, placed-twin and wcp-diag by default
    #[arg(long, value_delimiter = ',')]
    pub sets: Option<Vec<String>>,
    /// leave the WCP's diagnosis half out
    #[arg(long)]
    pub no_wcp: bool,
    /// spend one look at crawl3-check for one of our own subjects, giving the reason - written to the ledger first
    #[arg(long)]
    pub look: Option<String>,
    /// for a pipeline - the flagger's url instead of its manifest's
    #[arg(long)]
    pub flagger_url: Option<String>,
    /// for a pipeline - the decider's url instead of its manifest's
    #[arg(long)]
    pub decider_url: Option<String>,
    /// for a pipeline - serve this subject as the flagger instead of the one its manifest composes
    #[arg(long)]
    pub flagger: Option<String>,
    /// for a pipeline - serve this subject as the decider instead, such as titan-cuda on the desktop
    #[arg(long)]
    pub decider: Option<String>,
    /// connections per subject - the logical CPUs by default
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// run from a build with uncommitted changes - recorded in run.json and flagged, never an official run
    #[arg(long)]
    pub allow_dirty: bool,
    /// seconds one request's whole answer may take before it counts as unanswered
    #[arg(long, default_value_t = themis_report::DEFAULT_TIMEOUT_S, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,
    /// add the sets to this existing run folder of the same subject and version, then re-score the whole folder
    #[arg(long)]
    pub into: Option<std::path::PathBuf>,
    /// send nothing - compose the pipeline from its flagger's and decider's finished runs on the same sets
    #[arg(long)]
    pub composed: bool,
    /// with --composed - the flagger's run folder, its newest by default
    #[arg(long)]
    pub flagger_run: Option<std::path::PathBuf>,
    /// with --composed - the decider's run folder, its newest by default
    #[arg(long)]
    pub decider_run: Option<std::path::PathBuf>,
    /// keep the run on this machine - with a results repo set up, a run otherwise submits itself when it ends
    #[arg(long)]
    pub no_submit: bool,
    /// skip the start-up probe gate - still sends and records the probes, and notes the skip in run.json
    #[arg(long)]
    pub skip_probe: bool,
}

struct Live {
    loaded: Loaded,
    client: Client,
}

pub(crate) fn client(
    l: &Loaded,
    url: Option<&str>,
    nonce: Option<&str>,
    concurrency: Option<usize>,
    timeout_s: Option<u64>,
) -> Result<Client> {
    let mut cfg = l.subject.replay_config()?;
    if concurrency.is_some() {
        cfg.concurrency = concurrency;
    }
    if let Some(t) = timeout_s {
        cfg.timeout_ms = t * 1000;
    }
    let url = url.map(str::to_string).or_else(|| l.subject.http.as_ref().map(|h| h.url.clone())).unwrap_or_default();
    let endpoint = Endpoint::parse(&url).map_err(|e| anyhow::anyhow!("{}: {url}: {e}", l.subject.name))?;
    Client::new(endpoint, cfg, nonce).map_err(|e| anyhow::anyhow!("{}: {e}", l.subject.name))
}

/// starts themis-origin for a proxy-mode subject and returns its nonce
pub(crate) async fn origin_for(l: &Loaded, origin: Option<&str>) -> Result<Option<String>> {
    let proxy = l.subject.http.as_ref().is_some_and(|h| h.mode == Mode::Proxy);
    if !proxy {
        return Ok(None);
    }
    let addr = origin.context("a proxy-mode WAF needs --origin ADDR, the address its upstream points at")?;
    let listener =
        tokio::net::TcpListener::bind(addr).await.with_context(|| format!("themis-origin cannot listen on {addr}"))?;
    let nonce = themis_replay::origin::fresh_nonce();
    tokio::spawn(themis_replay::origin::serve(listener, nonce.clone()));
    Ok(Some(nonce))
}

pub(crate) fn rt() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

/// the start-up probes - a benign row and a known attack, fixed by id in the set they come from
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbePair {
    pub(crate) set: &'static str,
    pub(crate) benign: &'static str,
    pub(crate) attack: &'static str,
}

// the plainest carrier and the shortest native that every reference answered correctly on 12-20 - crs pl1 to pl4,
// libinjection, titan v9 and v10 and hermes at 55 - so a failed probe points at the waf's setup, not at the pick
pub(crate) const PLACED_PROBES: ProbePair =
    ProbePair { set: "placed-eval", benign: "placed-eval:carrier:224", attack: "placed-eval:native:sqli:200" };

// for a machine with only the WCP half - the shortest bodyless GET rows that all ten runs stored on 12-21 answered
// correctly, hermes by its flagger rule
pub(crate) const WCP_PROBES: ProbePair =
    ProbePair { set: "wcp-diag", benign: "wcp:browsing_2024_all_jobs:974", attack: "wcp:sqli:88" };

/// placed-eval's pair when data-1 is here, else the WCP half's
pub(crate) fn probe_pair(repo: &Path, m: &Manifest) -> Result<ProbePair> {
    for pair in [PLACED_PROBES, WCP_PROBES] {
        if let Some(e) = m.set(pair.set)
            && e.path(repo)?.exists()
        {
            return Ok(pair);
        }
    }
    bail!("the start-up probes need placed-eval or wcp-diag - run `themis wcp import` to build the WCP half")
}

fn probe_rows(ids: &Ids, pair: &ProbePair) -> Result<[usize; 2]> {
    let at = |id: &str| {
        (0..ids.len()).find(|&i| ids.get(i) == id).with_context(|| {
            format!(
                "{} has no row {id} - the start-up probes are fixed by id, so this is not data-1's {}",
                pair.set, pair.set
            )
        })
    };
    Ok([at(pair.benign)?, at(pair.attack)?])
}

pub(crate) fn probes(repo: &Path, m: &Manifest) -> Result<(Probes, ProbePair)> {
    let pair = probe_pair(repo, m)?;
    let entry = m.set(pair.set).with_context(|| format!("data-1 has no {}", pair.set))?;
    let w = read_wire(&entry.path(repo)?, entry, None)?;
    let [benign, attack] = probe_rows(&w.table.ids, &pair)?;
    Ok((Probes { benign: w.requests.get(benign).to_owned(), blocked: w.requests.get(attack).to_owned() }, pair))
}

/// the same rule for every subject of a role - a flagger run alone may flag the benign probe, nothing else may, and
/// everyone must block or flag the known attack
pub(crate) fn probe_check(
    name: &str,
    pair: &ProbePair,
    flagger_alone: bool,
    benign: &Outcome,
    attack: &Outcome,
) -> Result<()> {
    let (benign_ok, rule) = if flagger_alone {
        (benign.is_answered(), "answered - a flagger may flag it")
    } else {
        (benign.verdict == Verdict::Allowed, "allowed")
    };
    ensure!(
        benign_ok,
        "{name}: the benign probe ({}) came back {} and must come back {rule} - fix the WAF or its manifest before a run",
        pair.benign,
        describe(benign)
    );
    ensure!(
        attack.verdict == Verdict::Blocked,
        "{name}: the known-attack probe ({}) came back {} and must come back {} - is the WAF in blocking mode?",
        pair.attack,
        describe(attack),
        if flagger_alone { "flagged" } else { "blocked" }
    );
    Ok(())
}

pub(crate) fn describe(o: &Outcome) -> String {
    match (o.verdict, o.status, o.reason) {
        (Verdict::Unanswered, _, Some(r)) => format!("unanswered ({r})"),
        (v, Some(s), _) => format!("{v} ({s})"),
        (v, None, _) => v.to_string(),
    }
}

pub fn probe(places: &Places, t: &Target) -> Result<ExitCode> {
    let m = repo::manifest(&places.repo)?;
    let l = places.find(&t.waf)?;
    ensure!(l.subject.kind == Kind::Http, "{} is not reached over http - probe its stages", l.subject.name);
    let (p, pair) = probes(&places.repo, &m)?;
    let rt = rt()?;
    let ok = rt.block_on(async {
        let nonce = origin_for(&l, t.origin.as_deref()).await?;
        let c = client(&l, t.url.as_deref(), nonce.as_deref(), Some(1), None)?;
        let b = c.send(&p.benign.as_ref()).await?;
        let a = c.send(&p.blocked.as_ref()).await?;
        let nonce_ok = nonce.is_none() || b.verdict == Verdict::Allowed;
        println!("benign probe ({}): {}", pair.benign, describe(&b));
        println!("known-attack probe ({}): {}", pair.attack, describe(&a));
        if nonce.is_some() {
            println!("origin nonce on the allowed probe: {}", if nonce_ok { "came back" } else { "missing" });
        }
        let pass = match probe_check(&l.subject.name, &pair, l.subject.role == Role::Flagger, &b, &a) {
            Ok(()) => true,
            Err(e) => {
                println!("{e}");
                false
            }
        };
        println!("{}", if pass { "probes: pass" } else { "probes: FAIL" });
        anyhow::Ok(pass)
    })?;
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn env_of(l: &Loaded) -> SubjectEnv {
    SubjectEnv {
        name: l.subject.name.clone(),
        version: l.subject.version.clone(),
        manifest_sha256: l.sha256.clone(),
        facts: l.subject.facts.clone(),
    }
}

pub(crate) fn record_of(p: &Places, l: &Loaded, url: Option<&str>) -> SubjectRecord {
    SubjectRecord {
        name: l.subject.name.clone(),
        version: l.subject.version.clone(),
        role: Some(l.subject.role),
        manifest_sha256: l.sha256.clone(),
        manifest_path: p.rel(&l.path),
        url: url.map(str::to_string).or_else(|| l.subject.http.as_ref().map(|h| h.url.clone())).unwrap_or_default(),
        host: String::new(),
    }
}

pub(crate) fn subject_ref(l: &Loaded) -> SubjectRef {
    SubjectRef {
        name: l.subject.name.clone(),
        version: l.subject.version.clone(),
        role: l.subject.role,
        family: l.subject.family.clone(),
    }
}

pub fn environment(subjects: &[&Loaded]) -> Environment {
    let gate = themis_speed::quiet_gate(&[]);
    Environment {
        captured_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        themis_version: themis_core::THEMIS_VERSION.into(),
        themis_commit: Some(crate::COMMIT.into()),
        machine: themis_speed::machine(),
        quiet_gate: serde_json::to_value(&gate).ok(),
        subjects: subjects.iter().map(|l| env_of(l)).collect(),
        tools: BTreeMap::new(),
    }
}

/// the budget guards a set against our own models being tuned on it - so only the Argus family spends looks, and every
/// other WAF reads a budgeted set as an outside run that keeps aggregates alone
pub fn spends_looks(family: &str) -> bool {
    matches!(family, "titan" | "hermes" | "argus" | "argus-served")
}

/// one set's decisions as a run keeps them in memory for the score
pub(crate) struct Done {
    pub(crate) entry: SetEntry,
    pub(crate) table: SetTable,
    pub(crate) decisions: SetDecisions,
    pub(crate) stage1: Option<SetDecisions>,
    pub(crate) breakdown: Option<CascadeBreakdown>,
}

impl Done {
    fn clone_of(d: &Done) -> Done {
        Done {
            entry: d.entry.clone(),
            table: d.table.clone(),
            decisions: d.decisions.clone(),
            stage1: d.stage1.clone(),
            breakdown: d.breakdown.clone(),
        }
    }
}

fn progress(label: String, total: usize) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let t0 = Instant::now();
    let h = tokio::spawn(async move {
        let mut last = usize::MAX;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let k = c.load(Ordering::Relaxed);
            // once the main pass is done the repair pass reports for itself
            if k == total && last == total {
                continue;
            }
            last = k;
            let s = t0.elapsed().as_secs_f64();
            eprintln!("  {label}: {k} of {total} ({:.0} a second)", k as f64 / s.max(0.001));
        }
    });
    (n, h)
}

/// subject_down, degraded when a set the score reads is over the limit, else complete - naming any other set that is
pub(crate) fn run_status(down: bool, status: themis_score::Status, degraded_beside: &[&str]) -> String {
    match (down, status) {
        (true, _) => "subject_down".into(),
        (false, themis_score::Status::Degraded) => "degraded".into(),
        _ if degraded_beside.is_empty() => "complete".into(),
        _ => format!("complete, {} degraded", degraded_beside.join(", ")),
    }
}

const REPAIR_EVERY_ROWS: usize = 10;
const REPAIR_EVERY: Duration = Duration::from_secs(30);

/// what the repair pass says after a tick, if anything - its start, every 10 rows, its end, and any tick 30 s after
/// the last line
pub(crate) fn repair_line(set: &str, t: &RepairTick, since_last: Duration) -> Option<String> {
    let who = if t.stage.is_empty() { set.to_string() } else { format!("{set} ({})", t.stage) };
    if t.abandoned > 0 {
        return Some(format!(
            "  {who}: repair stopped at {} of {} ({} recovered) - the subject stopped answering, {} left unanswered",
            t.done, t.pending, t.recovered, t.abandoned
        ));
    }
    if t.done == 0 {
        return Some(format!(
            "  {who}: repair: {} rows unanswered after the main pass, sending them again one at a time",
            t.pending
        ));
    }
    let due = t.done.is_multiple_of(REPAIR_EVERY_ROWS) || t.done == t.pending || since_last >= REPAIR_EVERY;
    due.then(|| format!("  {who}: repair: {} of {} ({} recovered)", t.done, t.pending, t.recovered))
}

fn repair_watch(set: String) -> RepairWatch {
    let last = std::sync::Mutex::new(Instant::now());
    RepairWatch::new(move |t| {
        let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(line) = repair_line(&set, &t, last.elapsed()) {
            eprintln!("{line}");
            *last = Instant::now();
        }
    })
}

/// a set's unanswered rows by kind once it is done - the share that decides whether it is degraded
pub(crate) fn unanswered_line(set: &str, rows: usize, unanswered: &[(u32, Unanswered)]) -> String {
    if unanswered.is_empty() {
        return format!("{set}: every row answered");
    }
    let mut by: BTreeMap<Unanswered, usize> = BTreeMap::new();
    for (_, k) in unanswered {
        *by.entry(*k).or_default() += 1;
    }
    let kinds: Vec<String> = by.iter().map(|(k, n)| format!("{k} {n}")).collect();
    format!(
        "{set}: {} of {rows} unanswered ({:.3}%) - {}",
        unanswered.len(),
        100.0 * unanswered.len() as f64 / rows.max(1) as f64,
        kinds.join(", ")
    )
}

/// a stage's declared answers read as the blocks they are before the stages combine - so titan's 414 is a block
/// inside argus even though argus declares nothing
/// the server's own record - GET /info with the admin header - for a subject whose manifest says it keeps one
pub(crate) async fn live_info(client: &Client) -> Option<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = client.endpoint();
    let ask = async {
        let mut s = tokio::net::TcpStream::connect(e.addr).await.ok()?;
        let head =
            format!("GET /info HTTP/1.1\r\nHost: {}\r\nX-Themis-Admin: 1\r\nConnection: close\r\n\r\n", e.authority);
        s.write_all(head.as_bytes()).await.ok()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.ok()?;
        let at = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        serde_json::from_slice(&buf[at + 4..]).ok()
    };
    tokio::time::timeout(Duration::from_secs(10), ask).await.ok().flatten()
}

/// where a server's /info disagrees with the facts its manifest pins - each as "key: served vs pinned". A number is
/// compared as a number so a threshold's json spelling can't differ from its fact's
fn info_mismatches(info: &serde_json::Value, s: &themis_subjects::Subject) -> Vec<String> {
    use serde_json::Value;
    let mut out = Vec::new();
    for (key, pointer) in &s.pins {
        let pinned = s.facts.get(key).map(String::as_str).unwrap_or_default();
        let (served, same) = match info.pointer(pointer) {
            None | Some(Value::Null) => {
                out.push(format!("{key}: nothing served at {pointer} vs pinned {pinned}"));
                continue;
            }
            Some(Value::String(v)) => (v.clone(), v == pinned),
            Some(Value::Number(n)) => (n.to_string(), pinned.parse::<f64>().ok() == n.as_f64()),
            Some(v) => {
                let t = v.to_string();
                let same = t == pinned;
                (t, same)
            }
        };
        if !same {
            out.push(format!("{key}: served {served} vs pinned {pinned}"));
        }
    }
    out
}

pub(crate) fn resolve(o: Outcome, d: &Declared) -> Outcome {
    if o.verdict != Verdict::Blocked && d.is_block(&o) { Outcome { verdict: Verdict::Blocked, ..o } } else { o }
}

pub(crate) fn write_tdec(d: &SetDecisions, path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    d.write(path).with_context(|| format!("writing {}", path.display()))
}

pub(crate) fn decisions_of(set: &str, sha: &str, table: &SetTable, outcomes: &[Outcome]) -> SetDecisions {
    SetDecisions::from_outcomes(set, &table.ids.digest(), outcomes, Keep { latency: true, score: false })
        .with_set_sha256(sha)
}

/// a pipeline's two stages, with --flagger and --decider swapped in - a swap renames the pipeline's version
pub(crate) fn stages_of(p: &Places, a: &RunArgs, l: &mut Loaded) -> Result<Option<(Loaded, Loaded)>> {
    ensure!(l.subject.kind != Kind::Decisions, "{} is scored from a decisions file, not run", l.subject.name);
    let live_pipeline = l.subject.kind == Kind::Compose;
    ensure!(
        live_pipeline || (a.flagger.is_none() && a.decider.is_none()),
        "--flagger and --decider swap a pipeline's stages - {} is not a pipeline",
        l.subject.name
    );
    Ok(if live_pipeline {
        let c = l.subject.compose.clone().expect("checked");
        ensure!(c.combine.is_empty() || c.combine == "and", "{}: only combine = \"and\" runs live", l.subject.name);
        let f = p.find(a.flagger.as_deref().unwrap_or(&c.flagger))?;
        let d = p.find(a.decider.as_deref().unwrap_or(&c.decider))?;
        ensure!(f.subject.role == Role::Flagger, "{} is not a flagger", f.subject.name);
        ensure!(d.subject.role == Role::Decider, "{} is not a decider", d.subject.name);
        ensure!(
            f.subject.declared == Declared::default(),
            "{}: a live cascade forwards on the flagger's block profile alone - {} declares more",
            l.subject.name,
            f.subject.name
        );
        if f.subject.name != c.flagger || d.subject.name != c.decider {
            let (fs, ds) = (&f.subject, &d.subject);
            l.subject.version = format!("{}-{}+{}-{}", fs.family, fs.version, ds.family, ds.version);
            l.subject.facts.insert("stages".into(), format!("{} then {}, swapped in for this run", fs.name, ds.name));
        }
        Some((f, d))
    } else {
        None
    })
}

/// official runs and readings come only from committed code
pub(crate) fn dirty_gate(commit: &str, allow: bool) -> Result<()> {
    ensure!(
        allow || !commit.ends_with("-dirty"),
        "this themis was built from uncommitted changes ({commit}) - commit them and rebuild, or pass --allow-dirty \
         for a run that is recorded as such and never official"
    );
    Ok(())
}

const WCP_ONLY: &str = "data-1 isn't on this machine, so only the WCP's diagnosis half was read - no Themis score, which \
                        needs placed-eval and crawl3-check";

/// none of data-1's released files is here - the public path, where only the WCP half is built
fn no_data_1(repo: &Path, m: &Manifest) -> Result<bool> {
    for e in crate::tools::release_files(m) {
        if e.path(repo)?.exists() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn run(places: &Places, a: &RunArgs) -> Result<ExitCode> {
    let repo = places.repo.as_path();
    dirty_gate(crate::COMMIT, a.allow_dirty)?;
    let m = repo::manifest(repo)?;
    let l = places.find(&a.target.waf)?;
    let mut l = l;
    if a.composed {
        return crate::compose::composed(places, a, l);
    }
    let live_pipeline = l.subject.kind == Kind::Compose;
    let stages = stages_of(places, a, &mut l)?;
    let s = &l.subject;
    let ours = spends_looks(&s.family);
    let mut names: Vec<String> = a.sets.clone().unwrap_or_else(|| DEFAULT_SETS.iter().map(|s| s.to_string()).collect());
    if a.no_wcp {
        names.retain(|n| n != "wcp-diag");
    }
    let wcp_only = a.sets.is_none() && no_data_1(repo, &m)?;
    if wcp_only {
        ensure!(
            !a.no_wcp,
            "data-1 isn't on this machine, so --no-wcp leaves nothing to send - the public path is the WCP half"
        );
        ensure!(
            m.set("wcp-diag").context("data-1 names wcp-diag")?.path(repo)?.exists(),
            "neither data-1 nor the WCP half is on this machine - run `themis wcp import` to build the WCP half"
        );
        names.retain(|n| n == "wcp-diag");
        println!("data-1 isn't on this machine - sending wcp-diag, the WCP half, alone");
    }
    let mut entries = Vec::new();
    for n in &names {
        let e = m.set(n).with_context(|| format!("data-1 has no set {n:?}"))?.clone();
        ensure!(e.class != SetClass::Sealed, "{n} is sealed - it is read only at a milestone look");
        let p = e.path(repo)?;
        if !p.exists() {
            if n == "wcp-diag" {
                bail!(
                    "the WCP's diagnosis half isn't built - run `themis wcp import`, or pass --no-wcp to leave it out"
                );
            }
            bail!("{} is missing - run `themis fetch`", p.display());
        }
        if e.class == SetClass::Budgeted && ours && a.look.is_none() {
            bail!(
                "{n} is budgeted for our own subjects - pass --look \"<reason>\" to spend one of its looks, or leave it \
                 out with --sets"
            );
        }
        entries.push(e);
    }
    ensure!(!entries.is_empty(), "no sets to send");
    // a budgeted set goes last so a run that breaks on an open set never spends a look
    entries.sort_by_key(|e| e.class.needs_look());
    if ours && entries.iter().any(|e| e.class.needs_look()) {
        ensure!(
            places.clone,
            "a look is spent only through a results repo, which keeps the ledger every machine shares - run `themis \
             setup --results-repo <clone>` first"
        );
        crate::results_repo::sync(&places.root)?;
    }
    let ledger = Ledger::load(&places.ledger())?;
    for e in entries.iter().filter(|e| e.class.needs_look() && ours) {
        if let Some(x) = ledger.looked(&e.name, &s.name, &s.version) {
            bail!(
                "{} {} already looked at {} (look {}) - one look per subject version",
                s.name,
                s.version,
                e.name,
                x.look.unwrap_or(0)
            );
        }
        if let Some(max) = e.max_looks {
            ensure!(ledger.looks(&e.name) < max, "{} has spent all {max} of its looks", e.name);
        }
    }
    if a.look.is_some() && !entries.iter().any(|e| e.class.needs_look()) {
        bail!("--look was given but no budgeted set is in the run - leave --look out");
    }
    let runner = repo::runner(a.runner.as_deref());
    let prior = match &a.into {
        Some(p) => Some(Prior::open(places, &m, p, s, stages.as_ref().map(|(f, _)| f), &entries)?),
        None => None,
    };
    let dir = match &prior {
        Some(p) => p.dir.clone(),
        None => crate::results_repo::new_run_dir(places, &s.name, &a.label)?,
    };
    let started = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    println!("run folder: {}", places.rel(&dir.path));
    let out = (|| -> Result<ExitCode> {
        let loaded_all: Vec<&Loaded> = match &stages {
            Some((f, d)) => vec![&l, f, d],
            None => vec![&l],
        };
        let env = environment(&loaded_all);
        let (probe_set, pair) = probes(repo, &m)?;
        let fresh = RunRecord {
            schema: themis_results::RUN_SCHEMA,
            run_id: dir.id.clone(),
            waf: s.name.clone(),
            label: a.label.clone(),
            runner: runner.clone(),
            transport: if live_pipeline { "live".into() } else { "http".into() },
            started,
            themis_version: themis_core::THEMIS_VERSION.into(),
            themis_commit: crate::COMMIT.into(),
            subject: record_of(places, &l, a.target.url.as_deref()),
            components: stages
                .as_ref()
                .map(|(f, d)| {
                    vec![record_of(places, f, a.flagger_url.as_deref()), record_of(places, d, a.decider_url.as_deref())]
                })
                .unwrap_or_default(),
            data_version: m.version.clone(),
            data_manifest_sha256: m.sha256.clone(),
            wcp: if names.iter().any(|n| n == "wcp-diag") { "run".into() } else { "not_run".into() },
            allow_dirty: a.allow_dirty,
            environment: env.clone(),
            ..Default::default()
        };
        let mut record = match &prior {
            None => fresh,
            Some(p) => {
                let mut r = p.record.clone();
                let added: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                r.notes.push(format!(
                    "{} added on {} by {} with themis {} - their environment and probes are in their sets' replay \
                     records",
                    added.join(", "),
                    fresh.started,
                    fresh.runner,
                    fresh.themis_commit
                ));
                r.allow_dirty |= a.allow_dirty;
                if added.contains(&"wcp-diag") {
                    r.wcp = "run".into();
                    r.notes.retain(|n| !n.starts_with("WCP: not run"));
                }
                r
            }
        };
        let added_env = prior.as_ref().map(|_| serde_json::to_value(&env)).transpose()?;
        let rt = rt()?;
        let mut done: Vec<Done> = Vec::new();
        let mut subject_down = None;
        rt.block_on(async {
        let (single, flagger, decider) = match &stages {
            None => {
                let nonce = origin_for(&l, a.target.origin.as_deref()).await?;
                (Some(Live { client: client(&l, a.target.url.as_deref(), nonce.as_deref(), a.concurrency, Some(a.timeout))?, loaded: l.clone() }), None, None)
            }
            Some((f, d)) => {
                let nf = origin_for(f, a.target.origin.as_deref()).await?;
                let fc = client(f, a.flagger_url.as_deref(), nf.as_deref(), a.concurrency, Some(a.timeout))?;
                let dc = client(d, a.decider_url.as_deref(), None, a.concurrency, Some(a.timeout))?;
                (None, Some(Live { client: fc, loaded: f.clone() }), Some(Live { client: dc, loaded: d.clone() }))
            }
        };
        let added: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        for live in [&single, &flagger, &decider].into_iter().flatten() {
            set_host(&mut record, &live.loaded.subject.name, &live.client.endpoint().authority, &added);
        }
        for live in [&single, &flagger, &decider].into_iter().flatten() {
            if live.loaded.subject.pins.is_empty() {
                continue;
            }
            let name = &live.loaded.subject.name;
            let info = live_info(&live.client).await.with_context(|| {
                format!("{name}: GET /info with X-Themis-Admin: 1 gave no JSON, and its manifest pins what /info reports")
            })?;
            let off = info_mismatches(&info, &live.loaded.subject);
            ensure!(
                off.is_empty(),
                "{name} serves other files than its manifest pins - {} - serve the pinned model, or update the manifest \
                 once the files are shown to be the same model",
                off.join(", ")
            );
            if let Some(e) = record.environment.subjects.iter_mut().find(|e| e.name == *name) {
                e.facts.insert("live_info".into(), info.to_string());
            }
        }
        let mut probe_rec = serde_json::Map::new();
        let (benign, attack) = match (&single, &flagger, &decider) {
            (Some(live), _, _) => {
                let b = live.client.send(&probe_set.benign.as_ref()).await?;
                let k = live.client.send(&probe_set.blocked.as_ref()).await?;
                (b, k)
            }
            (_, Some(f), Some(d)) => {
                let mut ends = Vec::new();
                for (which, req) in [("benign", &probe_set.benign), ("attack", &probe_set.blocked)] {
                    let fo = resolve(f.client.send(&req.as_ref()).await?, &f.loaded.subject.declared);
                    let dout = match fo.verdict {
                        Verdict::Blocked => Some(resolve(d.client.send(&req.as_ref()).await?, &d.loaded.subject.declared)),
                        _ => None,
                    };
                    probe_rec.insert(
                        format!("{which}_stages"),
                        serde_json::json!({
                            f.loaded.subject.name.clone(): describe(&fo),
                            d.loaded.subject.name.clone(): dout.as_ref().map(describe),
                        }),
                    );
                    ends.push(themis_replay::compose(&fo, dout.as_ref(), Combine::And));
                }
                (ends[0], ends[1])
            }
            _ => unreachable!(),
        };
        println!("probes on {}: benign {} - known attack {}", s.name, describe(&benign), describe(&attack));
        probe_rec.insert("from".into(), pair.set.into());
        probe_rec.insert("benign_id".into(), pair.benign.into());
        probe_rec.insert("benign".into(), describe(&benign).into());
        probe_rec.insert("attack_id".into(), pair.attack.into());
        probe_rec.insert("attack".into(), describe(&attack).into());
        if let Err(e) = probe_check(&s.name, &pair, stages.is_none() && s.role == Role::Flagger, &benign, &attack) {
            if a.skip_probe {
                println!("warning: skipping failed probe (--skip-probe): {e}");
                probe_rec.insert("skipped".into(), true.into());
                probe_rec.insert("error".into(), e.to_string().into());
                if prior.is_none() {
                    record.notes.push(format!("start-up probe check skipped (--skip-probe): {e}"));
                }
            } else {
                return Err(e);
            }
        } else if a.skip_probe {
            probe_rec.insert("skipped".into(), true.into());
        }
        let probe_json = serde_json::Value::Object(probe_rec);
        if prior.is_none() {
            record.probes = probe_json.clone();
        }
        let breaker = (!a.skip_probe || benign.verdict == Verdict::Allowed).then(|| probe_set.benign.clone());
        for entry in &entries {
            let t0 = Instant::now();
            let mut permit: Option<LookPermit> = None;
            let mut look = None;
            let mut ledger_entry = String::new();
            if entry.class.needs_look() {
                if ours {
                    let req = LookRequest {
                        set: &entry.name,
                        set_sha256: &entry.sha256,
                        max_looks: entry.max_looks,
                        subject: &s.name,
                        subject_version: &s.version,
                        manifest_sha256: &l.sha256,
                        reason: a.look.as_deref().unwrap_or_default(),
                        runner: &runner,
                        run: &places.rel(&dir.path),
                    };
                    let (e, p) = crate::results_repo::look(places, &req)?;
                    println!("ledger: look {} of {} at {} written before the set is opened", e.look.unwrap_or(0), entry.max_looks.unwrap_or(0), entry.name);
                    look = e.look;
                    ledger_entry = e.hash.clone();
                    permit = Some(p);
                } else {
                    permit = Some(LookPermit { set: entry.name.clone(), sha256: entry.sha256.clone(), entry: "outside-run".into() });
                }
            }
            let w = read_wire(&entry.path(repo)?, entry, permit.as_ref())?;
            let table = w.table;
            let requests: Arc<Requests> = Arc::new(w.requests);
            let rows: Vec<u32> = (0..table.rows() as u32).collect();
            println!("{}: sending {} requests", entry.name, rows.len());
            let (counter, ticker) = progress(entry.name.clone(), rows.len());
            let opts = RunOptions {
                progress: Some(counter),
                repair: Some(repair_watch(entry.name.clone())),
                breaker_probe: breaker.clone(),
                breaker_any_answer: stages.is_none() && s.role == Role::Flagger,
                declared: match &stages {
                    Some((_, d)) => d.subject.declared.clone(),
                    None => s.declared.clone(),
                },
            };
            let (decisions, stage1, breakdown, replay_json, stopped) = match (&single, &flagger, &decider) {
                (Some(live), _, _) => {
                    let r = live.client.replay(requests.clone(), rows, opts).await;
                    let stopped = r.stats.stop.map(|x| format!("{x:?}"));
                    let d = decisions_of(&entry.name, &entry.sha256, &table, &r.outcomes);
                    (d, None, None, serde_json::to_value(&r.stats)?, stopped)
                }
                (_, Some(f), Some(dd)) => {
                    let p = pipeline(&f.client, &dd.client, requests.clone(), rows, Combine::And, opts).await;
                    let stopped = p.flagger.stop.or(p.decider.stop).map(|x| format!("{x:?}"));
                    let (fd, dd_) = (&f.loaded.subject.declared, &dd.loaded.subject.declared);
                    let first: Vec<Outcome> = p.rows.iter().map(|r| resolve(r.flagger, fd)).collect();
                    let decided: Vec<Option<Outcome>> = p.rows.iter().map(|r| r.decider.map(|o| resolve(o, dd_))).collect();
                    let argus: Vec<Outcome> = first
                        .iter()
                        .zip(&decided)
                        .map(|(f, d)| themis_replay::compose(f, d.as_ref(), Combine::And))
                        .collect();
                    let second: Vec<Outcome> = decided.iter().map(|d| d.unwrap_or_else(Outcome::allowed)).collect();
                    let d = decisions_of(&entry.name, &entry.sha256, &table, &argus);
                    let f1 = decisions_of(&entry.name, &entry.sha256, &table, &first);
                    let d2 = decisions_of(&entry.name, &entry.sha256, &table, &second);
                    let bd = compose(&f1, &d2, &table.labels, themis_decisions::Combine::And)
                        .map(|c| c.breakdown)
                        .ok();
                    let stats = serde_json::json!({"flagger": p.flagger, "decider": p.decider, "forwarded": p.forwarded});
                    (d, Some(f1), bd, stats, stopped)
                }
                _ => unreachable!(),
            };
            ticker.abort();
            drop(requests);
            let replay_json = match &added_env {
                Some(env) => serde_json::json!({"stats": replay_json, "environment": env, "probes": probe_json}),
                None => replay_json,
            };
            let secs = t0.elapsed().as_secs_f64();
            println!("{}: done in {secs:.1} s", entry.name);
            println!("{}", unanswered_line(&entry.name, table.rows(), &decisions.unanswered));
            let kept = if entry.class.needs_look() {
                if ours {
                    write_tdec(&decisions, &budgeted_bits(repo, &entry.name, &s.name, &s.version))?;
                    if let (Some(st), Some((f, _))) = (&stage1, &stages) {
                        let v = format!("{}-in-{}", f.subject.version, s.name);
                        write_tdec(st, &budgeted_bits(repo, &entry.name, &f.subject.name, &v))?;
                    }
                }
                "aggregates"
            } else {
                let rel = format!("decisions/{}.tdec", entry.name);
                write_tdec(&decisions, &dir.path.join(&rel))?;
                if let (Some(st), Some((f, _))) = (&stage1, &stages) {
                    write_tdec(st, &dir.path.join(format!("stages/{}/decisions/{}.tdec", f.subject.name, entry.name)))?;
                }
                "decisions"
            };
            record.sets.push(RunSet {
                name: entry.name.clone(),
                class: entry.class,
                sha256: entry.sha256.clone(),
                rows: table.rows() as u64,
                kept: kept.into(),
                decisions_sha256: decisions.digest(),
                look,
                ledger_entry,
                seconds: secs,
                replay: replay_json,
                timeout_s: Some(a.timeout),
            });
            let unsendable = decisions.unanswered.iter().filter(|(_, k)| *k == Unanswered::Unsendable).count();
            if unsendable > 0 {
                record.notes.push(format!(
                    "{}: {unsendable} requests could not be put on the wire and count as unanswered",
                    entry.name
                ));
            }
            done.push(Done { entry: entry.clone(), table, decisions, stage1, breakdown });
            if let Some(why) = stopped {
                subject_down = Some(format!("{}: {why}", entry.name));
                break;
            }
        }
        anyhow::Ok(())
    })?;
        let stage_refs = stages.as_ref().map(|(f, d)| (subject_ref(f), subject_ref(d)));
        let empty = Prior::default_parts();
        let pp = prior.as_ref().map_or(&empty, |p| &p.parts);
        done.extend(pp.done.iter().map(Done::clone_of));
        let mut score = score_done(&l, &m, &done, stage_refs.clone(), false, &pp.stored, pp.breakdown.as_ref())?;
        let mut stage1 = match &stages {
            Some((f, _)) => Some(score_done(f, &m, &done, None, true, &pp.stage1_stored, None)?),
            None => None,
        };
        if let Some(old) = &pp.score {
            let carry =
                |old: &Score, new: &mut Score| themis_score::carry_kept(old, new).map_err(|e| anyhow::anyhow!(e));
            let mut carried = carry(old, &mut score)?;
            if let (Some(old), Some(new)) = (&pp.stage1_score, stage1.as_mut()) {
                carried.extend(carry(old, new)?.into_iter().map(|c| format!("stage 1 {c}")));
            }
            if !carried.is_empty() {
                println!("kept from the look, not re-drawn: {}", carried.join(", "));
            }
        }
        record.finished = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        record.status = run_status(subject_down.is_some(), score.status, &score.degraded_beside());
        if let Some(why) = &subject_down {
            record.notes.push(format!("the subject stopped answering - {why}"));
        }
        if record.wcp == "not_run" && !record.notes.iter().any(|n| n.starts_with("WCP: not run")) {
            record.notes.push("WCP: not run (--no-wcp)".into());
        }
        if wcp_only && !record.notes.iter().any(|n| n.starts_with(WCP_ONLY)) {
            record.notes.push(WCP_ONLY.into());
        }
        write_outputs(
            repo,
            &dir,
            &record,
            &l,
            &score,
            stage1.as_ref().map(|s| (stages.as_ref().unwrap().0.clone(), s)),
        )?;
        println!("{}", places.rel(&dir.path));
        println!("status: {}", record.status);
        match score.headline.as_ref().and_then(|h| h.ts.value) {
            Some(ts) => println!("Themis score: {ts:.1}"),
            None if wcp_only => println!("{WCP_ONLY}"),
            None => {}
        }
        Ok(if record.status.starts_with("complete") { ExitCode::SUCCESS } else { ExitCode::from(1) })
    })();
    match out {
        Ok(code) => Ok(crate::results_repo::after(places, &dir.path, a.no_submit, code)),
        Err(e) => {
            if prior.is_some() {
                eprintln!("{} was left as it was before - check it with `themis check`", places.rel(&dir.path));
            } else {
                abandon(places, &dir);
            }
            Err(e)
        }
    }
}

/// what an existing run folder brings to a run that adds sets to it
struct PriorParts {
    done: Vec<Done>,
    stored: Vec<themis_score::BudgetedAggregates>,
    stage1_stored: Vec<themis_score::BudgetedAggregates>,
    breakdown: Option<CascadeBreakdown>,
    score: Option<Score>,
    stage1_score: Option<Score>,
}

struct Prior {
    dir: RunDir,
    record: RunRecord,
    parts: PriorParts,
}

impl Prior {
    fn default_parts() -> PriorParts {
        PriorParts {
            done: vec![],
            stored: vec![],
            stage1_stored: vec![],
            breakdown: None,
            score: None,
            stage1_score: None,
        }
    }

    fn open(
        places: &Places,
        m: &Manifest,
        path: &Path,
        s: &themis_subjects::Subject,
        flagger: Option<&Loaded>,
        adding: &[SetEntry],
    ) -> Result<Prior> {
        let path = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
        let dir = RunDir::open(&path)?;
        dir.check_sealed().context("the run folder to add to was changed since it was written")?;
        let record = dir.read_record()?;
        ensure!(
            record.waf == s.name && record.subject.version == s.version,
            "{} is a run of {} {}, not {} {}",
            places.rel(&path),
            record.waf,
            record.subject.version,
            s.name,
            s.version
        );
        ensure!(record.data_manifest_sha256 == m.sha256, "that run read another data manifest");
        for e in adding {
            ensure!(!record.sets.iter().any(|x| x.name == e.name), "that run already holds {}", e.name);
        }
        let read_score = |p: &Path| -> Result<Score> {
            serde_json::from_slice(&std::fs::read(p)?).with_context(|| format!("reading {}", p.display()))
        };
        let score = read_score(&path.join("score.json"))?;
        let mut done = Vec::new();
        for x in record.sets.iter().filter(|x| x.kept == "decisions") {
            let entry = m.set(&x.name).with_context(|| format!("data-1 has no {}", x.name))?.clone();
            ensure!(entry.sha256 == x.sha256, "{}: the run read a different file than this checkout holds", x.name);
            let table = read_table_entry(&places.repo, &entry, None)?;
            let decisions = SetDecisions::read(&path.join(format!("decisions/{}.tdec", x.name)))?;
            ensure!(decisions.digest() == x.decisions_sha256, "{}: the stored decisions don't match run.json", x.name);
            let stage1 = match flagger {
                Some(f) => Some(SetDecisions::read(
                    &path.join(format!("stages/{}/decisions/{}.tdec", f.subject.name, x.name)),
                )?),
                None => None,
            };
            done.push(Done { entry, table, decisions, stage1, breakdown: None });
        }
        let stage1_score = match flagger {
            Some(f) => Some(read_score(&path.join(format!("stages/{}/score.json", f.subject.name)))?),
            None => None,
        };
        let parts = PriorParts {
            done,
            stored: score.stored.clone(),
            stage1_stored: stage1_score.as_ref().map(|s| s.stored.clone()).unwrap_or_default(),
            breakdown: score.pipeline.as_ref().and_then(|p| p.breakdown.clone()),
            score: Some(score),
            stage1_score,
        };
        Ok(Prior { dir, record, parts })
    }
}

/// a run that failed before it finished leaves no folder - unless it spent a look, whose folder stays as the ledger's
/// evidence with a note saying why it ended
fn abandon(places: &Places, dir: &RunDir) {
    let rel = places.rel(&dir.path);
    let looked = Ledger::load(&places.ledger()).map(|l| l.entries.iter().any(|e| e.run == rel)).unwrap_or(true);
    if looked {
        let _ = dir
            .write("FAILED.txt", b"the run failed after it spent a look - see the ledger entry naming this folder\n");
        eprintln!("{rel} stays: it spent a look before it failed");
    } else {
        let _ = std::fs::remove_dir_all(&dir.path);
    }
}

pub(crate) fn score_done(
    l: &Loaded,
    m: &Manifest,
    done: &[Done],
    components: Option<(SubjectRef, SubjectRef)>,
    stage1: bool,
    stored: &[themis_score::BudgetedAggregates],
    prior_breakdown: Option<&CascadeBreakdown>,
) -> Result<Score> {
    let sets: Vec<SetInput<'_>> = done
        .iter()
        .map(|d| SetInput {
            name: &d.entry.name,
            class: d.entry.class,
            sha256: &d.entry.sha256,
            table: &d.table,
            decisions: if stage1 { d.stage1.as_ref().expect("a pipeline keeps its first stage") } else { &d.decisions },
        })
        .collect();
    let mut breakdown: Option<CascadeBreakdown> = None;
    if !stage1 {
        for b in done.iter().filter_map(|d| d.breakdown.as_ref()).chain(prior_breakdown) {
            breakdown = Some(match breakdown {
                None => b.clone(),
                Some(mut acc) => {
                    acc.rows += b.rows;
                    for (x, y) in [
                        (&mut acc.forwarded, &b.forwarded),
                        (&mut acc.forwarded_benign, &b.forwarded_benign),
                        (&mut acc.forwarded_attack, &b.forwarded_attack),
                        (&mut acc.flagger_misses, &b.flagger_misses),
                        (&mut acc.decider_saves, &b.decider_saves),
                        (&mut acc.decider_misses, &b.decider_misses),
                        (&mut acc.flagger_unanswered, &b.flagger_unanswered),
                        (&mut acc.flagger_rejected, &b.flagger_rejected),
                        (&mut acc.decider_unanswered, &b.decider_unanswered),
                    ] {
                        x.merge(*y);
                    }
                    acc
                }
            });
        }
    }
    let input = RunInput {
        subject: subject_ref(l),
        data_version: &m.version,
        policy: Policy::default(),
        declared: l.subject.declared.clone(),
        sets,
        stored: stored.to_vec(),
        pipeline: breakdown,
        components: components.map(|(flagger, decider)| Components { flagger, decider }),
    };
    Ok(themis_score::score(&input)?)
}

/// the decider release a pipeline ran, from its decider's release fact - v9 from v9-release-2026-12-01
pub fn decider_release(record: &RunRecord) -> Option<String> {
    let d = record.components.iter().find(|c| c.role == Some(themis_core::Role::Decider))?;
    let release = record.environment.subjects.iter().find(|s| s.name == d.name)?.facts.get("release")?;
    let tag = release.split("-release").next()?;
    (tag.len() > 1 && tag.starts_with('v') && tag[1..].chars().all(|c| c.is_ascii_digit())).then(|| tag.to_string())
}

/// a pipeline's name with the Titan release it ran, replacing any release the manifest's name gives - the argus and
/// argus-v10 rows must never read alike
pub fn with_release(display: &str, tag: &str) -> String {
    match display.rfind("Titan") {
        Some(i) => {
            let rest = &display[i + "Titan".len()..];
            let rest = match rest.strip_prefix(" v") {
                Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => {
                    r.trim_start_matches(|c: char| c.is_ascii_digit())
                }
                _ => rest,
            };
            format!("{}Titan {tag}{rest}", &display[..i])
        }
        None => format!("{display}, decider {tag}"),
    }
}

pub fn summary(record: &RunRecord, l: &Loaded, score: &Score) -> themis_report::RunSummary {
    let release = decider_release(record).unwrap_or_default();
    let name = l.subject.display_name();
    themis_report::RunSummary {
        waf: record.waf.clone(),
        display: if release.is_empty() { name.to_string() } else { with_release(name, &release) },
        run_id: record.run_id.clone(),
        owner: if l.subject.owner.is_empty() { record.runner.clone() } else { l.subject.owner.clone() },
        third_party: l.subject.third_party,
        score: score.clone(),
        speed: None,
        environment: record.environment.clone(),
        run: themis_report::RunMeta {
            path: format!("results/{}/{}", record.waf, record.run_id),
            runner: record.runner.clone(),
            label: record.label.clone(),
            transport: record.transport.clone(),
            started: record.started.clone(),
            finished: record.finished.clone(),
            status: record.status.clone(),
            data_manifest_sha256: record.data_manifest_sha256.clone(),
            wcp: record.wcp.clone(),
            sets_read: record.sets.iter().map(|s| s.name.clone()).collect(),
            workers: record.sets.first().and_then(|s| {
                let r = &s.replay;
                r.get("workers").or_else(|| r.get("decider").and_then(|d| d.get("workers"))).and_then(|w| w.as_u64())
            }),
            notes: record.notes.clone(),
            decider_release: release,
            timeouts: timeouts_of(record),
            allow_dirty: record.allow_dirty,
            hosts: hosts_of(record),
        },
    }
}

/// keeps the Host a stage was sent - a later pass into the same folder that sent another says so in the notes
pub(crate) fn set_host(record: &mut RunRecord, name: &str, host: &str, added: &[&str]) {
    let rec = if record.subject.name == name {
        Some(&mut record.subject)
    } else {
        record.components.iter_mut().find(|c| c.name == name)
    };
    let Some(rec) = rec else { return };
    let before = std::mem::replace(&mut rec.host, host.to_string());
    if !before.is_empty() && before != host {
        record
            .notes
            .push(format!("{}: {name} was sent Host {host}, the run's earlier sets {before}", added.join(", ")));
    }
}

fn hosts_of(record: &RunRecord) -> Vec<(String, String)> {
    std::iter::once(&record.subject)
        .chain(&record.components)
        .filter(|s| !s.host.is_empty())
        .map(|s| (s.name.clone(), s.host.clone()))
        .collect()
}

fn timeouts_of(record: &RunRecord) -> BTreeMap<u64, Vec<String>> {
    let mut out: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for s in &record.sets {
        if let Some(t) = s.timeout_s {
            out.entry(t).or_default().push(s.name.clone());
        }
    }
    out
}

pub(crate) fn write_outputs(
    repo: &Path,
    dir: &RunDir,
    record: &RunRecord,
    l: &Loaded,
    score: &Score,
    stage1: Option<(Loaded, &Score)>,
) -> Result<()> {
    let _ = repo;
    dir.write_json("run.json", record)?;
    dir.write_json("score.json", score)?;
    let mut sum = summary(record, l, score);
    sum.speed = crate::speed::speed_of(&dir.path);
    dir.write("scorecard.md", themis_report::scorecard_md(&sum).as_bytes())?;
    dir.write("report.md", themis_report::detailed_md(&sum).as_bytes())?;
    dir.write("report.html", themis_report::report_html(&sum).as_bytes())?;
    if let Some((f, s1)) = stage1 {
        let rel = format!("stages/{}", f.subject.name);
        dir.write_json(&format!("{rel}/score.json"), s1)?;
        let mut r1 = record.clone();
        r1.waf = f.subject.name.clone();
        let sum1 = summary(&r1, &f, s1);
        dir.write(&format!("{rel}/scorecard.md"), themis_report::scorecard_md(&sum1).as_bytes())?;
    }
    dir.seal()
}

/// a run scored again from its stored decisions - figures that need a budgeted set's per-row decisions are taken
/// from the score written at the look, and `carried` names them
pub struct Rescored {
    pub record: RunRecord,
    pub loaded: Loaded,
    pub old: Score,
    pub score: Score,
    pub carried: Vec<String>,
    /// a live pipeline's first stage, scored again from its own stored decisions
    pub stage1: Option<Stage1>,
    /// sets the run read whose tables aren't on this machine - left out of the re-score and of the comparison
    pub skipped: Vec<String>,
}

pub struct Stage1 {
    pub loaded: Loaded,
    pub old: Score,
    pub score: Score,
}

impl Rescored {
    pub fn same(&self) -> bool {
        if self.skipped.is_empty() {
            return self.score == self.old && self.stage1.as_ref().is_none_or(|s| s.score == s.old);
        }
        let same = |a: &Score, b: &Score| without(a, &self.skipped) == without(b, &self.skipped);
        same(&self.score, &self.old) && self.stage1.as_ref().is_none_or(|s| same(&s.score, &s.old))
    }
}

/// a score with the skipped sets' own rows taken out - and the WCP block with wcp-diag, which it is read from
pub fn without(s: &Score, skipped: &[String]) -> serde_json::Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    if let Some(sets) = v.get_mut("sets").and_then(|x| x.as_array_mut()) {
        sets.retain(|x| !x.get("name").and_then(|n| n.as_str()).is_some_and(|n| skipped.iter().any(|k| k == n)));
    }
    if skipped.iter().any(|k| k == "wcp-diag")
        && let Some(o) = v.as_object_mut()
    {
        o.remove("wcp_view");
        o.remove("wcp");
    }
    v
}

fn read_score(p: &Path) -> Result<Score> {
    serde_json::from_slice(&std::fs::read(p)?).with_context(|| format!("reading {}", p.display()))
}

fn loaded_of(p: &Places, rec: &SubjectRecord) -> Result<Loaded> {
    Loaded::read(&p.open(&rec.manifest_path))
        .or_else(|_| p.find(&rec.name))
        .with_context(|| format!("{}'s manifest", rec.name))
}

pub fn rescore_run(places: &Places, path: &Path) -> Result<Rescored> {
    rescore_run_with(places, path, false)
}

/// `skip_missing` leaves out a set whose table isn't on this machine instead of refusing the run
pub fn rescore_run_with(places: &Places, path: &Path, skip_missing: bool) -> Result<Rescored> {
    let repo = places.repo.as_path();
    let dir = RunDir::open(path)?;
    let record = dir.read_record()?;
    let m = repo::manifest(repo)?;
    ensure!(
        record.data_version == m.version,
        "the run read {} and this checkout holds {}",
        record.data_version,
        m.version
    );
    let l = loaded_of(places, &record.subject).context("the run's subject manifest")?;
    let old = read_score(&path.join("score.json"))?;
    let first = record
        .components
        .iter()
        .find(|c| c.role == Some(Role::Flagger))
        .filter(|c| path.join("stages").join(&c.name).join("score.json").exists());
    let mut tables = Vec::new();
    let mut skipped = Vec::new();
    for s in record.sets.iter().filter(|s| s.kept == "decisions") {
        let entry = m.set(&s.name).with_context(|| format!("data-1 has no {}", s.name))?;
        ensure!(entry.sha256 == s.sha256, "{}: the run read a different file than this checkout holds", s.name);
        if skip_missing && !entry.path(repo)?.exists() {
            let d = SetDecisions::read(&path.join(format!("decisions/{}.tdec", s.name)))?;
            ensure!(d.digest() == s.decisions_sha256, "{}: the stored decisions don't match run.json", s.name);
            skipped.push(s.name.clone());
            continue;
        }
        ensure!(
            entry.path(repo)?.exists(),
            "{}: its table is not on this machine - {}",
            s.name,
            if entry.external { "build it with `themis wcp import`" } else { "get it with `themis fetch`" }
        );
        let table = read_table_entry(repo, entry, None)?;
        let d = SetDecisions::read(&path.join(format!("decisions/{}.tdec", s.name)))?;
        ensure!(d.digest() == s.decisions_sha256, "{}: the stored decisions don't match run.json", s.name);
        let d1 = match first {
            Some(f) => Some(SetDecisions::read(&path.join(format!("stages/{}/decisions/{}.tdec", f.name, s.name)))?),
            None => None,
        };
        tables.push((entry.clone(), table, d, d1));
    }
    let input = |old: &Score, stage: bool| RunInput {
        subject: old.subject.clone(),
        data_version: &m.version,
        policy: old.policy,
        declared: old.declared.clone(),
        sets: tables
            .iter()
            .map(|(e, t, d, d1)| SetInput {
                name: &e.name,
                class: e.class,
                sha256: &e.sha256,
                table: t,
                decisions: if stage { d1.as_ref().expect("read beside its set") } else { d },
            })
            .collect(),
        stored: old.stored.clone(),
        pipeline: if stage { None } else { old.pipeline.as_ref().and_then(|p| p.breakdown.clone()) },
        components: if stage { None } else { old.pipeline.as_ref().and_then(|p| p.components.clone()) },
    };
    let mut score = themis_score::score(&input(&old, false))?;
    let carried = themis_score::carry_kept(&old, &mut score).map_err(|e| anyhow::anyhow!(e))?;
    let stage1 = match first {
        Some(f) => {
            let old1 = read_score(&path.join("stages").join(&f.name).join("score.json"))?;
            let mut s1 = themis_score::score(&input(&old1, true))?;
            themis_score::carry_kept(&old1, &mut s1).map_err(|e| anyhow::anyhow!(e))?;
            Some(Stage1 { loaded: loaded_of(places, f)?, old: old1, score: s1 })
        }
        None => None,
    };
    Ok(Rescored { record, loaded: l, old, score, carried, stage1, skipped })
}

#[derive(clap::Args, Clone, Debug)]
pub struct RescoreArgs {
    /// the run folder to score again from its stored decisions
    #[arg(long)]
    pub run: std::path::PathBuf,
    /// why it is scored again - written into the run's notes
    #[arg(long)]
    pub why: Option<String>,
    /// print what would change and write nothing
    #[arg(long)]
    pub dry_run: bool,
}

/// a run note saying when, by which build and why its scores were written again
pub(crate) fn rescore_note(commit: &str, date: &str, why: &str) -> String {
    format!("re-scored with themis {commit} on {date} - {why}")
}

pub fn rescore(places: &Places, a: &RescoreArgs) -> Result<ExitCode> {
    let dir = RunDir::open(&a.run)?;
    dir.check_sealed().context("the run folder changed since Themis wrote it - restore it before re-scoring")?;
    let r = rescore_run(places, &a.run)?;
    let rel = places.rel(&a.run);
    if !r.carried.is_empty() {
        println!("kept from the look, not re-drawn: {}", r.carried.join(", "));
    }
    let mut changes = crate::tools::changes(&r.old, &r.score)?;
    if let Some(s) = &r.stage1 {
        let prefix = format!("stages/{}", s.loaded.subject.name);
        changes.extend(
            crate::tools::changes(&s.old, &s.score)?.into_iter().map(|(p, a, b)| (format!("{prefix}{p}"), a, b)),
        );
    }
    if changes.is_empty() {
        println!("{rel}: re-scored, same - nothing to write");
        return Ok(ExitCode::SUCCESS);
    }
    for (path, was, now) in &changes {
        println!("  {path}: {was} -> {now}");
    }
    println!("{rel}: {} values change", changes.len());
    if a.dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    dirty_gate(crate::COMMIT, false)?;
    let why = a.why.as_deref().context("say why with --why - it goes into the run's notes")?;
    let mut record = r.record.clone();
    let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
    record.notes.push(rescore_note(crate::COMMIT, &date, why));
    let stage1 = r.stage1.as_ref().map(|s| (s.loaded.clone(), &s.score));
    write_outputs(&places.repo, &dir, &record, &r.loaded, &r.score, stage1)?;
    println!("{rel}: written - {}", record.status);
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pipeline_name_says_which_titan_it_ran() {
        use super::with_release;
        assert_eq!(with_release("Argus (Hermes T 55, then Titan)", "v9"), "Argus (Hermes T 55, then Titan v9)");
        assert_eq!(with_release("Argus (Hermes T 55, then Titan v10)", "v9"), "Argus (Hermes T 55, then Titan v9)");
        assert_eq!(with_release("Argus (Hermes T 55, then Titan v10)", "v10"), "Argus (Hermes T 55, then Titan v10)");
        assert_eq!(with_release("Two stage", "v9"), "Two stage, decider v9");
    }

    use super::*;

    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        run: RunArgs,
    }

    fn parse(args: &[&str]) -> Result<RunArgs, clap::Error> {
        use clap::Parser;
        Line::try_parse_from(["themis"].iter().chain(args)).map(|l| l.run)
    }

    #[test]
    fn the_timeout_defaults_to_thirty_seconds_and_lands_on_each_set() {
        assert_eq!(parse(&["--waf", "crs-pl1"]).unwrap().timeout, 30);
        assert_eq!(parse(&["--waf", "crs-pl1", "--timeout", "120"]).unwrap().timeout, 120);
        assert!(parse(&["--waf", "crs-pl1", "--timeout", "0"]).is_err());
        let set = |name: &str, t: Option<u64>| RunSet { name: name.into(), timeout_s: t, ..RunSet::default() };
        let record = RunRecord {
            sets: vec![
                set("placed-eval", Some(30)),
                set("wcp-diag", Some(120)),
                set("gate", Some(30)),
                set("old", None),
            ],
            ..RunRecord::default()
        };
        let got = timeouts_of(&record);
        assert_eq!(got.len(), 2);
        assert_eq!(got[&30], ["placed-eval", "gate"]);
        assert_eq!(got[&120], ["wcp-diag"]);
    }

    #[test]
    fn a_rescore_says_when_by_which_build_and_why() {
        assert_eq!(
            rescore_note("463a197c1d2e", "2026-12-21", "approximate flag rule fixed"),
            "re-scored with themis 463a197c1d2e on 2026-12-21 - approximate flag rule fixed"
        );
        let a = |args: &[&str]| {
            #[derive(clap::Parser)]
            struct L {
                #[command(flatten)]
                r: RescoreArgs,
            }
            <L as clap::Parser>::try_parse_from(["themis"].iter().chain(args)).map(|l| l.r)
        };
        let r = a(&["--run", "results/argus/x", "--why", "flag fix", "--dry-run"]).unwrap();
        assert!(r.dry_run && r.why.as_deref() == Some("flag fix"));
        assert!(a(&["--why", "x"]).is_err(), "a run folder is required");
    }

    #[test]
    fn each_stage_keeps_the_host_it_was_sent() {
        let rec = |name: &str| SubjectRecord { name: name.into(), ..SubjectRecord::default() };
        let mut record =
            RunRecord { subject: rec("argus"), components: vec![rec("hermes"), rec("titan")], ..RunRecord::default() };
        set_host(&mut record, "hermes", "localhost:8081", &["placed-eval"]);
        set_host(&mut record, "titan", "localhost:8082", &["placed-eval"]);
        assert_eq!(
            hosts_of(&record),
            [("hermes".into(), "localhost:8081".into()), ("titan".into(), "localhost:8082".into())]
        );
        assert!(record.notes.is_empty());
        set_host(&mut record, "titan", "localhost:8082", &["wcp-diag"]);
        assert!(record.notes.is_empty(), "the same host again says nothing");
        set_host(&mut record, "titan", "titan.test", &["wcp-diag"]);
        assert_eq!(record.notes, ["wcp-diag: titan was sent Host titan.test, the run's earlier sets localhost:8082"]);
        let text = serde_json::to_string(&rec("x")).unwrap();
        assert!(!text.contains("host"), "a stage nothing was sent to writes no host - {text}");
    }

    #[test]
    fn a_dirty_build_runs_only_when_allowed_and_says_so() {
        assert!(dirty_gate("43b80befad45", false).is_ok());
        let err = dirty_gate("43b80befad45-dirty", false).unwrap_err().to_string();
        assert!(err.contains("--allow-dirty") && err.contains("43b80befad45-dirty"), "{err}");
        assert!(dirty_gate("43b80befad45-dirty", true).is_ok());
        assert!(parse(&["--waf", "crs-pl1", "--allow-dirty"]).unwrap().allow_dirty);
        assert!(!parse(&["--waf", "crs-pl1"]).unwrap().allow_dirty);
        let old: RunRecord = serde_json::from_value(serde_json::to_value(RunRecord::default()).unwrap()).unwrap();
        assert!(!old.allow_dirty);
        let mut v = serde_json::to_value(RunRecord::default()).unwrap();
        v.as_object_mut().unwrap().remove("allow_dirty");
        let before: RunRecord = serde_json::from_value(v).unwrap();
        assert!(!before.allow_dirty, "a run.json from before the flag reads as a clean build");
    }

    #[test]
    fn only_a_set_the_score_reads_degrades_the_run() {
        use themis_score::Status;
        assert_eq!(run_status(false, Status::Scored, &[]), "complete");
        assert_eq!(run_status(false, Status::Scored, &["wcp-diag"]), "complete, wcp-diag degraded");
        assert_eq!(run_status(false, Status::Partial, &["gate", "wcp-diag"]), "complete, gate, wcp-diag degraded");
        assert_eq!(run_status(false, Status::Degraded, &["wcp-diag"]), "degraded");
        assert_eq!(run_status(true, Status::Scored, &["wcp-diag"]), "subject_down");
    }

    #[test]
    fn the_repair_pass_says_where_it_stands() {
        let t = |done, recovered| RepairTick { done, pending: 25, recovered, ..RepairTick::default() };
        let quick = Duration::from_secs(1);
        let start = repair_line("wcp-diag", &t(0, 0), quick).unwrap();
        assert!(start.contains("25 rows unanswered after the main pass"), "{start}");
        assert_eq!(repair_line("wcp-diag", &t(10, 4), quick).unwrap(), "  wcp-diag: repair: 10 of 25 (4 recovered)");
        assert_eq!(repair_line("wcp-diag", &t(11, 4), quick), None);
        assert!(repair_line("wcp-diag", &t(11, 4), Duration::from_secs(31)).is_some(), "a slow row still gets a line");
        assert!(repair_line("wcp-diag", &t(25, 9), quick).unwrap().contains("25 of 25 (9 recovered)"));
        let gone = RepairTick { stage: "decider", done: 51, pending: 120, recovered: 0, abandoned: 69 };
        let line = repair_line("gate", &gone, quick).unwrap();
        assert!(line.contains("gate (decider): repair stopped at 51 of 120") && line.contains("69 left"), "{line}");
    }

    #[test]
    fn a_set_ends_with_its_unanswered_rows_by_kind() {
        assert_eq!(unanswered_line("gate", 100, &[]), "gate: every row answered");
        let rows = [(3, Unanswered::Timeout), (9, Unanswered::Reset), (12, Unanswered::Timeout)];
        let line = unanswered_line("wcp-diag", 2000, &rows);
        assert!(line.starts_with("wcp-diag: 3 of 2000 unanswered (0.150%) - "), "{line}");
        assert!(line.contains("timeout 2") && line.contains("reset 1"), "{line}");
    }

    #[test]
    fn the_probes_are_fixed_ids_and_a_missing_one_stops_the_run() {
        let p = &PLACED_PROBES;
        let mut ids = Ids::new();
        for id in ["placed-eval:carrier:0", p.attack, "placed-eval:native:sqli:3", p.benign] {
            ids.push(id);
        }
        assert_eq!(probe_rows(&ids, p).unwrap(), [3, 1]);
        let mut short = Ids::new();
        for id in ["placed-eval:carrier:0", p.attack, "placed-eval:native:sqli:3"] {
            short.push(id);
        }
        let err = probe_rows(&short, p).unwrap_err().to_string();
        assert!(err.contains(p.benign), "{err}");
    }

    #[test]
    fn the_probes_come_from_placed_eval_else_the_wcp_half() {
        assert_eq!(
            (PLACED_PROBES.benign, PLACED_PROBES.attack),
            ("placed-eval:carrier:224", "placed-eval:native:sqli:200")
        );
        assert_eq!((WCP_PROBES.benign, WCP_PROBES.attack), ("wcp:browsing_2024_all_jobs:974", "wcp:sqli:88"));
        let checkout = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let m = repo::manifest(&checkout).unwrap();
        let bare = std::env::temp_dir().join(format!("themis-probes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bare);
        let place = |set: &str| {
            let path = m.set(set).unwrap().path(&bare).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        };
        assert!(probe_pair(&bare, &m).unwrap_err().to_string().contains("themis wcp import"));
        assert!(no_data_1(&bare, &m).unwrap());
        place("wcp-diag");
        assert_eq!(probe_pair(&bare, &m).unwrap(), WCP_PROBES);
        place("placed-eval");
        assert_eq!(probe_pair(&bare, &m).unwrap(), PLACED_PROBES);
        assert!(!no_data_1(&bare, &m).unwrap());
        std::fs::remove_dir_all(&bare).unwrap();
        let wcp = m.set("wcp-diag").unwrap();
        if wcp.path(&checkout).unwrap().exists() {
            let w = read_wire(&wcp.path(&checkout).unwrap(), wcp, None).unwrap();
            let [b, k] = probe_rows(&w.table.ids, &WCP_PROBES).unwrap();
            assert_eq!(w.table.labels[b], themis_core::BENIGN);
            assert_eq!(w.table.labels[k], themis_core::ATTACK);
        }
    }

    #[test]
    fn every_subject_of_a_role_meets_the_same_probe_rule() {
        let (allowed, blocked) = (Outcome::allowed(), Outcome::blocked());
        let gone = Outcome::unanswered(Unanswered::Timeout);
        assert!(probe_check("argus", &PLACED_PROBES, false, &allowed, &blocked).is_ok());
        let err = probe_check("argus", &PLACED_PROBES, false, &allowed, &allowed).unwrap_err().to_string();
        assert!(err.contains(PLACED_PROBES.attack) && err.contains("must come back blocked"), "{err}");
        assert!(probe_check("titan", &PLACED_PROBES, false, &allowed, &allowed).is_err());
        assert!(probe_check("titan", &PLACED_PROBES, false, &blocked, &blocked).is_err());
        assert!(probe_check("hermes", &PLACED_PROBES, true, &blocked, &blocked).is_ok());
        assert!(probe_check("hermes", &PLACED_PROBES, true, &gone, &blocked).is_err());
        let err = probe_check("hermes", &PLACED_PROBES, true, &allowed, &allowed).unwrap_err().to_string();
        assert!(err.contains("must come back flagged"), "{err}");
        assert!(probe_check("crs-pl1", &PLACED_PROBES, false, &allowed, &gone).is_err());
    }

    #[test]
    fn info_mismatches_name_each_differing_pin() {
        let s = themis_subjects::Subject::parse(
            r#"
name = "pinned"
version = "1"
kind = "decisions"

[facts]
weights_sha256 = "aa"
table_sha256 = "bb"
cutoff = "0.25"
release = "not compared"

[pins]
weights_sha256 = "/weights_sha256"
table_sha256 = "/files_sha256/table.bin"
cutoff = "/cutoff"
"#,
        )
        .unwrap();
        let same = serde_json::json!({"weights_sha256": "aa", "files_sha256": {"table.bin": "bb"}, "cutoff": 0.250});
        assert!(info_mismatches(&same, &s).is_empty());
        let off = serde_json::json!({"weights_sha256": "cc", "files_sha256": {"table.bin": "bb"}, "cutoff": 0.5});
        let got = info_mismatches(&off, &s);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got.iter().any(|g| g.starts_with("weights_sha256: served cc vs pinned aa")), "{got:?}");
        assert!(got.iter().any(|g| g.starts_with("cutoff: served 0.5")), "{got:?}");
        let gone = serde_json::json!({"weights_sha256": "aa", "cutoff": "0.25"});
        let got = info_mismatches(&gone, &s);
        assert_eq!(got, vec!["table_sha256: nothing served at /files_sha256/table.bin vs pinned bb".to_string()]);
    }
}

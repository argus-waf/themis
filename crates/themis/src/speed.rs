use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use themis_core::Verdict;
use themis_data::read_wire;
use themis_replay::{Client, Endpoint, Moment, ReplayConfig, SpeedConfig, SpeedSide};
use themis_results::RunDir;
use themis_speed::{GateReading, Kind, Roles, SpeedInfo, StatsOptions};
use themis_subjects::{Kind as SubjectKind, Loaded};

use crate::repo::{self, Places};
use crate::run::{Target, client, describe, origin_for, probes, rt};
use crate::serve::{self, Servers};

pub const SUITE: &str = "themis-speed-1";

#[derive(clap::Args, Clone, Debug)]
pub struct SpeedArgs {
    #[command(flatten)]
    pub target: Target,
    /// the WAF the subject is timed against on the same requests
    #[arg(long, default_value = "crs-pl1")]
    pub reference: String,
    #[arg(long)]
    pub reference_url: Option<String>,
    /// for a pipeline - the stages' urls and subjects, as in `run`
    #[arg(long)]
    pub flagger_url: Option<String>,
    #[arg(long)]
    pub decider_url: Option<String>,
    #[arg(long)]
    pub flagger: Option<String>,
    #[arg(long)]
    pub decider: Option<String>,
    /// timed passes per side after one untimed warm-up - an even count lets the ABBA order cancel a linear drift
    #[arg(long, default_value_t = 4)]
    pub passes: usize,
    /// time on a machine the quiet gate calls busy - the reading is flagged and can never be a headline
    #[arg(long)]
    pub allow_busy: bool,
    /// start the servers with their manifests' [start] settings instead of [speed] - the reading is labelled as served
    #[arg(long)]
    pub as_served: bool,
    /// time the servers already listening at the urls instead of starting copies - refused when a server's /info
    /// contradicts its [speed] block, and never a one-core reading
    #[arg(long)]
    pub use_running: bool,
    /// the core the timing thread is pinned to, where the OS allows it
    #[arg(long)]
    pub pin_cpu: Option<usize>,
    /// the run folder speed.json goes into - the WAF's newest run by default
    #[arg(long)]
    pub run: Option<PathBuf>,
    /// time from a build with uncommitted changes - recorded in speed.json and flagged, never an official reading
    #[arg(long)]
    pub allow_dirty: bool,
    /// keep the reading on this machine - with a results repo set up, it otherwise goes onto the run's branch and pull
    /// request
    #[arg(long)]
    pub no_submit: bool,
}

pub(crate) fn newest_run(p: &Places, waf: &str) -> Result<PathBuf> {
    let base = p.results().join(waf);
    let mut runs: Vec<(String, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(&base)
        .with_context(|| format!("{} holds no runs - run `themis run` first", base.display()))?
    {
        let p = e?.path();
        if p.join("run.json").exists() {
            let rec = RunDir::open(&p)?.read_record()?;
            runs.push((rec.started, p));
        }
    }
    runs.sort();
    runs.pop().map(|r| r.1).with_context(|| format!("{} holds no runs - run `themis run` first", base.display()))
}

pub fn speed(p: &Places, a: &SpeedArgs) -> Result<ExitCode> {
    let repo = p.repo.as_path();
    crate::run::dirty_gate(crate::COMMIT, a.allow_dirty)?;
    let m = repo::manifest(repo)?;
    let entry = m.set(SUITE).context("data-1 has no speed suite")?;
    let path = entry.path(repo)?;
    ensure!(path.exists(), "{SUITE} isn't built - `themis wcp import` builds it beside wcp-diag");
    let l = p.find(&a.target.waf)?;
    let reference = p.find(&a.reference)?;
    ensure!(
        reference.subject.kind == SubjectKind::Http,
        "the reference {} is not reached over http",
        reference.subject.name
    );
    let run_path = match &a.run {
        Some(p) => {
            if p.is_absolute() {
                p.clone()
            } else {
                std::env::current_dir()?.join(p)
            }
        }
        None => newest_run(p, &l.subject.name)?,
    };
    let dir = RunDir::open(&run_path)?;
    let record = dir.read_record()?;
    ensure!(record.waf == l.subject.name, "{} is a run of {}", p.rel(&run_path), record.waf);
    let w = read_wire(&path, entry, None)?;
    let rows: Vec<u32> = (0..w.rows() as u32).collect();
    let (probe_set, _) = probes(repo, &m)?;
    let rt = rt()?;
    let mut notes = Vec::new();
    let mut servers = Servers::default();
    let stages = match (&l.subject.kind, &l.subject.compose) {
        (SubjectKind::Compose, Some(c)) => Some((
            p.find(a.flagger.as_deref().unwrap_or(&c.flagger))?,
            p.find(a.decider.as_deref().unwrap_or(&c.decider))?,
        )),
        (SubjectKind::Compose, None) => bail!("a pipeline names its stages"),
        _ => None,
    };
    let timed: Vec<(&Loaded, Option<&String>)> = match &stages {
        Some((f, d)) => {
            vec![(&reference, a.reference_url.as_ref()), (f, a.flagger_url.as_ref()), (d, a.decider_url.as_ref())]
        }
        None => vec![(&reference, a.reference_url.as_ref()), (&l, a.target.url.as_ref())],
    };
    let mut urls: Vec<String> = Vec::new();
    let mut outside = false;
    for (side, given) in &timed {
        let name = &side.subject.name;
        let own = side.subject.start.is_some();
        ensure!(
            a.use_running || !own || given.is_none(),
            "{name}: `themis speed` starts its own copy from the manifest, so a url for it is only taken with --use-running"
        );
        let url = if a.use_running || !own {
            let url = given
                .map(|u| u.to_string())
                .or_else(|| side.subject.http.as_ref().map(|h| h.url.clone()))
                .with_context(|| format!("{name}: no url to time"))?;
            let why = if a.use_running {
                "started by hand (--use-running)"
            } else {
                "started by hand (its manifest has no [start] block)"
            };
            if !own {
                outside = true;
                notes.push(format!("{name} has no [start] block - timed as it runs at {url}"));
            }
            servers.records.push(serve::by_hand(name, &url, why));
            url
        } else {
            servers.start(p, side, a.as_served)?
        };
        urls.push(url);
    }
    let one_core = !a.as_served
        && !a.use_running
        && !outside
        && timed.iter().all(|(side, _)| side.subject.speed.as_ref().is_some_and(|sp| sp.one_core));
    if a.use_running {
        notes.push("timed the servers already running, started by hand - never a one-core reading".into());
    }
    let (subject_side, reference_side) = rt.block_on(async {
        for ((side, _), url) in timed.iter().zip(&urls) {
            let c = client(side, Some(url), None, Some(1), None)?;
            let name = &side.subject.name;
            match crate::run::live_info(&c).await {
                Some(info) => {
                    let wrong = match &side.subject.speed {
                        Some(sp) if !a.as_served => serve::contradictions(sp, &info),
                        _ => Vec::new(),
                    };
                    ensure!(
                        wrong.is_empty(),
                        "{name} at {url}: {} - restart it with its manifest's [speed] arguments, or let `themis speed` start it",
                        wrong.join("; ")
                    );
                    let memo = info.get("memo").and_then(|v| v.as_bool()).map(|m| format!(", memo {}", if m { "on" } else { "off" }));
                    let device = info.get("device").and_then(|v| v.as_str()).map(|d| format!(", device {d}"));
                    servers.note_info(name, format!("checked{}{}", memo.unwrap_or_default(), device.unwrap_or_default()));
                }
                None => servers.note_info(name, "unchecked (no /info)".into()),
            }
        }
        let ref_client = client(&reference, Some(&urls[0]), None, Some(1), None)?;
        let subject_side = if let Some((f, d)) = &stages {
            let fc = client(f, Some(&urls[1]), None, Some(1), None)?;
            let dc = client(d, Some(&urls[2]), None, Some(1), None)?;
            let stage = |c: &Client| themis_replay::Stage::from_client(c).map_err(|e| anyhow::anyhow!("{e}"));
            let (fs, ds) = (stage(&fc)?, stage(&dc)?);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            tokio::spawn(themis_replay::cascade::serve(listener, fs, ds));
            notes.push(format!(
                "timed live through themis-cascade in this process - {} then {} - so the front's own hop is in every reading",
                f.subject.name, d.subject.name
            ));
            let front = Client::new(Endpoint::new(addr), ReplayConfig::default(), None).map_err(|e| anyhow::anyhow!("{e}"))?;
            SpeedSide::from_client(l.subject.name.clone(), &front)
        } else {
            let nonce = origin_for(&l, a.target.origin.as_deref()).await?;
            let c = client(&l, Some(&urls[1]), nonce.as_deref(), Some(1), None)?;
            SpeedSide::from_client(l.subject.name.clone(), &c)
        };
        for (name, side) in [(&reference.subject.name, &ref_client)] {
            let b = side.send(&probe_set.benign.as_ref()).await?;
            ensure!(b.verdict == Verdict::Allowed, "{name}: the benign probe came back {}", describe(&b));
        }
        anyhow::Ok((subject_side, SpeedSide::from_client(reference.subject.name.clone(), &ref_client)))
    })?;
    let mut gates: Vec<GateReading> = Vec::new();
    let mut busy = false;
    let config = SpeedConfig { passes: a.passes, pin_cpu: a.pin_cpu, ..SpeedConfig::default() };
    println!(
        "timing {} against {} on {} requests, {} passes each",
        l.subject.name,
        reference.subject.name,
        rows.len(),
        a.passes
    );
    let reading = themis_replay::session(&w.requests, &rows, &[reference_side, subject_side], &config, |moment| {
        if let Moment::Before { .. } = moment {
            let g = themis_speed::quiet_gate(&[]);
            let quiet = g.quiet();
            gates.push(g);
            if !quiet {
                if !a.allow_busy {
                    return Err("the machine is busy - close what runs beside the WAFs, or pass --allow-busy".into());
                }
                busy = true;
            }
        }
        Ok(())
    });
    let reading = match reading {
        Ok(r) => r,
        Err(e) => bail!("{e}"),
    };
    let machine = themis_speed::machine();
    let info = SpeedInfo {
        session: chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string(),
        subject_version: record.subject.version.clone(),
        suite: SUITE.into(),
        suite_sha256: entry.sha256.clone(),
        machine: themis_speed::machine_name(&machine),
        fingerprint_sha256: themis_speed::fingerprint(&machine),
        one_core,
        busy,
        translated: std::env::current_exe().ok().and_then(|p| themis_speed::is_translated(&p)).unwrap_or(false),
        gate: gates,
        notes,
        servers: servers.finish(),
    };
    drop(servers);
    let mut report =
        themis_speed::summarize(&reading, Roles::default(), &w.table.labels, &info, &StatsOptions::default())?;
    report.themis_commit = crate::COMMIT.into();
    report.allow_dirty = a.allow_dirty;
    dir.write_json("speed/speed.json", &report)?;
    for k in [Kind::Browsing, Kind::Attack, Kind::All] {
        if let Some(s) = report.summary(k) {
            let r = &s.ratio.p50;
            println!(
                "{k}: p50 {:.2} ms against {:.2} ms - {:.2}x{}",
                s.subject_latency.p50_ms,
                s.reference_latency.p50_ms,
                r.value,
                r.lo.zip(r.hi).map(|(lo, hi)| format!(" [{lo:.2}, {hi:.2}]")).unwrap_or_default()
            );
        }
    }
    for n in &report.notes {
        println!("note: {n}");
    }
    crate::tools::write_reports(p, &run_path, false)?;
    println!("{}", p.rel(&run_path.join("speed").join("speed.json")));
    Ok(crate::results_repo::after(p, &run_path, a.no_submit, ExitCode::SUCCESS))
}

pub fn speed_of(run: &Path) -> Option<themis_core::SpeedSummary> {
    let r = themis_speed::SpeedReport::read(&run.join("speed").join("speed.json")).ok()?;
    r.summary(Kind::Browsing).or_else(|| r.summary(Kind::All))
}

pub fn loaded_for(p: &Places, record: &themis_results::RunRecord) -> Result<Loaded> {
    Loaded::read(&p.open(&record.subject.manifest_path))
        .or_else(|_| p.find(&record.waf))
        .context("the run's subject manifest")
}

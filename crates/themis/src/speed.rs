use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use themis_core::Verdict;
use themis_data::read_wire;
use themis_replay::{Client, Endpoint, Moment, ReplayConfig, SpeedConfig, SpeedSide};
use themis_results::RunDir;
use themis_speed::{GateReading, Kind, Roles, SpeedInfo, StatsOptions};
use themis_subjects::{Kind as SubjectKind, Loaded};

use crate::repo;
use crate::run::{Target, client, describe, origin_for, probes, rt};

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
    /// the servers run as served rather than held to one core by their [speed] settings
    #[arg(long)]
    pub as_served: bool,
    /// the core the timing thread is pinned to, where the OS allows it
    #[arg(long)]
    pub pin_cpu: Option<usize>,
    /// the run folder speed.json goes into - the WAF's newest run by default
    #[arg(long)]
    pub run: Option<PathBuf>,
}

pub(crate) fn newest_run(repo: &Path, waf: &str) -> Result<PathBuf> {
    let base = repo.join("results").join(waf);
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

pub fn speed(repo: &Path, a: &SpeedArgs) -> Result<ExitCode> {
    let m = repo::manifest(repo)?;
    let entry = m.set(SUITE).context("data-1 has no speed suite")?;
    let path = entry.path(repo)?;
    ensure!(path.exists(), "{SUITE} isn't built - `themis wcp import` builds it beside wcp-diag");
    let l = themis_subjects::find(repo, &a.target.waf)?;
    let reference = themis_subjects::find(repo, &a.reference)?;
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
        None => newest_run(repo, &l.subject.name)?,
    };
    let dir = RunDir::open(&run_path)?;
    let record = dir.read_record()?;
    ensure!(record.waf == l.subject.name, "{} is a run of {}", repo::rel(repo, &run_path), record.waf);
    let w = read_wire(&path, entry, None)?;
    let rows: Vec<u32> = (0..w.rows() as u32).collect();
    let (probe_set, _) = probes(repo, &m)?;
    let rt = rt()?;
    let mut notes = Vec::new();
    let (subject_side, reference_side) = rt.block_on(async {
        let ref_client = client(&reference, a.reference_url.as_deref(), None, Some(1))?;
        let subject_side = if l.subject.kind == SubjectKind::Compose {
            let c = l.subject.compose.clone().context("a pipeline names its stages")?;
            let f = themis_subjects::find(repo, a.flagger.as_deref().unwrap_or(&c.flagger))?;
            let d = themis_subjects::find(repo, a.decider.as_deref().unwrap_or(&c.decider))?;
            let fc = client(&f, a.flagger_url.as_deref(), None, Some(1))?;
            let dc = client(&d, a.decider_url.as_deref(), None, Some(1))?;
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
            let c = client(&l, a.target.url.as_deref(), nonce.as_deref(), Some(1))?;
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
        one_core: !a.as_served,
        busy,
        translated: std::env::current_exe().ok().and_then(|p| themis_speed::is_translated(&p)).unwrap_or(false),
        gate: gates,
        notes,
    };
    let report = themis_speed::summarize(&reading, Roles::default(), &w.table.labels, &info, &StatsOptions::default())?;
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
    crate::tools::write_reports(repo, &run_path, false)?;
    println!("{}", repo::rel(repo, &run_path.join("speed").join("speed.json")));
    Ok(ExitCode::SUCCESS)
}

pub fn speed_of(run: &Path) -> Option<themis_core::SpeedSummary> {
    let r = themis_speed::SpeedReport::read(&run.join("speed").join("speed.json")).ok()?;
    r.summary(Kind::Browsing).or_else(|| r.summary(Kind::All))
}

pub fn loaded_for(repo: &Path, record: &themis_results::RunRecord) -> Result<Loaded> {
    Loaded::read(&repo.join(&record.subject.manifest_path))
        .or_else(|_| themis_subjects::find(repo, &record.waf))
        .context("the run's subject manifest")
}

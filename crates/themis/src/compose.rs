use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use themis_core::{Outcome, Verdict};
use themis_data::read_table_entry;
use themis_decisions::SetDecisions;
use themis_replay::Combine;
use themis_results::{RunDir, RunRecord, RunSet, SubjectRecord};
use themis_score::{Score, Status};
use themis_subjects::{Kind, Loaded};

use crate::repo::{self, Places};
use crate::run::{
    Done, RunArgs, decisions_of, environment, record_of, resolve, score_done, stages_of, subject_ref, write_outputs,
    write_tdec,
};

struct StageRun {
    path: PathBuf,
    record: RunRecord,
}

fn stage_run(p: &Places, m: &themis_data::Manifest, given: Option<&Path>, who: &Loaded) -> Result<StageRun> {
    let path = match given {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir()?.join(p),
        None => crate::speed::newest_run(p, &who.subject.name)?,
    };
    let rel = p.rel(&path);
    let dir = RunDir::open(&path)?;
    dir.check_sealed().with_context(|| format!("{rel} was changed since it was written"))?;
    let record = dir.read_record()?;
    ensure!(
        record.waf == who.subject.name && record.subject.version == who.subject.version,
        "{rel} is a run of {} {}, not {} {}",
        record.waf,
        record.subject.version,
        who.subject.name,
        who.subject.version
    );
    ensure!(record.status.starts_with("complete"), "{rel} ended {} - only a complete run composes", record.status);
    ensure!(record.data_manifest_sha256 == m.sha256, "{rel} read another data manifest");
    let score: Score = serde_json::from_slice(&std::fs::read(path.join("score.json"))?)?;
    ensure!(score.status != Status::Degraded, "{rel} is degraded - only a run with every set answered composes");
    Ok(StageRun { path, record })
}

fn open_sets(r: &RunRecord) -> Vec<(&str, &str)> {
    let mut v: Vec<(&str, &str)> =
        r.sets.iter().filter(|s| s.kept == "decisions").map(|s| (s.name.as_str(), s.sha256.as_str())).collect();
    v.sort();
    v
}

fn read_stage(run: &StageRun, set: &str, rows: usize) -> Result<SetDecisions> {
    let rs = run.record.sets.iter().find(|s| s.name == set).expect("listed");
    let d = SetDecisions::read(&run.path.join(format!("decisions/{set}.tdec")))?;
    ensure!(d.digest() == rs.decisions_sha256, "{}: {set}'s decisions don't match its run.json", run.record.run_id);
    ensure!(d.rows == rows && d.is_complete(), "{}: {set}'s decisions are not complete", run.record.run_id);
    Ok(d)
}

/// Argus from a finished flagger run and decider run on the same sets - nothing is sent, and the run says so
pub fn composed(p: &Places, a: &RunArgs, mut l: Loaded) -> Result<ExitCode> {
    let repo = p.repo.as_path();
    ensure!(l.subject.kind == Kind::Compose, "--composed builds a pipeline - {} is not one", l.subject.name);
    ensure!(
        a.look.is_none() && a.into.is_none() && a.sets.is_none(),
        "--composed takes its sets from the two runs - leave out --look, --into and --sets"
    );
    let m = repo::manifest(repo)?;
    let (f, d) = stages_of(p, a, &mut l)?.context("a pipeline has two stages")?;
    let fr = stage_run(p, &m, a.flagger_run.as_deref(), &f)?;
    let dr = stage_run(p, &m, a.decider_run.as_deref(), &d)?;
    let (fs, ds) = (open_sets(&fr.record), open_sets(&dr.record));
    if fs != ds {
        let names = |v: &[(&str, &str)]| v.iter().map(|x| x.0).collect::<Vec<_>>().join(", ");
        bail!(
            "the two runs hold different sets - {} has {} and {} has {} - compose needs the same files",
            fr.record.run_id,
            names(&fs),
            dr.record.run_id,
            names(&ds)
        );
    }
    ensure!(!fs.is_empty(), "the two runs keep no per-row decisions to compose");
    let s = &l.subject;
    let mut notes = vec![format!(
        "composed from {} and {} - nothing was sent, so this run has no latency of its own",
        p.rel(&fr.path),
        p.rel(&dr.path)
    )];
    let mut budgeted: Vec<&str> = fr
        .record
        .sets
        .iter()
        .chain(&dr.record.sets)
        .filter(|x| x.kept != "decisions")
        .map(|x| x.name.as_str())
        .collect();
    budgeted.dedup();
    if !budgeted.is_empty() {
        notes.push(format!(
            "{} kept aggregates only in the stage runs, so the composed pipeline leaves it out - a live run reads it",
            budgeted.join(", ")
        ));
    }
    let mut done = Vec::new();
    let mut sets = Vec::new();
    for (name, sha) in &fs {
        let entry = m.set(name).with_context(|| format!("data-1 has no {name}"))?.clone();
        ensure!(entry.sha256 == *sha, "{name}: the runs read a different file than this checkout holds");
        let table = read_table_entry(repo, &entry, None)?;
        let fd = read_stage(&fr, name, table.rows())?;
        let dd = read_stage(&dr, name, table.rows())?;
        let first: Vec<Outcome> =
            (0..table.rows()).map(|r| resolve(fd.outcome(r).expect("complete"), &f.subject.declared)).collect();
        let second: Vec<Outcome> =
            (0..table.rows()).map(|r| resolve(dd.outcome(r).expect("complete"), &d.subject.declared)).collect();
        let argus: Vec<Outcome> = first
            .iter()
            .zip(&second)
            .map(|(x, y)| themis_replay::compose(x, (x.verdict == Verdict::Blocked).then_some(y), Combine::And))
            .collect();
        let decisions = decisions_of(name, sha, &table, &argus);
        let stage1 = decisions_of(name, sha, &table, &first);
        let d2 = decisions_of(name, sha, &table, &second);
        let breakdown = themis_decisions::compose(&stage1, &d2, &table.labels, themis_decisions::Combine::And)
            .map(|c| c.breakdown)
            .ok();
        sets.push(RunSet {
            name: name.to_string(),
            class: entry.class,
            sha256: sha.to_string(),
            rows: table.rows() as u64,
            kept: "decisions".into(),
            decisions_sha256: decisions.digest(),
            look: None,
            ledger_entry: String::new(),
            seconds: 0.0,
            replay: serde_json::json!({
                "composed_from": {
                    "flagger": {"run": fr.record.run_id, "decisions_sha256": fd.digest()},
                    "decider": {"run": dr.record.run_id, "decisions_sha256": dd.digest()},
                }
            }),
            timeout_s: [&fr, &dr]
                .iter()
                .filter_map(|r| r.record.sets.iter().find(|x| x.name == *name).and_then(|x| x.timeout_s))
                .max(),
        });
        done.push(Done { entry, table, decisions, stage1: Some(stage1), breakdown });
    }
    let runner = repo::runner(a.runner.as_deref());
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    let dir = RunDir::create(&p.root, &s.name, &date, &a.label)?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let out = (|| -> Result<()> {
        for x in &done {
            write_tdec(&x.decisions, &dir.path.join(format!("decisions/{}.tdec", x.entry.name)))?;
            let st = x.stage1.as_ref().expect("set above");
            write_tdec(st, &dir.path.join(format!("stages/{}/decisions/{}.tdec", f.subject.name, x.entry.name)))?;
        }
        let comps = Some((subject_ref(&f), subject_ref(&d)));
        let score = score_done(&l, &m, &done, comps, false, &[], None)?;
        let stage1 = score_done(&f, &m, &done, None, true, &[], None)?;
        let wcp = if done.iter().any(|x| x.entry.name == "wcp-diag") { "run" } else { "not_run" };
        if wcp == "not_run" {
            notes.push("WCP: not run (--no-wcp)".into());
        }
        let record = RunRecord {
            schema: themis_results::RUN_SCHEMA,
            run_id: dir.id.clone(),
            waf: s.name.clone(),
            label: a.label.clone(),
            runner,
            transport: "composed".into(),
            started: now.clone(),
            finished: now,
            status: crate::run::run_status(false, score.status, &score.degraded_beside()),
            themis_version: themis_core::THEMIS_VERSION.into(),
            themis_commit: crate::COMMIT.into(),
            subject: record_of(p, &l, None),
            components: vec![
                SubjectRecord {
                    host: fr.record.subject.host.clone(),
                    ..record_of(p, &f, Some(&fr.record.subject.url))
                },
                SubjectRecord {
                    host: dr.record.subject.host.clone(),
                    ..record_of(p, &d, Some(&dr.record.subject.url))
                },
            ],
            composed_from: vec![p.rel(&fr.path), p.rel(&dr.path)],
            data_version: m.version.clone(),
            data_manifest_sha256: m.sha256.clone(),
            wcp: wcp.into(),
            allow_dirty: a.allow_dirty,
            sets,
            probes: serde_json::Value::Null,
            environment: environment(&[&l, &f, &d]),
            notes: notes.clone(),
        };
        write_outputs(repo, &dir, &record, &l, &score, Some((f.clone(), &stage1)))?;
        println!("{}", p.rel(&dir.path));
        println!("status: {} (composed)", record.status);
        if let Some(ts) = score.ts() {
            println!("Themis score: {ts:.1}");
        }
        Ok(())
    })();
    if let Err(e) = out {
        let _ = std::fs::remove_dir_all(&dir.path);
        return Err(e);
    }
    Ok(crate::results_repo::after(p, &dir.path, a.no_submit, ExitCode::SUCCESS))
}

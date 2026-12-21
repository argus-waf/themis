//! the results repo's clone - the look door's pull, commit and push, and `themis submit`'s branch and pull request.
//! Nothing here switches the clone's branch or touches its index: a run branch is built in a scratch index

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, ensure};
use themis_core::LookPermit;
use themis_results::{Entry, Ledger, LookRequest, RunDir, RunRecord};

use crate::repo::Places;

const LEDGER: &str = "results/ledger.jsonl";

#[derive(clap::Args, Clone, Debug)]
pub struct SubmitArgs {
    /// the run folder - the newest run in the results repo by default
    #[arg(long)]
    pub run: Option<PathBuf>,
}

fn git_env(dir: &Path, env: &[(&str, &Path)], args: &[&str]) -> Result<String> {
    let mut c = Command::new("git");
    c.arg("-C").arg(dir).args(args).env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().context("running git - is it installed?")?;
    ensure!(o.status.success(), "git {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    Ok(String::from_utf8_lossy(&o.stdout).trim_end().to_string())
}

fn git(dir: &Path, args: &[&str]) -> Result<String> {
    git_env(dir, &[], args)
}

fn rev(dir: &Path, what: &str) -> Result<String> {
    git(dir, &["rev-parse", "--verify", "-q", what])
}

fn has(dir: &Path, object: &str) -> bool {
    git(dir, &["cat-file", "-e", object]).is_ok()
}

/// one themis at a time on a clone - the look door and a submit both read, write and push its state
struct Lock(PathBuf);

impl Lock {
    fn take(root: &Path) -> Result<Lock> {
        let path = PathBuf::from(git(root, &["rev-parse", "--git-path", "themis.lock"])?);
        let path = if path.is_absolute() { path } else { root.join(path) };
        std::fs::OpenOptions::new().write(true).create_new(true).open(&path).with_context(|| {
            format!("another themis is using the results clone - if none is running, delete {}", path.display())
        })?;
        Ok(Lock(path))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// the run ids origin already holds for a WAF, on main or as a run branch - empty when origin can't be reached, and the
/// submit then refuses a clash instead
pub fn taken_ids(root: &Path, waf: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if git(root, &["fetch", "-q", "origin", "main"]).is_err() {
        return out;
    }
    let on_main = git(root, &["ls-tree", "--name-only", &format!("origin/main:results/{waf}")]).unwrap_or_default();
    out.extend(on_main.lines().map(str::to_string));
    let prefix = format!("refs/heads/run/{waf}/");
    let branches = git(root, &["ls-remote", "--heads", "origin", &format!("run/{waf}/*")]).unwrap_or_default();
    out.extend(
        branches
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter_map(|(_, r)| r.strip_prefix(&prefix))
            .map(str::to_string),
    );
    out
}

/// today's folder for a new run, under an id no machine has used yet when a results repo is set up
pub fn new_run_dir(p: &Places, waf: &str, label: &str) -> Result<RunDir> {
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    let taken = if p.clone { taken_ids(&p.root, waf) } else { BTreeSet::new() };
    RunDir::create_except(&p.root, waf, &date, label, &|id| taken.contains(id))
}

/// brings the clone's main up to origin/main. A submitted run folder that origin now holds with the same bytes is
/// cleared first, since git refuses to write over an untracked file even when it matches
pub fn sync(root: &Path) -> Result<()> {
    let _lock = Lock::take(root)?;
    sync_locked(root)
}

fn sync_locked(root: &Path) -> Result<()> {
    let branch = git(root, &["symbolic-ref", "--short", "-q", "HEAD"]).unwrap_or_default();
    ensure!(
        branch == "main",
        "the results clone at {} is on {} - switch it to main",
        root.display(),
        if branch.is_empty() { "a detached head" } else { &branch }
    );
    git(root, &["fetch", "-q", "origin", "main"]).context("fetching the results repo")?;
    let (head, theirs) = (rev(root, "HEAD")?, rev(root, "origin/main")?);
    if head == theirs {
        return Ok(());
    }
    ensure!(
        git(root, &["merge-base", "--is-ancestor", "HEAD", "origin/main"]).is_ok(),
        "the results clone's main holds commits origin/main lacks - push or drop them, then run again"
    );
    let added = git(root, &["diff", "--name-only", "--no-renames", "--diff-filter=A", "HEAD", "origin/main"])?;
    let mut clear = Vec::new();
    for rel in added.lines().filter(|l| !l.is_empty()) {
        let local = root.join(rel);
        if !local.is_file() {
            continue;
        }
        let ours = git(root, &["hash-object", "--", rel])?;
        ensure!(
            ours == rev(root, &format!("origin/main:{rel}"))?,
            "{rel} here differs from the copy on origin/main - move it aside, then run again"
        );
        clear.push(local);
    }
    for local in clear {
        std::fs::remove_file(&local)?;
    }
    git(root, &["merge", "-q", "--ff-only", "origin/main"]).context("fast-forwarding the results clone")?;
    Ok(())
}

/// the look door on a results repo - the ledger is pulled, then the look's line is written, committed and pushed
/// before the set is opened, so two machines can never spend the same look. A push that fails takes the line back out
pub fn look(p: &Places, req: &LookRequest<'_>) -> Result<(Entry, LookPermit)> {
    ensure!(p.clone, "a look needs a results repo - run `themis setup --results-repo <clone>` first");
    let root = &p.root;
    let _lock = Lock::take(root)?;
    sync_locked(root)?;
    ensure!(
        git(root, &["status", "--porcelain", "--", LEDGER])?.is_empty(),
        "{LEDGER} has uncommitted changes in the results clone - a look starts only from the pushed ledger"
    );
    let path = p.ledger();
    let before = std::fs::read(&path).ok();
    let head = rev(root, "HEAD")?;
    let (e, permit) = Ledger::load(&path)?.look(req)?;
    let msg = format!(
        "spent look {} of {} at {} for {}",
        e.look.unwrap_or(0),
        e.max_looks.map_or("-".to_string(), |m| m.to_string()),
        e.set,
        e.subject
    );
    let pushed = git(root, &["add", "--", LEDGER])
        .and_then(|_| git(root, &["commit", "-q", "-m", &msg, "--", LEDGER]))
        .and_then(|_| rev(root, "HEAD"))
        .and_then(|ours| git(root, &["push", "-q", "origin", &format!("{ours}:refs/heads/main")]));
    if let Err(err) = pushed {
        let ours = rev(root, "HEAD")?;
        if ours != head {
            // a push whose answer was lost may still have landed - only origin can say, so with no answer the line stays
            if git(root, &["fetch", "-q", "origin", "main"]).is_err() {
                return Err(err.context(format!(
                    "the look's push may or may not have reached origin, and the set was not opened - run `themis \
                     sync` once origin answers: if it says main holds commits origin lacks, `git -C {} push origin \
                     main` records the look",
                    root.display()
                )));
            }
            if git(root, &["merge-base", "--is-ancestor", &ours, "origin/main"]).is_ok() {
                println!("ledger: look {} reached the results repo", e.look.unwrap_or(0));
                return Ok((e, permit));
            }
        }
        match &before {
            Some(b) => std::fs::write(&path, b)?,
            None => std::fs::remove_file(&path)?,
        }
        git(root, &["reset", "-q", "--soft", &head])?;
        git(root, &["reset", "-q", &head, "--", LEDGER])?;
        return Err(err.context("the look was not spent - the ledger is back as it was"));
    }
    println!("ledger: look {} pushed to the results repo", e.look.unwrap_or(0));
    Ok((e, permit))
}

/// owner/repo of a GitHub remote url
fn github_repo(url: &str) -> Option<String> {
    let u = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = if let Some(r) = u.strip_prefix("git@github.com:") {
        r
    } else {
        let after = u.strip_prefix("https://").or_else(|| u.strip_prefix("ssh://"))?;
        let host_path = after.rsplit_once('@').map_or(after, |(_, h)| h);
        host_path.strip_prefix("github.com/")?
    };
    let parts: Vec<&str> = rest.split('/').collect();
    (parts.len() == 2 && parts.iter().all(|x| !x.is_empty())).then(|| rest.to_string())
}

fn newest(p: &Places) -> Result<PathBuf> {
    let mut best: Option<(String, PathBuf)> = None;
    for run in themis_results::runs(&p.root)? {
        let started = RunDir::open(&run)?.read_record()?.started;
        if best.as_ref().is_none_or(|(s, _)| started > *s) {
            best = Some((started, run));
        }
    }
    best.map(|b| b.1).with_context(|| format!("{} holds no runs", p.results().display()))
}

/// what a submit pushed - the branch, its commit, and the pull request when origin is on GitHub
#[derive(Debug)]
pub struct Submitted {
    pub branch: String,
    pub commit: Option<String>,
    pub pr: Option<String>,
    /// origin/main already holds the folder as it is here, so no branch was needed
    pub merged: bool,
}

/// pushes the run folder to run/<waf>/<run-id> - a new branch from origin/main, or a commit on top of the branch when
/// it is already there, as `themis speed` does after `themis run`. An outside WAF's WAF.toml goes with it. The ledger
/// never rides along: the look door puts every line on main itself, and a branch's older copy would conflict with it
pub fn push_run(p: &Places, run: &Path) -> Result<Submitted> {
    let root = &p.root;
    let _lock = Lock::take(root)?;
    let run = run.canonicalize().with_context(|| format!("{} does not exist", run.display()))?;
    let results = p.results().canonicalize()?;
    ensure!(run.starts_with(&results), "{} is not in the results repo's results/", run.display());
    let dir = RunDir::open(&run)?;
    dir.check_sealed().context("the run folder isn't sealed as Themis left it - nothing unsealed is submitted")?;
    let record = dir.read_record()?;
    let rel = run
        .strip_prefix(root.canonicalize()?)?
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    let branch = format!("run/{}/{}", record.waf, record.run_id);
    git(root, &["fetch", "-q", "origin", "main"]).context("fetching the results repo")?;
    let remote = format!("refs/remotes/origin/{branch}");
    let on_origin = !git(root, &["ls-remote", "--heads", "origin", &branch])?.is_empty();
    if on_origin {
        git(root, &["fetch", "-q", "origin", &format!("+refs/heads/{branch}:{remote}")])?;
    }
    let parent = rev(root, if on_origin { &remote } else { "origin/main" })?;
    if let Ok(theirs) = git(root, &["show", &format!("{parent}:{rel}/run.json")]) {
        let theirs: RunRecord = serde_json::from_str(&theirs).context("origin's run.json for this id")?;
        ensure!(
            theirs.started == record.started && theirs.runner == record.runner,
            "origin already holds another run as {rel} (started {} by {}) - this one is not submitted over it",
            theirs.started,
            theirs.runner
        );
    }
    let index = format!("themis-submit-{}.index", std::process::id());
    let index = PathBuf::from(git(root, &["rev-parse", "--git-path", &index])?);
    let index = if index.is_absolute() { index } else { root.join(index) };
    let env = [("GIT_INDEX_FILE", index.as_path())];
    let built = (|| -> Result<String> {
        git_env(root, &env, &["read-tree", &parent])?;
        git_env(root, &env, &["add", "-A", "-f", "--", &rel])?;
        let waf_toml = format!("results/{}/WAF.toml", record.waf);
        if root.join(&waf_toml).is_file() {
            git_env(root, &env, &["add", "-f", "--", &waf_toml])?;
        }
        git_env(root, &env, &["write-tree"])
    })();
    let _ = std::fs::remove_file(&index);
    let tree = built?;
    let mut s = Submitted { branch: branch.clone(), commit: None, pr: None, merged: false };
    if tree != rev(root, &format!("{parent}^{{tree}}"))? {
        let msg = if !has(root, &format!("{parent}:{rel}/run.json")) {
            format!("added the {} run {}", record.waf, record.run_id)
        } else if !has(root, &format!("{parent}:{rel}/speed/speed.json"))
            && run.join("speed").join("speed.json").exists()
        {
            format!("added speed readings to the {} run {}", record.waf, record.run_id)
        } else {
            format!("updated the {} run {}", record.waf, record.run_id)
        };
        let commit = git(root, &["commit-tree", &tree, "-p", &parent, "-m", &msg])?;
        git(root, &["push", "-q", "origin", &format!("{commit}:refs/heads/{branch}")])
            .context("pushing the run branch")?;
        s.commit = Some(commit);
    } else if !on_origin {
        s.merged = true;
        return Ok(s);
    }
    let Some(slug) = git(root, &["remote", "get-url", "origin"]).ok().as_deref().and_then(github_repo) else {
        println!("origin is not on GitHub - pushed {branch} with no pull request");
        return Ok(s);
    };
    let open = gh(
        root,
        &["pr", "list", "-R", &slug, "--head", &branch, "--state", "open", "--json", "url", "--jq", ".[0].url // \"\""],
    )?;
    s.pr = Some(if open.is_empty() {
        let title = format!("added the {} run {}", record.waf, record.run_id);
        let body = format!("{} - run by {} with themis {}", record.status, record.runner, record.themis_commit);
        gh(
            root,
            &["pr", "create", "-R", &slug, "--base", "main", "--head", &branch, "--title", &title, "--body", &body],
        )?
    } else {
        open
    });
    Ok(s)
}

fn gh(dir: &Path, args: &[&str]) -> Result<String> {
    let o = Command::new("gh")
        .args(args)
        .current_dir(dir)
        .env("GH_PROMPT_DISABLED", "1")
        .output()
        .context("running gh - install the GitHub CLI and sign in")?;
    ensure!(o.status.success(), "gh {} failed: {}", args[..2].join(" "), String::from_utf8_lossy(&o.stderr).trim());
    Ok(String::from_utf8_lossy(&o.stdout).trim().lines().last().unwrap_or_default().to_string())
}

pub fn submit(p: &Places, a: &SubmitArgs) -> Result<ExitCode> {
    if !p.clone {
        println!(
            "no results repo is set up, so runs stay in {} - `themis setup --results-repo <clone>`",
            p.results().display()
        );
        return Ok(if a.run.is_some() { ExitCode::from(1) } else { ExitCode::SUCCESS });
    }
    let run = match &a.run {
        Some(r) if r.is_absolute() => r.clone(),
        Some(r) => std::env::current_dir()?.join(r),
        None => newest(p)?,
    };
    report(&push_run(p, &run)?);
    Ok(ExitCode::SUCCESS)
}

fn report(s: &Submitted) {
    if s.merged {
        println!("submitted: origin/main already holds this run as it is here");
        return;
    }
    let pushed = if s.commit.is_some() { "pushed" } else { "already pushed" };
    match &s.pr {
        Some(pr) => println!("submitted: {pushed} {} - {pr}", s.branch),
        None => println!("submitted: {pushed} {}", s.branch),
    }
}

fn quoted(s: &str) -> String {
    if s.contains(|c: char| c.is_whitespace() || c == '"') { format!("\"{s}\"") } else { s.to_string() }
}

/// the command that submits the run again, exactly as this process was started
pub fn retry_command(p: &Places, run: &Path) -> String {
    let exe = std::env::args().next().unwrap_or_else(|| "themis".into());
    let config =
        std::env::var("THEMIS_CONFIG")
            .ok()
            .filter(|c| !c.is_empty())
            .map(|c| {
                if cfg!(windows) {
                    format!("set THEMIS_CONFIG={c}&& ")
                } else {
                    format!("THEMIS_CONFIG={} ", quoted(&c))
                }
            })
            .unwrap_or_default();
    format!(
        "{config}{} --repo {} submit --run {}",
        quoted(&exe),
        quoted(&p.repo.display().to_string()),
        quoted(&run.display().to_string())
    )
}

/// what `run` and `speed` do last - submit the run folder unless told not to. A failed submit leaves the run as it
/// is and makes the last line the command that retries it
pub fn after(p: &Places, run: &Path, no_submit: bool, code: ExitCode) -> ExitCode {
    if no_submit {
        println!("not submitted (--no-submit)");
        return code;
    }
    if !p.clone {
        println!("not submitted - no results repo is set up, so {} stays here", p.rel(run));
        return code;
    }
    match push_run(p, run) {
        Ok(s) => {
            report(&s);
            code
        }
        Err(e) => {
            eprintln!("submit failed: {e:#}");
            println!("the run is kept here - submit it again with:");
            println!("{}", retry_command(p, run));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use themis_results::RunRecord;

    fn sh(dir: &Path, args: &[&str]) -> String {
        git(dir, args).unwrap()
    }

    /// a bare origin with a main holding an empty ledger, and `n` clones of it
    fn origin_and_clones(name: &str, n: usize) -> (PathBuf, Vec<Places>) {
        let base = std::env::temp_dir().join(format!("themis-results-repo-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let origin = base.join("origin.git");
        sh(&base, &["init", "-q", "--bare", "-b", "main", origin.to_str().unwrap()]);
        let clone = |i: usize| {
            let dir = base.join(format!("clone-{i}"));
            sh(&base, &["clone", "-q", origin.to_str().unwrap(), dir.to_str().unwrap()]);
            sh(&dir, &["config", "user.name", "tester"]);
            sh(&dir, &["config", "user.email", "tester@example.invalid"]);
            sh(&dir, &["checkout", "-q", "-B", "main"]);
            Places { repo: base.join("themis"), root: dir, clone: true }
        };
        let first = clone(0);
        std::fs::create_dir_all(first.results()).unwrap();
        std::fs::write(first.ledger(), "").unwrap();
        sh(&first.root, &["add", "results"]);
        sh(&first.root, &["commit", "-q", "-m", "started the ledger"]);
        sh(&first.root, &["push", "-q", "origin", "main"]);
        let mut all = vec![first];
        for i in 1..n {
            let c = clone(i);
            sh(&c.root, &["reset", "-q", "--hard", "origin/main"]);
            all.push(c);
        }
        (base, all)
    }

    fn ask(version: &str) -> LookRequest<'_> {
        LookRequest {
            set: "budgeted",
            set_sha256: "s",
            max_looks: Some(2),
            subject: "alpha",
            subject_version: version,
            manifest_sha256: "m",
            reason: "a test look",
            runner: "tester",
            run: "",
        }
    }

    fn sealed_run(p: &Places, waf: &str) -> RunDir {
        sealed_at(p, waf, "2026-01-01T00:00:00Z")
    }

    fn sealed_at(p: &Places, waf: &str, started: &str) -> RunDir {
        let dir = RunDir::create(&p.root, waf, "2026-01-01", "check").unwrap();
        let record = RunRecord {
            waf: waf.into(),
            run_id: dir.id.clone(),
            status: "complete".into(),
            started: started.into(),
            ..Default::default()
        };
        dir.write_json("run.json", &record).unwrap();
        dir.write("score.json", b"{}").unwrap();
        dir.seal().unwrap();
        dir
    }

    #[test]
    fn a_look_is_pushed_before_it_counts_and_the_other_machine_sees_it() {
        let (base, c) = origin_and_clones("door", 2);
        let (e, _) = look(&c[0], &ask("v1")).unwrap();
        assert_eq!(e.look, Some(1));
        assert_eq!(sh(&c[0].root, &["rev-parse", "HEAD"]), sh(&c[0].root, &["rev-parse", "origin/main"]));
        let (e, _) = look(&c[1], &ask("v2")).unwrap();
        assert_eq!(e.look, Some(2), "the second machine pulled the first look before writing its own");
        let err = look(&c[0], &ask("v3")).unwrap_err().to_string();
        assert!(err.contains("2 of its 2"), "{err}");
        assert_eq!(Ledger::load(&c[0].ledger()).unwrap().entries.len(), 2);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_refused_push_takes_the_look_back_out() {
        let (base, c) = origin_and_clones("refused", 1);
        let hook = base.join("origin.git").join("hooks").join("pre-receive");
        std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let head = sh(&c[0].root, &["rev-parse", "HEAD"]);
        let err = format!("{:#}", look(&c[0], &ask("v1")).unwrap_err());
        assert!(err.contains("the look was not spent"), "{err}");
        assert_eq!(sh(&c[0].root, &["rev-parse", "HEAD"]), head);
        assert_eq!(std::fs::read_to_string(c[0].ledger()).unwrap(), "");
        assert_eq!(sh(&c[0].root, &["status", "--porcelain"]), "");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_run_goes_to_its_own_branch_and_a_speed_reading_follows_it() {
        let (base, c) = origin_and_clones("submit", 1);
        let p = &c[0];
        let main = sh(&p.root, &["rev-parse", "HEAD"]);
        let dir = sealed_run(p, "alpha");
        std::fs::write(p.results().join("alpha").join("WAF.toml"), "name = \"alpha\"\n").unwrap();
        let s = push_run(p, &dir.path).unwrap();
        let branch = format!("run/alpha/{}", dir.id);
        assert_eq!(s.branch, branch);
        assert!(s.pr.is_none(), "a local origin gets no pull request");
        let on = |what: &str| sh(&p.root, &["ls-remote", "origin", &format!("refs/heads/{what}")]);
        assert!(on(&branch).starts_with(s.commit.as_deref().unwrap()));
        let rel = format!("results/alpha/{}", dir.id);
        let files = sh(&p.root, &["ls-tree", "-r", "--name-only", s.commit.as_deref().unwrap()]);
        assert!(files.contains("results/alpha/WAF.toml"), "{files}");
        assert!(files.contains(&format!("{rel}/run.json")) && files.contains("results/ledger.jsonl"), "{files}");
        assert_eq!(sh(&p.root, &["rev-parse", "HEAD"]), main, "the clone's own branch never moves");
        assert_eq!(
            sh(&p.root, &["log", "-1", "--format=%s", s.commit.as_deref().unwrap()]),
            format!("added the alpha run {}", dir.id)
        );
        dir.write("speed/speed.json", b"{}").unwrap();
        dir.seal().unwrap();
        let again = push_run(p, &dir.path).unwrap();
        let tip = again.commit.unwrap();
        assert_eq!(sh(&p.root, &["rev-parse", &format!("{tip}^")]), s.commit.unwrap());
        assert_eq!(
            sh(&p.root, &["log", "-1", "--format=%s", &tip]),
            format!("added speed readings to the alpha run {}", dir.id)
        );
        assert!(push_run(p, &dir.path).unwrap().commit.is_none(), "nothing new, nothing pushed");
        std::fs::write(dir.path.join("score.json"), b"{\"edited\": 1}").unwrap();
        assert!(push_run(p, &dir.path).unwrap_err().to_string().contains("sealed"));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_merged_run_is_cleared_here_so_the_clone_fast_forwards() {
        let (base, c) = origin_and_clones("sync", 1);
        let p = &c[0];
        let dir = sealed_run(p, "alpha");
        let s = push_run(p, &dir.path).unwrap();
        sh(&p.root, &["push", "-q", "origin", &format!("{}:refs/heads/main", s.commit.unwrap())]);
        sync(&p.root).unwrap();
        assert_eq!(sh(&p.root, &["rev-parse", "HEAD"]), sh(&p.root, &["rev-parse", "origin/main"]));
        assert_eq!(sh(&p.root, &["status", "--porcelain"]), "");
        sh(&p.root, &["push", "-q", "origin", "--delete", &s.branch]);
        assert!(push_run(p, &dir.path).unwrap().merged, "a merged run whose branch is gone needs nothing");
        let other = sealed_run(p, "beta");
        let s = push_run(p, &other.path).unwrap();
        sh(&p.root, &["push", "-q", "origin", &format!("{}:refs/heads/main", s.commit.unwrap())]);
        std::fs::write(other.path.join("score.json"), b"{\"changed\": true}").unwrap();
        let err = sync(&p.root).unwrap_err().to_string();
        assert!(err.contains("differs from the copy on origin/main"), "{err}");
        assert!(other.path.join("run.json").exists(), "nothing is cleared until every file is checked");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn two_machines_never_share_a_run_id() {
        let (base, c) = origin_and_clones("ids", 2);
        let first = sealed_at(&c[0], "alpha", "2026-01-01T00:00:00Z");
        push_run(&c[0], &first.path).unwrap();
        let fresh = new_run_dir(&c[1], "alpha", "check").unwrap();
        assert!(!taken_ids(&c[1].root, "alpha").contains(&fresh.id));
        assert!(taken_ids(&c[1].root, "alpha").contains(&first.id));
        let clash = sealed_at(&c[1], "alpha", "2026-01-01T09:00:00Z");
        assert_eq!(clash.id, first.id);
        let err = push_run(&c[1], &clash.path).unwrap_err().to_string();
        assert!(err.contains("origin already holds another run"), "{err}");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn one_themis_at_a_time_holds_a_clone() {
        let (base, c) = origin_and_clones("lock", 1);
        let held = Lock::take(&c[0].root).unwrap();
        assert!(sync(&c[0].root).unwrap_err().to_string().contains("another themis"));
        drop(held);
        sync(&c[0].root).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_github_remote_names_its_repo() {
        assert_eq!(github_repo("https://github.com/acme/results.git").as_deref(), Some("acme/results"));
        assert_eq!(github_repo("git@github.com:acme/results.git").as_deref(), Some("acme/results"));
        assert_eq!(github_repo("https://x-access-token:t@github.com/acme/results").as_deref(), Some("acme/results"));
        assert_eq!(github_repo("ssh://git@github.com/acme/results.git").as_deref(), Some("acme/results"));
        assert_eq!(github_repo("/srv/git/results.git"), None);
        assert_eq!(github_repo("https://example.com/acme/results"), None);
    }
}

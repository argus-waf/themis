//! themis - the Argus benchmark's command line

mod compare;
mod compose;
mod config;
mod repo;
mod results_repo;
mod run;
mod serve;
mod speed;
mod tools;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

pub const COMMIT: &str = env!("THEMIS_COMMIT");

fn long_version() -> &'static str {
    Box::leak(format!("{} (commit {COMMIT})", themis_core::THEMIS_VERSION).into_boxed_str())
}

#[derive(Parser)]
#[command(name = "themis", version, long_version = long_version(), about = "Themis, the Argus benchmark")]
struct Cli {
    /// the Themis checkout - found from the current folder when left out
    #[arg(long, global = true)]
    repo: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// convert the v10 export into data-1's set files
    Convert {
        #[arg(long, default_value = "data/v10")]
        from: PathBuf,
    },
    /// name this machine's clone of the results repo - runs, the ledger and our own manifests are read and written
    /// there from then on. With no flags it prints where things go
    Setup {
        /// the clone's top folder
        #[arg(long)]
        results_repo: Option<PathBuf>,
        /// owner/repo whose releases carry the data, when it is neither default
        #[arg(long)]
        release: Option<String>,
    },
    /// download data-1 from a release through gh and check every sha256 - argus-waf/themis-results once a results repo
    /// is set up, else argus-waf/themis
    Fetch {
        #[arg(long, default_value = "data-1")]
        tag: String,
        /// owner/repo to download from instead
        #[arg(long)]
        from: Option<String>,
    },
    /// the WCP's diagnosis half, built on this machine with the WCP's own client
    Wcp {
        #[command(subcommand)]
        command: WcpCommand,
    },
    /// create results/<waf>/WAF.toml from its template
    Init {
        #[arg(long)]
        waf: String,
    },
    /// validate one WAF.toml, or with no --waf the whole results folder
    Check {
        #[arg(long)]
        waf: Option<String>,
    },
    /// check the data files, the ledger, and re-score every run from its stored decisions
    Verify {
        /// skip re-scoring the runs
        #[arg(long)]
        data_only: bool,
        /// re-score only these run folders - repeat it for more
        #[arg(long)]
        run: Vec<PathBuf>,
        /// re-score a run without a set whose table isn't on this machine, and say so, instead of failing it
        #[arg(long)]
        skip_missing: bool,
    },
    /// serve themis-origin, the application behind a proxy-mode WAF
    Origin {
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: String,
    },
    /// the start-up probes against a WAF
    Probe(run::Target),
    /// send the sets to a WAF and write its run folder
    Run(run::RunArgs),
    /// time a WAF against a reference on themis-speed-1 and add speed/speed.json to its newest run
    Speed(speed::SpeedArgs),
    /// push a run folder to its own branch in the results repo and open its pull request - `run` and `speed` do it
    /// themselves unless --no-submit
    Submit(results_repo::SubmitArgs),
    /// fast-forward the results repo's clone to origin/main, clearing run folders origin already holds as they are here
    Sync,
    /// re-score a run folder from its stored decisions and rewrite its scores, reports and seal, with a note saying why
    #[command(alias = "score")]
    Rescore(run::RescoreArgs),
    /// write a run's reports, or with --all the comparison (the same as `themis compare`)
    Report {
        #[arg(long)]
        run: Option<PathBuf>,
        #[arg(long)]
        all: bool,
        /// also print the PDF through Edge or Chrome
        #[arg(long)]
        pdf: bool,
        /// the folder --all writes - results/compare by default
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// set the stored runs side by side in the lineup's order - reads results/ only and never sends a request
    Compare(compare::CompareArgs),
    /// rebuild results/index.json and results/LEADERBOARD.md from every run
    Index,
    /// the look ledger
    Ledger {
        #[command(subcommand)]
        command: LedgerCommand,
    },
    /// serve the live cascade - every request to the flagger, the flagged ones to the decider
    Cascade {
        #[arg(long, default_value = "127.0.0.1:9302")]
        listen: String,
        #[arg(long)]
        flagger: String,
        #[arg(long)]
        decider: String,
    },
}

#[derive(Subcommand)]
enum WcpCommand {
    /// build data/wcp/wcp-diag.parquet and check its content digest against data-1's manifest
    Import {
        /// an existing WCP results/datasets folder, instead of downloading
        #[arg(long)]
        from: Option<PathBuf>,
        /// a Python 3.12 interpreter
        #[arg(long)]
        python: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum LedgerCommand {
    /// check the hash chain and print the looks per set
    Verify,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = (|| -> anyhow::Result<ExitCode> {
        let repo = repo::find(cli.repo.as_deref())?;
        if let Command::Setup { results_repo, release } = &cli.command {
            return config::setup(&repo, results_repo.as_deref(), release.as_deref());
        }
        let cfg = config::Config::load()?;
        let places = repo::Places::new(repo.clone(), &cfg)?;
        let p = &places;
        match cli.command {
            Command::Setup { .. } => unreachable!(),
            Command::Convert { from } => tools::convert(&repo, &from),
            Command::Fetch { tag, from } => tools::fetch(&repo, &tag, &cfg.release(from.as_deref())),
            Command::Wcp { command: WcpCommand::Import { from, python } } => tools::wcp_import(&repo, from, python),
            Command::Init { waf } => tools::init(p, &waf),
            Command::Check { waf } => tools::check(p, waf.as_deref()),
            Command::Verify { data_only, run, skip_missing } => tools::verify(p, data_only, &run, skip_missing),
            Command::Origin { listen } => tools::origin(&listen),
            Command::Probe(t) => run::probe(p, &t),
            Command::Run(a) => run::run(p, &a),
            Command::Speed(a) => speed::speed(p, &a),
            Command::Submit(a) => results_repo::submit(p, &a),
            Command::Sync => {
                anyhow::ensure!(p.clone, "no results repo is set up - `themis setup --results-repo <clone>`");
                results_repo::sync(&p.root)?;
                println!("{} is at origin/main", p.root.display());
                Ok(ExitCode::SUCCESS)
            }
            Command::Rescore(a) => run::rescore(p, &a),
            Command::Report { run, all, pdf, out } => tools::report(p, run.as_deref(), all, pdf, out),
            Command::Compare(a) => compare::compare(p, &a),
            Command::Index => tools::index(p),
            Command::Ledger { command: LedgerCommand::Verify } => tools::ledger_verify(p),
            Command::Cascade { listen, flagger, decider } => tools::cascade(&listen, &flagger, &decider),
        }
    })();
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

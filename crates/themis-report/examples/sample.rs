//! writes the sample report from synthetic runs - `cargo run -p themis-report --example sample -- <out.pdf>`

#[path = "../src/sample_runs.rs"]
#[allow(dead_code)]
mod sample_runs;

use themis_report::{PdfOutcome, RunSummary};

fn main() -> anyhow::Result<()> {
    let out = std::env::args().nth(1).unwrap_or_else(|| "themis-sample.pdf".into());
    let runs: Vec<RunSummary> = sample_runs::runs();
    match themis_report::pdf(&runs, std::path::Path::new(&out))? {
        PdfOutcome::Pdf(p) => println!("wrote {}", p.display()),
        PdfOutcome::HtmlOnly(p, why) => println!("wrote {} only - {why}", p.display()),
    }
    Ok(())
}

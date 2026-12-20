//! writes sample reports from synthetic runs - `cargo run -p themis-report --example sample -- <folder>` writes
//! report-sample.pdf (one run) and compare-sample.pdf (ten deciders, a flagger and a pending slot)

#[path = "../src/sample_runs.rs"]
#[allow(dead_code)]
mod sample_runs;

use std::path::Path;

use themis_report::{Comparison, Entry, PdfOutcome, Published, PublishedWaf, RunMeta, RunSummary};

fn entry(run: &RunSummary, waf: &str, group: &str, label: &str) -> Entry {
    Entry {
        waf: waf.into(),
        group: group.into(),
        label: label.into(),
        note: String::new(),
        pinned: None,
        run: Some(run.clone()),
        flags: Vec::new(),
    }
}

fn say(o: PdfOutcome) {
    match o {
        PdfOutcome::Pdf(p) => println!("wrote {}", p.display()),
        PdfOutcome::HtmlOnly(p, why) => println!("wrote {} only - {why}", p.display()),
    }
}

fn main() -> anyhow::Result<()> {
    let _ = RunMeta::default();
    let out = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let out = Path::new(&out);
    std::fs::create_dir_all(out)?;
    let runs: Vec<RunSummary> = sample_runs::runs();
    say(themis_report::report_pdf(&runs[1], &out.join("report-sample.pdf"))?);
    let groups = ["Argus", "Titan", "Hermes", "OWASP CRS", "Partner runs"].map(String::from).to_vec();
    let mut entries = vec![
        entry(&runs[1], "argus", "Argus", "Argus sample"),
        entry(&runs[0], "titan", "Titan", "Titan sample"),
        entry(&runs[3], "hermes", "Hermes", "Hermes sample"),
        entry(&runs[2], "crs-pl1", "OWASP CRS", "CRS PL1 sample"),
        entry(&runs[4], "vendor-x", "Partner runs", "Vendor X sample"),
        entry(&runs[5], "partial", "Partner runs", "Partial sample"),
    ];
    for i in 2..=6 {
        entries.push(entry(&runs[2], &format!("copy-{i}"), "OWASP CRS", &format!("Layout copy {i}")));
    }
    entries.push(Entry { run: None, ..entry(&runs[2], "crs-pl4", "OWASP CRS", "CRS PL4") });
    let published = Published {
        source: "a stand-in table".into(),
        edition: "2025-2026".into(),
        wafs: vec![PublishedWaf { name: "A stand-in product - default".into(), tpr: 90.0, tnr: 95.0, ba: 92.5 }],
        ..Published::default()
    };
    let c = Comparison::new(groups, entries, Some(published), "2026-12-20".into());
    say(themis_report::compare_pdf(&c, &out.join("compare-sample.pdf"))?);
    Ok(())
}

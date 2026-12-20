use std::path::PathBuf;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate sits two folders down")
        .to_path_buf();
    let from = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| root.join("data/v10"));
    let root = std::env::args().nth(2).map(PathBuf::from).unwrap_or(root);
    let t0 = Instant::now();
    let report = themis_data::convert(&from, &root)?;
    for s in &report.sets {
        println!("{}: {} of {} rows, sha256 {} in {} ms", s.name, s.rows, s.rows_in, s.sha256, s.millis);
    }
    println!(
        "manifest {} - sha256 {}, {}, {} - {:?} in all",
        report.manifest_path.display(),
        report.manifest.sha256,
        if report.changed { "changed" } else { "unchanged" },
        if report.pinned { "pinned" } else { "NOT the pinned one" },
        t0.elapsed()
    );
    let t1 = Instant::now();
    let verified = themis_data::verify(&root, &report.manifest)?;
    for s in &verified.sets {
        println!("verify {}: {:?} in {} ms", s.name, s.status, s.millis);
    }
    println!("verify {} in {:?}", if verified.passed() { "passed" } else { "FAILED" }, t1.elapsed());
    Ok(())
}

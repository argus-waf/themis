use std::path::Path;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/v10");
    for (file, name, cols) in [
        ("crawl3-check.parquet", "crawl3-check", vec!["site"]),
        ("gate.parquet", "gate", vec!["pack", "group", "location", "mode"]),
        ("placed-eval.parquet", "placed-eval", vec!["role", "attack_class", "payload_id", "location", "carrier_id"]),
        (
            "wcp_diag_keys.parquet",
            "wcp",
            vec!["test_name", "test_id", "kind", "site", "session", "attack_class", "payload_key"],
        ),
    ] {
        let t0 = Instant::now();
        let t = themis_data::read_table(&dir.join(file), name, &cols)?;
        let (b, a) = t.label_counts();
        println!("{name}: {} rows ({b} benign, {a} attack) in {:?}", t.rows(), t0.elapsed());
    }
    Ok(())
}

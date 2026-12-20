//! times reading, binding and writing the decisions of a set the size of the WCP diagnosis half (541,434 rows) and
//! prints the canonical file's size with bitsets only and with latency
//!
//!     cargo run --release -p themis-decisions --example measure

use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

use arrow_array::{BooleanArray, Float64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use themis_core::{Ids, Policy, SeededRng};
use themis_decisions::{InputDecision, Keep, SetDecisions, SetRef, bind, read_decisions};

const ROWS: usize = 541_434;

fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    println!("{what:<44} {:>9.1} ms", start.elapsed().as_secs_f64() * 1e3);
    out
}

fn main() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("themis-measure-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let names: Vec<String> = (0..ROWS).map(|i| format!("wcp:test-{}:{}", i % 97, i + 1)).collect();
    let ids: Ids = names.iter().map(String::as_str).collect();
    let digest = ids.digest();
    let mut rng = SeededRng::from_seed_str("measure");
    // attacks scattered at random - the WCP keeps them in contiguous files, which compresses better than this
    let labels: Vec<u8> = (0..ROWS).map(|_| u8::from(rng.next_f64() < 0.068)).collect();
    let order = rng.permutation(ROWS);
    let decisions: Vec<InputDecision> = order
        .iter()
        .map(|&row| {
            let row = row as usize;
            let attack = labels[row] == 1;
            let blocked = if attack { rng.next_f64() < 0.97 } else { rng.next_f64() < 0.004 };
            let latency_ms = 0.2 + -(1.0 - rng.next_f64()).ln() * 3.0;
            InputDecision {
                latency_ms: Some((latency_ms * 1000.0).round() / 1000.0),
                ..InputDecision::decided(&names[row], blocked)
            }
        })
        .collect();

    let csv_path = dir.join("decisions.csv");
    let mut w = csv::Writer::from_path(&csv_path)?;
    w.write_record(["id", "blocked", "latency_ms"])?;
    for d in &decisions {
        w.write_record([
            d.id.as_str(),
            if d.blocked == Some(true) { "1" } else { "0" },
            &d.latency_ms.unwrap().to_string(),
        ])?;
    }
    w.flush()?;
    drop(w);

    let parquet_path = dir.join("decisions.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Utf8, false),
        Field::new("blocked", DataType::Boolean, true),
        Field::new("latency_ms", DataType::Float64, true),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from_iter_values(decisions.iter().map(|d| d.id.as_str()))),
            Arc::new(BooleanArray::from(decisions.iter().map(|d| d.blocked).collect::<Vec<_>>())),
            Arc::new(Float64Array::from(decisions.iter().map(|d| d.latency_ms).collect::<Vec<_>>())),
        ],
    )?;
    let mut pw = ArrowWriter::try_new(File::create(&parquet_path)?, schema, None)?;
    pw.write(&batch)?;
    pw.close()?;
    println!(
        "{ROWS} rows - csv {:.1} MB, parquet {:.1} MB\n",
        std::fs::metadata(&csv_path)?.len() as f64 / 1e6,
        std::fs::metadata(&parquet_path)?.len() as f64 / 1e6
    );

    let from_csv = timed("read_decisions csv", || read_decisions(&csv_path))?;
    let from_parquet = timed("read_decisions parquet", || read_decisions(&parquet_path))?;
    assert_eq!(from_csv, from_parquet);
    assert_eq!(from_csv, decisions);

    let sets = [SetRef { name: "wcp", ids: &ids, ids_digest: &digest }];
    let bare = timed("bind, bitsets only", || bind(&from_parquet, &sets, Keep::default()))?;
    let timed_set = timed("bind, with latency", || bind(&from_parquet, &sets, Keep { latency: true, score: false }))?;
    let (bare, with_latency) = (&bare.sets[0], &timed_set.sets[0]);
    timed("ids digest alone", || ids.digest());

    for (what, d) in [("bitsets only", bare), ("with latency", with_latency)] {
        let path = dir.join(format!("wcp-{}.tdec", what.replace(' ', "-")));
        timed(&format!("write .tdec, {what}"), || d.write(&path))?;
        let back = timed(&format!("read .tdec, {what}"), || SetDecisions::read(&path))?;
        assert_eq!(&back, d);
        timed(&format!("digest, {what}"), || d.digest());
        println!("{:<44} {:>9.1} KB", format!(".tdec size, {what}"), std::fs::metadata(&path)?.len() as f64 / 1e3);
    }
    let (blocked, counted) = timed("effective under the default policy", || {
        bare.effective(&labels, &Policy::default(), &Default::default())
    });
    println!("\nblocked {} of {} counted", blocked.count_ones(), counted.count_ones());
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

use std::collections::BTreeMap;
use std::path::PathBuf;

use themis_data::{Manifest, Shortcut};

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate sits two folders down")
        .to_path_buf();
    let path = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| root.join("sets/data-1.toml"));
    let manifest = Manifest::load(&path)?;
    for set in &manifest.sets {
        let before = set.conversion.as_ref().map(|c| c.source_shortcuts.as_slice()).unwrap_or_default();
        if set.shortcuts.is_empty() && before.is_empty() {
            continue;
        }
        let (benign, attacks) = set.labels;
        let mut rows: BTreeMap<(String, String), [Option<&Shortcut>; 2]> = BTreeMap::new();
        for (side, list) in [before, set.shortcuts.as_slice()].into_iter().enumerate() {
            for s in list {
                let feature = serde_json::to_value(s.feature)?.as_str().unwrap_or_default().to_string();
                rows.entry((feature, s.key.clone())).or_default()[side] = Some(s);
            }
        }
        println!("\n## {} - {attacks} attacks, {benign} benign\n", set.name);
        println!("| feature | key | v10 attacks | v10 benign | data-1 attacks | data-1 benign |");
        println!("|---|---|---:|---:|---:|---:|");
        let cell = |s: Option<&Shortcut>| match s {
            Some(s) => {
                let (a, b) = s.shares(attacks, benign);
                (format!("{:.1}%", a * 100.0), format!("{:.1}%", b * 100.0))
            }
            None => ("-".into(), "-".into()),
        };
        for ((feature, key), [v10, data1]) in rows {
            let (va, vb) = cell(v10);
            let (da, db) = cell(data1);
            println!("| {feature} | `{key}` | {va} | {vb} | {da} | {db} |");
        }
    }
    Ok(())
}

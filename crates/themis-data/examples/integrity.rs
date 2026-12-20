use std::path::PathBuf;

use themis_data::integrity::{DIFFS, LOCATIONS};

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate sits two folders down")
        .to_path_buf();
    let from = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| root.join("data/v10"));
    for (stage, report) in themis_data::integrity_stages(&from)? {
        for set in &report.sets {
            println!(
                "\n## {stage} {} - {} placed, {} clean, {} without a carrier, {} without a native",
                set.set, set.placed, set.clean, set.no_carrier, set.no_native
            );
            let used: Vec<_> =
                DIFFS.iter().filter(|d| set.by_location.values().any(|c| c.diffs.contains_key(d))).collect();
            let head: Vec<&str> = used.iter().map(|d| d.as_str()).collect();
            println!("| location | placed | clean | {} |", head.join(" | "));
            println!("|---|---:|---:|{}", "---:|".repeat(used.len()));
            for loc in LOCATIONS {
                let c = &set.by_location[loc];
                let cells: Vec<String> =
                    used.iter().map(|d| c.diffs.get(d).copied().unwrap_or(0).to_string()).collect();
                println!("| {loc} | {} | {} | {} |", c.placed, c.clean, cells.join(" | "));
            }
        }
    }
    let manifest = themis_data::Manifest::load(&root.join("sets/data-1.toml"));
    if let Ok(m) = manifest {
        let files = themis_data::integrity(&root, &m)?;
        for set in &files.sets {
            println!("\nfrom the data-1 files: {} - {} placed, {} clean", set.set, set.placed, set.clean);
        }
    }
    Ok(())
}

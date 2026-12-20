use std::path::PathBuf;

use themis_data::wcp::{ImportOptions, import, import_unpinned};

fn main() -> anyhow::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate sits two folders down")
        .to_path_buf();
    let mut opts = ImportOptions::new(root);
    let mut unpinned = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--from" => opts.from = args.next().map(PathBuf::from),
            "--python" => opts.python = args.next().map(PathBuf::from),
            "--out" => opts.out = args.next().map(PathBuf::from).expect("--out takes a folder"),
            "--unpinned" => unpinned = true,
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    let report = if unpinned { import_unpinned(&opts)? } else { import(&opts)? };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

use std::process::Command;

// only the compiled code counts toward -dirty - a changed doc or result file does not make another binary
const CODE: [&str; 4] = ["crates", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml"];

fn main() {
    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let dirty = Command::new("git")
        .current_dir("../..")
        .args(["status", "--porcelain", "--untracked-files=no", "--"])
        .args(CODE)
        .output()
        .ok()
        .is_some_and(|o| !o.stdout.is_empty());
    let commit = if dirty { format!("{commit}-dirty") } else { commit };
    println!("cargo:rustc-env=THEMIS_COMMIT={commit}");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    // an edit that is never staged leaves the index alone - so watch the code itself too
    for path in CODE {
        println!("cargo:rerun-if-changed=../../{path}");
    }
}

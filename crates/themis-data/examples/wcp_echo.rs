//! the Themis side of tools/wcp-import/echo_test.py
//!
//!     wcp_echo pick FILE N SEED OUT  - N rows of wcp-diag drawn by SEED, half browsing and half attack, ids to OUT
//!     wcp_echo send FILE IDS ADDR    - each row by its id through themis_replay::encode, one connection each

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use themis_core::{ATTACK, SeededRng};
use themis_data::wcp::{GROUPS, WCP_DIAG};
use themis_data::{SetEntry, WireSet, file_sha256, read_wire};

fn load(file: &Path) -> Result<WireSet> {
    let entry = SetEntry {
        name: WCP_DIAG.into(),
        file: "wcp-diag.parquet".into(),
        sha256: file_sha256(file)?,
        rows: 541_434,
        labels: (504_470, 36_964),
        built: true,
        columns: GROUPS.iter().map(|c| c.to_string()).collect(),
        ..SetEntry::default()
    };
    read_wire(file, &entry, None)
}

fn pick(set: &WireSet, n: usize, seed: &str) -> Vec<usize> {
    let mut rng = SeededRng::from_seed_str(seed);
    let mut out = Vec::with_capacity(n);
    for want in [false, true] {
        let mut rows: Vec<usize> = (0..set.rows()).filter(|&i| (set.table.labels[i] == ATTACK) == want).collect();
        rng.shuffle(&mut rows);
        out.extend(rows.into_iter().take(n / 2));
    }
    out.sort_unstable();
    out
}

fn answer(stream: &mut TcpStream) -> Result<()> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    ensure!(got.starts_with(b"HTTP/1.1 200"), "the echo server did not answer 200");
    Ok(())
}

fn send(set: &WireSet, ids: &[String], addr: &str) -> Result<()> {
    let at = set.table.ids.positions()?;
    let mut out = Vec::new();
    for id in ids {
        let &i = at.get(id.as_str()).with_context(|| format!("{id} is not in wcp-diag"))?;
        out.clear();
        themis_replay::encode(&set.requests.get(i as usize), addr.as_bytes(), &mut out)?;
        let mut stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.write_all(&out)?;
        answer(&mut stream)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["pick", file, n, seed, out] => {
            let set = load(Path::new(file))?;
            let rows = pick(&set, n.parse()?, seed);
            let text: String = rows.iter().map(|&i| format!("{}\n", set.table.ids.get(i))).collect();
            std::fs::write(out, text)?;
        }
        ["send", file, ids, addr] => {
            let set = load(Path::new(file))?;
            let ids: Vec<String> = std::fs::read_to_string(ids)?.lines().map(str::to_string).collect();
            send(&set, &ids, addr)?;
        }
        _ => bail!("usage: wcp_echo pick FILE N SEED OUT | wcp_echo send FILE IDS ADDR"),
    }
    Ok(())
}

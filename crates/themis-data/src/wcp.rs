//! The WCP's diagnosis half and the speed suite, built on each machine from open-appsec's own data.
//!
//! [`import`] makes a Python 3.12 venv holding the WCP's pinned client, gets the WCP's datasets (a folder already on
//! disk, or open-appsec's two archives, downloaded), runs `tools/wcp-import/wcp_import.py build`, and writes
//! `wcp-diag` and `themis-speed-1` in wire-1. Themis never ships these rows, so every machine builds its own copy and
//! proves it identical through the content digest pinned in the set's manifest entry.
//!
//! **The content digest** of a set is sha256 over its rows in file order, each row fed as
//! `u64-le(len(id)) ‖ id ‖ label ‖ request_digest`: the id's UTF-8 bytes after their length as a little-endian u64,
//! the label as one byte (0 benign, 1 attack), then the 32 bytes of [`themis_core::request_digest`] of the request as
//! stored. It reads only what the rows hold, never the file's bytes, so a different parquet encoding cannot move it.
//! wcp-diag's file order is by test_name, compared as bytes, then by test_id; themis-speed-1's is its key list's.
//!
//! The intermediate stream between the importer and this module is [`ROWS_MAGIC`], then per row: the label byte, the
//! id, method and target, a u32-le header count, each header's name and value, the body, then the grouping columns in
//! [`GROUPS`] order - every string a u32-le length and its bytes, `u32::MAX` for a null - and at the end a 0xff byte
//! and the row count as a u64-le.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use themis_core::{ATTACK, BENIGN, Ids, Label, Request, Requests, request_digest};

use crate::convert::DATA_VERSION;
use crate::manifest::{Manifest, SetEntry};
use crate::table::read_table;
use crate::wire::{Group, Values, WireBatch, write_batch};

pub const WCP_DIAG: &str = "wcp-diag";
pub const SPEED_SUITE: &str = "themis-speed-1";

/// the stream tools/wcp-import writes, and its version
pub const ROWS_MAGIC: &[u8] = b"themis-wcp-rows-1\n";

/// the grouping columns the importer writes after each request, in this order - method is the wire column's
pub const GROUPS: [&str; 9] =
    ["test_name", "test_id", "kind", "site", "session", "category", "attack_class", "payload_key", "method"];

pub const PYTHON: &str = "3.12";
pub const TOOL_DIR: &str = "tools/wcp-import";
pub const SCRIPT: &str = "wcp_import.py";
pub const SPEED_KEYS: &str = "speed-1.keys";

/// v10's copy of the diagnosis half's keys - when the file is present, import checks the built rows against it
pub const V10_KEYS: &str = "v10/wcp_diag_keys.parquet";

const ROW_END: u8 = 0xff;
const NULL: u32 = u32::MAX;

/// what `themis wcp import` takes
#[derive(Clone, Debug)]
pub struct ImportOptions {
    /// the Themis checkout - tools/wcp-import and sets/data-1.toml are read from it
    pub root: PathBuf,
    /// a WCP results/datasets folder already on disk - Legitimate/ and Malicious/ - instead of downloading
    pub from: Option<PathBuf>,
    /// a Python 3.12 to make the venv from, instead of looking for one
    pub python: Option<PathBuf>,
    /// the data folder - the venv, the downloads and both sets go under its wcp/ and the speed suite beside it
    pub out: PathBuf,
}

impl ImportOptions {
    pub fn new(root: impl Into<PathBuf>) -> ImportOptions {
        let root = root.into();
        ImportOptions { out: root.join("data"), root, from: None, python: None }
    }
}

/// a row the WCP gets no answer for, left out of every denominator
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unanswerable {
    pub kind: String,
    pub reason: String,
    pub rows: u64,
}

/// one built set
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BuiltSet {
    pub name: String,
    pub path: PathBuf,
    pub rows: u64,
    /// (benign, attack)
    pub labels: (u64, u64),
    pub sha256: String,
    pub content_sha256: String,
    pub ids_sha256: String,
    pub requests_sha256: String,
    /// whether the content digest is the manifest's - false only while the manifest pins none
    pub pinned: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportReport {
    pub python: String,
    pub packages: BTreeMap<String, Option<String>>,
    pub datasets: PathBuf,
    pub files_checked: u64,
    pub unanswerable: Vec<Unanswerable>,
    pub wcp_diag: BuiltSet,
    pub speed: BuiltSet,
    /// rows checked against v10's wcp_diag_keys, when that file is present
    pub keys_checked: Option<u64>,
    pub millis: u64,
}

/// the content digest - see the module doc
pub fn content_digest(ids: &Ids, labels: &[Label], requests: &Requests) -> String {
    let mut h = Sha256::new();
    for (i, id) in ids.iter().enumerate() {
        h.update((id.len() as u64).to_le_bytes());
        h.update(id.as_bytes());
        h.update([labels[i]]);
        h.update(request_digest(&requests.get(i)));
    }
    hex::encode(h.finalize())
}

/// the interpreter inside a venv
pub fn venv_python(venv: &Path) -> PathBuf {
    if cfg!(windows) { venv.join("Scripts").join("python.exe") } else { venv.join("bin").join("python") }
}

fn probe(program: &Path, pre: &[&str]) -> Option<(String, PathBuf)> {
    let out = Command::new(program)
        .args(pre)
        .args(["-I", "-c", "import sys; print('%d.%d' % sys.version_info[:2]); print(sys.executable)"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut lines = text.lines();
    let version = lines.next()?.trim().to_string();
    let exe = PathBuf::from(lines.next()?.trim());
    Some((version, exe))
}

/// a Python 3.12 - the one named, else `py -3.12` on Windows, else python3.12 - refusing any other version
pub fn find_python(named: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = named {
        return match probe(p, &[]) {
            Some((v, exe)) if v == PYTHON => Ok(exe),
            Some((v, _)) => bail!("{} is Python {v} - the WCP import needs exactly {PYTHON}", p.display()),
            None => bail!("{} does not run as a Python interpreter", p.display()),
        };
    }
    let mut tries: Vec<(&str, Vec<&str>)> = Vec::new();
    if cfg!(windows) {
        tries.push(("py", vec!["-3.12"]));
        tries.push(("python3.12", vec![]));
        tries.push(("python", vec![]));
    } else {
        tries.push(("python3.12", vec![]));
        tries.push(("python3", vec![]));
    }
    let mut seen = Vec::new();
    for (program, pre) in &tries {
        match probe(Path::new(program), pre) {
            Some((v, exe)) if v == PYTHON => return Ok(exe),
            Some((v, _)) => seen.push(format!("{program} is {v}")),
            None => {}
        }
    }
    let seen = if seen.is_empty() { "none was found".to_string() } else { seen.join(", ") };
    bail!("no Python {PYTHON} ({seen}) - install it, or name one with --python")
}

#[derive(Debug, Deserialize)]
struct Environment {
    python: String,
    packages: BTreeMap<String, Option<String>>,
    problems: Vec<String>,
}

fn run_json<T: for<'de> Deserialize<'de>>(cmd: &mut Command, what: &str) -> Result<T> {
    let out = cmd.stdin(Stdio::null()).stderr(Stdio::inherit()).output().with_context(|| format!("running {what}"))?;
    ensure!(out.status.success(), "{what} failed ({})", out.status);
    let text = String::from_utf8(out.stdout).with_context(|| format!("{what} printed bytes that are not utf-8"))?;
    let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or_default();
    serde_json::from_str(last).with_context(|| format!("reading {what}'s answer"))
}

fn environment(python: &Path, script: &Path) -> Result<Environment> {
    run_json(Command::new(python).arg("-I").arg(script).arg("env"), "the importer's env check")
}

/// data/wcp/venv with the WCP's pinned client - made from `base` when missing or wrong, then checked
fn ensure_venv(base: &Path, venv: &Path, tool: &Path) -> Result<Environment> {
    let script = tool.join(SCRIPT);
    let python = venv_python(venv);
    if python.exists()
        && let Ok(env) = environment(&python, &script)
        && env.problems.is_empty()
    {
        return Ok(env);
    }
    eprintln!("making the WCP client's venv in {}", venv.display());
    let status = Command::new(base)
        .args(["-I", "-m", "venv", "--clear"])
        .arg(venv)
        .status()
        .with_context(|| format!("running {} -m venv", base.display()))?;
    ensure!(status.success(), "making the venv failed ({status})");
    let status = Command::new(&python)
        .args(["-I", "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--no-deps"])
        .args(["--only-binary", ":all:", "-r"])
        .arg(tool.join("requirements.txt"))
        .status()
        .context("running pip in the venv")?;
    ensure!(status.success(), "installing the WCP client's pins failed ({status})");
    let env = environment(&python, &script)?;
    ensure!(env.problems.is_empty(), "the venv is not the WCP's client: {}", env.problems.join("; "));
    Ok(env)
}

#[derive(Debug, Deserialize)]
struct BuildReport {
    files_checked: u64,
    unanswerable: Vec<Unanswerable>,
}

fn take<R: Read>(r: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).context("the row stream ends early")?;
    Ok(buf)
}

fn u32le<R: Read>(r: &mut R) -> Result<u32> {
    Ok(u32::from_le_bytes(take(r, 4)?.try_into().expect("four bytes")))
}

fn field<R: Read>(r: &mut R) -> Result<Option<Vec<u8>>> {
    match u32le(r)? {
        NULL => Ok(None),
        n => Ok(Some(take(r, n as usize)?)),
    }
}

fn bytes<R: Read>(r: &mut R, what: &str) -> Result<Vec<u8>> {
    field(r)?.with_context(|| format!("a row's {what} is null"))
}

fn text<R: Read>(r: &mut R, what: &str) -> Result<Option<String>> {
    field(r)?.map(|b| String::from_utf8(b).with_context(|| format!("a row's {what} is not utf-8"))).transpose()
}

/// the importer's row stream as a batch and its grouping columns - test_id as int32, the rest as text, method left to
/// the wire column. Refuses rows out of (test_name, test_id) order
pub fn read_rows(path: &Path) -> Result<(WireBatch, Vec<Group>)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut r = BufReader::with_capacity(1 << 20, file);
    ensure!(take(&mut r, ROWS_MAGIC.len())? == ROWS_MAGIC, "{} is not a themis-wcp-rows-1 stream", path.display());
    let mut batch = WireBatch::new();
    let mut texts: Vec<Vec<Option<String>>> = vec![Vec::new(); GROUPS.len()];
    let mut test_ids: Vec<Option<i32>> = Vec::new();
    let mut last: Option<(String, i32)> = None;
    loop {
        let tag = take(&mut r, 1)?[0];
        if tag == ROW_END {
            let n = u64::from_le_bytes(take(&mut r, 8)?.try_into().expect("eight bytes"));
            ensure!(n == batch.len() as u64, "the stream says {n} rows and holds {}", batch.len());
            ensure!(r.read(&mut [0u8])? == 0, "the stream goes on past its end");
            break;
        }
        let label: Label = match tag {
            0 => BENIGN,
            1 => ATTACK,
            other => bail!("row {}: the label byte is {other}", batch.len()),
        };
        let id = text(&mut r, "id")?.context("a row has no id")?;
        let method = text(&mut r, "method")?.context("a row has no method")?;
        let target = bytes(&mut r, "target")?;
        let count = u32le(&mut r)?;
        let mut request = Request::new(method, target);
        for _ in 0..count {
            let name = bytes(&mut r, "header name")?;
            let value = bytes(&mut r, "header value")?;
            request.headers.push((name, value));
        }
        request.body = bytes(&mut r, "body")?;
        let mut groups = Vec::with_capacity(GROUPS.len());
        for g in GROUPS {
            groups.push(text(&mut r, g)?);
        }
        let name = groups[0].clone().with_context(|| format!("{id} has no test_name"))?;
        let test_id: i32 = groups[1].as_deref().with_context(|| format!("{id} has no test_id"))?.parse()?;
        ensure!(id == format!("wcp:{name}:{test_id}"), "row {}: the id is not wcp:<test_name>:<test_id>", batch.len());
        ensure!(
            groups[8].as_deref() == Some(request.method.as_str()),
            "{id}: the method column is not the request's method"
        );
        if let Some((n, t)) = &last {
            ensure!((n.as_bytes(), *t) < (name.as_bytes(), test_id), "{id} is out of (test_name, test_id) order");
        }
        last = Some((name, test_id));
        batch.push(&id, &request.as_ref(), label);
        test_ids.push(Some(test_id));
        for (k, v) in groups.into_iter().enumerate() {
            texts[k].push(v);
        }
    }
    let mut groups = Vec::with_capacity(GROUPS.len() - 1);
    for (k, name) in GROUPS.iter().enumerate() {
        match *name {
            "method" => {}
            "test_id" => groups.push(Group::int(*name, std::mem::take(&mut test_ids))),
            _ => groups.push(Group { name: name.to_string(), values: Values::Text(std::mem::take(&mut texts[k])) }),
        }
    }
    Ok((batch, groups))
}

/// the built rows against v10's wcp_diag_keys - the same ids in the same order, labels and every grouping column
pub fn check_keys(keys: &Path, batch: &WireBatch, groups: &[Group]) -> Result<u64> {
    let table = read_table(keys, WCP_DIAG, &GROUPS)?;
    ensure!(table.rows() == batch.len(), "{} keys and {} built rows", table.rows(), batch.len());
    if let Some(i) = (0..batch.len()).find(|&i| table.ids.get(i) != batch.ids.get(i)) {
        bail!("row {i}: the built id differs from wcp_diag_keys's");
    }
    ensure!(table.labels == batch.labels, "the labels differ from wcp_diag_keys's");
    for name in GROUPS {
        let keyed = table.column(name).with_context(|| format!("wcp_diag_keys has no {name}"))?;
        let built = if name == "method" {
            themis_core::Column::from_values("method", batch.requests.iter().map(|r| Some(r.method)))
        } else {
            groups.iter().find(|g| g.name == name).expect("every grouping column is built").to_column()
        };
        if let Some(i) = (0..batch.len()).find(|&i| keyed.get(i) != built.get(i)) {
            bail!("row {i} ({}): {name} differs from wcp_diag_keys's", batch.ids.get(i));
        }
    }
    Ok(batch.len() as u64)
}

fn label_counts(labels: &[Label]) -> (u64, u64) {
    let attack = labels.iter().filter(|&&l| l == ATTACK).count() as u64;
    (labels.len() as u64 - attack, attack)
}

/// checks a built batch against its manifest entry and writes it - a content digest the entry pins must match before
/// a byte is written, and the file must then hash to the entry's sha256
fn write_checked(
    path: &Path,
    entry: &SetEntry,
    batch: &WireBatch,
    groups: &[Group],
    accept_unpinned: bool,
) -> Result<BuiltSet> {
    let content = content_digest(&batch.ids, &batch.labels, &batch.requests);
    let labels = label_counts(&batch.labels);
    let pinned = !entry.content_sha256.is_empty();
    if pinned {
        ensure!(
            content == entry.content_sha256,
            "{}: the built rows digest to {content} and data-1 pins {} - a download was cut short, the WCP's files \
             changed, or the client is not the pinned one. Nothing was written",
            entry.name,
            entry.content_sha256
        );
    } else {
        ensure!(accept_unpinned, "{}: the manifest pins no content digest", entry.name);
    }
    ensure!(
        batch.len() as u64 == entry.rows && labels == entry.labels,
        "{}: built {} rows ({} benign, {} attack) where the manifest counts {} ({}, {})",
        entry.name,
        batch.len(),
        labels.0,
        labels.1,
        entry.rows,
        entry.labels.0,
        entry.labels.1
    );
    let sha256 = write_batch(path, &entry.name, DATA_VERSION, batch, groups)?;
    if pinned && !entry.sha256.is_empty() && sha256 != entry.sha256 {
        bail!(
            "{}: the rows match data-1 but {} hashes to {sha256}, not {} - this build's parquet writer differs",
            entry.name,
            path.display(),
            entry.sha256
        );
    }
    Ok(BuiltSet {
        name: entry.name.clone(),
        path: path.to_path_buf(),
        rows: batch.len() as u64,
        labels,
        sha256,
        content_sha256: content,
        ids_sha256: batch.ids.digest(),
        requests_sha256: batch.requests.digest(),
        pinned,
    })
}

/// a speed suite's frozen key list - one `<id> <kind>` per line, in the suite's order
pub fn read_suite_keys(path: &Path) -> Result<Vec<(String, String)>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (id, kind) = l.split_once(' ').with_context(|| format!("{}: a line without a kind", path.display()))?;
            ensure!(kind == "browsing" || kind == "attack", "{}: the kind {kind:?} is unknown", path.display());
            Ok((id.to_string(), kind.to_string()))
        })
        .collect()
}

/// the speed suite's rows drawn from a set by their ids, in the key list's order, with a kind column
pub fn speed_batch(set: &WireBatch, keys: &[(String, String)]) -> Result<(WireBatch, Vec<Group>)> {
    let at = set.ids.positions()?;
    let mut rows = Vec::with_capacity(keys.len());
    for (id, kind) in keys {
        let &i = at.get(id.as_str()).with_context(|| format!("the speed suite's key {id} is not in the set"))?;
        let attack = set.labels[i as usize] == ATTACK;
        ensure!(attack == (kind == "attack"), "{id}: the key list's kind {kind} disagrees with the row's label");
        rows.push(i as usize);
    }
    let batch = set.take(&rows);
    let kinds = Group::text("kind", keys.iter().map(|(_, k)| Some(k.clone())));
    Ok((batch, vec![kinds]))
}

/// an entry's file under the out folder - the manifest names it under data/
fn under(opts: &ImportOptions, entry: &SetEntry) -> Result<PathBuf> {
    let rest = entry.file.strip_prefix("data/").with_context(|| format!("{} is not under data/", entry.file))?;
    let relative = SetEntry { file: rest.to_string(), ..SetEntry::default() };
    relative.path(&opts.out)
}

fn entry<'a>(manifest: &'a Manifest, name: &str) -> Result<&'a SetEntry> {
    manifest.set(name).with_context(|| format!("sets/{DATA_VERSION}.toml has no {name} entry"))
}

/// builds wcp-diag and themis-speed-1 - see the module doc. Refuses a Python other than 3.12, a client other than
/// the pinned one, a dataset file that differs from tools/wcp-import/files.sha256, and rows whose content digest is
/// not the manifest's
pub fn import(opts: &ImportOptions) -> Result<ImportReport> {
    import_with(opts, false)
}

/// import, writing the sets even while the manifest pins no content digest - for pinning one
pub fn import_unpinned(opts: &ImportOptions) -> Result<ImportReport> {
    import_with(opts, true)
}

fn import_with(opts: &ImportOptions, accept_unpinned: bool) -> Result<ImportReport> {
    let t0 = Instant::now();
    let manifest = Manifest::load(&opts.root.join("sets").join(format!("{DATA_VERSION}.toml")))?;
    let diag_entry = entry(&manifest, WCP_DIAG)?;
    let speed_entry = entry(&manifest, SPEED_SUITE)?;
    let tool = opts.root.join(TOOL_DIR);
    let script = tool.join(SCRIPT);
    ensure!(script.is_file(), "{} is missing - run themis from the Themis checkout", script.display());
    let wcp = opts.out.join("wcp");
    fs::create_dir_all(&wcp).with_context(|| format!("creating {}", wcp.display()))?;
    let base = find_python(opts.python.as_deref())?;
    let env = ensure_venv(&base, &wcp.join("venv"), &tool)?;
    let python = venv_python(&wcp.join("venv"));
    let datasets = match &opts.from {
        Some(dir) => dir.clone(),
        None => {
            let dir = wcp.join("datasets");
            let status = Command::new(&python)
                .arg("-I")
                .arg(&script)
                .arg("fetch")
                .arg("--to")
                .arg(&dir)
                .status()
                .context("running the importer's fetch")?;
            ensure!(status.success(), "fetching the WCP's data failed ({status})");
            dir
        }
    };
    let rows_path = wcp.join("rows.bin");
    let report_path = wcp.join("import.json");
    fs::remove_file(&report_path)
        .or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })?;
    let status = Command::new(&python)
        .arg("-I")
        .arg(&script)
        .arg("build")
        .arg("--datasets")
        .arg(&datasets)
        .arg("--out")
        .arg(&rows_path)
        .arg("--report")
        .arg(&report_path)
        .stdin(Stdio::null())
        .status()
        .context("running the importer's build")?;
    ensure!(status.success(), "the importer's build failed ({status})");
    let built: BuildReport = serde_json::from_slice(&fs::read(&report_path)?).context("reading import.json")?;
    let read = read_rows(&rows_path);
    fs::remove_file(&rows_path).with_context(|| format!("removing {}", rows_path.display()))?;
    let (batch, groups) = read?;
    let keys = opts.out.join(V10_KEYS);
    let keys_checked = if keys.is_file() { Some(check_keys(&keys, &batch, &groups)?) } else { None };
    let wcp_diag = write_checked(&under(opts, diag_entry)?, diag_entry, &batch, &groups, accept_unpinned)?;
    let suite_keys = read_suite_keys(&tool.join(SPEED_KEYS))?;
    let (speed_rows, speed_groups) = speed_batch(&batch, &suite_keys)?;
    let speed = write_checked(&under(opts, speed_entry)?, speed_entry, &speed_rows, &speed_groups, accept_unpinned)?;
    Ok(ImportReport {
        python: env.python,
        packages: env.packages,
        datasets,
        files_checked: built.files_checked,
        unanswerable: built.unanswerable,
        wcp_diag,
        speed,
        keys_checked,
        millis: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tests::temp_dir;
    use themis_core::SetClass;

    struct Row<'a> {
        label: u8,
        name: &'a str,
        test_id: i32,
        method: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
        site: Option<&'a str>,
    }

    fn put(out: &mut Vec<u8>, data: Option<&[u8]>) {
        match data {
            None => out.extend_from_slice(&NULL.to_le_bytes()),
            Some(d) => {
                out.extend_from_slice(&(d.len() as u32).to_le_bytes());
                out.extend_from_slice(d);
            }
        }
    }

    fn stream(rows: &[Row<'_>]) -> Vec<u8> {
        let mut out = ROWS_MAGIC.to_vec();
        for r in rows {
            out.push(r.label);
            put(&mut out, Some(format!("wcp:{}:{}", r.name, r.test_id).as_bytes()));
            put(&mut out, Some(r.method.as_bytes()));
            put(&mut out, Some(b"/a?q=probe-value-1"));
            out.extend_from_slice(&(r.headers.len() as u32).to_le_bytes());
            for (n, v) in r.headers {
                put(&mut out, Some(n.as_bytes()));
                put(&mut out, Some(v.as_bytes()));
            }
            put(&mut out, Some(r.body));
            let kind = if r.label == 1 { "attack" } else { "browsing" };
            let test_id = r.test_id.to_string();
            let groups: [Option<&str>; 9] = [
                Some(r.name),
                Some(&test_id),
                Some(kind),
                r.site,
                Some(r.name),
                Some("c"),
                (r.label == 1).then_some(r.name),
                (r.label == 1).then_some("k1"),
                Some(r.method),
            ];
            for g in groups {
                put(&mut out, g.map(str::as_bytes));
            }
        }
        out.push(ROW_END);
        out.extend_from_slice(&(rows.len() as u64).to_le_bytes());
        out
    }

    fn rows() -> Vec<Row<'static>> {
        vec![
            Row {
                label: 0,
                name: "browsing_a",
                test_id: 1,
                method: "GET",
                headers: &[("User-Agent", "probe"), ("Accept", "*/*")],
                body: b"",
                site: Some("s1"),
            },
            Row {
                label: 0,
                name: "browsing_a",
                test_id: 3,
                method: "POST",
                headers: &[("Content-Type", "text/plain")],
                body: b"probe-value-2",
                site: Some("s1"),
            },
            Row { label: 1, name: "cls", test_id: 2, method: "GET", headers: &[], body: b"", site: None },
        ]
    }

    fn write(dir: &Path, data: &[u8]) -> PathBuf {
        let path = dir.join("rows.bin");
        fs::write(&path, data).unwrap();
        path
    }

    #[test]
    fn reads_the_row_stream() {
        let dir = temp_dir("wcp-rows");
        let (batch, groups) = read_rows(&write(&dir, &stream(&rows()))).unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.ids.iter().collect::<Vec<_>>(), ["wcp:browsing_a:1", "wcp:browsing_a:3", "wcp:cls:2"]);
        assert_eq!(batch.labels, vec![BENIGN, BENIGN, ATTACK]);
        let post = batch.requests.get(1);
        assert_eq!((post.method, post.body, post.header_count()), ("POST", b"probe-value-2".as_slice(), 1));
        let names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, &GROUPS[..8]);
        assert_eq!(groups[1].values, Values::Int(vec![Some(1), Some(3), Some(2)]));
        assert_eq!(groups[3].values, Values::Text(vec![Some("s1".into()), Some("s1".into()), None]));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_broken_stream() {
        let dir = temp_dir("wcp-broken");
        let good = stream(&rows());
        let mut swapped = rows();
        swapped.swap(0, 1);
        let mut short = good.clone();
        short.truncate(good.len() - 3);
        let mut count = good.clone();
        let at = count.len() - 8;
        count[at] = 9;
        let mut label = good.clone();
        label[ROWS_MAGIC.len()] = 7;
        for bad in [stream(&swapped), short, count, label, b"not a stream".to_vec()] {
            assert!(read_rows(&write(&dir, &bad)).is_err());
        }
        let mut wrong_method = rows();
        wrong_method[0].method = "HEAD";
        let mut data = stream(&wrong_method);
        let at = data.windows(4).rposition(|w| w == b"HEAD").unwrap();
        data[at..at + 4].copy_from_slice(b"GETX");
        assert!(read_rows(&write(&dir, &data)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_content_digest_is_the_documented_one() {
        let dir = temp_dir("wcp-digest");
        let (batch, _) = read_rows(&write(&dir, &stream(&rows()))).unwrap();
        let mut h = Sha256::new();
        for i in 0..batch.len() {
            let id = batch.ids.get(i);
            h.update((id.len() as u64).to_le_bytes());
            h.update(id.as_bytes());
            h.update([batch.labels[i]]);
            h.update(request_digest(&batch.requests.get(i)));
        }
        let digest = content_digest(&batch.ids, &batch.labels, &batch.requests);
        assert_eq!(digest, hex::encode(h.finalize()));
        let mut flipped = batch.labels.clone();
        flipped[0] = ATTACK;
        assert_ne!(content_digest(&batch.ids, &flipped, &batch.requests), digest);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn entry(name: &str, file: &str, batch: &WireBatch, content: &str) -> SetEntry {
        let (b, a) = label_counts(&batch.labels);
        SetEntry {
            name: name.into(),
            file: file.into(),
            rows: batch.len() as u64,
            labels: (b, a),
            class: SetClass::Open,
            external: true,
            content_sha256: content.into(),
            columns: GROUPS.iter().map(|c| c.to_string()).collect(),
            ..SetEntry::default()
        }
    }

    #[test]
    fn writes_only_rows_that_reach_the_pin() {
        let dir = temp_dir("wcp-pin");
        let (batch, groups) = read_rows(&write(&dir, &stream(&rows()))).unwrap();
        let path = dir.join("data/wcp/wcp-diag.parquet");
        let unpinned = entry(WCP_DIAG, "data/wcp/wcp-diag.parquet", &batch, "");
        assert!(write_checked(&path, &unpinned, &batch, &groups, false).is_err());
        let built = write_checked(&path, &unpinned, &batch, &groups, true).unwrap();
        assert!(!built.pinned);
        let wrong = entry(WCP_DIAG, "data/wcp/wcp-diag.parquet", &batch, &"0".repeat(64));
        fs::remove_file(&path).unwrap();
        assert!(write_checked(&path, &wrong, &batch, &groups, false).is_err());
        assert!(!path.exists());
        let mut pinned = entry(WCP_DIAG, "data/wcp/wcp-diag.parquet", &batch, &built.content_sha256);
        pinned.sha256 = built.sha256.clone();
        pinned.built = true;
        let again = write_checked(&path, &pinned, &batch, &groups, false).unwrap();
        assert_eq!((again.sha256, again.pinned), (built.sha256.clone(), true));
        let set = crate::wire::read_wire(&path, &pinned, None).unwrap();
        assert_eq!(content_digest(&set.table.ids, &set.table.labels, &set.requests), built.content_sha256);
        assert_eq!(set.table.column("method").unwrap().get(1), Some("POST"));
        pinned.sha256 = "1".repeat(64);
        assert!(write_checked(&path, &pinned, &batch, &groups, false).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn draws_the_speed_suite_by_its_keys() {
        let dir = temp_dir("wcp-speed");
        let (batch, _) = read_rows(&write(&dir, &stream(&rows()))).unwrap();
        let keys_path = dir.join("speed.keys");
        fs::write(&keys_path, "wcp:cls:2 attack\nwcp:browsing_a:1 browsing\n").unwrap();
        let keys = read_suite_keys(&keys_path).unwrap();
        let (suite, groups) = speed_batch(&batch, &keys).unwrap();
        assert_eq!(suite.ids.iter().collect::<Vec<_>>(), ["wcp:cls:2", "wcp:browsing_a:1"]);
        assert_eq!(groups[0].values, Values::Text(vec![Some("attack".into()), Some("browsing".into())]));
        let wrong_kind = vec![("wcp:cls:2".to_string(), "browsing".to_string())];
        assert!(speed_batch(&batch, &wrong_kind).is_err());
        let missing = vec![("wcp:cls:9".to_string(), "attack".to_string())];
        assert!(speed_batch(&batch, &missing).is_err());
        fs::write(&keys_path, "wcp:cls:2 other\n").unwrap();
        assert!(read_suite_keys(&keys_path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checks_rows_against_the_v10_keys() {
        use arrow_array::{ArrayRef, Int8Array, Int32Array, RecordBatch, StringArray};
        use std::sync::Arc;

        let dir = temp_dir("wcp-keys");
        let (batch, groups) = read_rows(&write(&dir, &stream(&rows()))).unwrap();
        let keys = |site: Option<&str>| {
            let text = |v: Vec<Option<&str>>| Arc::new(StringArray::from(v)) as ArrayRef;
            RecordBatch::try_from_iter(vec![
                ("id", text(vec![Some("wcp:browsing_a:1"), Some("wcp:browsing_a:3"), Some("wcp:cls:2")])),
                ("label", Arc::new(Int8Array::from(vec![0, 0, 1])) as ArrayRef),
                ("test_name", text(vec![Some("browsing_a"), Some("browsing_a"), Some("cls")])),
                ("test_id", Arc::new(Int32Array::from(vec![1, 3, 2])) as ArrayRef),
                ("kind", text(vec![Some("browsing"), Some("browsing"), Some("attack")])),
                ("site", text(vec![Some("s1"), site, None])),
                ("session", text(vec![Some("browsing_a"), Some("browsing_a"), Some("cls")])),
                ("category", text(vec![Some("c"), Some("c"), Some("c")])),
                ("attack_class", text(vec![None, None, Some("cls")])),
                ("payload_key", text(vec![None, None, Some("k1")])),
                ("method", text(vec![Some("GET"), Some("POST"), Some("GET")])),
            ])
            .unwrap()
        };
        for (site, ok) in [(Some("s1"), true), (Some("s2"), false)] {
            let path = dir.join("keys.parquet");
            let file = File::create(&path).unwrap();
            let b = keys(site);
            let mut w = parquet::arrow::ArrowWriter::try_new(file, b.schema(), None).unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
            assert_eq!(check_keys(&path, &batch, &groups).is_ok(), ok);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_venv_python_sits_where_the_os_puts_it() {
        let p = venv_python(Path::new("v"));
        if cfg!(windows) {
            assert_eq!(p, Path::new("v").join("Scripts").join("python.exe"));
        } else {
            assert_eq!(p, Path::new("v").join("bin").join("python"));
        }
        let opts = ImportOptions::new("root");
        let e = SetEntry { file: "data/wcp/wcp-diag.parquet".into(), ..SetEntry::default() };
        assert_eq!(under(&opts, &e).unwrap(), Path::new("root").join("data").join("wcp").join("wcp-diag.parquet"));
        assert!(under(&opts, &SetEntry { file: "x/y.parquet".into(), ..SetEntry::default() }).is_err());
    }

    #[test]
    fn the_built_sets_reach_their_pins_when_present() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifest = Manifest::load(&root.join("sets/data-1.toml")).unwrap();
        for name in [WCP_DIAG, SPEED_SUITE] {
            let e = manifest.set(name).unwrap();
            assert!(e.built && !e.content_sha256.is_empty(), "{name} is pinned");
            let path = e.path(&root).unwrap();
            if !path.exists() {
                eprintln!("skipped {name}: {} is not built here", path.display());
                continue;
            }
            let set = crate::wire::read_wire(&path, e, None).unwrap();
            assert_eq!(content_digest(&set.table.ids, &set.table.labels, &set.requests), e.content_sha256);
        }
    }
}

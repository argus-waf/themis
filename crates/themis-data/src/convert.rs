use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int8Type, Int32Type};
use arrow_array::{Array, ArrayRef, RecordBatch};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use themis_core::{ATTACK, BENIGN, Ids, Label, Request, Requests, SetClass, SetTable, request_digest};

use crate::integrity::{self, IntegrityReport};
use crate::manifest::{Conversion, Excluded, ImportRecord, Manifest, PINNED, SetEntry, Source, SuiteRecord, Wrap};
use crate::shortcut::shortcuts;
use crate::table::texts;
use crate::wire::{FORMAT, Group, Values, WireBatch, sha256_hex, value_sendable, write_batch};

pub const DATA_VERSION: &str = "data-1";

/// the sha256 of the v10 export's manifest.json - the only input convert accepts
pub const V10_MANIFEST_SHA256: &str = "776659f440675422d8e0416c3bf31e71a7eccae233f0adf96d3d246b2dcefe6c";

/// the one fixed browser header set gate rows and placed-twin natives are sent inside, added where a row lacks the
/// name, before the row's own headers. No Connection header, and the same bytes for both labels. It is the desktop
/// Chrome most placed-twin carriers come from - User-Agent, Accept-Language and Accept-Encoding as those carriers send
/// them and Chrome's navigation Accept - since a wrap no carrier shares would mark twin natives against their carriers
pub const WRAP: [(&str, &str); 4] = [
    (
        "User-Agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
    ),
    (
        "Accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    ),
    ("Accept-Language", "en-US"),
    ("Accept-Encoding", "gzip, deflate, br, zstd"),
];

/// the sha256 of waf-ml-engine's frozen crawl3-check source, data/frozen/crawl3-check/crawl3-check.parquet - v10
/// exported it row for row, and crawl3-check's third_party and host_hash come from it
pub const CRAWL3_FROZEN_SHA256: &str = "39816e3af509b52f41a3662b63e9de48a8b92bcf98b824c52db56e5dc9b7cb4c";

/// where convert finds the frozen crawl3-check source when this is unset - a waf-ml-engine checkout beside Themis's
pub const CRAWL3_FROZEN_ENV: &str = "THEMIS_CRAWL3_FROZEN";

/// crawl3-check's host_hash is the first 16 hex digits of sha256(HOST_SALT, 0x1f, host)
pub const HOST_SALT: &str = "themis/data-1/crawl3-check/host";

const CRAWL3: &str = "crawl3-check";
const GATE: &str = "gate";
const PLACED_EVAL: &str = "placed-eval";
const PLACED_TWIN: &str = "placed-twin";

/// the gate attack fields v10 left out of its file - a header value holding a control byte - as (family, location,
/// mode, rows), counted from the gate's source packs. v10's manifest gives only their total
const GATE_UNSENDABLE: [(&str, &str, &str, u64); 3] = [
    ("crlf_injection", "header", "append", 7),
    ("crlf_injection", "header", "replace", 2),
    ("ssrf", "header", "append", 7),
];

const UNSENDABLE: &str = "a header value holds a control byte, so no client can send the request";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Int,
}

struct Spec {
    name: &'static str,
    about: &'static str,
    groups: &'static [(&'static str, Kind)],
    class: SetClass,
    max_looks: Option<u32>,
    in_score: bool,
}

const PLACED_GROUPS: &[(&str, Kind)] = &[
    ("role", Kind::Text),
    ("attack_class", Kind::Text),
    ("payload_id", Kind::Int),
    ("location", Kind::Text),
    ("carrier_id", Kind::Int),
];

const SPECS: [Spec; 4] = [
    Spec {
        name: CRAWL3,
        about: "benign requests from 446 sites no model was calibrated on - the held-back quarter of the third crawl, \
                frozen 2026-11-29 before any model read it. distinct keys each (site, identical request), so F counts \
                a repeat once per site. third_party and host_hash (salted) come from the frozen source",
        groups: &[("site", Kind::Text)],
        class: SetClass::Budgeted,
        max_looks: Some(16),
        in_score: true,
    },
    Spec {
        name: GATE,
        about: "the gate pack - benign and attack fields, each the request a client sends carrying that one value - \
                every row sent inside the wrap header set. a field-level diagnostic beside the score",
        groups: &[("pack", Kind::Text), ("group", Kind::Text), ("location", Kind::Text), ("mode", Kind::Text)],
        class: SetClass::Open,
        max_looks: None,
        in_score: false,
    },
    Spec {
        name: PLACED_EVAL,
        about: "WCP diagnosis-half attack payloads placed into diagnosis-half WCP browsing requests at seven \
                locations, with each payload's own WCP request (native) and each carrier alone",
        groups: PLACED_GROUPS,
        class: SetClass::Open,
        max_looks: None,
        in_score: true,
    },
    Spec {
        name: PLACED_TWIN,
        about: "the same build from our own data - test-split attack fields placed into our own crawl requests, the \
                fitting twin. natives are sent inside the wrap header set",
        groups: PLACED_GROUPS,
        class: SetClass::Open,
        max_looks: None,
        in_score: false,
    },
];

const WCP_COLUMNS: [&str; 9] =
    ["test_name", "test_id", "kind", "site", "session", "category", "attack_class", "payload_key", "method"];

/// what a set built on each machine must reach - from the Mac's build of 2026-12-20, after the echo test passed
struct Pin {
    sha256: &'static str,
    ids_sha256: &'static str,
    requests_sha256: &'static str,
    content_sha256: &'static str,
}

const WCP_DIAG_PIN: Pin = Pin {
    sha256: "c93d3b178914c0ebf33c2ec0adc1d58ad4bd6805b72e4019cce852bcd990b519",
    ids_sha256: "573ef90701410c1ec7844d6bcd750c6cfd7f77fbddbc99df47573bbe5f7f5a16",
    requests_sha256: "a1e8675a821053b3602fecfe9d4aefa467649916ab094d3a90289c3c126b937c",
    content_sha256: "67b7177da798bea084235c25fcbc356cd6ec794e091a841a309c036b8cbca933",
};
const SPEED_PIN: Pin = Pin {
    sha256: "dc7b1eb44a3b1668b294133736364f57f362cfe9f57f5c60d45aae80738bbd76",
    ids_sha256: "a2c1f69803f5cab6478459ae68663e71bc5c0866b088ec908093ad8a4101bbf3",
    requests_sha256: "2d038279833c6cf3d14e4a1e2cc5d68fd28e9ea6c8e63d4b07fb8cda12eb48df",
    content_sha256: "1a15d7b643c4944bd26e9539412859068120f882af4daff183c3a0ee45705b7f",
};

/// the diagnosis half's rows the WCP gets no answer for, as (reason, browsing rows) - tools/wcp-import's reasons
const WCP_UNANSWERABLE: [(&str, u64); 2] = [
    ("a declared Content-Length above the body - the server waits for bytes that never come", 14_246),
    ("a header the client refuses - not latin-1, or a name or value requests or http.client rejects", 51),
];

fn import_record() -> ImportRecord {
    ImportRecord {
        tool: "tools/wcp-import/wcp_import.py".into(),
        wcp_commit: "8ec8263".into(),
        python: "3.12".into(),
        client: ["requests==2.32.5", "urllib3==2.8.0", "brotli==1.2.1", "certifi==2026.11.20"]
            .into_iter()
            .chain(["charset-normalizer==3.5.3", "idna==3.22"])
            .map(String::from)
            .collect(),
        split_sha256: "af18a09d3c9952dd23f7321c9076518bbb7be265dd762d5ab600b0e5fded2874".into(),
        split_source_sha256: "90a5278813fde0c8bdd4ed741da22b0d0452218e320c7e07899294893f99e74b".into(),
        categories_sha256: "4b24f31a097db458c7ac51c5eb9c1354b75b96a6276034823cf2dd360a754666".into(),
        files_sha256: WCP_FILES_SHA256.into(),
        files: 349,
        malicious_zip_sha256: "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b".into(),
        content_digest: "sha256 over the rows in file order, each u64-le(len(id)) id label-byte request_digest \
                         (themis_data::wcp::content_digest) - made on the Mac from the WCP's datasets at commit \
                         8ec8263 after the 1,000-row echo test passed (docs/data1-integrity.md)"
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// tools/wcp-import/files.sha256 - the 349 dataset files the diagnosis half reads
const WCP_FILES_SHA256: &str = "c63f1cd2096778875ecc6d800f00fcd0f825bafa86ab37743aa19b783e3c1e9f";

fn external_entries() -> Vec<SetEntry> {
    let columns: Vec<String> = WCP_COLUMNS.iter().map(|c| c.to_string()).collect();
    vec![
        SetEntry {
            name: "wcp-diag".into(),
            about: "the WCP's answerable diagnosis-half requests as its own pinned client sends them, keyed \
                    wcp:<test_name>:<test_id> in (test_name, test_id) order - built on each machine by `themis wcp \
                    import` (tools/wcp-import) from open-appsec's waf-comparison-project and never committed. Host and \
                    Content-Length are the sender's, and a row must reach content_sha256"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            file: "data/wcp/wcp-diag.parquet".into(),
            sha256: WCP_DIAG_PIN.sha256.into(),
            rows: 541_434,
            labels: (504_470, 36_964),
            class: SetClass::Open,
            in_score: false,
            external: true,
            built: !WCP_DIAG_PIN.sha256.is_empty(),
            built_by: "tools/wcp-import".into(),
            columns: columns.clone(),
            ids_sha256: WCP_DIAG_PIN.ids_sha256.into(),
            requests_sha256: WCP_DIAG_PIN.requests_sha256.into(),
            content_sha256: WCP_DIAG_PIN.content_sha256.into(),
            import: Some(import_record()),
            excluded: WCP_UNANSWERABLE
                .iter()
                .map(|(reason, rows)| Excluded {
                    label: "benign".into(),
                    family: "browsing".into(),
                    location: "request".into(),
                    mode: String::new(),
                    rows: *rows,
                    reason: (*reason).into(),
                })
                .collect(),
            ..SetEntry::default()
        },
        SetEntry {
            name: "wcp-heldout".into(),
            about: "the WCP's held-out half - sealed, a milestone look only, and not built".into(),
            file: "data/wcp/wcp-heldout.parquet".into(),
            class: SetClass::Sealed,
            external: true,
            columns,
            ..SetEntry::default()
        },
        SetEntry {
            name: "themis-speed-1".into(),
            about: "the speed suite - v9-speed-1's 2,000 browsing and 1,000 attack requests from the WCP's diagnosis \
                    half, drawn from wcp-diag by the frozen key list in its order and built with it by `themis wcp \
                    import`. speed only, never scored"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            file: "data/themis-speed-1.parquet".into(),
            sha256: SPEED_PIN.sha256.into(),
            rows: 3_000,
            labels: (2_000, 1_000),
            class: SetClass::Open,
            in_score: false,
            external: true,
            built: !SPEED_PIN.sha256.is_empty(),
            built_by: "tools/wcp-import".into(),
            columns: vec!["kind".into()],
            ids_sha256: SPEED_PIN.ids_sha256.into(),
            requests_sha256: SPEED_PIN.requests_sha256.into(),
            content_sha256: SPEED_PIN.content_sha256.into(),
            suite: Some(SuiteRecord {
                from_set: "wcp-diag".into(),
                keys_file: "tools/wcp-import/speed-1.keys".into(),
                keys_sha256: "81e525497c6514b12014f5806e73fa15726e4685566c0d3cccbc5df89c0dc5fb".into(),
                source: "waf-ml-engine tools/speed/v9-speed-1.json - test_name and full_test_id".into(),
                source_sha256: "b70cf19c9d863feee88107427271dd5a18016da595a22339c56d9b3cb8a6d7c3".into(),
                kinds: (2_000, 1_000),
            }),
            ..SetEntry::default()
        },
    ]
}

/// one set converted
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConvertedSet {
    pub name: String,
    pub rows_in: u64,
    pub rows: u64,
    pub sha256: String,
    pub millis: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConvertReport {
    pub manifest: Manifest,
    pub manifest_path: PathBuf,
    /// whether the manifest written differs from the one that was there
    pub changed: bool,
    /// whether the manifest written is the one pinned in this build
    pub pinned: bool,
    pub sets: Vec<ConvertedSet>,
}

struct Source10 {
    ids: Vec<String>,
    labels: Vec<Label>,
    requests: Vec<Request>,
    groups: Vec<Group>,
}

fn column<'a>(batch: &'a RecordBatch, name: &str, set: &str) -> Result<&'a ArrayRef> {
    batch.column_by_name(name).with_context(|| format!("{set}: v10 has no {name:?} column"))
}

fn read_v10(bytes: Bytes, spec: &Spec) -> Result<Source10> {
    let set = spec.name;
    let reader = ParquetRecordBatchReaderBuilder::try_new(bytes)?.with_batch_size(65_536).build()?;
    let mut out = Source10 { ids: Vec::new(), labels: Vec::new(), requests: Vec::new(), groups: Vec::new() };
    let mut text_cells: Vec<Vec<Option<String>>> = vec![Vec::new(); spec.groups.len()];
    let mut int_cells: Vec<Vec<Option<i32>>> = vec![Vec::new(); spec.groups.len()];
    for batch in reader {
        let batch = batch?;
        let bad = |c: &str| format!("{set}: v10's {c} column has an unexpected type");
        let id = column(&batch, "id", set)?.as_string_opt::<i32>().with_context(|| bad("id"))?;
        let method = column(&batch, "method", set)?.as_string_opt::<i32>().with_context(|| bad("method"))?;
        let target = column(&batch, "target", set)?.as_binary_opt::<i32>().with_context(|| bad("target"))?;
        let headers = column(&batch, "headers", set)?.as_list_opt::<i32>().with_context(|| bad("headers"))?;
        let pairs = headers.values().as_list_opt::<i32>().with_context(|| bad("headers"))?;
        let parts = pairs.values().as_binary_opt::<i32>().with_context(|| bad("headers"))?;
        let body = column(&batch, "body", set)?.as_binary_opt::<i32>().with_context(|| bad("body"))?;
        let label = column(&batch, "label", set)?.as_primitive_opt::<Int8Type>().with_context(|| bad("label"))?;
        for r in 0..batch.num_rows() {
            let row = out.ids.len();
            ensure!(
                id.is_valid(r) && method.is_valid(r) && target.is_valid(r) && headers.is_valid(r) && body.is_valid(r),
                "{set}: v10 row {row} has a null request part"
            );
            let mut req = Request::new(method.value(r), target.value(r)).with_body(body.value(r));
            let offsets = headers.value_offsets();
            for p in offsets[r] as usize..offsets[r + 1] as usize {
                let po = pairs.value_offsets();
                let (a, b) = (po[p] as usize, po[p + 1] as usize);
                ensure!(b - a == 2, "{set}: v10 row {row} has a header that is not a name and a value");
                req.headers.push((parts.value(a).to_vec(), parts.value(a + 1).to_vec()));
            }
            let l = match label.is_valid(r).then(|| label.value(r)) {
                Some(0) => BENIGN,
                Some(1) => ATTACK,
                other => bail!("{set}: v10 row {row} has label {other:?}"),
            };
            out.ids.push(id.value(r).to_string());
            out.labels.push(l);
            out.requests.push(req);
        }
        for (k, (name, kind)) in spec.groups.iter().enumerate() {
            let a = column(&batch, name, set)?;
            match kind {
                Kind::Text => text_cells[k].extend(texts(a)?),
                Kind::Int => {
                    let ints = a.as_primitive_opt::<Int32Type>().with_context(|| bad(name))?;
                    int_cells[k].extend(ints.iter());
                }
            }
        }
    }
    out.groups = spec
        .groups
        .iter()
        .zip(text_cells.into_iter().zip(int_cells))
        .map(|((name, kind), (t, i))| match kind {
            Kind::Text => Group { name: name.to_string(), values: Values::Text(t) },
            Kind::Int => Group { name: name.to_string(), values: Values::Int(i) },
        })
        .collect();
    Ok(out)
}

#[derive(Default)]
struct RowChange {
    content_length: u64,
    transfer_encoding: u64,
    double_slash: bool,
    wrap_added: u64,
}

/// one v10 request in data-1's form, or None when a header value holds a control byte
fn convert_request(source: &Request, wrap: bool) -> Option<(Request, RowChange)> {
    let mut change = RowChange::default();
    let mut own = Vec::with_capacity(source.headers.len());
    for (name, value) in &source.headers {
        if name.eq_ignore_ascii_case(b"content-length") {
            change.content_length += 1;
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            change.transfer_encoding += 1;
        } else {
            own.push((name.clone(), value.clone()));
        }
    }
    if own.iter().any(|(_, v)| !value_sendable(v)) {
        return None;
    }
    let mut target = source.target.as_slice();
    if target.starts_with(b"//") {
        change.double_slash = true;
        let slashes = target.iter().take_while(|&&b| b == b'/').count();
        target = &target[slashes - 1..];
    }
    let mut headers = Vec::with_capacity(own.len() + WRAP.len());
    if wrap {
        for (name, value) in WRAP {
            if !own.iter().any(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes())) {
                headers.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
                change.wrap_added += 1;
            }
        }
    }
    headers.extend(own);
    Some((
        Request { method: source.method.clone(), target: target.to_vec(), headers, body: source.body.clone() },
        change,
    ))
}

fn text_at<'a>(groups: &'a [Group], name: &str, row: usize) -> Option<&'a str> {
    groups.iter().find(|g| g.name == name).and_then(|g| match &g.values {
        Values::Text(v) => v[row].as_deref(),
        Values::Int(_) => None,
    })
}

/// a code per (site, identical request) in first-seen order - the same method, target, header block and body after
/// conversion, by themis_core::request_digest
fn distinct_keys(batch: &WireBatch, site: &Group) -> Result<Vec<Option<i32>>> {
    let Values::Text(sites) = &site.values else { bail!("{CRAWL3}: site is not a text column") };
    let digests: Vec<[u8; 32]> =
        (0..batch.len()).into_par_iter().map(|i| request_digest(&batch.requests.get(i))).collect();
    let mut codes: HashMap<(Option<&str>, [u8; 32]), i32> = HashMap::with_capacity(batch.len());
    Ok(digests
        .iter()
        .zip(sites)
        .map(|(d, s)| {
            let next = codes.len() as i32;
            Some(*codes.entry((s.as_deref(), *d)).or_insert(next))
        })
        .collect())
}

struct Converted {
    /// the source rows kept, in order, and each one's converted request
    kept: Vec<usize>,
    requests: Vec<Request>,
    n: Conversion,
    dropped: BTreeMap<(String, String, String, String), u64>,
}

fn int_at(groups: &[Group], name: &str, row: usize) -> Option<i32> {
    groups.iter().find(|g| g.name == name).and_then(|g| match &g.values {
        Values::Int(v) => v[row],
        Values::Text(_) => None,
    })
}

/// every source row of a set converted, in order - unsendable rows left out and counted - and with `minimal` each
/// placed row rebuilt against its converted carrier where integrity::rebuild finds a smaller diff
fn convert_rows(source: &Source10, spec: &Spec, minimal: bool) -> Converted {
    let mut n = Conversion { rows_in: source.ids.len() as u64, ..Conversion::default() };
    let mut dropped: BTreeMap<(String, String, String, String), u64> = BTreeMap::new();
    let mut kept = Vec::with_capacity(source.ids.len());
    let mut requests = Vec::with_capacity(source.ids.len());
    for (i, req) in source.requests.iter().enumerate() {
        let wrap = match spec.name {
            GATE => true,
            PLACED_TWIN => text_at(&source.groups, "role", i) == Some("native"),
            _ => false,
        };
        let Some((converted, change)) = convert_request(req, wrap) else {
            n.unsendable += 1;
            let family = text_at(&source.groups, "group", i)
                .or_else(|| text_at(&source.groups, "attack_class", i))
                .or_else(|| text_at(&source.groups, "role", i))
                .unwrap_or("");
            let key = (
                label_name(source.labels[i]).to_string(),
                family.to_string(),
                text_at(&source.groups, "location", i).unwrap_or("").to_string(),
                text_at(&source.groups, "mode", i).unwrap_or("").to_string(),
            );
            *dropped.entry(key).or_default() += 1;
            continue;
        };
        n.framing_rows += (change.content_length + change.transfer_encoding > 0) as u64;
        n.content_length_dropped += change.content_length;
        n.transfer_encoding_dropped += change.transfer_encoding;
        n.double_slash += change.double_slash as u64;
        n.wrapped += wrap as u64;
        n.wrap_headers_added += change.wrap_added;
        requests.push(converted);
        kept.push(i);
    }
    if minimal && matches!(spec.name, PLACED_EVAL | PLACED_TWIN) {
        let role = |k: usize| text_at(&source.groups, "role", kept[k]);
        let carrier: HashMap<i32, usize> = (0..kept.len())
            .filter(|&k| role(k) == Some("carrier"))
            .filter_map(|k| int_at(&source.groups, "carrier_id", kept[k]).map(|c| (c, k)))
            .collect();
        let mut rebuilt = 0;
        for k in 0..kept.len() {
            if role(k) != Some("placed") {
                continue;
            }
            let location = text_at(&source.groups, "location", kept[k]).unwrap_or("");
            let Some(&c) = int_at(&source.groups, "carrier_id", kept[k]).and_then(|id| carrier.get(&id)) else {
                continue;
            };
            if let Some(new) = integrity::rebuild(location, &requests[k].as_ref(), &requests[c].as_ref()) {
                requests[k] = new;
                rebuilt += 1;
            }
        }
        n.rebuilt = Some(rebuilt);
    }
    Converted { kept, requests, n, dropped }
}

/// the frozen crawl3-check source's place - CRAWL3_FROZEN_ENV, else a waf-ml-engine checkout beside the Themis
/// checkout `to`
pub fn crawl3_frozen_path(to: &Path) -> PathBuf {
    if let Some(path) = std::env::var_os(CRAWL3_FROZEN_ENV) {
        return PathBuf::from(path);
    }
    let root = std::path::absolute(to).unwrap_or_else(|_| to.to_path_buf());
    let beside = root.parent().unwrap_or(&root).join("waf-ml-engine");
    ["data", "frozen", "crawl3-check", "crawl3-check.parquet"].iter().fold(beside, |p, part| p.join(part))
}

fn host_hash(host: &str) -> String {
    let mut data = Vec::with_capacity(HOST_SALT.len() + 1 + host.len());
    data.extend_from_slice(HOST_SALT.as_bytes());
    data.push(0x1f);
    data.extend_from_slice(host.as_bytes());
    sha256_hex(&data)[..16].to_string()
}

/// crawl3-check's third_party and host_hash, row for row from the frozen source - refused unless the file is the
/// pinned one and every row has v10's site and method, since v10 exported it in order
fn crawl3_hosts(frozen: &Path, source: &Source10) -> Result<(Group, Group)> {
    let data = fs::read(frozen).with_context(|| {
        format!(
            "reading the frozen crawl3-check source {} - set {CRAWL3_FROZEN_ENV} to waf-ml-engine's \
             data/frozen/crawl3-check/crawl3-check.parquet",
            frozen.display()
        )
    })?;
    let found = sha256_hex(&data);
    ensure!(
        found == CRAWL3_FROZEN_SHA256,
        "{} hashes to {found}, not the frozen source {CRAWL3_FROZEN_SHA256}",
        frozen.display()
    );
    let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(data))?;
    let wanted = ["site", "method", "third_party", "host"];
    let roots: Vec<usize> = wanted
        .iter()
        .map(|w| builder.schema().index_of(w).with_context(|| format!("the frozen source has no {w} column")))
        .collect::<Result<_>>()?;
    let mask = parquet::arrow::ProjectionMask::roots(builder.parquet_schema(), roots);
    let reader = builder.with_projection(mask).with_batch_size(65_536).build()?;
    let site = source.groups.iter().find(|g| g.name == "site").context("v10's crawl3-check has no site")?;
    let Values::Text(sites) = &site.values else { bail!("v10's crawl3-check site is not text") };
    let (mut party, mut hosts) = (Vec::with_capacity(sites.len()), Vec::with_capacity(sites.len()));
    for batch in reader {
        let batch = batch?;
        let bad = |c: &str| format!("the frozen source's {c} column has an unexpected type");
        let s = column(&batch, "site", CRAWL3)?.as_string_opt::<i32>().with_context(|| bad("site"))?;
        let m = column(&batch, "method", CRAWL3)?.as_string_opt::<i32>().with_context(|| bad("method"))?;
        let t = column(&batch, "third_party", CRAWL3)?.as_boolean_opt().with_context(|| bad("third_party"))?;
        let h = column(&batch, "host", CRAWL3)?.as_string_opt::<i32>().with_context(|| bad("host"))?;
        for r in 0..batch.num_rows() {
            let row = party.len();
            ensure!(row < sites.len(), "the frozen source has more rows than v10's crawl3-check");
            let method = if m.is_valid(r) { m.value(r) } else { "GET" };
            ensure!(
                s.is_valid(r)
                    && sites[row].as_deref() == Some(s.value(r))
                    && source.requests[row].method == method
                    && t.is_valid(r)
                    && h.is_valid(r),
                "frozen crawl3-check row {row} is not v10's row {row} - no third_party or host_hash"
            );
            party.push(Some(if t.value(r) { "third-party" } else { "first-party" }.to_string()));
            hosts.push(Some(host_hash(h.value(r))));
        }
    }
    ensure!(
        party.len() == sites.len(),
        "the frozen source has {} rows and v10's crawl3-check {}",
        party.len(),
        sites.len()
    );
    Ok((Group::text("third_party", party), Group::text("host_hash", hosts)))
}

/// a v10 set file read after its sha256 and row count match v10's manifest - with its file name and sha256
fn load_source(from: &Path, spec: &Spec, v10: &Value) -> Result<(Source10, String, String)> {
    let about = &v10["sets"][spec.name];
    let file = about["file"].as_str().with_context(|| format!("v10's manifest names no file for {}", spec.name))?;
    let expected =
        about["sha256"].as_str().with_context(|| format!("v10's manifest has no sha256 for {}", spec.name))?;
    let rows_expected =
        about["rows"].as_u64().with_context(|| format!("v10's manifest counts no rows for {}", spec.name))?;
    let path = from.join(file);
    let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let found = sha256_hex(&data);
    ensure!(found == expected, "{} hashes to {found} and v10's manifest pins {expected}", path.display());
    let source = read_v10(Bytes::from(data), spec)?;
    ensure!(
        source.ids.len() as u64 == rows_expected,
        "{}: {} rows and v10's manifest counts {rows_expected}",
        spec.name,
        source.ids.len()
    );
    Ok((source, file.to_string(), found))
}

/// v10's manifest.json, refused unless it is the pinned one
fn v10_manifest(from: &Path) -> Result<Value> {
    let raw = fs::read(from.join("manifest.json")).with_context(|| format!("reading {}", from.display()))?;
    let found = sha256_hex(&raw);
    ensure!(
        found == V10_MANIFEST_SHA256,
        "{}'s manifest.json hashes to {found} - convert reads only the v10 export pinned at {V10_MANIFEST_SHA256}",
        from.display()
    );
    serde_json::from_slice(&raw).context("v10's manifest.json is not JSON")
}

fn table_of(name: &str, source: &Source10, kept: &[usize]) -> SetTable {
    SetTable {
        name: name.to_string(),
        ids: kept.iter().map(|&i| source.ids[i].as_str()).collect::<Ids>(),
        labels: kept.iter().map(|&i| source.labels[i]).collect(),
        columns: source.groups.iter().map(|g| g.take(kept).to_column()).collect(),
    }
}

/// the placed-row integrity test at each stage - v10's own rows, the rows converted without the rebuild, and
/// data-1's - for docs/data1-integrity.md
pub fn integrity_stages(from: &Path) -> Result<Vec<(String, IntegrityReport)>> {
    let v10 = v10_manifest(from)?;
    let mut stages: Vec<(String, IntegrityReport)> =
        ["v10", "converted", "data-1"].iter().map(|s| (s.to_string(), IntegrityReport::default())).collect();
    for spec in SPECS.iter().filter(|s| matches!(s.name, PLACED_EVAL | PLACED_TWIN)) {
        let (source, _, _) = load_source(from, spec, &v10)?;
        let all: Vec<usize> = (0..source.ids.len()).collect();
        let requests: Requests = source.requests.iter().cloned().collect();
        stages[0].1.sets.push(integrity::check_set(spec.name, &table_of(spec.name, &source, &all), &requests)?);
        for (stage, minimal) in [(1, false), (2, true)] {
            let c = convert_rows(&source, spec, minimal);
            let requests: Requests = c.requests.into_iter().collect();
            let table = table_of(spec.name, &source, &c.kept);
            stages[stage].1.sets.push(integrity::check_set(spec.name, &table, &requests)?);
        }
    }
    Ok(stages)
}

fn convert_set(from: &Path, frozen: &Path, to: &Path, spec: &Spec, v10: &Value) -> Result<(SetEntry, ConvertedSet)> {
    let t0 = Instant::now();
    let (source, file, found) = load_source(from, spec, v10)?;
    let rows_expected = source.ids.len() as u64;
    let Converted { kept, requests, mut n, dropped } = convert_rows(&source, spec, true);
    n.source_file = file;
    n.source_sha256 = found;
    let mut batch = WireBatch::new();
    for (k, &i) in kept.iter().enumerate() {
        batch.push(&source.ids[i], &requests[k].as_ref(), source.labels[i]);
    }
    let mut groups: Vec<Group> = source.groups.iter().map(|g| g.take(&kept)).collect();
    if spec.name == CRAWL3 {
        let keys = distinct_keys(&batch, &groups[0])?;
        n.distinct = Some(keys.iter().flatten().max().map_or(0, |&m| m as u64 + 1));
        groups.push(Group::int("distinct", keys));
        let (party, hosts) = crawl3_hosts(frozen, &source)?;
        let (party, hosts) = (party.take(&kept), hosts.take(&kept));
        if let Values::Text(v) = &party.values {
            n.third_party = Some(v.iter().filter(|x| x.as_deref() == Some("third-party")).count() as u64);
        }
        n.frozen_sha256 = Some(CRAWL3_FROZEN_SHA256.into());
        n.host_salt = Some(HOST_SALT.into());
        groups.push(party);
        groups.push(hosts);
    }
    n.host_field = batch.host_field.iter().filter(|&&b| b).count() as u64;
    let both = source.labels.contains(&ATTACK) && source.labels.contains(&BENIGN);
    if both {
        n.source_shortcuts = shortcuts(source.labels.iter().copied().zip(source.requests.iter().map(Request::as_ref)));
    }
    n.body_encoded = batch.body_encoded.iter().filter(|&&b| b).count() as u64;
    n.long_target = batch.long_target.iter().filter(|&&b| b).count() as u64;

    let mut excluded: Vec<Excluded> = dropped
        .into_iter()
        .map(|((label, family, location, mode), rows)| Excluded {
            label,
            family,
            location,
            mode,
            rows,
            reason: format!("{UNSENDABLE} - dropped by the conversion"),
        })
        .collect();
    if spec.name == GATE {
        let counted = v10["sets"][GATE]["unsendable"]["attack"].as_u64();
        let ours: u64 = GATE_UNSENDABLE.iter().map(|x| x.3).sum();
        ensure!(counted == Some(ours), "v10's manifest counts {counted:?} unsendable gate attacks, not {ours}");
        excluded.extend(GATE_UNSENDABLE.iter().map(|&(family, location, mode, rows)| Excluded {
            label: "attack".into(),
            family: family.into(),
            location: location.into(),
            mode: mode.into(),
            rows,
            reason: format!("{UNSENDABLE} - absent from v10's file, counted in its manifest"),
        }));
    }

    let out = to.join("data").join(DATA_VERSION).join(format!("{}.parquet", spec.name));
    let sha256 = write_batch(&out, spec.name, DATA_VERSION, &batch, &groups)?;
    let attack = batch.labels.iter().filter(|&&l| l == ATTACK).count() as u64;
    let rows = batch.len() as u64;
    let entry = SetEntry {
        name: spec.name.to_string(),
        about: spec.about.split_whitespace().collect::<Vec<_>>().join(" "),
        file: format!("data/{DATA_VERSION}/{}.parquet", spec.name),
        sha256: sha256.clone(),
        rows,
        labels: (rows - attack, attack),
        class: spec.class,
        max_looks: spec.max_looks,
        in_score: spec.in_score,
        external: false,
        built: true,
        built_by: "themis-data convert".into(),
        columns: groups.iter().map(|g| g.name.clone()).collect(),
        ids_sha256: batch.ids.digest(),
        requests_sha256: batch.requests.digest(),
        conversion: Some(n),
        excluded,
        shortcuts: if both { shortcuts(batch.labels.iter().copied().zip(batch.requests.iter())) } else { Vec::new() },
        ..SetEntry::default()
    };
    let done = ConvertedSet {
        name: spec.name.to_string(),
        rows_in: rows_expected,
        rows,
        sha256,
        millis: t0.elapsed().as_millis() as u64,
    };
    Ok((entry, done))
}

fn label_name(label: Label) -> &'static str {
    if label == ATTACK { "attack" } else { "benign" }
}

/// converts the v10 export in `from` into data-1 under the Themis checkout `to` - data/data-1/<set>.parquet for
/// crawl3-check, gate, placed-eval and placed-twin, and sets/data-1.toml. It refuses an input whose manifest.json is
/// not the pinned one or whose files do not hash to it. The same input gives the same files on every machine.
/// crawl3-check's third_party and host_hash need the frozen source at crawl3_frozen_path(to)
pub fn convert(from: &Path, to: &Path) -> Result<ConvertReport> {
    convert_with(from, &crawl3_frozen_path(to), to)
}

/// convert with the frozen crawl3-check source named
pub fn convert_with(from: &Path, frozen: &Path, to: &Path) -> Result<ConvertReport> {
    let v10 = v10_manifest(from)?;
    let converted: Vec<(SetEntry, ConvertedSet)> =
        SPECS.par_iter().map(|spec| convert_set(from, frozen, to, spec, &v10)).collect::<Result<_>>()?;
    let (mut sets, done): (Vec<SetEntry>, Vec<ConvertedSet>) = converted.into_iter().unzip();
    sets.extend(external_entries());
    let manifest = Manifest {
        version: DATA_VERSION.into(),
        format: FORMAT.into(),
        about: "Themis's first data version - the v10 export converted by themis-data. Framing headers are \
                dropped and the sender owns Host and Content-Length, gate rows and placed-twin natives are sent \
                inside one fixed browser header set, a leading double slash is collapsed, placed rows keep their \
                carrier's header order and name spelling and a JSON carrier's own bytes where the placement allows \
                (docs/data1-integrity.md), and crawl3-check's repeats are keyed per site"
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        source: Some(Source {
            name: "v10".into(),
            manifest_sha256: V10_MANIFEST_SHA256.into(),
            about: "the v10 benchmark export (waf-ml-engine scripts/bench_release.py export, 2026-11-29) - every file \
                    checked against its manifest.json"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        }),
        wrap: Some(Wrap {
            applies_to: vec![GATE.into(), format!("{PLACED_TWIN} native")],
            about: "the desktop Chrome most placed-twin carriers come from - its User-Agent, Accept-Language and \
                    Accept-Encoding as those carriers send them, and its navigation Accept - added where a row lacks \
                    the name, case ignored, before the row's own headers, the same bytes for every row and both \
                    labels"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            headers: WRAP.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
        }),
        sets,
        sha256: String::new(),
    };
    let text = manifest.to_toml()?;
    let manifest = Manifest::parse(&text)?;
    let path = to.join("sets").join(format!("{DATA_VERSION}.toml"));
    let before = fs::read_to_string(&path).ok().map(|t| t.replace("\r\n", "\n"));
    let changed = before.as_deref() != Some(text.as_str());
    if changed {
        fs::create_dir_all(path.parent().expect("sets/ has a parent"))?;
        let part = path.with_extension("toml.part");
        fs::write(&part, &text).with_context(|| format!("writing {}", part.display()))?;
        fs::rename(&part, &path).with_context(|| format!("moving {} into place", part.display()))?;
    }
    let pinned = PINNED.iter().any(|(v, s)| *v == DATA_VERSION && *s == manifest.sha256);
    Ok(ConvertReport { manifest, manifest_path: path, changed, pinned, sets: done })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tests::temp_dir;

    fn req(headers: &[(&str, &[u8])]) -> Request {
        let mut r = Request::new("POST", b"//a//b".to_vec()).with_body(b"k=probe-value-1".to_vec());
        for (n, v) in headers {
            r.headers.push((n.as_bytes().to_vec(), v.to_vec()));
        }
        r
    }

    #[test]
    fn drops_framing_collapses_slashes_and_keeps_host() {
        let source =
            req(&[("Host", b"probe.test"), ("content-length", b"99"), ("Transfer-Encoding", b"x"), ("A", b"1")]);
        let (out, change) = convert_request(&source, false).unwrap();
        assert_eq!(out.target, b"/a//b");
        assert_eq!(out.headers, vec![(b"Host".to_vec(), b"probe.test".to_vec()), (b"A".to_vec(), b"1".to_vec())]);
        assert_eq!((change.content_length, change.transfer_encoding, change.double_slash), (1, 1, true));
        let (triple, _) = convert_request(&Request::new("GET", b"///x".to_vec()), false).unwrap();
        assert_eq!(triple.target, b"/x");
        let (plain, change) = convert_request(&Request::new("GET", b"/x//".to_vec()), false).unwrap();
        assert_eq!(plain.target, b"/x//");
        assert!(!change.double_slash);
    }

    #[test]
    fn a_control_byte_makes_a_row_unsendable() {
        assert!(convert_request(&req(&[("X", b"a\rb")]), false).is_none());
        assert!(convert_request(&req(&[("X", b"a\x00")]), true).is_none());
        assert!(convert_request(&req(&[("content-length", b"1\n")]), false).is_some());
    }

    #[test]
    fn the_wrap_adds_only_missing_names_before_the_row_headers() {
        let (bare, change) = convert_request(&Request::new("GET", b"/".to_vec()), true).unwrap();
        let names: Vec<&[u8]> = bare.headers.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(names, WRAP.iter().map(|(n, _)| n.as_bytes()).collect::<Vec<_>>());
        assert_eq!(change.wrap_added, 4);
        let own = Request::new("GET", b"/".to_vec()).with_header("user-agent", "probe").with_header("Cookie", "k=v");
        let (out, change) = convert_request(&own, true).unwrap();
        let names: Vec<&[u8]> = out.headers.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(names, vec![&b"Accept"[..], b"Accept-Language", b"Accept-Encoding", b"user-agent", b"Cookie"]);
        assert_eq!(out.headers[3].1, b"probe");
        assert_eq!(change.wrap_added, 3);
        assert!(WRAP.iter().all(|(n, _)| !n.eq_ignore_ascii_case("connection")));
    }

    #[test]
    fn repeats_are_keyed_once_per_site() {
        let mut batch = WireBatch::new();
        let a = Request::new("GET", b"/a".to_vec());
        let b = Request::new("GET", b"/b".to_vec());
        for (i, r) in [&a, &a, &b, &a, &a].iter().enumerate() {
            batch.push(&format!("c:{i}"), &r.as_ref(), BENIGN);
        }
        let sites = Group::text("site", [Some("s1"), Some("s1"), Some("s1"), Some("s2"), None]);
        assert_eq!(distinct_keys(&batch, &sites).unwrap(), vec![Some(0), Some(0), Some(1), Some(2), Some(3)]);
    }

    fn v10_dir() -> Option<PathBuf> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/v10");
        if dir.join("manifest.json").exists() {
            Some(dir)
        } else {
            eprintln!("skipped: no data/v10 in this checkout");
            None
        }
    }

    fn frozen() -> Option<PathBuf> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("the crate sits two folders down");
        let path = crawl3_frozen_path(root);
        if path.exists() {
            Some(path)
        } else {
            eprintln!("skipped: no frozen crawl3-check source at {} (set {CRAWL3_FROZEN_ENV})", path.display());
            None
        }
    }

    #[test]
    fn host_hash_is_salted_and_stable() {
        assert_eq!(host_hash("probe.test"), "4d48eea5dab76c6e");
        assert_ne!(host_hash("probe.test"), sha256_hex(b"probe.test")[..16]);
    }

    #[test]
    fn refuses_an_input_that_is_not_the_pinned_v10() {
        let dir = temp_dir("not-v10");
        fs::write(dir.join("manifest.json"), b"{\"sets\": {}}").unwrap();
        let err = convert(&dir, &dir.join("out")).unwrap_err().to_string();
        assert!(err.contains("pinned"), "{err}");
        let Some(v10) = v10_dir() else { return };
        let copy = temp_dir("v10-copy");
        fs::copy(v10.join("manifest.json"), copy.join("manifest.json")).unwrap();
        for f in ["crawl3-check.parquet", "placed-eval.parquet", "placed-twin.parquet"] {
            fs::copy(v10.join(f), copy.join(f)).unwrap();
        }
        fs::write(copy.join("gate.parquet"), b"not the gate").unwrap();
        let err = format!("{:#}", convert(&copy, &copy.join("out")).unwrap_err());
        assert!(err.contains("gate.parquet hashes to"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&copy).unwrap();
    }

    #[test]
    fn converts_v10_twice_to_the_same_files() {
        let Some(v10) = v10_dir() else { return };
        let Some(frozen) = frozen() else { return };
        let a = temp_dir("convert-a");
        let b = temp_dir("convert-b");
        let ra = convert_with(&v10, &frozen, &a).unwrap();
        let rb = convert_with(&v10, &frozen, &b).unwrap();
        let key = |r: &ConvertReport| {
            r.sets.iter().map(|s| (s.name.clone(), s.rows_in, s.rows, s.sha256.clone())).collect::<Vec<_>>()
        };
        assert_eq!(key(&ra), key(&rb));
        assert_eq!(fs::read(&ra.manifest_path).unwrap(), fs::read(&rb.manifest_path).unwrap());
        let m = &ra.manifest;
        let rows = |name: &str| m.set(name).unwrap().rows;
        assert_eq!([rows(CRAWL3), rows(GATE), rows(PLACED_EVAL), rows(PLACED_TWIN)], [124_984, 10_538, 23_894, 28_729]);
        assert_eq!(m.set(GATE).unwrap().excluded.iter().map(|e| e.rows).sum::<u64>(), 16);
        assert_eq!(m.set(CRAWL3).unwrap().class, SetClass::Budgeted);
        assert_eq!(m.set(CRAWL3).unwrap().max_looks, Some(16));
        assert_eq!(m.set(CRAWL3).unwrap().columns, ["site", "distinct", "third_party", "host_hash"]);
        assert_eq!(m.set(CRAWL3).unwrap().conversion.as_ref().unwrap().third_party, Some(76_515));
        let report = crate::verify(&a, m).unwrap();
        assert!(report.passed(), "{report:?}");
        assert!(ra.pinned, "the conversion no longer gives the pinned manifest - rerun the convert example and pin it");
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sets/data-1.toml");
        assert_eq!(fs::read(&ra.manifest_path).unwrap(), fs::read(committed).unwrap());
        fs::remove_dir_all(&a).unwrap();
        fs::remove_dir_all(&b).unwrap();
    }
}

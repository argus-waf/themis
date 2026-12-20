use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use themis_core::{RequestRef, Requests, SetTable};

use crate::manifest::Manifest;
use crate::wire::read_wire;

pub const PLACED_SETS: [&str; 2] = ["placed-eval", "placed-twin"];
pub const LOCATIONS: [&str; 7] = ["query", "form", "cookie", "header", "user_agent", "json", "path"];

/// the parameter name and the header name v10's placements carry the value under - placed_eval's PLACE_NAME and
/// HEADER_NAME
pub(crate) const PLACE_NAME: &[u8] = b"val";
pub(crate) const HEADER_NAME: &[u8] = b"x-probe-data";

/// a way a placed request differs from its carrier beyond the placed value
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Diff {
    Method,
    /// the target changed outside the placement
    Target,
    HeaderAdded,
    HeaderRemoved,
    HeaderChanged,
    /// the same headers in another order
    HeaderReordered,
    /// a header name spelled otherwise than the carrier spells it, or capitalized where every carrier name is
    /// lowercase
    HeaderCase,
    /// the placement's own header (Cookie, the probe header or User-Agent) changed beyond the value
    OwnHeader,
    ContentType,
    ContentLength,
    AcceptEncoding,
    /// a placement outside the body changed the body
    BodyChanged,
    /// a form or json placement dropped a carrier body of another kind
    BodyReplaced,
    /// a form or json placement rewrote the carrier's own body beyond adding the value
    BodyReserialized,
    /// the native request delivers the value still percent-encoded - its client re-encoded every percent sign of a
    /// query holding a stray one - so the placement carries a value the native never delivers
    ValueEncodedInNative,
    /// the value found in the placement is not in the payload's native request, raw or encoded
    ValueNotInNative,
    /// the placement could not be found where its location puts it
    PlacementNotFound,
}

pub const DIFFS: [Diff; 17] = [
    Diff::Method,
    Diff::Target,
    Diff::HeaderAdded,
    Diff::HeaderRemoved,
    Diff::HeaderChanged,
    Diff::HeaderReordered,
    Diff::HeaderCase,
    Diff::OwnHeader,
    Diff::ContentType,
    Diff::ContentLength,
    Diff::AcceptEncoding,
    Diff::BodyChanged,
    Diff::BodyReplaced,
    Diff::BodyReserialized,
    Diff::ValueEncodedInNative,
    Diff::ValueNotInNative,
    Diff::PlacementNotFound,
];

impl Diff {
    pub fn as_str(self) -> &'static str {
        match self {
            Diff::Method => "method",
            Diff::Target => "target",
            Diff::HeaderAdded => "header_added",
            Diff::HeaderRemoved => "header_removed",
            Diff::HeaderChanged => "header_changed",
            Diff::HeaderReordered => "header_reordered",
            Diff::HeaderCase => "header_case",
            Diff::OwnHeader => "own_header",
            Diff::ContentType => "content_type",
            Diff::ContentLength => "content_length",
            Diff::AcceptEncoding => "accept_encoding",
            Diff::BodyChanged => "body_changed",
            Diff::BodyReplaced => "body_replaced",
            Diff::BodyReserialized => "body_reserialized",
            Diff::ValueEncodedInNative => "value_encoded_in_native",
            Diff::ValueNotInNative => "value_not_in_native",
            Diff::PlacementNotFound => "placement_not_found",
        }
    }
}

/// placed rows at one location - how many, how many differ from their carrier only by the value, and the rows with
/// each kind of difference (a row can have several)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LocationCounts {
    pub placed: u64,
    pub clean: u64,
    pub diffs: BTreeMap<Diff, u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SetIntegrity {
    pub set: String,
    pub placed: u64,
    pub clean: u64,
    pub by_location: BTreeMap<String, LocationCounts>,
    /// placed rows whose carrier or native row is not in the set
    pub no_carrier: u64,
    pub no_native: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IntegrityReport {
    pub sets: Vec<SetIntegrity>,
}

/// the placed-row integrity test on data-1's placed-eval and placed-twin - every placed row against its carrier, the
/// value found through the payload's native row
pub fn integrity(dir: &Path, manifest: &Manifest) -> Result<IntegrityReport> {
    let mut sets = Vec::new();
    for name in PLACED_SETS {
        let entry = manifest.set(name).with_context(|| format!("the manifest has no {name}"))?;
        let set = read_wire(&entry.path(dir)?, entry, None)?;
        sets.push(check_set(name, &set.table, &set.requests)?);
    }
    Ok(IntegrityReport { sets })
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match memchr::memchr(b'?', target) {
        Some(at) => (&target[..at], Some(&target[at + 1..])),
        None => (target, None),
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(s: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' if i + 2 < s.len() => match (hex(s[i + 1]), hex(s[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' if plus => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// python's quote(data, safe="") - every byte but letters, digits and _.-~ as %XX
pub(crate) fn quote(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 3);
    for &b in data {
        if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn quote_plus(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 3);
    for &b in data {
        if b == b' ' {
            out.push(b'+');
        } else if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || memchr::memmem::find(hay, needle).is_some()
}

/// the form-decoded values of a query string or a form body
fn form_values(s: &[u8]) -> Vec<Vec<u8>> {
    s.split(|&b| b == b'&')
        .map(|pair| {
            let value = memchr::memchr(b'=', pair).map_or(&pair[..0], |at| &pair[at + 1..]);
            percent_decode(value, true)
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InNative {
    Found,
    Encoded,
    Missing,
}

/// whether the native request holds the value - raw, percent-quoted, quoted with plus, or inside a form-decoded
/// query or body value, by bytes and then lossily as text for a value a JSON body had to carry as U+FFFD - and when
/// it does not, whether one more percent-decoding of those values finds it
fn in_native(native: &RequestRef<'_>, value: &[u8]) -> InNative {
    let forms = [value.to_vec(), quote(value), quote_plus(value)];
    let mut hay: Vec<Vec<u8>> = vec![native.target.to_vec(), native.body.to_vec()];
    hay.extend(native.headers().map(|(_, v)| v.to_vec()));
    if let (_, Some(q)) = split_target(native.target) {
        hay.extend(form_values(q));
    }
    hay.extend(form_values(native.body));
    if let Some(last) = split_target(native.target).0.rsplit(|&b| b == b'/').next() {
        hay.push(percent_decode(last, false));
    }
    let lossy = String::from_utf8_lossy(value).into_owned();
    let holds = |h: &[u8]| contains(h, value) || String::from_utf8_lossy(h).contains(lossy.as_str());
    if hay.iter().any(|h| forms.iter().any(|f| contains(h, f)) || holds(h)) {
        InNative::Found
    } else if hay.iter().any(|h| holds(&percent_decode(h, false))) {
        InNative::Encoded
    } else {
        InNative::Missing
    }
}

fn headers_named<'a>(r: &RequestRef<'a>, name: &[u8]) -> Vec<&'a [u8]> {
    r.headers().filter(|(n, _)| eq(n, name)).map(|(_, v)| v).collect()
}

fn media(r: &RequestRef<'_>) -> Vec<u8> {
    let found = r.header(b"content-type").unwrap_or_default();
    let base = found.split(|&b| b == b';').next().unwrap_or_default();
    base.trim_ascii().to_ascii_lowercase()
}

fn is_json_media(m: &[u8]) -> bool {
    m == b"application/json" || m.ends_with(b"+json")
}

struct Found {
    diffs: Vec<Diff>,
    value: Option<Vec<u8>>,
}

/// every difference between a placed request and its carrier beyond the placed value, and the value itself when it
/// was found where the location puts it
fn compare(location: &str, p: &RequestRef<'_>, c: &RequestRef<'_>) -> Found {
    let mut diffs = Vec::new();
    let mut value: Option<Vec<u8>> = None;
    let body_location = matches!(location, "form" | "json");
    if p.method != c.method {
        diffs.push(Diff::Method);
    }

    let pair_prefix = [PLACE_NAME, b"="].concat();
    match location {
        "query" => {
            let (path, query) = split_target(c.target);
            let expected_head = match query {
                Some(q) if !q.is_empty() => [path, b"?", q, b"&"].concat(),
                _ => [path, b"?"].concat(),
            };
            match p.target.strip_prefix(expected_head.as_slice()).and_then(|rest| rest.strip_prefix(&pair_prefix[..])) {
                Some(rest) if !rest.contains(&b'&') => value = Some(percent_decode(rest, false)),
                _ => {
                    diffs.push(Diff::Target);
                    diffs.push(Diff::PlacementNotFound);
                }
            }
        }
        "path" => {
            let (path, query) = split_target(c.target);
            let head = if path.ends_with(b"/") { path.to_vec() } else { [path, b"/"].concat() };
            let tail = query.map(|q| [b"?", q].concat()).unwrap_or_default();
            let found = p
                .target
                .strip_prefix(head.as_slice())
                .and_then(|rest| rest.strip_suffix(tail.as_slice()))
                .filter(|seg| !seg.is_empty() && !seg.contains(&b'/') && !seg.contains(&b'?'));
            match found {
                Some(seg) => value = Some(percent_decode(seg, false)),
                None => {
                    diffs.push(Diff::Target);
                    diffs.push(Diff::PlacementNotFound);
                }
            }
        }
        _ => {
            if p.target != c.target {
                diffs.push(Diff::Target);
            }
        }
    }

    let own: Option<&[u8]> = match location {
        "cookie" => Some(b"cookie"),
        "header" => Some(HEADER_NAME),
        "user_agent" => Some(b"user-agent"),
        _ => None,
    };
    for (name, kind) in [
        (&b"content-type"[..], Diff::ContentType),
        (b"content-length", Diff::ContentLength),
        (b"accept-encoding", Diff::AcceptEncoding),
    ] {
        if own.is_some_and(|o| eq(o, name)) {
            continue;
        }
        if headers_named(p, name) != headers_named(c, name) {
            diffs.push(kind);
        }
    }
    let skip = |n: &[u8]| {
        eq(n, b"content-type") || eq(n, b"content-length") || eq(n, b"accept-encoding") || own.is_some_and(|o| eq(n, o))
    };
    let ph: Vec<(Vec<u8>, &[u8])> =
        p.headers().filter(|(n, _)| !skip(n)).map(|(n, v)| (n.to_ascii_lowercase(), v)).collect();
    let ch: Vec<(Vec<u8>, &[u8])> =
        c.headers().filter(|(n, _)| !skip(n)).map(|(n, v)| (n.to_ascii_lowercase(), v)).collect();
    if ph != ch {
        let mut pn: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
        let mut cn: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
        for (n, v) in &ph {
            pn.entry(n.as_slice()).or_default().push(v);
        }
        for (n, v) in &ch {
            cn.entry(n.as_slice()).or_default().push(v);
        }
        let added = pn.keys().any(|n| !cn.contains_key(n));
        let removed = cn.keys().any(|n| !pn.contains_key(n));
        let changed = pn.iter().any(|(n, v)| cn.get(n).is_some_and(|w| w != v));
        if added {
            diffs.push(Diff::HeaderAdded);
        }
        if removed {
            diffs.push(Diff::HeaderRemoved);
        }
        if changed {
            diffs.push(Diff::HeaderChanged);
        }
    }
    if reordered(p, c) {
        diffs.push(Diff::HeaderReordered);
    }
    if recased(p, c) {
        diffs.push(Diff::HeaderCase);
    }

    match location {
        "cookie" => {
            let (pc, cc) = (headers_named(p, b"cookie"), headers_named(c, b"cookie"));
            let found = match (pc.as_slice(), cc.as_slice()) {
                ([placed], [] | [[]]) => placed.strip_prefix(&pair_prefix[..]),
                ([placed], [carried]) => placed
                    .strip_prefix(*carried)
                    .and_then(|r| r.strip_prefix(b"; "))
                    .and_then(|r| r.strip_prefix(&pair_prefix[..])),
                _ => None,
            };
            match found {
                Some(v) if !v.contains(&b';') => value = Some(percent_decode(v, false)),
                _ => {
                    diffs.push(Diff::OwnHeader);
                    diffs.push(Diff::PlacementNotFound);
                }
            }
        }
        "header" | "user_agent" => {
            let name = own.expect("a header location names its header");
            let placed = headers_named(p, name);
            let carried = headers_named(c, name);
            let expected = if location == "header" { carried.len() + 1 } else { 1 };
            match placed.last() {
                Some(v) if placed.len() == expected && placed[..placed.len() - 1] == carried[..placed.len() - 1] => {
                    value = Some(v.to_vec())
                }
                _ => {
                    diffs.push(Diff::OwnHeader);
                    diffs.push(Diff::PlacementNotFound);
                }
            }
        }
        _ => {}
    }

    if body_location {
        let carrier_media = media(c);
        let form_carrier = carrier_media == b"application/x-www-form-urlencoded";
        if location == "form" {
            let rest = if c.body.is_empty() {
                Some(p.body)
            } else if form_carrier {
                p.body.strip_prefix(c.body).and_then(|r| r.strip_prefix(b"&"))
            } else {
                diffs.push(Diff::BodyReplaced);
                Some(p.body)
            };
            match rest.and_then(|r| r.strip_prefix(&pair_prefix[..])) {
                Some(v) if !v.contains(&b'&') => value = Some(percent_decode(v, false)),
                _ if form_carrier && !c.body.is_empty() && !p.body.starts_with(c.body) => {
                    diffs.push(Diff::BodyReserialized)
                }
                _ => diffs.push(Diff::PlacementNotFound),
            }
        } else {
            let parsed: Option<serde_json::Value> = serde_json::from_slice(p.body).ok();
            let member = parsed
                .as_ref()
                .and_then(|v| v.as_object())
                .and_then(|o| o.get(std::str::from_utf8(PLACE_NAME).expect("ascii")))
                .and_then(|v| v.as_str())
                .map(|s| s.as_bytes().to_vec());
            match member {
                Some(v) => value = Some(v),
                None => diffs.push(Diff::PlacementNotFound),
            }
            let carrier_object = is_json_media(&carrier_media)
                && serde_json::from_slice::<serde_json::Value>(c.body).ok().is_some_and(|v| v.is_object());
            if !c.body.is_empty() {
                if !carrier_object {
                    diffs.push(Diff::BodyReplaced);
                } else if !json_inserted(c.body, p.body) {
                    diffs.push(Diff::BodyReserialized);
                }
            }
        }
    } else if p.body != c.body {
        diffs.push(Diff::BodyChanged);
    }
    diffs.sort();
    diffs.dedup();
    Found { diffs, value }
}

/// whether the headers both requests hold by name stand in another order - the placement's own header and
/// Content-Type included, since a placement that moves the header it writes leaves a mark of its own
fn reordered(p: &RequestRef<'_>, c: &RequestRef<'_>) -> bool {
    let names = |r: &RequestRef<'_>| r.headers().map(|(n, _)| n.to_ascii_lowercase()).collect::<Vec<_>>();
    let (pn, cn) = (names(p), names(c));
    let mut shared_p: Vec<&Vec<u8>> = pn.iter().filter(|n| cn.contains(n)).collect();
    let mut shared_c: Vec<&Vec<u8>> = cn.iter().filter(|n| pn.contains(n)).collect();
    if shared_p == shared_c {
        return false;
    }
    shared_p.sort();
    shared_c.sort();
    shared_p == shared_c
}

fn lowercase_only(r: &RequestRef<'_>) -> bool {
    r.headers().next().is_some() && r.headers().all(|(n, _)| !n.iter().any(u8::is_ascii_uppercase))
}

fn recased(p: &RequestRef<'_>, c: &RequestRef<'_>) -> bool {
    let lower = lowercase_only(c);
    p.headers().any(|(n, _)| {
        let mut spellings = c.headers().filter(|(m, _)| eq(m, n)).map(|(m, _)| m).peekable();
        match spellings.peek() {
            None => lower && n.iter().any(u8::is_ascii_uppercase),
            Some(_) => !spellings.any(|m| m == n),
        }
    })
}

/// whether the placed body is the carrier's own bytes with one member added before its closing brace
fn json_inserted(carrier: &[u8], placed: &[u8]) -> bool {
    let c = carrier.trim_ascii_end();
    let Some(head) = c.strip_suffix(b"}") else { return false };
    let tail = &carrier[c.len()..];
    placed.starts_with(head) && placed.ends_with(&[b"}", tail].concat()) && placed.len() > carrier.len()
}

/// counts every placed row of one set, given as its table and requests - shared by data-1, the converted rows and
/// v10's own
pub(crate) fn check_set(name: &str, table: &SetTable, requests: &Requests) -> Result<SetIntegrity> {
    let role = table.require("role")?;
    let class = table.require("attack_class")?;
    let pid = table.require("payload_id")?;
    let location = table.require("location")?;
    let carrier_id = table.require("carrier_id")?;
    let mut carriers: HashMap<&str, usize> = HashMap::new();
    let mut natives: HashMap<(&str, &str), usize> = HashMap::new();
    for i in 0..table.rows() {
        match role.get(i) {
            Some("carrier") => {
                if let Some(c) = carrier_id.get(i) {
                    carriers.insert(c, i);
                }
            }
            Some("native") => {
                if let (Some(k), Some(p)) = (class.get(i), pid.get(i)) {
                    natives.insert((k, p), i);
                }
            }
            _ => {}
        }
    }
    let mut out = SetIntegrity { set: name.to_string(), ..SetIntegrity::default() };
    for loc in LOCATIONS {
        out.by_location.insert(loc.to_string(), LocationCounts::default());
    }
    for i in 0..table.rows() {
        if role.get(i) != Some("placed") {
            continue;
        }
        let loc = location.get(i).unwrap_or("");
        let Some(&c) = carrier_id.get(i).and_then(|c| carriers.get(c)) else {
            out.no_carrier += 1;
            continue;
        };
        let found = compare(loc, &requests.get(i), &requests.get(c));
        let mut diffs = found.diffs;
        let native = class.get(i).zip(pid.get(i)).and_then(|k| natives.get(&k));
        match (native, &found.value) {
            (None, _) => out.no_native += 1,
            (Some(&n), Some(v)) => match in_native(&requests.get(n), v) {
                InNative::Found => {}
                InNative::Encoded => diffs.push(Diff::ValueEncodedInNative),
                InNative::Missing => diffs.push(Diff::ValueNotInNative),
            },
            _ => {}
        }
        let cell = out.by_location.entry(loc.to_string()).or_default();
        cell.placed += 1;
        out.placed += 1;
        if diffs.is_empty() {
            cell.clean += 1;
            out.clean += 1;
        }
        for d in diffs {
            *cell.diffs.entry(d).or_default() += 1;
        }
    }
    Ok(out)
}

/// the minimal-diff form of a placed request, or None to keep it as it is - the carrier's own header block in its
/// order and spelling with the placement's User-Agent, Cookie or Content-Type written where the carrier holds that
/// header (appended, lowercase when every carrier name is, where it holds none), and a json placement's member added
/// to the carrier's own bytes. Only an order, a name's case or a re-serialization changes - the headers as a set and
/// the body as JSON stay what they were
pub(crate) fn rebuild(location: &str, p: &RequestRef<'_>, c: &RequestRef<'_>) -> Option<themis_core::Request> {
    let own: &[u8] = match location {
        "user_agent" => b"user-agent",
        "cookie" => b"cookie",
        "form" | "json" => b"content-type",
        _ => return None,
    };
    let placed = headers_named(p, own);
    let [value] = placed.as_slice() else { return None };
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = c.headers().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
    match headers.iter().filter(|(n, _)| eq(n, own)).count() {
        0 => {
            let name = p.headers().find(|(n, _)| eq(n, own)).map(|(n, _)| n.to_vec())?;
            let name = if lowercase_only(c) { name.to_ascii_lowercase() } else { name };
            headers.push((name, value.to_vec()));
        }
        1 => {
            let at = headers.iter().position(|(n, _)| eq(n, own))?;
            headers[at].1 = value.to_vec();
        }
        _ => return None,
    }
    let body = match location {
        "json" => json_minimal(c, p).unwrap_or_else(|| p.body.to_vec()),
        _ => p.body.to_vec(),
    };
    let out = themis_core::Request { method: p.method.to_string(), target: p.target.to_vec(), headers, body };
    same_headers(&out.as_ref(), p).then_some(())?;
    if location == "json" && out.body != p.body {
        let a: serde_json::Value = serde_json::from_slice(&out.body).ok()?;
        let b: serde_json::Value = serde_json::from_slice(p.body).ok()?;
        (a == b).then_some(())?;
    }
    (out.as_ref() != *p).then_some(out)
}

fn same_headers(a: &RequestRef<'_>, b: &RequestRef<'_>) -> bool {
    let key = |r: &RequestRef<'_>| {
        let mut v: Vec<(Vec<u8>, Vec<u8>)> = r.headers().map(|(n, v)| (n.to_ascii_lowercase(), v.to_vec())).collect();
        v.sort();
        v
    };
    key(a) == key(b)
}

/// the carrier's JSON object bytes with the placed member added before the closing brace
fn json_minimal(c: &RequestRef<'_>, p: &RequestRef<'_>) -> Option<Vec<u8>> {
    if !is_json_media(&media(c)) {
        return None;
    }
    let carrier: serde_json::Value = serde_json::from_slice(c.body).ok()?;
    let object = carrier.as_object()?;
    let key = std::str::from_utf8(PLACE_NAME).ok()?;
    if object.contains_key(key) {
        return None;
    }
    let placed: serde_json::Value = serde_json::from_slice(p.body).ok()?;
    let value = placed.as_object()?.get(key)?.as_str()?;
    let trimmed = c.body.trim_ascii_end();
    let head = trimmed.strip_suffix(b"}")?;
    let tail = &c.body[trimmed.len()..];
    let sep: &[u8] = if object.is_empty() { b"" } else { b", " };
    let member = format!("\"{key}\": {}", serde_json::to_string(value).ok()?);
    Some([head, sep, member.as_bytes(), b"}", tail].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use themis_core::{Column, Ids, Request};

    type Row<'a> = (&'a str, Option<&'a str>, Option<i32>, Option<&'a str>, Option<i32>);

    fn table(rows: &[Row<'_>]) -> SetTable {
        SetTable {
            name: "p".into(),
            ids: (0..rows.len())
                .map(|i| format!("p:{i}"))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
                .collect::<Ids>(),
            labels: rows.iter().map(|r| if r.0 == "carrier" { 0 } else { 1 }).collect(),
            columns: vec![
                Column::from_values("role", rows.iter().map(|r| Some(r.0))),
                Column::from_values("attack_class", rows.iter().map(|r| r.1)),
                Column::from_values("payload_id", rows.iter().map(|r| r.2.map(|x| x.to_string()))),
                Column::from_values("location", rows.iter().map(|r| r.3)),
                Column::from_values("carrier_id", rows.iter().map(|r| r.4.map(|x| x.to_string()))),
            ],
        }
    }

    fn carrier() -> Request {
        Request::new("GET", b"/shop?a=1".to_vec())
            .with_header("user-agent", "browser")
            .with_header("Accept", "*/*")
            .with_header("Content-Type", "application/json")
            .with_header("Cookie", "s=1")
            .with_body(br#"{"k":1}"#.to_vec())
    }

    fn placed(location: &str) -> Request {
        let c = carrier();
        let mut p = c.clone();
        let v = "probe-value-1";
        match location {
            "query" => p.target = format!("/shop?a=1&val={v}").into_bytes(),
            "path" => p.target = format!("/shop/{v}?a=1").into_bytes(),
            "cookie" => p.headers[3].1 = format!("s=1; val={v}").into_bytes(),
            "header" => p.headers.push((b"x-probe-data".to_vec(), v.as_bytes().to_vec())),
            "user_agent" => {
                p.headers.remove(0);
                p.headers.push((b"User-Agent".to_vec(), v.as_bytes().to_vec()));
            }
            "json" => {
                p.method = "POST".into();
                p.headers.remove(2);
                p.headers.push((b"Content-Type".to_vec(), b"application/json".to_vec()));
                p.body = format!(r#"{{"k": 1, "val": "{v}"}}"#).into_bytes();
            }
            "form" => {
                p.method = "POST".into();
                p.headers.remove(2);
                p.headers.push((b"Content-Type".to_vec(), b"application/x-www-form-urlencoded".to_vec()));
                p.body = format!("val={v}").into_bytes();
            }
            _ => unreachable!(),
        }
        p
    }

    fn native() -> Request {
        Request::new("GET", b"/?p=probe-value-1".to_vec())
    }

    #[test]
    fn counts_what_a_placement_changes_beyond_the_value() {
        let c = carrier();
        let diffs = |loc: &str| compare(loc, &placed(loc).as_ref(), &c.as_ref()).diffs;
        assert_eq!(diffs("query"), vec![]);
        assert_eq!(diffs("path"), vec![]);
        assert_eq!(diffs("cookie"), vec![]);
        assert_eq!(diffs("header"), vec![]);
        assert_eq!(diffs("user_agent"), vec![Diff::HeaderReordered, Diff::HeaderCase]);
        assert_eq!(diffs("json"), vec![Diff::Method, Diff::HeaderReordered, Diff::BodyReserialized]);
        assert_eq!(diffs("form"), vec![Diff::Method, Diff::HeaderReordered, Diff::ContentType, Diff::BodyReplaced]);
        let mut odd = placed("query");
        odd.headers.push((b"Accept-Encoding".to_vec(), b"gzip".to_vec()));
        odd.body = b"other".to_vec();
        assert_eq!(compare("query", &odd.as_ref(), &c.as_ref()).diffs, vec![Diff::AcceptEncoding, Diff::BodyChanged]);
        let found = compare("cookie", &placed("cookie").as_ref(), &c.as_ref());
        assert_eq!(found.value.as_deref(), Some(&b"probe-value-1"[..]));
    }

    #[test]
    fn a_set_is_counted_by_location_and_checked_against_its_native() {
        let rows = [
            ("carrier", None, None, None, Some(0)),
            ("native", Some("x"), Some(0), None, None),
            ("placed", Some("x"), Some(0), Some("query"), Some(0)),
            ("placed", Some("x"), Some(0), Some("json"), Some(0)),
            ("placed", Some("x"), Some(1), Some("cookie"), Some(0)),
        ];
        let requests: Requests =
            [carrier(), native(), placed("query"), placed("json"), placed("cookie")].into_iter().collect();
        let report = check_set("p", &table(&rows), &requests).unwrap();
        assert_eq!((report.placed, report.clean, report.no_native), (3, 2, 1));
        assert_eq!(report.by_location["query"].clean, 1);
        assert_eq!(report.by_location["json"].diffs[&Diff::Method], 1);
        let mut other = native();
        other.target = b"/?p=different".to_vec();
        let requests: Requests =
            [carrier(), other, placed("query"), placed("json"), placed("cookie")].into_iter().collect();
        let report = check_set("p", &table(&rows), &requests).unwrap();
        assert_eq!(report.by_location["query"].diffs[&Diff::ValueNotInNative], 1);
        let mut encoded = native();
        encoded.target = b"/?p=probe%252Dvalue%252D1".to_vec();
        let requests: Requests =
            [carrier(), encoded, placed("query"), placed("json"), placed("cookie")].into_iter().collect();
        let report = check_set("p", &table(&rows), &requests).unwrap();
        assert_eq!(report.by_location["query"].diffs[&Diff::ValueEncodedInNative], 1);
        assert!(!report.by_location["query"].diffs.contains_key(&Diff::ValueNotInNative));
    }

    #[test]
    fn the_rebuild_restores_the_carrier_order_and_bytes() {
        let c = carrier();
        let ua = rebuild("user_agent", &placed("user_agent").as_ref(), &c.as_ref()).unwrap();
        assert_eq!(ua.headers[0], (b"user-agent".to_vec(), b"probe-value-1".to_vec()));
        assert!(compare("user_agent", &ua.as_ref(), &c.as_ref()).diffs.is_empty());
        let json = rebuild("json", &placed("json").as_ref(), &c.as_ref()).unwrap();
        assert_eq!(json.body, br#"{"k":1, "val": "probe-value-1"}"#);
        assert_eq!(compare("json", &json.as_ref(), &c.as_ref()).diffs, vec![Diff::Method]);
        let form = rebuild("form", &placed("form").as_ref(), &c.as_ref()).unwrap();
        assert_eq!(
            compare("form", &form.as_ref(), &c.as_ref()).diffs,
            vec![Diff::Method, Diff::ContentType, Diff::BodyReplaced]
        );
        assert!(rebuild("query", &placed("query").as_ref(), &c.as_ref()).is_none());
        let bare = Request::new("GET", b"/".to_vec()).with_header("accept", "*/*");
        let mut cookie = bare.clone();
        cookie.headers.push((b"Cookie".to_vec(), b"val=probe-value-1".to_vec()));
        assert_eq!(compare("cookie", &cookie.as_ref(), &bare.as_ref()).diffs, vec![Diff::HeaderCase]);
        let fixed = rebuild("cookie", &cookie.as_ref(), &bare.as_ref()).unwrap();
        assert_eq!(fixed.headers[1].0, b"cookie");
        assert!(compare("cookie", &fixed.as_ref(), &bare.as_ref()).diffs.is_empty());
        let mut moved = cookie.clone();
        moved.headers[0].1 = b"text/html".to_vec();
        assert!(rebuild("cookie", &moved.as_ref(), &bare.as_ref()).is_none());
    }

    #[test]
    fn quoting_matches_python() {
        assert_eq!(quote(b"a b/c~"), b"a%20b%2Fc~");
        assert_eq!(quote_plus(b"a b&"), b"a+b%26");
        assert_eq!(percent_decode(b"a%2fb+c%zz%4", true), b"a/b c%zz%4");
        assert_eq!(percent_decode(b"%41%", false), b"A%");
    }
}

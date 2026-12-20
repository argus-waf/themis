use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use arrow_array::cast::AsArray;
use arrow_array::types::Int8Type;
use arrow_array::{
    ArrayRef, BinaryArray, BooleanArray, Int8Array, Int32Array, ListArray, RecordBatch, StringArray, StructArray,
};
use arrow_buffer::OffsetBuffer;
use arrow_schema::{DataType, Field, Fields, Schema, SchemaRef};
use bytes::Bytes;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use themis_core::{ATTACK, BENIGN, Bits, Column, Ids, Label, LookPermit, Request, RequestRef, Requests, SetTable};

use crate::manifest::SetEntry;
use crate::table::texts;

pub const FORMAT: &str = "wire-1";
pub const KEY_FORMAT: &str = "themis.format";
pub const KEY_SET: &str = "themis.set";
pub const KEY_DATA_VERSION: &str = "themis.data_version";

/// a target longer than this is past the usual request-line limits of nginx and Apache
pub const LONG_TARGET: usize = 8190;

/// the columns every wire-1 file opens with, in this order - the set's grouping columns follow them
pub const WIRE_COLUMNS: [&str; 9] =
    ["id", "method", "target", "headers", "body", "host_field", "label", "body_encoded", "long_target"];

const CHUNK: usize = 65_536;
const ZSTD_LEVEL: i32 = 3;

/// why a row cannot be in a wire-1 file
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RowError {
    #[error("the method is not an upper-case HTTP token")]
    Method,
    #[error("the target is empty or holds a byte outside 0x21-0x7e")]
    TargetBytes,
    #[error("the target neither starts with exactly one / nor is *")]
    TargetStart,
    #[error("the target holds a #")]
    TargetFragment,
    #[error("header {index}'s name is not an HTTP token")]
    HeaderName { index: usize },
    #[error("header {index}'s value holds a control byte")]
    ControlByte { index: usize },
    #[error("header {index} is a stored {name} - Themis frames every request itself")]
    Framing { index: usize, name: &'static str },
    #[error("host_field is {flag} and the row stores {hosts} Host headers")]
    Host { flag: bool, hosts: usize },
    #[error("body_encoded is {flag} and the row stores {found} Content-Encoding headers")]
    BodyEncoded { flag: bool, found: usize },
    #[error("long_target is {flag} for a target of {len} bytes")]
    LongTarget { flag: bool, len: usize },
    #[error("label {0} is neither 0 nor 1")]
    Label(Label),
}

/// why a set file was refused before or while it was parsed
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    #[error("{set} is a {class} set - it opens only with a look permit from `themis look`")]
    NeedsLook { set: String, class: themis_core::SetClass },
    #[error("the look permit is for {permit_set} at {permit_sha256}, not {set} at {sha256}")]
    PermitMismatch { set: String, sha256: String, permit_set: String, permit_sha256: String },
    #[error("{set} is not built")]
    NotBuilt { set: String },
    #[error("{path} hashes to {found}, and the manifest pins {set} at {expected}")]
    Sha256 { set: String, path: String, expected: String, found: String },
    #[error("{set}: row {row} ({id}) {error}")]
    Row { set: String, row: usize, id: String, error: RowError },
}

pub(crate) fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// an RFC 9110 token - what a method and a header name must be
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| tchar(b))
}

/// whether a header value can go on the wire as it is - no CR, LF, NUL or other control byte besides HTAB (DEL
/// included) while obs-text (0x80-0xff) passes. themis-replay's encoder holds values to the same rule
pub fn value_sendable(value: &[u8]) -> bool {
    value.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// spec section 1's checks on one row and its flags - the target, the header block, the framing headers and the Host
/// rule. A file holding a row that fails is refused whole
pub fn check_row(
    request: &RequestRef<'_>,
    host_field: bool,
    body_encoded: bool,
    long_target: bool,
) -> Result<(), RowError> {
    let method = request.method.as_bytes();
    if !is_token(method) || method.iter().any(u8::is_ascii_lowercase) {
        return Err(RowError::Method);
    }
    let target = request.target;
    if target.is_empty() || !target.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
        return Err(RowError::TargetBytes);
    }
    let star = target == b"*";
    if !star && (target[0] != b'/' || target.get(1) == Some(&b'/')) {
        return Err(RowError::TargetStart);
    }
    if memchr::memchr(b'#', target).is_some() {
        return Err(RowError::TargetFragment);
    }
    let mut hosts = 0;
    let mut encodings = 0;
    for (index, (name, value)) in request.headers().enumerate() {
        if !is_token(name) {
            return Err(RowError::HeaderName { index });
        }
        if !value_sendable(value) {
            return Err(RowError::ControlByte { index });
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            return Err(RowError::Framing { index, name: "Content-Length" });
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(RowError::Framing { index, name: "Transfer-Encoding" });
        }
        hosts += name.eq_ignore_ascii_case(b"host") as usize;
        encodings += name.eq_ignore_ascii_case(b"content-encoding") as usize;
    }
    if hosts != host_field as usize {
        return Err(RowError::Host { flag: host_field, hosts });
    }
    if body_encoded != (encodings > 0) {
        return Err(RowError::BodyEncoded { flag: body_encoded, found: encodings });
    }
    if long_target != (target.len() > LONG_TARGET) {
        return Err(RowError::LongTarget { flag: long_target, len: target.len() });
    }
    Ok(())
}

/// the flags a request earns - host_field, body_encoded and long_target - read off its bytes
pub fn flags(request: &RequestRef<'_>) -> (bool, bool, bool) {
    let mut host = false;
    let mut encoded = false;
    for (name, _) in request.headers() {
        host |= name.eq_ignore_ascii_case(b"host");
        encoded |= name.eq_ignore_ascii_case(b"content-encoding");
    }
    (host, encoded, request.target.len() > LONG_TARGET)
}

/// one row of a set in the wire form
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireRow {
    pub id: String,
    pub request: Request,
    pub host_field: bool,
    pub label: Label,
    pub body_encoded: bool,
    pub long_target: bool,
}

impl WireRow {
    /// a row with its flags read off the request
    pub fn new(id: impl Into<String>, request: Request, label: Label) -> WireRow {
        let (host_field, body_encoded, long_target) = flags(&request.as_ref());
        WireRow { id: id.into(), request, host_field, label, body_encoded, long_target }
    }
}

/// a grouping column's values, one per row - null where a row has none
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Values {
    Text(Vec<Option<String>>),
    Int(Vec<Option<i32>>),
}

/// a grouping column as it is written - the scorer reads it back as text, integers in decimal
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub values: Values,
}

impl Group {
    pub fn text<S: Into<String>>(name: impl Into<String>, values: impl IntoIterator<Item = Option<S>>) -> Group {
        Group { name: name.into(), values: Values::Text(values.into_iter().map(|v| v.map(Into::into)).collect()) }
    }

    pub fn int(name: impl Into<String>, values: impl IntoIterator<Item = Option<i32>>) -> Group {
        Group { name: name.into(), values: Values::Int(values.into_iter().collect()) }
    }

    pub fn len(&self) -> usize {
        match &self.values {
            Values::Text(v) => v.len(),
            Values::Int(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// the rows at these positions, in this order
    pub fn take(&self, rows: &[usize]) -> Group {
        let values = match &self.values {
            Values::Text(v) => Values::Text(rows.iter().map(|&i| v[i].clone()).collect()),
            Values::Int(v) => Values::Int(rows.iter().map(|&i| v[i]).collect()),
        };
        Group { name: self.name.clone(), values }
    }

    /// the column as the scorer reads it - text, integers in decimal
    pub fn to_column(&self) -> Column {
        match &self.values {
            Values::Text(v) => Column::from_values(self.name.clone(), v.iter().map(Option::as_deref)),
            Values::Int(v) => Column::from_values(self.name.clone(), v.iter().map(|x| x.map(|n| n.to_string()))),
        }
    }

    fn data_type(&self) -> DataType {
        match self.values {
            Values::Text(_) => DataType::Utf8,
            Values::Int(_) => DataType::Int32,
        }
    }

    fn array(&self, rows: Range<usize>) -> ArrayRef {
        match &self.values {
            Values::Text(v) => Arc::new(v[rows].iter().map(Option::as_deref).collect::<StringArray>()),
            Values::Int(v) => Arc::new(Int32Array::from(v[rows].to_vec())),
        }
    }
}

/// a set's rows column by column - what write_wire builds from rows, and what a converter fills directly
#[derive(Clone, Debug, Default)]
pub struct WireBatch {
    pub ids: Ids,
    pub labels: Vec<Label>,
    pub requests: Requests,
    pub host_field: Vec<bool>,
    pub body_encoded: Vec<bool>,
    pub long_target: Vec<bool>,
}

impl WireBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.labels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// adds a row with its flags read off the request
    pub fn push(&mut self, id: &str, request: &RequestRef<'_>, label: Label) {
        let (host, encoded, long) = flags(request);
        self.push_with(id, request, label, host, encoded, long);
    }

    pub fn push_row(&mut self, row: &WireRow) {
        self.push_with(&row.id, &row.request.as_ref(), row.label, row.host_field, row.body_encoded, row.long_target);
    }

    fn push_with(&mut self, id: &str, request: &RequestRef<'_>, label: Label, host: bool, encoded: bool, long: bool) {
        self.ids.push(id);
        self.labels.push(label);
        self.requests.push_ref(request);
        self.host_field.push(host);
        self.body_encoded.push(encoded);
        self.long_target.push(long);
    }

    /// every row through check_row, ids unique and labels 0 or 1 - the first failure, by row
    pub fn check(&self, set: &str) -> Result<()> {
        if let Some((row, error)) = (0..self.len())
            .into_par_iter()
            .filter_map(|i| self.check_one(i).err().map(|e| (i, e)))
            .min_by_key(|(i, _)| *i)
        {
            return Err(LoadError::Row { set: set.to_string(), row, id: self.ids.get(row).to_string(), error }.into());
        }
        self.ids.check().with_context(|| format!("{set}'s ids"))?;
        Ok(())
    }

    fn check_one(&self, i: usize) -> Result<(), RowError> {
        let label = self.labels[i];
        if label != BENIGN && label != ATTACK {
            return Err(RowError::Label(label));
        }
        check_row(&self.requests.get(i), self.host_field[i], self.body_encoded[i], self.long_target[i])
    }
}

/// a set loaded through its manifest entry - the scorer's table, the requests in row order and the three flags
#[derive(Clone, Debug)]
pub struct WireSet {
    pub table: SetTable,
    pub requests: Requests,
    pub host_field: Bits,
    pub body_encoded: Bits,
    pub long_target: Bits,
}

impl WireSet {
    pub fn rows(&self) -> usize {
        self.table.rows()
    }
}

fn header_fields() -> Fields {
    Fields::from(vec![Field::new("name", DataType::Binary, false), Field::new("value", DataType::Binary, false)])
}

fn header_item() -> Field {
    Field::new("element", DataType::Struct(header_fields()), false)
}

fn wire_schema(groups: &[Group]) -> Schema {
    let mut fields = vec![
        Field::new("id", DataType::Utf8, false),
        Field::new("method", DataType::Utf8, false),
        Field::new("target", DataType::Binary, false),
        Field::new("headers", DataType::List(Arc::new(header_item())), false),
        Field::new("body", DataType::Binary, false),
        Field::new("host_field", DataType::Boolean, false),
        Field::new("label", DataType::Int8, false),
        Field::new("body_encoded", DataType::Boolean, false),
        Field::new("long_target", DataType::Boolean, false),
    ];
    fields.extend(groups.iter().map(|g| Field::new(g.name.clone(), g.data_type(), true)));
    Schema::new(fields)
}

fn chunk(schema: &SchemaRef, batch: &WireBatch, groups: &[Group], rows: Range<usize>) -> Result<RecordBatch> {
    let reqs: Vec<RequestRef<'_>> = rows.clone().map(|i| batch.requests.get(i)).collect();
    let ids = StringArray::from_iter_values(rows.clone().map(|i| batch.ids.get(i)));
    let methods = StringArray::from_iter_values(reqs.iter().map(|r| r.method));
    let targets = BinaryArray::from_iter_values(reqs.iter().map(|r| r.target));
    let names = BinaryArray::from_iter_values(reqs.iter().flat_map(|r| r.headers().map(|(n, _)| n)));
    let values = BinaryArray::from_iter_values(reqs.iter().flat_map(|r| r.headers().map(|(_, v)| v)));
    let entries = StructArray::new(header_fields(), vec![Arc::new(names) as ArrayRef, Arc::new(values)], None);
    let offsets = OffsetBuffer::from_lengths(reqs.iter().map(|r| r.header_count()));
    let headers = ListArray::new(Arc::new(header_item()), offsets, Arc::new(entries), None);
    let bodies = BinaryArray::from_iter_values(reqs.iter().map(|r| r.body));
    let bools = |v: &[bool]| Arc::new(BooleanArray::from(v[rows.clone()].to_vec())) as ArrayRef;
    let labels = Int8Array::from_iter_values(batch.labels[rows.clone()].iter().map(|&l| l as i8));
    let mut columns: Vec<ArrayRef> = vec![
        Arc::new(ids),
        Arc::new(methods),
        Arc::new(targets),
        Arc::new(headers),
        Arc::new(bodies),
        bools(&batch.host_field),
        Arc::new(labels),
        bools(&batch.body_encoded),
        bools(&batch.long_target),
    ];
    columns.extend(groups.iter().map(|g| g.array(rows.clone())));
    Ok(RecordBatch::try_new(schema.clone(), columns)?)
}

fn writer_properties(set: &str, data_version: &str) -> Result<WriterProperties> {
    Ok(WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(ZSTD_LEVEL)?))
        .set_statistics_enabled(EnabledStatistics::None)
        .set_offset_index_disabled(true)
        .set_key_value_metadata(Some(vec![
            KeyValue::new(KEY_FORMAT.to_string(), FORMAT.to_string()),
            KeyValue::new(KEY_SET.to_string(), set.to_string()),
            KeyValue::new(KEY_DATA_VERSION.to_string(), data_version.to_string()),
        ]))
        .build())
}

struct Hashing<W: Write> {
    inner: W,
    hash: Sha256,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// writes a wire-1 file and returns its sha256. Every row must pass check_row and every grouping column must hold one
/// value per row. The same rows give the same bytes on every machine - one fixed chunking, compression level and
/// footer, and no statistics. The file appears whole or not at all
pub fn write_batch(path: &Path, set: &str, data_version: &str, batch: &WireBatch, groups: &[Group]) -> Result<String> {
    batch.check(set)?;
    let mut seen: HashSet<&str> = WIRE_COLUMNS.iter().copied().collect();
    for g in groups {
        ensure!(seen.insert(&g.name), "{set}: the grouping column {:?} is a wire column or repeats", g.name);
        ensure!(g.len() == batch.len(), "{set}: {} holds {} values for {} rows", g.name, g.len(), batch.len());
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let schema: SchemaRef = Arc::new(wire_schema(groups));
    let file = File::create(&part).with_context(|| format!("creating {}", part.display()))?;
    let out = Hashing { inner: BufWriter::new(file), hash: Sha256::new() };
    let mut writer = ArrowWriter::try_new(out, schema.clone(), Some(writer_properties(set, data_version)?))?;
    let mut start = 0;
    while start < batch.len() {
        let end = (start + CHUNK).min(batch.len());
        writer.write(&chunk(&schema, batch, groups, start..end)?)?;
        start = end;
    }
    let mut out = writer.into_inner()?;
    out.flush()?;
    let file = out.inner.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&part, path).with_context(|| format!("moving {} into place", part.display()))?;
    Ok(hex::encode(out.hash.finalize()))
}

/// writes rows as a wire-1 file and returns its sha256 - see write_batch
pub fn write_wire(path: &Path, set: &str, data_version: &str, rows: &[WireRow], groups: &[Group]) -> Result<String> {
    let mut batch = WireBatch::new();
    for r in rows {
        batch.push_row(r);
    }
    write_batch(path, set, data_version, &batch, groups)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// a file's sha256, read in pieces
pub fn file_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = io::Read::read(&mut f, &mut buf).with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// the door every set file passes - a budgeted or sealed set needs a permit naming it and its sha256 before a byte is
/// read, and the bytes must hash to the entry's sha256 before they are parsed
pub(crate) fn open_entry(path: &Path, entry: &SetEntry, permit: Option<&LookPermit>) -> Result<Bytes> {
    if !entry.built {
        return Err(LoadError::NotBuilt { set: entry.name.clone() }.into());
    }
    if entry.class.needs_look() {
        match permit {
            None => return Err(LoadError::NeedsLook { set: entry.name.clone(), class: entry.class }.into()),
            Some(p) if p.set != entry.name || p.sha256 != entry.sha256 => {
                return Err(LoadError::PermitMismatch {
                    set: entry.name.clone(),
                    sha256: entry.sha256.clone(),
                    permit_set: p.set.clone(),
                    permit_sha256: p.sha256.clone(),
                }
                .into());
            }
            Some(_) => {}
        }
    }
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let found = sha256_hex(&data);
    if found != entry.sha256 {
        return Err(LoadError::Sha256 {
            set: entry.name.clone(),
            path: path.display().to_string(),
            expected: entry.sha256.clone(),
            found,
        }
        .into());
    }
    Ok(Bytes::from(data))
}

/// loads a set file through its manifest entry - the permit and sha256 checks, then the format, the schema and every
/// row's checks. The table holds the entry's grouping columns, `method` read from the wire column when the entry
/// lists it
pub fn read_wire(path: &Path, entry: &SetEntry, permit: Option<&LookPermit>) -> Result<WireSet> {
    let bytes = open_entry(path, entry, permit)?;
    let set = parse_wire(bytes, &entry.name, &entry.columns)?;
    entry.check_counts(&set.table)?;
    Ok(set)
}

/// the grouping columns stored after the wire columns - an entry may also list `method`, which the wire column holds
pub(crate) fn stored_groups(columns: &[String]) -> Vec<&str> {
    columns.iter().map(String::as_str).filter(|c| *c != "method").collect()
}

pub(crate) fn check_footer(meta: &parquet::file::metadata::FileMetaData, set: &str) -> Result<()> {
    let kv = meta.key_value_metadata().map(Vec::as_slice).unwrap_or_default();
    let get = |k: &str| kv.iter().find(|x| x.key == k).and_then(|x| x.value.as_deref());
    ensure!(get(KEY_FORMAT) == Some(FORMAT), "{set}: the file's {KEY_FORMAT} is {:?}, not {FORMAT}", get(KEY_FORMAT));
    ensure!(get(KEY_SET) == Some(set), "{set}: the file names itself {:?}", get(KEY_SET));
    ensure!(get(KEY_DATA_VERSION).is_some_and(|v| !v.is_empty()), "{set}: the file names no data version");
    Ok(())
}

fn check_schema(schema: &Schema, set: &str, groups: &[&str]) -> Result<()> {
    let expected = wire_schema(&[]);
    let fields = schema.fields();
    ensure!(
        fields.len() == WIRE_COLUMNS.len() + groups.len(),
        "{set}: {} columns, where wire-1 with this entry's grouping columns has {}",
        fields.len(),
        WIRE_COLUMNS.len() + groups.len()
    );
    for (i, want) in expected.fields().iter().enumerate() {
        let got = &fields[i];
        ensure!(
            got.name() == want.name() && got.data_type().equals_datatype(want.data_type()) && !got.is_nullable(),
            "{set}: column {i} is {} {} where wire-1 has {} {} not null",
            got.name(),
            got.data_type(),
            want.name(),
            want.data_type()
        );
        if let DataType::List(item) = got.data_type() {
            ensure!(!item.is_nullable(), "{set}: a header entry may be null");
            if let DataType::Struct(inner) = item.data_type() {
                ensure!(inner.iter().all(|f| !f.is_nullable()), "{set}: a header name or value may be null");
            }
        }
    }
    for (k, g) in groups.iter().enumerate() {
        let got = &fields[WIRE_COLUMNS.len() + k];
        ensure!(got.name() == g, "{set}: grouping column {k} is {:?} where the manifest lists {g:?}", got.name());
        ensure!(
            matches!(got.data_type(), DataType::Utf8 | DataType::Int32),
            "{set}: grouping column {g:?} is {} - utf8 or int32 only",
            got.data_type()
        );
    }
    Ok(())
}

/// parses wire-1 bytes already past the door
pub(crate) fn parse_wire(bytes: Bytes, set: &str, columns: &[String]) -> Result<WireSet> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(bytes).with_context(|| format!("{set}: not parquet"))?;
    check_footer(builder.metadata().file_metadata(), set)?;
    let groups = stored_groups(columns);
    check_schema(builder.schema(), set, &groups)?;
    let rows = usize::try_from(builder.metadata().file_metadata().num_rows())?;
    let reader = builder.with_batch_size(CHUNK).build()?;
    let mut batch_out = WireBatch {
        ids: Ids::with_capacity(rows, rows * 24),
        labels: Vec::with_capacity(rows),
        requests: Requests::with_capacity(rows, 0),
        host_field: Vec::with_capacity(rows),
        body_encoded: Vec::with_capacity(rows),
        long_target: Vec::with_capacity(rows),
    };
    let mut cells: Vec<Vec<Option<String>>> = vec![Vec::with_capacity(rows); groups.len()];
    for batch in reader {
        let batch = batch?;
        let id = batch.column(0).as_string::<i32>();
        let method = batch.column(1).as_string::<i32>();
        let target = batch.column(2).as_binary::<i32>();
        let headers = batch.column(3).as_list::<i32>();
        let entries = headers.values().as_struct();
        let names = entries.column(0).as_binary::<i32>();
        let values = entries.column(1).as_binary::<i32>();
        let offsets = headers.value_offsets();
        let body = batch.column(4).as_binary::<i32>();
        let host = batch.column(5).as_boolean();
        let label = batch.column(6).as_primitive::<Int8Type>();
        let encoded = batch.column(7).as_boolean();
        let long = batch.column(8).as_boolean();
        for r in 0..batch.num_rows() {
            let (from, to) = (offsets[r] as usize, offsets[r + 1] as usize);
            batch_out.ids.push(id.value(r));
            let l = label.value(r);
            batch_out.labels.push(if (0..=1).contains(&l) { l as Label } else { u8::MAX });
            batch_out.requests.push(
                method.value(r),
                target.value(r),
                (from..to).map(|k| (names.value(k), values.value(k))),
                body.value(r),
            );
            batch_out.host_field.push(host.value(r));
            batch_out.body_encoded.push(encoded.value(r));
            batch_out.long_target.push(long.value(r));
        }
        for (k, cell) in cells.iter_mut().enumerate() {
            cell.extend(texts(batch.column(WIRE_COLUMNS.len() + k))?);
        }
    }
    batch_out.check(set)?;
    let mut table_columns = Vec::with_capacity(columns.len());
    let mut stored = groups.iter().zip(cells).map(|(g, v)| Column::from_values(*g, v));
    for c in columns {
        if c == "method" {
            table_columns.push(Column::from_values("method", batch_out.requests.iter().map(|r| Some(r.method))));
        } else {
            table_columns.push(stored.next().expect("one stored column per grouping column that is not method"));
        }
    }
    let WireBatch { ids, labels, requests, host_field, body_encoded, long_target } = batch_out;
    Ok(WireSet {
        table: SetTable { name: set.to_string(), ids, labels, columns: table_columns },
        requests,
        host_field: host_field.into_iter().collect(),
        body_encoded: body_encoded.into_iter().collect(),
        long_target: long_target.into_iter().collect(),
    })
}

/// the scorer's view of a set - ids, labels and the entry's grouping columns, never the request bytes - through the
/// same door as read_wire
pub fn read_table_entry(dir: &Path, entry: &SetEntry, permit: Option<&LookPermit>) -> Result<SetTable> {
    let path = entry.path(dir)?;
    let bytes = open_entry(&path, entry, permit)?;
    let meta = parquet::file::metadata::ParquetMetaDataReader::new().parse_and_finish(&bytes)?;
    check_footer(meta.file_metadata(), &entry.name)?;
    let columns: Vec<&str> = entry.columns.iter().map(String::as_str).collect();
    let table = crate::table::read_table_from(bytes, &path.display().to_string(), &entry.name, &columns)?;
    table.ids.check().with_context(|| format!("{}'s ids", entry.name))?;
    entry.check_counts(&table)?;
    Ok(table)
}

/// a WireSet as a batch again, for writing it out or a part of it
impl From<&WireSet> for WireBatch {
    fn from(set: &WireSet) -> WireBatch {
        WireBatch {
            ids: set.table.ids.clone(),
            labels: set.table.labels.clone(),
            requests: set.requests.clone(),
            host_field: set.host_field.iter().collect(),
            body_encoded: set.body_encoded.iter().collect(),
            long_target: set.long_target.iter().collect(),
        }
    }
}

impl WireBatch {
    /// the rows at these positions, in this order
    pub fn take(&self, rows: &[usize]) -> WireBatch {
        let mut out = WireBatch::new();
        for &i in rows {
            out.push_with(
                self.ids.get(i),
                &self.requests.get(i),
                self.labels[i],
                self.host_field[i],
                self.body_encoded[i],
                self.long_target[i],
            );
        }
        out
    }

    pub fn row(&self, i: usize) -> WireRow {
        WireRow {
            id: self.ids.get(i).to_string(),
            request: self.requests.get(i).to_owned(),
            host_field: self.host_field[i],
            label: self.labels[i],
            body_encoded: self.body_encoded[i],
            long_target: self.long_target[i],
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manifest::SetEntry;
    use themis_core::SetClass;

    pub(crate) fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("themis-data-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn sample_rows() -> Vec<WireRow> {
        vec![
            WireRow::new(
                "s:0",
                Request::new("GET", b"/a?q=probe-value-1".to_vec())
                    .with_header("User-Agent", "probe")
                    .with_header("accept", "*/*"),
                BENIGN,
            ),
            WireRow::new(
                "s:1",
                Request::new("POST", b"/form".to_vec())
                    .with_header("Content-Type", "application/x-www-form-urlencoded")
                    .with_header("Content-Encoding", "identity")
                    .with_body(b"k=probe-value-2".to_vec()),
                ATTACK,
            ),
            WireRow::new("s:2", Request::new("OPTIONS", b"*".to_vec()).with_header("Host", "probe.test"), BENIGN),
            WireRow::new("s:3", Request::new("GET", [b"/".as_slice(), &[b'x'; 9000]].concat()), ATTACK),
        ]
    }

    pub(crate) fn sample_groups() -> Vec<Group> {
        vec![
            Group::text("kind", [Some("a"), None, Some("b"), Some("a")]),
            Group::int("n", [Some(7), Some(-1), None, Some(7)]),
        ]
    }

    pub(crate) fn entry_for(name: &str, file: &str, sha256: &str, rows: &[WireRow], columns: &[&str]) -> SetEntry {
        let attack = rows.iter().filter(|r| r.label == ATTACK).count() as u64;
        SetEntry {
            name: name.to_string(),
            file: file.to_string(),
            sha256: sha256.to_string(),
            rows: rows.len() as u64,
            labels: (rows.len() as u64 - attack, attack),
            class: SetClass::Open,
            in_score: false,
            external: false,
            built: true,
            columns: columns.iter().map(|c| c.to_string()).collect(),
            ..SetEntry::default()
        }
    }

    #[test]
    fn writes_and_reads_back_every_part() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("s.parquet");
        let rows = sample_rows();
        let sha = write_wire(&path, "s", "test-1", &rows, &sample_groups()).unwrap();
        assert_eq!(sha, file_sha256(&path).unwrap());
        let entry = entry_for("s", "s.parquet", &sha, &rows, &["kind", "n", "method"]);
        let set = read_wire(&path, &entry, None).unwrap();
        assert_eq!(set.rows(), 4);
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(set.table.ids.get(i), r.id);
            assert_eq!(set.table.labels[i], r.label);
            assert_eq!(set.requests.get(i).to_owned(), r.request);
            assert_eq!(set.host_field.get(i), r.host_field);
            assert_eq!(set.body_encoded.get(i), r.body_encoded);
            assert_eq!(set.long_target.get(i), r.long_target);
        }
        assert_eq!(set.host_field.iter_ones().collect::<Vec<_>>(), vec![2]);
        assert_eq!(set.body_encoded.iter_ones().collect::<Vec<_>>(), vec![1]);
        assert_eq!(set.long_target.iter_ones().collect::<Vec<_>>(), vec![3]);
        let kind = set.table.column("kind").unwrap();
        assert_eq!((kind.get(0), kind.get(1)), (Some("a"), None));
        let n = set.table.column("n").unwrap();
        assert_eq!((n.get(1), n.get(2)), (Some("-1"), None));
        assert_eq!(set.table.column("method").unwrap().get(1), Some("POST"));
        let table = read_table_entry(&dir, &entry, None).unwrap();
        assert_eq!(table.ids, set.table.ids);
        assert_eq!(table.labels, set.table.labels);
        assert_eq!(table.columns, set.table.columns);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_same_rows_give_the_same_bytes() {
        let dir = temp_dir("determinism");
        let rows = sample_rows();
        let a = write_wire(&dir.join("a.parquet"), "s", "test-1", &rows, &sample_groups()).unwrap();
        let b = write_wire(&dir.join("b.parquet"), "s", "test-1", &rows, &sample_groups()).unwrap();
        assert_eq!(a, b);
        assert_eq!(fs::read(dir.join("a.parquet")).unwrap(), fs::read(dir.join("b.parquet")).unwrap());
        let c = write_wire(&dir.join("c.parquet"), "other", "test-1", &rows, &sample_groups()).unwrap();
        assert_ne!(a, c);
        assert!(!dir.join("a.parquet.part").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn footer_names_format_set_and_version() {
        let dir = temp_dir("footer");
        let path = dir.join("s.parquet");
        write_wire(&path, "s", "test-1", &sample_rows(), &[]).unwrap();
        let meta = parquet::file::metadata::ParquetMetaDataReader::new()
            .parse_and_finish(&Bytes::from(fs::read(&path).unwrap()))
            .unwrap();
        let kv: Vec<(String, String)> = meta
            .file_metadata()
            .key_value_metadata()
            .unwrap()
            .iter()
            .filter(|k| k.key.starts_with("themis."))
            .map(|k| (k.key.clone(), k.value.clone().unwrap()))
            .collect();
        assert_eq!(
            kv,
            vec![
                ("themis.format".to_string(), "wire-1".to_string()),
                ("themis.set".to_string(), "s".to_string()),
                ("themis.data_version".to_string(), "test-1".to_string()),
            ]
        );
        let schema = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(fs::read(&path).unwrap())).unwrap();
        let names: Vec<&str> = schema.schema().fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, WIRE_COLUMNS);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_door_wants_a_matching_permit_and_hash() {
        let dir = temp_dir("door");
        let path = dir.join("s.parquet");
        let rows = sample_rows();
        let sha = write_wire(&path, "s", "test-1", &rows, &[]).unwrap();
        let mut entry = entry_for("s", "s.parquet", &sha, &rows, &[]);
        entry.class = SetClass::Budgeted;
        let err = read_wire(&path, &entry, None).unwrap_err();
        assert!(matches!(err.downcast_ref::<LoadError>(), Some(LoadError::NeedsLook { .. })));
        let wrong = LookPermit { set: "s".into(), sha256: "0".repeat(64), entry: "e".into() };
        let err = read_wire(&path, &entry, Some(&wrong)).unwrap_err();
        assert!(matches!(err.downcast_ref::<LoadError>(), Some(LoadError::PermitMismatch { .. })));
        assert!(read_table_entry(&dir, &entry, None).is_err());
        let permit = LookPermit { set: "s".into(), sha256: sha.clone(), entry: "e".into() };
        assert_eq!(read_wire(&path, &entry, Some(&permit)).unwrap().rows(), 4);
        entry.class = SetClass::Open;
        entry.sha256 = "1".repeat(64);
        let err = read_wire(&path, &entry, None).unwrap_err();
        assert!(matches!(err.downcast_ref::<LoadError>(), Some(LoadError::Sha256 { .. })));
        entry.built = false;
        let err = read_wire(&path, &entry, None).unwrap_err();
        assert!(matches!(err.downcast_ref::<LoadError>(), Some(LoadError::NotBuilt { .. })));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn row_checks_follow_the_spec() {
        let ok = |r: Request| {
            let (h, e, l) = flags(&r.as_ref());
            check_row(&r.as_ref(), h, e, l)
        };
        assert_eq!(ok(Request::new("GET", b"/x".to_vec())), Ok(()));
        assert_eq!(ok(Request::new("OPTIONS", b"*".to_vec())), Ok(()));
        assert_eq!(ok(Request::new("get", b"/x".to_vec())), Err(RowError::Method));
        assert_eq!(ok(Request::new("GE T", b"/x".to_vec())), Err(RowError::Method));
        assert_eq!(ok(Request::new("GET", b"".to_vec())), Err(RowError::TargetBytes));
        assert_eq!(ok(Request::new("GET", b"/a b".to_vec())), Err(RowError::TargetBytes));
        assert_eq!(ok(Request::new("GET", b"/\xff".to_vec())), Err(RowError::TargetBytes));
        assert_eq!(ok(Request::new("GET", b"//x".to_vec())), Err(RowError::TargetStart));
        assert_eq!(ok(Request::new("GET", b"x".to_vec())), Err(RowError::TargetStart));
        assert_eq!(ok(Request::new("GET", b"**".to_vec())), Err(RowError::TargetStart));
        assert_eq!(ok(Request::new("GET", b"/x#y".to_vec())), Err(RowError::TargetFragment));
        let header = |n: &str, v: &[u8]| ok(Request::new("GET", b"/".to_vec()).with_header(n, v.to_vec()));
        assert_eq!(header("A B", b"1"), Err(RowError::HeaderName { index: 0 }));
        assert_eq!(header("", b"1"), Err(RowError::HeaderName { index: 0 }));
        assert_eq!(header("A", b"1\r\n"), Err(RowError::ControlByte { index: 0 }));
        assert_eq!(header("A", b"\x00"), Err(RowError::ControlByte { index: 0 }));
        assert_eq!(header("A", b"\x7f"), Err(RowError::ControlByte { index: 0 }));
        assert_eq!(header("A", b"tab\there \x80\xff"), Ok(()));
        assert_eq!(header("content-length", b"3"), Err(RowError::Framing { index: 0, name: "Content-Length" }));
        assert_eq!(header("Transfer-Encoding", b"x"), Err(RowError::Framing { index: 0, name: "Transfer-Encoding" }));
        let two_hosts = Request::new("GET", b"/".to_vec()).with_header("Host", "a").with_header("host", "b");
        assert_eq!(check_row(&two_hosts.as_ref(), true, false, false), Err(RowError::Host { flag: true, hosts: 2 }));
        let no_host = Request::new("GET", b"/".to_vec());
        assert_eq!(check_row(&no_host.as_ref(), true, false, false), Err(RowError::Host { flag: true, hosts: 0 }));
        let host = Request::new("GET", b"/".to_vec()).with_header("HOST", "a");
        assert_eq!(check_row(&host.as_ref(), false, false, false), Err(RowError::Host { flag: false, hosts: 1 }));
        assert_eq!(
            check_row(&no_host.as_ref(), false, true, false),
            Err(RowError::BodyEncoded { flag: true, found: 0 })
        );
        assert_eq!(check_row(&no_host.as_ref(), false, false, true), Err(RowError::LongTarget { flag: true, len: 1 }));
    }

    #[test]
    fn the_writer_refuses_what_the_reader_would() {
        let dir = temp_dir("refuse");
        let mut rows = sample_rows();
        rows[1].request.headers.push((b"Content-Length".to_vec(), b"15".to_vec()));
        let err = write_wire(&dir.join("s.parquet"), "s", "test-1", &rows, &[]).unwrap_err();
        assert!(matches!(err.downcast_ref::<LoadError>(), Some(LoadError::Row { row: 1, .. })));
        assert!(!dir.join("s.parquet").exists());
        let mut rows = sample_rows();
        rows[0].host_field = true;
        assert!(write_wire(&dir.join("s.parquet"), "s", "test-1", &rows, &[]).is_err());
        let mut rows = sample_rows();
        rows[2].id = "s:0".into();
        assert!(write_wire(&dir.join("s.parquet"), "s", "test-1", &rows, &[]).is_err());
        let mut rows = sample_rows();
        rows[3].label = 2;
        assert!(write_wire(&dir.join("s.parquet"), "s", "test-1", &rows, &[]).is_err());
        let short = [Group::text("kind", [Some("a")])];
        assert!(write_wire(&dir.join("s.parquet"), "s", "test-1", &sample_rows(), &short).is_err());
        let clash = [Group::text("label", [Some("a"), None, None, None])];
        assert!(write_wire(&dir.join("s.parquet"), "s", "test-1", &sample_rows(), &clash).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_of_another_set_or_shape_is_refused() {
        let dir = temp_dir("shape");
        let path = dir.join("s.parquet");
        let rows = sample_rows();
        let sha = write_wire(&path, "s", "test-1", &rows, &sample_groups()).unwrap();
        let entry = entry_for("other", "s.parquet", &sha, &rows, &["kind", "n"]);
        assert!(read_wire(&path, &entry, None).is_err());
        let entry = entry_for("s", "s.parquet", &sha, &rows, &["kind"]);
        assert!(read_wire(&path, &entry, None).is_err());
        let entry = entry_for("s", "s.parquet", &sha, &rows, &["n", "kind"]);
        assert!(read_wire(&path, &entry, None).is_err());
        let mut entry = entry_for("s", "s.parquet", &sha, &rows, &["kind", "n"]);
        entry.rows = 5;
        assert!(read_wire(&path, &entry, None).is_err());
        let mut entry = entry_for("s", "s.parquet", &sha, &rows, &["kind", "n"]);
        entry.labels = (1, 3);
        assert!(read_wire(&path, &entry, None).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}

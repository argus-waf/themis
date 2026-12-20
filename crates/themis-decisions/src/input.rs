use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::path::Path;

use arrow_array::cast::AsArray;
use arrow_array::types::{
    Float32Type, Float64Type, Int8Type, Int16Type, Int32Type, Int64Type, UInt8Type, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{Array, ArrowPrimitiveType};
use arrow_schema::DataType;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde::de::{self, Deserialize, Deserializer, Visitor};
use themis_core::{Outcome, Unanswered};

use crate::{DecisionsError, EXAMPLES, IdMap};

/// one row of a decisions file - no decision (blocked None) means the row is unanswered, with the reason's kind
/// (a file row always carries one - `no-decision` stands in only for rows built in code)
#[derive(Clone, Debug, PartialEq)]
pub struct InputDecision {
    pub id: String,
    pub blocked: Option<bool>,
    pub status: Option<u16>,
    pub latency_ms: Option<f64>,
    pub reason: Option<Unanswered>,
    pub score: Option<f32>,
}

impl InputDecision {
    pub fn decided(id: impl Into<String>, blocked: bool) -> Self {
        InputDecision {
            id: id.into(),
            blocked: Some(blocked),
            status: None,
            latency_ms: None,
            reason: None,
            score: None,
        }
    }

    pub fn outcome(&self) -> Outcome {
        let mut o = match self.blocked {
            Some(b) => Outcome::decided(b),
            None => Outcome::unanswered(self.reason.unwrap_or(Unanswered::NoDecision)),
        };
        o.status = self.status;
        o.latency_ns = self.latency_ms.map(|ms| (ms * 1e6).round() as u64);
        o.score = self.score;
        o
    }
}

/// reads a decisions file by its extension - `.parquet`, `.csv`, `.jsonl` or `.ndjson` - refusing duplicate ids
pub fn read_decisions(path: &Path) -> Result<Vec<InputDecision>, DecisionsError> {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let rows = match ext.as_deref() {
        Some("parquet") => read_parquet(path)?,
        Some("csv") => read_csv(path)?,
        Some("jsonl" | "ndjson") => read_jsonl(path)?,
        _ => {
            return Err(DecisionsError::File {
                path: path.into(),
                message: "a decisions file ends in .parquet, .csv, .jsonl or .ndjson".into(),
            });
        }
    };
    refuse_duplicates(&rows)?;
    Ok(rows)
}

fn refuse_duplicates(rows: &[InputDecision]) -> Result<(), DecisionsError> {
    let mut seen: IdMap<&str, bool> = IdMap::with_capacity_and_hasher(rows.len(), Default::default());
    let mut repeated = Vec::new();
    for r in rows {
        match seen.get_mut(r.id.as_str()) {
            None => {
                seen.insert(&r.id, false);
            }
            Some(reported) if !*reported => {
                *reported = true;
                repeated.push(r.id.clone());
            }
            Some(_) => {}
        }
    }
    if repeated.is_empty() {
        return Ok(());
    }
    let count = repeated.len();
    repeated.truncate(EXAMPLES);
    Err(DecisionsError::DuplicateIds { count, examples: repeated })
}

#[derive(Clone, Debug, Default, PartialEq)]
enum Cell<'a> {
    /// the column or key is not there at all
    #[default]
    Absent,
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(Cow<'a, str>),
}

impl fmt::Display for Cell<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cell::Absent | Cell::Null => f.write_str("null"),
            Cell::Bool(b) => write!(f, "{b}"),
            Cell::Int(i) => write!(f, "{i}"),
            Cell::Float(x) => write!(f, "{x:?}"),
            Cell::Str(s) => write!(f, "{s:?}"),
        }
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Cell<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Scalar;

        impl<'de> Visitor<'de> for Scalar {
            type Value = Cell<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string, number, boolean or null")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Cell::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Cell::Int(v as i128))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Cell::Int(v as i128))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(Cell::Float(v))
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Cell::Str(Cow::Borrowed(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Cell::Str(Cow::Owned(v.to_string())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Cell::Str(Cow::Owned(v)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Cell::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Cell::Null)
            }
        }

        d.deserialize_any(Scalar)
    }
}

/// one row's cells, the decision column already chosen
#[derive(Default)]
struct RowCells<'a> {
    id: Cell<'a>,
    blocked: Cell<'a>,
    status: Cell<'a>,
    latency: Cell<'a>,
    reason: Cell<'a>,
    score: Cell<'a>,
}

impl RowCells<'_> {
    fn decide(self, decision: &str) -> Result<InputDecision, String> {
        let id = match self.id {
            Cell::Str(s) if !s.is_empty() => s.into_owned(),
            Cell::Int(i) => i.to_string(),
            Cell::Absent | Cell::Null | Cell::Str(_) => return Err("no id".into()),
            other => return Err(format!("id {other} is not text")),
        };
        let blocked = parse_blocked(&self.blocked).map_err(|v| format!("{id}: {decision} {v}"))?;
        let status = parse_status(&self.status).map_err(|v| format!("{id}: status {v}"))?;
        let latency_ms = parse_latency(&self.latency).map_err(|v| format!("{id}: latency_ms {v}"))?;
        let reason = parse_reason(&self.reason).map_err(|v| format!("{id}: reason {v}"))?;
        let score = parse_score(&self.score).map_err(|v| format!("{id}: score {v}"))?;
        if let (Some(_), Some(r)) = (blocked, reason) {
            return Err(format!("{id}: has a decision and the reason {r} - a reason is only for a row without one"));
        }
        if blocked.is_none() && reason.is_none() {
            return Err(format!(
                "{id}: has no decision and no reason - give {decision}, or a reason saying why it went unanswered"
            ));
        }
        Ok(InputDecision { id, blocked, status, latency_ms, reason, score })
    }
}

fn parse_blocked(c: &Cell<'_>) -> Result<Option<bool>, String> {
    let bad = || Err(format!("{c} is not true, false, 1 or 0"));
    match c {
        Cell::Absent | Cell::Null => Ok(None),
        Cell::Bool(b) => Ok(Some(*b)),
        Cell::Int(0) => Ok(Some(false)),
        Cell::Int(1) => Ok(Some(true)),
        Cell::Str(s) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else if t.eq_ignore_ascii_case("true") || t == "1" {
                Ok(Some(true))
            } else if t.eq_ignore_ascii_case("false") || t == "0" {
                Ok(Some(false))
            } else {
                bad()
            }
        }
        _ => bad(),
    }
}

fn whole(x: f64) -> Option<i128> {
    (x.is_finite() && x.fract() == 0.0 && x.abs() < 1e18).then_some(x as i128)
}

fn parse_status(c: &Cell<'_>) -> Result<Option<u16>, String> {
    let n = match c {
        Cell::Absent | Cell::Null => return Ok(None),
        Cell::Float(x) if x.is_nan() => return Ok(None),
        Cell::Int(i) => Some(*i),
        Cell::Float(x) => whole(*x),
        Cell::Str(s) if s.trim().is_empty() => return Ok(None),
        Cell::Str(s) => s.trim().parse::<i128>().ok().or_else(|| s.trim().parse::<f64>().ok().and_then(whole)),
        Cell::Bool(_) => None,
    };
    match n.and_then(|n| u16::try_from(n).ok()) {
        Some(s) => Ok(Some(s)),
        None => Err(format!("{c} is not a status code")),
    }
}

fn number(c: &Cell<'_>) -> Result<Option<f64>, String> {
    match c {
        Cell::Absent | Cell::Null => Ok(None),
        Cell::Int(i) => Ok(Some(*i as f64)),
        Cell::Float(x) if x.is_nan() => Ok(None),
        Cell::Float(x) => Ok(Some(*x)),
        Cell::Str(s) if s.trim().is_empty() => Ok(None),
        Cell::Str(s) => match s.trim().parse::<f64>() {
            Ok(x) if x.is_nan() => Ok(None),
            Ok(x) => Ok(Some(x)),
            Err(_) => Err(format!("{c} is not a number")),
        },
        Cell::Bool(_) => Err(format!("{c} is not a number")),
    }
}

fn parse_latency(c: &Cell<'_>) -> Result<Option<f64>, String> {
    match number(c)? {
        Some(x) if !x.is_finite() || x < 0.0 => Err(format!("{c} is not a time of 0 or more")),
        x => Ok(x),
    }
}

fn parse_score(c: &Cell<'_>) -> Result<Option<f32>, String> {
    match number(c)? {
        Some(x) if !(x as f32).is_finite() => Err(format!("{c} is not a finite score")),
        x => Ok(x.map(|x| x as f32)),
    }
}

fn parse_reason(c: &Cell<'_>) -> Result<Option<Unanswered>, String> {
    match c {
        Cell::Absent | Cell::Null => Ok(None),
        Cell::Str(s) if s.trim().is_empty() => Ok(None),
        Cell::Str(s) => s.trim().parse::<Unanswered>().map(Some).map_err(|_| {
            let names: Vec<&str> = Unanswered::ALL.iter().map(|u| u.as_str()).collect();
            format!("{c} is not one of {}", names.join(", "))
        }),
        _ => Err(format!("{c} is not the name of an unanswered kind")),
    }
}

/// where each wanted column sits among a file's columns
struct Columns {
    id: usize,
    decision: (usize, &'static str),
    status: Option<usize>,
    latency: Option<usize>,
    reason: Option<usize>,
    score: Option<usize>,
}

impl Columns {
    fn find<'n>(path: &Path, names: impl IntoIterator<Item = &'n str>) -> Result<Columns, DecisionsError> {
        let mut at: HashMap<&str, usize> = HashMap::new();
        for (i, name) in names.into_iter().enumerate() {
            if at.insert(name, i).is_some() {
                return Err(DecisionsError::File { path: path.into(), message: format!("two columns named {name:?}") });
            }
        }
        let missing = |column| DecisionsError::MissingColumn { path: path.into(), column };
        let id = *at.get("id").ok_or_else(|| missing("id"))?;
        let decision = match (at.get("blocked"), at.get("flagged")) {
            (Some(&b), None) => (b, "blocked"),
            (None, Some(&f)) => (f, "flagged"),
            (None, None) => return Err(missing("blocked")),
            (Some(_), Some(_)) => {
                return Err(DecisionsError::File {
                    path: path.into(),
                    message: "both blocked and flagged columns - keep the one the subject's role uses".into(),
                });
            }
        };
        Ok(Columns {
            id,
            decision,
            status: at.get("status").copied(),
            latency: at.get("latency_ms").copied(),
            reason: at.get("reason").copied(),
            score: at.get("score").copied(),
        })
    }

    fn indices(&self) -> Vec<usize> {
        let mut v = vec![self.id, self.decision.0];
        v.extend([self.status, self.latency, self.reason, self.score].into_iter().flatten());
        v
    }
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> DecisionsError + '_ {
    move |source| DecisionsError::Io { path: path.into(), source }
}

fn read_csv(path: &Path) -> Result<Vec<InputDecision>, DecisionsError> {
    let csv_error = |e: csv::Error| DecisionsError::File { path: path.into(), message: e.to_string() };
    let mut rdr =
        csv::ReaderBuilder::new().has_headers(true).buffer_capacity(1 << 20).from_path(path).map_err(|e| {
            match e.into_kind() {
                csv::ErrorKind::Io(source) => DecisionsError::Io { path: path.into(), source },
                other => DecisionsError::File { path: path.into(), message: format!("{other:?}") },
            }
        })?;
    let headers = rdr.byte_headers().map_err(csv_error)?.clone();
    let names: Vec<&str> = headers.iter().map(|h| std::str::from_utf8(h).unwrap_or("").trim()).collect();
    let cols = Columns::find(path, names)?;
    let mut record = csv::ByteRecord::new();
    let mut out = Vec::new();
    while rdr.read_byte_record(&mut record).map_err(csv_error)? {
        let line = record.position().map_or(0, |p| p.line());
        let at = || format!("line {line}");
        let cell = |i: Option<usize>| -> Result<Cell<'_>, DecisionsError> {
            let Some(i) = i else { return Ok(Cell::Absent) };
            let bytes = record.get(i).unwrap_or_default();
            match std::str::from_utf8(bytes) {
                Ok("") => Ok(Cell::Null),
                Ok(s) => Ok(Cell::Str(Cow::Borrowed(s))),
                Err(_) => Err(DecisionsError::Value { path: path.into(), at: at(), message: "not UTF-8 text".into() }),
            }
        };
        let row = RowCells {
            id: cell(Some(cols.id))?,
            blocked: cell(Some(cols.decision.0))?,
            status: cell(cols.status)?,
            latency: cell(cols.latency)?,
            reason: cell(cols.reason)?,
            score: cell(cols.score)?,
        };
        let d = row.decide(cols.decision.1).map_err(|message| DecisionsError::Value {
            path: path.into(),
            at: at(),
            message,
        })?;
        out.push(d);
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct JsonRow<'a> {
    #[serde(borrow, default)]
    id: Cell<'a>,
    #[serde(borrow, default)]
    blocked: Cell<'a>,
    #[serde(borrow, default)]
    flagged: Cell<'a>,
    #[serde(borrow, default)]
    status: Cell<'a>,
    #[serde(borrow, default)]
    latency_ms: Cell<'a>,
    #[serde(borrow, default)]
    reason: Cell<'a>,
    #[serde(borrow, default)]
    score: Cell<'a>,
}

fn read_jsonl(path: &Path) -> Result<Vec<InputDecision>, DecisionsError> {
    let bytes = std::fs::read(path).map_err(io_error(path))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| DecisionsError::File { path: path.into(), message: format!("not UTF-8 text: {e}") })?;
    let mut decision: Option<&'static str> = None;
    let mut bare: Option<DecisionsError> = None;
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let at = || format!("line {}", i + 1);
        let value = |message: String| DecisionsError::Value { path: path.into(), at: at(), message };
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let row: JsonRow<'_> = serde_json::from_str(line).map_err(|e| value(e.to_string()))?;
        let (cell, key) = match (row.blocked, row.flagged) {
            (Cell::Absent, Cell::Absent) => (Cell::Absent, None),
            (b, Cell::Absent) => (b, Some("blocked")),
            (Cell::Absent, f) => (f, Some("flagged")),
            _ => return Err(value("both blocked and flagged - keep the one the subject's role uses".into())),
        };
        match (decision, key) {
            (None, Some(k)) => decision = Some(k),
            (Some(d), Some(k)) if d != k => return Err(value(format!("{k} where earlier rows use {d}"))),
            _ => {}
        }
        let cells = RowCells {
            id: row.id,
            blocked: cell,
            status: row.status,
            latency: row.latency_ms,
            reason: row.reason,
            score: row.score,
        };
        match cells.decide(key.or(decision).unwrap_or("blocked")) {
            Ok(d) => out.push(d),
            // a file with no decision key at all is a missing column, not a bad first row
            Err(m) if decision.is_none() => {
                bare.get_or_insert_with(|| value(m));
            }
            Err(m) => return Err(value(m)),
        }
    }
    if (!out.is_empty() || bare.is_some()) && decision.is_none() {
        return Err(DecisionsError::MissingColumn { path: path.into(), column: "blocked" });
    }
    if let Some(e) = bare {
        return Err(e);
    }
    Ok(out)
}

fn read_parquet(path: &Path) -> Result<Vec<InputDecision>, DecisionsError> {
    let parquet_error =
        |e: parquet::errors::ParquetError| DecisionsError::File { path: path.into(), message: e.to_string() };
    let file = File::open(path).map_err(io_error(path))?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(parquet_error)?;
    let names: Vec<String> = builder.schema().fields().iter().map(|f| f.name().clone()).collect();
    let cols = Columns::find(path, names.iter().map(String::as_str))?;
    let mask = ProjectionMask::roots(builder.parquet_schema(), cols.indices());
    let reader = builder.with_projection(mask).with_batch_size(1 << 16).build().map_err(parquet_error)?;
    let name = |i: Option<usize>| i.map(|i| names[i].as_str());
    let mut out = Vec::new();
    for batch in reader {
        let batch = batch.map_err(|e| DecisionsError::File { path: path.into(), message: e.to_string() })?;
        let rows = batch.num_rows();
        let column = |n: Option<&str>| -> Result<Vec<Cell<'_>>, DecisionsError> {
            let Some(n) = n else { return Ok(vec![Cell::Absent; rows]) };
            let array = batch.column_by_name(n).expect("projected column");
            cells(array.as_ref()).map_err(|message| DecisionsError::File {
                path: path.into(),
                message: format!("column {n:?}: {message}"),
            })
        };
        let mut id = column(name(Some(cols.id)))?.into_iter();
        let mut blocked = column(name(Some(cols.decision.0)))?.into_iter();
        let mut status = column(name(cols.status))?.into_iter();
        let mut latency = column(name(cols.latency))?.into_iter();
        let mut reason = column(name(cols.reason))?.into_iter();
        let mut score = column(name(cols.score))?.into_iter();
        for _ in 0..rows {
            let row = RowCells {
                id: id.next().unwrap_or_default(),
                blocked: blocked.next().unwrap_or_default(),
                status: status.next().unwrap_or_default(),
                latency: latency.next().unwrap_or_default(),
                reason: reason.next().unwrap_or_default(),
                score: score.next().unwrap_or_default(),
            };
            let at = out.len();
            let d = row.decide(cols.decision.1).map_err(|message| DecisionsError::Value {
                path: path.into(),
                at: format!("row {at}"),
                message,
            })?;
            out.push(d);
        }
    }
    Ok(out)
}

fn primitive<T: ArrowPrimitiveType>(a: &dyn Array, cell: impl Fn(T::Native) -> Cell<'static>) -> Vec<Cell<'static>> {
    let p = a.as_primitive::<T>();
    (0..p.len()).map(|i| if p.is_null(i) { Cell::Null } else { cell(p.value(i)) }).collect()
}

fn text(s: Option<&str>) -> Cell<'_> {
    s.map_or(Cell::Null, |s| Cell::Str(Cow::Borrowed(s)))
}

// a byte column some writers use for text
fn utf8<'a>(bytes: impl Iterator<Item = Option<&'a [u8]>>) -> Result<Vec<Cell<'a>>, String> {
    bytes
        .map(|b| match b {
            None => Ok(Cell::Null),
            Some(b) => std::str::from_utf8(b)
                .map(|s| Cell::Str(Cow::Borrowed(s)))
                .map_err(|_| "bytes that are not UTF-8".into()),
        })
        .collect()
}

fn cells(a: &dyn Array) -> Result<Vec<Cell<'_>>, String> {
    Ok(match a.data_type() {
        DataType::Null => vec![Cell::Null; a.len()],
        DataType::Boolean => a.as_boolean().iter().map(|b| b.map_or(Cell::Null, Cell::Bool)).collect(),
        DataType::Int8 => primitive::<Int8Type>(a, |v| Cell::Int(v as i128)),
        DataType::Int16 => primitive::<Int16Type>(a, |v| Cell::Int(v as i128)),
        DataType::Int32 => primitive::<Int32Type>(a, |v| Cell::Int(v as i128)),
        DataType::Int64 => primitive::<Int64Type>(a, |v| Cell::Int(v as i128)),
        DataType::UInt8 => primitive::<UInt8Type>(a, |v| Cell::Int(v as i128)),
        DataType::UInt16 => primitive::<UInt16Type>(a, |v| Cell::Int(v as i128)),
        DataType::UInt32 => primitive::<UInt32Type>(a, |v| Cell::Int(v as i128)),
        DataType::UInt64 => primitive::<UInt64Type>(a, |v| Cell::Int(v as i128)),
        DataType::Float32 => primitive::<Float32Type>(a, |v| Cell::Float(v as f64)),
        DataType::Float64 => primitive::<Float64Type>(a, Cell::Float),
        DataType::Utf8 => a.as_string::<i32>().iter().map(text).collect(),
        DataType::LargeUtf8 => a.as_string::<i64>().iter().map(text).collect(),
        DataType::Utf8View => a.as_string_view().iter().map(text).collect(),
        DataType::Binary => utf8(a.as_binary::<i32>().iter())?,
        DataType::LargeBinary => utf8(a.as_binary::<i64>().iter())?,
        DataType::BinaryView => utf8(a.as_binary_view().iter())?,
        DataType::Dictionary(_, _) => {
            let d = a.as_any_dictionary();
            let values = cells(d.values().as_ref())?;
            let keys = d.normalized_keys();
            (0..a.len()).map(|i| if d.keys().is_null(i) { Cell::Null } else { values[keys[i]].clone() }).collect()
        }
        other => return Err(format!("{other} is not a type Themis reads")),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use arrow_array::{
        BooleanArray, Float32Array, Float64Array, Int8Array, Int64Array, LargeStringArray, RecordBatch, StringArray,
        UInt16Array,
    };
    use arrow_schema::{Field, Schema};
    use parquet::arrow::ArrowWriter;

    use super::*;

    pub(crate) fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("themis-decisions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn write(name: &str, text: &str) -> PathBuf {
        let p = temp(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    fn write_parquet(name: &str, columns: Vec<(&str, Arc<dyn Array>)>) -> PathBuf {
        let fields: Vec<Field> = columns.iter().map(|(n, a)| Field::new(*n, a.data_type().clone(), true)).collect();
        let schema = Arc::new(Schema::new(fields));
        let batch = RecordBatch::try_new(schema.clone(), columns.into_iter().map(|(_, a)| a).collect()).unwrap();
        let p = temp(name);
        let mut w = ArrowWriter::try_new(File::create(&p).unwrap(), schema, None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
        p
    }

    fn blocked(rows: &[InputDecision]) -> Vec<Option<bool>> {
        rows.iter().map(|r| r.blocked).collect()
    }

    #[test]
    fn csv_reads_every_spelling() {
        let p = write(
            "spellings.csv",
            "\u{feff}id,blocked,status,latency_ms,reason,score,extra\n\
             gate:0,true,403,1.5,,0.9,x\n\
             gate:1,FALSE,200,,,,y\n\
             gate:2,1,,,,,\n\
             gate:3,0,,,,,\n\
             gate:4, True ,,,,,\n\
             gate:5,1,,,,,\n\
             gate:6,,,,no-decision,,\n\
             gate:7,,,2,timeout,,\n",
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!(
            blocked(&rows),
            vec![Some(true), Some(false), Some(true), Some(false), Some(true), Some(true), None, None]
        );
        assert_eq!(rows[0].status, Some(403));
        assert_eq!(rows[0].latency_ms, Some(1.5));
        assert_eq!(rows[0].score, Some(0.9));
        assert_eq!((rows[6].reason, rows[7].reason), (Some(Unanswered::NoDecision), Some(Unanswered::Timeout)));
        assert_eq!(rows[6].outcome(), Outcome::unanswered(Unanswered::NoDecision));
        assert_eq!(rows[7].outcome().latency_ns, Some(2_000_000));
        assert_eq!(rows[0].outcome(), Outcome::blocked().with_status(403).with_latency_ns(1_500_000).with_score(0.9));
    }

    #[test]
    fn flagged_is_the_flaggers_column() {
        let p = write("flagged.csv", "flagged,id\n1,a\n0,b\n");
        assert_eq!(blocked(&read_decisions(&p).unwrap()), vec![Some(true), Some(false)]);
        let both = write("both.csv", "id,blocked,flagged\na,1,1\n");
        assert!(matches!(read_decisions(&both), Err(DecisionsError::File { .. })));
        let j = write("flagged.jsonl", "{\"id\":\"a\",\"flagged\":true}\n{\"id\":\"b\",\"flagged\":0}\n");
        assert_eq!(blocked(&read_decisions(&j).unwrap()), vec![Some(true), Some(false)]);
        let mixed = write("mixed.jsonl", "{\"id\":\"a\",\"flagged\":true}\n{\"id\":\"b\",\"blocked\":0}\n");
        let e = read_decisions(&mixed).unwrap_err().to_string();
        assert!(e.contains("line 2") && e.contains("earlier rows use flagged"), "{e}");
    }

    #[test]
    fn bad_values_are_refused_with_their_line() {
        for (name, text, at) in [
            ("two.csv", "id,blocked\na,1\nb,2\n", "line 3"),
            ("half.csv", "id,blocked\na,0.5\n", "line 2"),
            ("yes.csv", "id,blocked\na,yes\n", "line 2"),
            ("status.csv", "id,blocked,status\na,1,70000\n", "line 2"),
            ("negative.csv", "id,blocked,latency_ms\na,1,-1\n", "line 2"),
            ("kind.csv", "id,blocked,reason\na,,lost\n", "line 2"),
            ("reason.csv", "id,blocked,reason\na,1,timeout\n", "line 2"),
            ("bare.csv", "id,blocked,reason\na,1,\nb,,\n", "line 3"),
            ("bare.jsonl", "{\"id\":\"a\",\"blocked\":true}\n{\"id\":\"b\",\"blocked\":null}\n", "line 2"),
            ("late.jsonl", "{\"id\":\"a\"}\n{\"id\":\"b\",\"blocked\":true}\n", "line 1"),
            ("noid.csv", "id,blocked\n,1\n", "line 2"),
            ("bad.jsonl", "{\"id\":\"a\",\"blocked\":true}\n\n{\"id\":\"b\",\"blocked\":\"maybe\"}\n", "line 3"),
            ("float.jsonl", "{\"id\":\"a\",\"blocked\":0.5}\n", "line 1"),
            ("broken.jsonl", "{\"id\":\"a\",\"blocked\":tru}\n", "line 1"),
        ] {
            let e = read_decisions(&write(name, text)).unwrap_err();
            assert!(matches!(&e, DecisionsError::Value { at: a, .. } if a == at), "{name}: {e}");
        }
        assert!(matches!(
            read_decisions(&write("noblocked.csv", "id,status\na,1\n")),
            Err(DecisionsError::MissingColumn { column: "blocked", .. })
        ));
        assert!(matches!(
            read_decisions(&write("noid.jsonl", "{\"blocked\":true}\n")),
            Err(DecisionsError::Value { .. })
        ));
        assert!(matches!(
            read_decisions(&write("nokey.jsonl", "{\"id\":\"a\"}\n")),
            Err(DecisionsError::MissingColumn { column: "blocked", .. })
        ));
        assert!(matches!(read_decisions(&write("x.txt", "")), Err(DecisionsError::File { .. })));
        assert!(matches!(read_decisions(&temp("absent.csv")), Err(DecisionsError::Io { .. })));
    }

    #[test]
    fn jsonl_reads_nulls_numbers_and_reasons() {
        let p = write(
            "rows.ndjson",
            "{\"id\":\"a\",\"blocked\":true,\"latency_ms\":0.25}\r\n\
             {\"id\":\"b\",\"blocked\":null,\"reason\":\"timeout\"}\n\
             {\"id\":\"c\",\"blocked\":null,\"reason\":\"connect\"}\n\
             {\"id\":7,\"blocked\":\"False\",\"status\":200,\"extra\":[1,2]}\n\
             {\"id\":\"d\",\"blocked\":1,\"score\":-2.5}\n",
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!(blocked(&rows), vec![Some(true), None, None, Some(false), Some(true)]);
        assert_eq!(rows[0].latency_ms, Some(0.25));
        assert_eq!((rows[1].reason, rows[2].reason), (Some(Unanswered::Timeout), Some(Unanswered::Connect)));
        assert_eq!((rows[3].id.as_str(), rows[3].status), ("7", Some(200)));
        assert_eq!(rows[4].score, Some(-2.5));
    }

    #[test]
    fn duplicates_are_counted_once_each() {
        let p = write("dup.csv", "id,blocked\na,1\nb,0\na,0\na,1\nc,1\nb,1\n");
        match read_decisions(&p).unwrap_err() {
            DecisionsError::DuplicateIds { count, examples } => {
                assert_eq!(count, 2);
                assert_eq!(examples, vec!["a", "b"]);
            }
            e => panic!("{e}"),
        }
    }

    #[test]
    fn parquet_reads_booleans_floats_and_nulls() {
        let p = write_parquet(
            "plain.parquet",
            vec![
                ("id", Arc::new(StringArray::from(vec!["a", "b", "c", "d"]))),
                ("blocked", Arc::new(BooleanArray::from(vec![Some(true), Some(false), None, None]))),
                ("reason", Arc::new(StringArray::from(vec![None, None, Some("reset"), Some("stage")]))),
                ("status", Arc::new(UInt16Array::from(vec![Some(403), Some(200), None, None]))),
                ("latency_ms", Arc::new(Float64Array::from(vec![Some(0.5), None, Some(f64::NAN), None]))),
                ("score", Arc::new(Float32Array::from(vec![Some(0.75f32), None, None, None]))),
            ],
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!(blocked(&rows), vec![Some(true), Some(false), None, None]);
        assert_eq!(
            rows[0],
            InputDecision {
                status: Some(403),
                latency_ms: Some(0.5),
                score: Some(0.75),
                ..InputDecision::decided("a", true)
            }
        );
        assert_eq!(
            (rows[2].latency_ms, rows[2].reason, rows[3].reason),
            (None, Some(Unanswered::Reset), Some(Unanswered::Stage))
        );
    }

    #[test]
    fn parquet_reads_large_utf8_ids_and_int8_decisions() {
        let p = write_parquet(
            "large.parquet",
            vec![
                ("blocked", Arc::new(Int8Array::from(vec![Some(1), Some(0), None]))),
                ("id", Arc::new(LargeStringArray::from(vec!["wcp:x:1", "wcp:x:2", "wcp:x:3"]))),
                ("status", Arc::new(Int64Array::from(vec![Some(403), None, Some(200)]))),
                ("reason", Arc::new(LargeStringArray::from(vec![None, None, Some("timeout")]))),
            ],
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!(blocked(&rows), vec![Some(true), Some(false), None]);
        assert_eq!(rows[0].id, "wcp:x:1");
        let bad = write_parquet(
            "int2.parquet",
            vec![
                ("id", Arc::new(StringArray::from(vec!["a", "b"]))),
                ("blocked", Arc::new(Int8Array::from(vec![1, 2]))),
            ],
        );
        let e = read_decisions(&bad).unwrap_err();
        assert!(matches!(&e, DecisionsError::Value { at, .. } if at == "row 1"), "{e}");
        let floats = write_parquet(
            "floats.parquet",
            vec![
                ("id", Arc::new(StringArray::from(vec!["a", "b", "c"]))),
                ("flagged", Arc::new(Float64Array::from(vec![1.0, 0.0, f64::NAN]))),
            ],
        );
        assert!(read_decisions(&floats).unwrap_err().to_string().contains("not true, false, 1 or 0"));
        for (name, text) in [
            ("half.csv", "id,blocked\na,0.5\n"),
            ("one.csv", "id,blocked\na,1.0\n"),
            ("yes.csv", "id,blocked\na,yes\n"),
        ] {
            let e = read_decisions(&write(name, text)).unwrap_err();
            assert!(e.to_string().contains("not true, false, 1 or 0"), "{name}: {e}");
        }
    }

    #[test]
    fn parquet_reads_byte_columns_as_text() {
        use arrow_array::BinaryArray;
        let p = write_parquet(
            "binary.parquet",
            vec![
                ("id", Arc::new(BinaryArray::from_vec(vec![b"a", b"b"]))),
                ("blocked", Arc::new(BooleanArray::from(vec![true, false]))),
            ],
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!((rows[0].id.as_str(), rows[1].blocked), ("a", Some(false)));
        let bad = write_parquet(
            "badbytes.parquet",
            vec![
                ("id", Arc::new(BinaryArray::from_vec(vec![b"a", &[0xff, 0xfe]]))),
                ("blocked", Arc::new(BooleanArray::from(vec![true, false]))),
            ],
        );
        assert!(read_decisions(&bad).unwrap_err().to_string().contains("not UTF-8"));
    }

    #[test]
    fn parquet_reads_dictionary_columns() {
        use arrow_array::DictionaryArray;
        use arrow_array::types::Int32Type;
        let reasons: DictionaryArray<Int32Type> = vec![None, Some("timeout"), Some("reset")].into_iter().collect();
        let p = write_parquet(
            "dict.parquet",
            vec![
                ("id", Arc::new(StringArray::from(vec!["a", "b", "c"]))),
                ("blocked", Arc::new(BooleanArray::from(vec![Some(true), None, None]))),
                ("reason", Arc::new(reasons)),
            ],
        );
        let rows = read_decisions(&p).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.reason).collect::<Vec<_>>(),
            vec![None, Some(Unanswered::Timeout), Some(Unanswered::Reset)]
        );
    }
}

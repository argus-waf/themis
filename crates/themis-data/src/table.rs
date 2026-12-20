use std::fs::File;
use std::path::Path;

use anyhow::{Context, Result, bail};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int8Type, Int16Type, Int32Type, Int64Type, UInt8Type, UInt16Type, UInt32Type, UInt64Type};
use arrow_array::{Array, ArrayRef, RecordBatch};
use arrow_schema::DataType;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::reader::ChunkReader;
use themis_core::{Column, Ids, Label, SetTable};

/// reads a set's ids, labels and the named grouping columns from any parquet file that has them - a data-1 set file,
/// or a v10 file for the parity tests. Every grouping column comes back as text, integers in decimal
pub fn read_table(path: &Path, name: &str, columns: &[&str]) -> Result<SetTable> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    read_table_from(file, &path.display().to_string(), name, columns)
}

pub(crate) fn read_table_from<R: ChunkReader + 'static>(
    reader: R,
    origin: &str,
    name: &str,
    columns: &[&str],
) -> Result<SetTable> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(reader).with_context(|| format!("reading {origin}"))?;
    let schema = builder.parquet_schema().clone();
    let mut wanted: Vec<&str> = vec!["id", "label"];
    wanted.extend(columns.iter().copied());
    let mut leaves = Vec::new();
    for w in &wanted {
        let at = (0..schema.num_columns()).find(|&i| schema.column(i).path().string() == *w);
        match at {
            Some(i) => leaves.push(i),
            None => bail!("{origin} has no {w:?} column"),
        }
    }
    let mask = ProjectionMask::leaves(&schema, leaves);
    let reader = builder.with_projection(mask).with_batch_size(65_536).build()?;
    let mut ids = Ids::new();
    let mut labels: Vec<Label> = Vec::new();
    let mut cells: Vec<Vec<Option<String>>> = vec![Vec::new(); columns.len()];
    for batch in reader {
        let batch: RecordBatch = batch?;
        let id = column(&batch, "id")?;
        for v in texts(&id).with_context(|| format!("{origin}: id"))? {
            match v {
                Some(v) => ids.push(&v),
                None => bail!("{origin}: row {} has no id", ids.len()),
            }
        }
        let label = column(&batch, "label")?;
        read_labels(&label, &mut labels).with_context(|| format!("{origin}: label"))?;
        for (k, c) in columns.iter().enumerate() {
            let a = column(&batch, c)?;
            cells[k].extend(texts(&a).with_context(|| format!("{origin}: {c}"))?);
        }
    }
    let columns = columns.iter().zip(cells).map(|(c, v)| Column::from_values(*c, v)).collect();
    Ok(SetTable { name: name.to_string(), ids, labels, columns })
}

fn read_labels(a: &ArrayRef, out: &mut Vec<Label>) -> Result<()> {
    if let DataType::Int8 = a.data_type() {
        for (i, v) in a.as_primitive::<Int8Type>().iter().enumerate() {
            match v {
                Some(0) => out.push(themis_core::BENIGN),
                Some(1) => out.push(themis_core::ATTACK),
                other => bail!("row {} has label {other:?}", out.len() + i),
            }
        }
        return Ok(());
    }
    for v in texts(a)? {
        let l: Label = match v.as_deref() {
            Some("0") => themis_core::BENIGN,
            Some("1") => themis_core::ATTACK,
            other => bail!("row {} has label {other:?}", out.len()),
        };
        out.push(l);
    }
    Ok(())
}

fn column(batch: &RecordBatch, name: &str) -> Result<ArrayRef> {
    batch.column_by_name(name).cloned().with_context(|| format!("no {name:?} column in the batch"))
}

pub(crate) fn texts(a: &ArrayRef) -> Result<Vec<Option<String>>> {
    fn ints<T: arrow_array::ArrowPrimitiveType>(a: &ArrayRef) -> Vec<Option<String>>
    where
        T::Native: std::fmt::Display,
    {
        a.as_primitive::<T>().iter().map(|v| v.map(|x| x.to_string())).collect()
    }
    fn utf8(bytes: &[u8]) -> Result<String> {
        Ok(std::str::from_utf8(bytes).context("a value is not utf-8")?.to_string())
    }
    Ok(match a.data_type() {
        DataType::Utf8 => a.as_string::<i32>().iter().map(|v| v.map(str::to_string)).collect(),
        DataType::LargeUtf8 => a.as_string::<i64>().iter().map(|v| v.map(str::to_string)).collect(),
        DataType::Utf8View => a.as_string_view().iter().map(|v| v.map(str::to_string)).collect(),
        DataType::Binary => a.as_binary::<i32>().iter().map(|v| v.map(utf8).transpose()).collect::<Result<_>>()?,
        DataType::LargeBinary => a.as_binary::<i64>().iter().map(|v| v.map(utf8).transpose()).collect::<Result<_>>()?,
        DataType::Boolean => a.as_boolean().iter().map(|v| v.map(|b| b.to_string())).collect(),
        DataType::Int8 => ints::<Int8Type>(a),
        DataType::Int16 => ints::<Int16Type>(a),
        DataType::Int32 => ints::<Int32Type>(a),
        DataType::Int64 => ints::<Int64Type>(a),
        DataType::UInt8 => ints::<UInt8Type>(a),
        DataType::UInt16 => ints::<UInt16Type>(a),
        DataType::UInt32 => ints::<UInt32Type>(a),
        DataType::UInt64 => ints::<UInt64Type>(a),
        DataType::Dictionary(_, _) => {
            let d = a.as_any_dictionary();
            let values = texts(d.values())?;
            let keys = d.normalized_keys();
            (0..a.len()).map(|i| if a.is_null(i) { None } else { values[keys[i]].clone() }).collect()
        }
        other => bail!("a grouping column of type {other} is not supported"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use arrow_array::{Int8Array, Int32Array, StringArray};
    use parquet::arrow::ArrowWriter;

    #[test]
    fn reads_ids_labels_and_columns_as_text() {
        let dir = std::env::temp_dir().join(format!("themis-table-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.parquet");
        let batch = RecordBatch::try_from_iter(vec![
            ("id", Arc::new(StringArray::from(vec!["s:0", "s:1", "s:2"])) as ArrayRef),
            ("label", Arc::new(Int8Array::from(vec![0, 1, 0])) as ArrayRef),
            ("site", Arc::new(StringArray::from(vec![Some("b"), None, Some("a")])) as ArrayRef),
            ("payload_id", Arc::new(Int32Array::from(vec![7, 8, 7])) as ArrayRef),
        ])
        .unwrap();
        let mut w = ArrowWriter::try_new(File::create(&path).unwrap(), batch.schema(), None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
        let t = read_table(&path, "s", &["site", "payload_id"]).unwrap();
        assert_eq!(t.rows(), 3);
        assert_eq!(t.ids.get(1), "s:1");
        assert_eq!(t.labels, vec![0, 1, 0]);
        assert_eq!(t.column("site").unwrap().get(1), None);
        assert_eq!(t.column("payload_id").unwrap().get(2), Some("7"));
        assert!(read_table(&path, "s", &["nope"]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_label_outside_zero_and_one() {
        let dir = std::env::temp_dir().join(format!("themis-table-label-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.parquet");
        let batch = RecordBatch::try_from_iter(vec![
            ("id", Arc::new(StringArray::from(vec!["s:0", "s:1"])) as ArrayRef),
            ("label", Arc::new(Int8Array::from(vec![0, 2])) as ArrayRef),
        ])
        .unwrap();
        let mut w = ArrowWriter::try_new(File::create(&path).unwrap(), batch.schema(), None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
        assert!(read_table(&path, "s", &[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

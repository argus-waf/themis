use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use themis_core::{SetClass, SetTable};

use crate::shortcut::Shortcut;
use crate::wire::{file_sha256, read_wire, sha256_hex};

/// each data version's manifest and the sha256 its file hashes to, with line ends read as LF - a manifest edited by
/// hand or written by another converter no longer loads
pub const PINNED: &[(&str, &str)] = &[("data-1", "5efb7a5d52866d29e53884e447ee99b5ae47a0aeae906b588ebc102d8af9af30")];

const HEADER: &str = "\
# a Themis set manifest - written by themis-data, never by hand. its sha256 is pinned in the crate (PINNED)
#
# every set file is wire-1 - parquet compressed with zstd, its columns exactly these and in this order
#   id            utf8, not null - the row's stable id
#   method        utf8 - an upper-case RFC 9110 token
#   target        binary - origin form, exactly one leading / or *, bytes 0x21-0x7e only, no #
#   headers       list<struct<name: binary, value: binary>> - the header block in send order, case kept
#   body          binary - empty when there is none
#   host_field    bool - the row carries its own Host, the value under test, so the sender adds none
#   label         int8 - 0 benign, 1 attack
#   body_encoded  bool - a Content-Encoding header is stored
#   long_target   bool - the target is over 8,190 bytes
#   then the set's grouping columns, utf8 or int32 - never sent
# with footer key-value metadata themis.format = wire-1, themis.set = <name>, themis.data_version = <version>
#
# the header block never holds Content-Length or Transfer-Encoding - the sender writes Content-Length from the body,
# and Host unless host_field is set. a row with a control byte in a header value cannot be sent and is not stored
#
# per set - file is relative to the Themis checkout, labels = [benign, attack], columns are the grouping columns
# (method there is read from the wire column), class is open, budgeted (only through a logged look, aggregates only,
# at most max_looks) or sealed (not built), in_score says whether the one score reads the set
";

/// where a data version came from
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub manifest_sha256: String,
    pub about: String,
}

/// the one fixed browser header set some rows are sent inside - the same bytes for every row and both labels, added
/// only where a row lacks the name, before the row's own headers
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wrap {
    pub applies_to: Vec<String>,
    pub about: String,
    pub headers: Vec<(String, String)>,
}

/// what the conversion changed in one set, in rows unless named otherwise
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conversion {
    pub source_file: String,
    pub source_sha256: String,
    pub rows_in: u64,
    /// rows that lost a stored Content-Length or Transfer-Encoding
    pub framing_rows: u64,
    pub content_length_dropped: u64,
    pub transfer_encoding_dropped: u64,
    pub host_field: u64,
    pub double_slash: u64,
    /// rows sent inside the wrap header set, and the headers it added to them
    pub wrapped: u64,
    pub wrap_headers_added: u64,
    pub unsendable: u64,
    pub body_encoded: u64,
    pub long_target: u64,
    /// crawl3-check - the distinct (site, identical request) keys
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<u64>,
    /// crawl3-check - third-party rows, and the frozen source and salt third_party and host_hash came from
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_salt: Option<String>,
    /// the placed sets - placed rows rebuilt to a smaller diff from their carrier (docs/data1-integrity.md)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt: Option<u64>,
    /// the label-shortcut check on the source rows, before conversion
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_shortcuts: Vec<Shortcut>,
}

/// how a set built on each machine from outside data was made - tools/wcp-import's inputs, each pinned
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRecord {
    pub tool: String,
    pub wcp_commit: String,
    pub python: String,
    /// the client's pins, tools/wcp-import/requirements.txt
    pub client: Vec<String>,
    /// the frozen split's diagnosis half, and the waf-ml-engine file it was cut from
    pub split_sha256: String,
    pub split_source_sha256: String,
    pub categories_sha256: String,
    /// tools/wcp-import/files.sha256 - the dataset files the build reads, each pinned there
    pub files_sha256: String,
    pub files: u64,
    pub malicious_zip_sha256: String,
    pub content_digest: String,
}

/// a set drawn from another by a frozen key list
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteRecord {
    pub from_set: String,
    pub keys_file: String,
    pub keys_sha256: String,
    pub source: String,
    pub source_sha256: String,
    /// (browsing, attack)
    pub kinds: (u64, u64),
}

/// rows of a source that are in no file and no denominator
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Excluded {
    pub label: String,
    pub family: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    pub rows: u64,
    pub reason: String,
}

/// one set as the manifest knows it
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetEntry {
    pub name: String,
    pub about: String,
    pub file: String,
    /// empty until the set is built
    pub sha256: String,
    pub rows: u64,
    /// (benign, attack)
    pub labels: (u64, u64),
    pub class: SetClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_looks: Option<u32>,
    pub in_score: bool,
    /// built outside the converter, from data Themis never commits
    pub external: bool,
    pub built: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub built_by: String,
    pub columns: Vec<String>,
    /// themis_core::Ids::digest of the ids in row order
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ids_sha256: String,
    /// themis_core::Requests::digest - the requests byte for byte, whatever the file's encoding
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requests_sha256: String,
    /// a set every machine builds for itself - crate::wcp::content_digest over its ids, labels and requests, which a
    /// build must reach before its file is written
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversion: Option<Conversion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import: Option<ImportRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<SuiteRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<Excluded>,
    /// the label-shortcut check on the set's rows - none for a set of one label
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<Shortcut>,
}

impl SetEntry {
    /// the file's path under the Themis checkout - refusing a path that is absolute or climbs out of it
    pub fn path(&self, dir: &Path) -> Result<PathBuf> {
        let mut out = dir.to_path_buf();
        for part in self.file.split('/') {
            ensure!(
                !part.is_empty() && part != "." && part != ".." && !part.contains(['\\', ':']),
                "{}: the file {:?} is not a plain relative path",
                self.name,
                self.file
            );
            out.push(part);
        }
        Ok(out)
    }

    /// the table's rows and labels against the entry's
    pub fn check_counts(&self, table: &SetTable) -> Result<()> {
        ensure!(
            table.rows() as u64 == self.rows,
            "{}: {} rows where the manifest counts {}",
            self.name,
            table.rows(),
            self.rows
        );
        let (b, a) = table.label_counts();
        ensure!(
            (b as u64, a as u64) == self.labels,
            "{}: {b} benign and {a} attack rows where the manifest counts {} and {}",
            self.name,
            self.labels.0,
            self.labels.1
        );
        Ok(())
    }
}

/// a data version's manifest - sets/<version>.toml
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub format: String,
    pub about: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<Wrap>,
    #[serde(default)]
    pub sets: Vec<SetEntry>,
    /// the file's sha256 with line ends read as LF, set by load
    #[serde(skip)]
    pub sha256: String,
}

impl Manifest {
    /// reads a manifest and refuses it unless its sha256 is the one pinned for its version
    pub fn load(path: &Path) -> Result<Manifest> {
        let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let text = String::from_utf8(raw).with_context(|| format!("{} is not utf-8", path.display()))?;
        let manifest = Manifest::parse(&text).with_context(|| format!("reading {}", path.display()))?;
        match PINNED.iter().find(|(v, _)| *v == manifest.version) {
            Some((_, pin)) if *pin == manifest.sha256 => Ok(manifest),
            Some((_, pin)) => bail!(
                "{} hashes to {} and {} is pinned at {pin} - it was edited or written by another converter",
                path.display(),
                manifest.sha256,
                manifest.version
            ),
            None => bail!("{} is {:?}, a data version themis-data does not pin", path.display(), manifest.version),
        }
    }

    /// parses without the pin - for the converter's own output and for tests
    pub(crate) fn parse(text: &str) -> Result<Manifest> {
        let text = text.replace("\r\n", "\n");
        let mut manifest: Manifest = toml::from_str(&text)?;
        manifest.sha256 = sha256_hex(text.as_bytes());
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn set(&self, name: &str) -> Option<&SetEntry> {
        self.sets.iter().find(|s| s.name == name)
    }

    /// the manifest as written to sets/<version>.toml
    pub fn to_toml(&self) -> Result<String> {
        Ok(format!("{HEADER}\n{}", toml::to_string(self)?))
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.version.is_empty(), "the manifest names no version");
        ensure!(self.format == crate::wire::FORMAT, "the manifest's format is {:?}, not wire-1", self.format);
        let mut names = HashSet::new();
        for s in &self.sets {
            ensure!(names.insert(s.name.as_str()), "the manifest lists {} twice", s.name);
            s.path(Path::new("."))?;
            if s.built {
                ensure!(
                    s.sha256.len() == 64 && s.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "{}: the sha256 {:?} is not 64 lower-case hex digits",
                    s.name,
                    s.sha256
                );
                ensure!(s.labels.0 + s.labels.1 == s.rows, "{}: the labels do not add up to the rows", s.name);
            }
            if s.class == SetClass::Budgeted {
                ensure!(s.max_looks.is_some_and(|n| n > 0), "{} is budgeted with no max_looks", s.name);
            }
            let mut columns = HashSet::new();
            for c in &s.columns {
                ensure!(columns.insert(c.as_str()), "{}: the column {c} is listed twice", s.name);
                ensure!(
                    c == "method" || !crate::wire::WIRE_COLUMNS.contains(&c.as_str()),
                    "{}: {c} is a wire column, not a grouping column",
                    s.name
                );
            }
        }
        Ok(())
    }
}

/// how one set fared in verify
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum SetStatus {
    /// an open set - its sha256 and every load check passed
    Loaded {
        rows: u64,
    },
    /// a budgeted or sealed set - its sha256 matched, and it was not parsed
    Hashed,
    NotBuilt,
    Missing,
    Failed {
        error: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SetCheck {
    pub name: String,
    pub class: SetClass,
    pub external: bool,
    #[serde(flatten)]
    pub status: SetStatus,
    pub millis: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub version: String,
    pub manifest_sha256: String,
    pub sets: Vec<SetCheck>,
}

impl VerifyReport {
    /// no set failed, and every built set the converter makes is present - an external set may be missing until its
    /// importer runs
    pub fn passed(&self) -> bool {
        self.sets.iter().all(|s| match s.status {
            SetStatus::Failed { .. } => false,
            SetStatus::Missing => s.external,
            _ => true,
        })
    }
}

/// every built set file under dir against the manifest - open sets are loaded with every check, budgeted and sealed
/// sets are hashed and never parsed
pub fn verify(dir: &Path, manifest: &Manifest) -> Result<VerifyReport> {
    let sets = manifest
        .sets
        .par_iter()
        .map(|entry| {
            let t0 = Instant::now();
            let status = check_one(dir, entry);
            SetCheck {
                name: entry.name.clone(),
                class: entry.class,
                external: entry.external,
                status,
                millis: t0.elapsed().as_millis() as u64,
            }
        })
        .collect();
    Ok(VerifyReport { version: manifest.version.clone(), manifest_sha256: manifest.sha256.clone(), sets })
}

fn check_one(dir: &Path, entry: &SetEntry) -> SetStatus {
    if !entry.built {
        return SetStatus::NotBuilt;
    }
    let path = match entry.path(dir) {
        Ok(p) => p,
        Err(e) => return SetStatus::Failed { error: format!("{e:#}") },
    };
    if !path.exists() {
        return SetStatus::Missing;
    }
    if entry.class.needs_look() {
        return match file_sha256(&path) {
            Ok(found) if found == entry.sha256 => SetStatus::Hashed,
            Ok(found) => SetStatus::Failed {
                error: format!("{} hashes to {found} and the manifest pins {}", path.display(), entry.sha256),
            },
            Err(e) => SetStatus::Failed { error: format!("{e:#}") },
        };
    }
    match read_wire(&path, entry, None) {
        Ok(set) => {
            let ids = set.table.ids.digest();
            let requests = set.requests.digest();
            if !entry.ids_sha256.is_empty() && ids != entry.ids_sha256 {
                SetStatus::Failed { error: format!("the ids digest to {ids}, not the manifest's {}", entry.ids_sha256) }
            } else if !entry.requests_sha256.is_empty() && requests != entry.requests_sha256 {
                SetStatus::Failed {
                    error: format!("the requests digest to {requests}, not the manifest's {}", entry.requests_sha256),
                }
            } else if !entry.content_sha256.is_empty()
                && crate::wcp::content_digest(&set.table.ids, &set.table.labels, &set.requests) != entry.content_sha256
            {
                SetStatus::Failed { error: "the rows do not reach the manifest's content digest".to_string() }
            } else {
                SetStatus::Loaded { rows: set.rows() as u64 }
            }
        }
        Err(e) => SetStatus::Failed { error: format!("{e:#}") },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tests::{entry_for, sample_rows, temp_dir};
    use crate::wire::write_wire;

    fn manifest(sets: Vec<SetEntry>) -> Manifest {
        Manifest {
            version: "test-1".into(),
            format: "wire-1".into(),
            about: "a test".into(),
            source: Some(Source { name: "v0".into(), manifest_sha256: "ab".repeat(32), about: "x".into() }),
            wrap: Some(Wrap {
                applies_to: vec!["s".into()],
                about: "y".into(),
                headers: vec![("Accept".into(), "*/*".into())],
            }),
            sets,
            sha256: String::new(),
        }
    }

    #[test]
    fn round_trips_through_toml() {
        let mut e = entry_for("s", "data/t/s.parquet", &"c".repeat(64), &sample_rows(), &["kind"]);
        e.max_looks = Some(16);
        e.class = SetClass::Budgeted;
        e.conversion = Some(Conversion { rows_in: 5, unsendable: 1, distinct: Some(3), ..Conversion::default() });
        e.excluded = vec![Excluded {
            label: "attack".into(),
            family: "f".into(),
            location: "header".into(),
            mode: "append".into(),
            rows: 1,
            reason: "r".into(),
        }];
        let unbuilt = SetEntry { name: "u".into(), file: "data/u.parquet".into(), ..SetEntry::default() };
        let m = manifest(vec![e, unbuilt]);
        let text = m.to_toml().unwrap();
        assert!(text.starts_with("# a Themis set manifest"));
        let back = Manifest::parse(&text).unwrap();
        assert_eq!(back.sets, m.sets);
        assert_eq!(back.wrap, m.wrap);
        assert_eq!(back.sha256, sha256_hex(text.as_bytes()));
        assert_eq!(Manifest::parse(&text.replace('\n', "\r\n")).unwrap().sha256, back.sha256);
    }

    #[test]
    fn refuses_bad_entries() {
        let rows = sample_rows();
        let good = entry_for("s", "data/s.parquet", &"c".repeat(64), &rows, &[]);
        let check = |e: SetEntry| manifest(vec![e]).validate();
        assert!(check(good.clone()).is_ok());
        assert!(manifest(vec![good.clone(), good.clone()]).validate().is_err());
        assert!(check(SetEntry { sha256: "C".repeat(64), ..good.clone() }).is_err());
        assert!(check(SetEntry { file: "../s.parquet".into(), ..good.clone() }).is_err());
        assert!(check(SetEntry { file: "/abs/s.parquet".into(), ..good.clone() }).is_err());
        assert!(check(SetEntry { file: "c:/s.parquet".into(), ..good.clone() }).is_err());
        assert!(check(SetEntry { labels: (0, 0), ..good.clone() }).is_err());
        assert!(check(SetEntry { class: SetClass::Budgeted, ..good.clone() }).is_err());
        assert!(check(SetEntry { columns: vec!["label".into()], ..good.clone() }).is_err());
        assert!(check(SetEntry { columns: vec!["a".into(), "a".into()], ..good }).is_err());
    }

    #[test]
    fn load_wants_the_pin() {
        let dir = temp_dir("pin");
        let path = dir.join("m.toml");
        fs::write(&path, manifest(vec![]).to_toml().unwrap()).unwrap();
        let err = Manifest::load(&path).unwrap_err().to_string();
        assert!(err.contains("does not pin"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_committed_manifests_match_their_pins() {
        let sets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sets");
        for (version, pin) in PINNED {
            let path = sets.join(format!("{version}.toml"));
            let m = Manifest::load(&path).unwrap_or_else(|e| panic!("{e:#}"));
            assert_eq!(&m.version, version);
            assert_eq!(&m.sha256, pin);
        }
    }

    #[test]
    fn verify_loads_open_sets_and_hashes_the_rest() {
        let dir = temp_dir("verify");
        let rows = sample_rows();
        let sha = write_wire(&dir.join("data/a.parquet"), "a", "test-1", &rows, &[]).unwrap();
        let sha_b = write_wire(&dir.join("data/b.parquet"), "b", "test-1", &rows, &[]).unwrap();
        let open = entry_for("a", "data/a.parquet", &sha, &rows, &[]);
        let mut budgeted = entry_for("b", "data/b.parquet", &sha_b, &rows, &[]);
        budgeted.class = SetClass::Budgeted;
        budgeted.max_looks = Some(16);
        let missing = SetEntry { external: true, ..entry_for("w", "data/w.parquet", &sha, &rows, &[]) };
        let unbuilt = SetEntry { name: "h".into(), file: "data/h.parquet".into(), ..SetEntry::default() };
        let m = manifest(vec![open, budgeted.clone(), missing, unbuilt]);
        let report = verify(&dir, &m).unwrap();
        let status: Vec<&SetStatus> = report.sets.iter().map(|s| &s.status).collect();
        assert_eq!(
            status,
            vec![&SetStatus::Loaded { rows: 4 }, &SetStatus::Hashed, &SetStatus::Missing, &SetStatus::NotBuilt]
        );
        assert!(report.passed());
        let mut wrong = entry_for("a", "data/a.parquet", &sha, &rows, &[]);
        wrong.requests_sha256 = "d".repeat(64);
        let report = verify(&dir, &manifest(vec![wrong])).unwrap();
        assert!(matches!(&report.sets[0].status, SetStatus::Failed { error } if error.contains("requests digest")));
        fs::write(dir.join("data/b.parquet"), b"not the file").unwrap();
        let report = verify(&dir, &manifest(vec![budgeted])).unwrap();
        assert!(matches!(report.sets[0].status, SetStatus::Failed { .. }));
        assert!(!report.passed());
        fs::remove_dir_all(&dir).unwrap();
    }
}

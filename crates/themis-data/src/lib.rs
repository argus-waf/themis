//! Evaluation sets: Themis's wire-form set files, the manifest that pins them, the checks a set passes when it loads,
//! and the conversion of the v10 export into data-1.
//!
//! A wire-1 file is parquet compressed with zstd. Its columns are exactly these, in this order:
//!
//! | column | type | holds |
//! |---|---|---|
//! | `id` | utf8, not null | the row's stable id |
//! | `method` | utf8 | an upper-case RFC 9110 token |
//! | `target` | binary | origin form - exactly one leading `/`, or `*` - bytes 0x21-0x7e only, no `#` |
//! | `headers` | list<struct<name: binary, value: binary>> | the header block in send order, case kept |
//! | `body` | binary | empty when there is none |
//! | `host_field` | bool | the row carries its own Host, the value under test, so the sender adds none |
//! | `label` | int8 | 0 benign, 1 attack |
//! | `body_encoded` | bool | a Content-Encoding header is stored |
//! | `long_target` | bool | the target is over 8,190 bytes |
//! | grouping columns | utf8 or int32 | what the scorer groups by - never sent |
//!
//! The footer's key-value metadata names `themis.format = wire-1`, `themis.set` and `themis.data_version`. The header
//! block never holds Content-Length or Transfer-Encoding: the sender writes Content-Length from the body, and Host
//! unless `host_field` is set. Every request column is required (not null), and a grouping column may hold nulls.
//!
//! A set opens only through its manifest entry ([`read_wire`], [`read_table_entry`]): the file must hash to the
//! entry's sha256 before it is parsed, a budgeted or sealed set needs a [`themis_core::LookPermit`] naming it, and
//! every row passes [`check_row`]. The manifest itself is pinned by sha256 in [`PINNED`].

pub mod convert;
pub mod integrity;
pub mod manifest;
pub mod shortcut;
pub mod table;
pub mod wcp;
pub mod wire;

pub use convert::{ConvertReport, ConvertedSet, DATA_VERSION, V10_MANIFEST_SHA256, WRAP, convert, integrity_stages};
pub use integrity::{Diff, IntegrityReport, LocationCounts, SetIntegrity, integrity};
pub use manifest::{
    Conversion, Excluded, ImportRecord, Manifest, PINNED, SetCheck, SetEntry, SetStatus, Source, SuiteRecord,
    VerifyReport, Wrap, verify,
};
pub use shortcut::{Feature, Shortcut, Why, shortcuts};
pub use table::read_table;
pub use wcp::{BuiltSet, ImportOptions, ImportReport, Unanswerable, content_digest, import};
pub use wire::{
    FORMAT, Group, LONG_TARGET, LoadError, RowError, Values, WIRE_COLUMNS, WireBatch, WireRow, WireSet, check_row,
    file_sha256, flags, is_token, read_table_entry, read_wire, value_sendable, write_batch, write_wire,
};

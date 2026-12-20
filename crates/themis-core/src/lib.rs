//! The types every Themis crate shares: requests as they go on the wire, a set's ids and their digest, how a request
//! ended for a subject, the role a subject is scored in, and the scoring policies still open.

pub mod bits;
pub mod env;
pub mod ids;
pub mod outcome;
pub mod policy;
pub mod request;
pub mod rng;
pub mod role;
pub mod speed;
pub mod table;

pub use bits::Bits;
pub use env::{Environment, Gpu, Machine, SubjectEnv};
pub use ids::{IdError, Ids, ids_digest};
pub use outcome::{Outcome, Unanswered, Verdict};
pub use policy::{Declared, Policy};
pub use request::{HeaderIter, Request, RequestRef, Requests, request_digest};
pub use rng::SeededRng;
pub use role::Role;
pub use speed::{Latency, LookPermit, Ranged, Ratio, SpeedSummary};
pub use table::{Column, NULL_CODE, SetClass, SetTable, TableError};

/// a row's label - benign or attack, or none for a set that carries no labels
pub type Label = u8;
pub const BENIGN: Label = 0;
pub const ATTACK: Label = 1;
pub const UNLABELED: Label = u8::MAX;

/// the version of Themis itself, which is not the version of any set or subject it reads
pub const THEMIS_VERSION: &str = env!("CARGO_PKG_VERSION");

//! the HTTP/1.1 replay client - each request written byte for byte as Themis frames it - kept-alive connections -
//! every answer read and classified as allowed, blocked, rejected or unanswered - the re-send and repair rules - the
//! circuit breaker - the blocking speed client - the cascade - and the servers Themis runs itself (themis-origin, the
//! cascade front and the fault server tests drive). the contract is docs/study/review-replay-speed.md sections 2 to 8

pub mod answer;
pub mod cascade;
pub mod classify;
pub mod config;
pub mod fault;
pub mod origin;
pub mod replay;
pub mod speed;
pub mod wire;

mod link;
mod net;
mod server;

pub use answer::{Answer, AnswerReader, ReadError, ReadOptions};
pub use cascade::{Combine, Pipeline, PipelineRow, Stage, compose, pipeline};
pub use classify::Classifier;
pub use config::{AllowProfile, BlockProfile, ConfigError, Mode, Order, ReplayConfig};
pub use replay::{
    Client, ProbeError, ProbeReport, Probes, RepairTick, RepairWatch, Replay, ReplayStats, RunOptions, StopReason,
};
pub use speed::{
    Moment, Pass, PassReading, SideReading, SpeedConfig, SpeedError, SpeedReading, SpeedSide, cache_suspected,
    decisions_digest, session,
};
pub use wire::{EncodeError, Endpoint, EndpointError, Framing, Prebuilt, encode, sent_host, value_sendable};

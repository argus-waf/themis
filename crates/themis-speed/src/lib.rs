//! Speed statistics, the quiet-machine gate and the machine fingerprint for themis speed.

pub mod gate;
pub mod machine;
pub mod place;
pub mod stats;

mod probe;
mod sys;

pub use gate::{GateReading, quiet_gate, quiet_gate_over};
pub use machine::{
    ToolQuery, fingerprint, is_translated, machine, machine_name, nvidia, process_translated, tool_versions,
};
pub use place::{
    pin_current_thread, pin_process, process_cpu_ns, raise_priority, raise_process_priority, raise_thread_priority,
};
pub use stats::{
    Kind, KindReading, OrderStat, Roles, RoundRatio, ScheduledPass, ServerRecord, SideFacts, SpeedInfo, SpeedReport,
    StatsError, StatsOptions, order_statistic, summarize,
};

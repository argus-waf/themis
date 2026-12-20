use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sys;

/// how long the busy cores and the swap traffic are sampled for
pub const WINDOW: Duration = Duration::from_secs(2);
/// waf-ml-engine's speed.py - the share of the logical CPUs the 1-minute load may reach, never under 2
pub const LOAD_SHARE: f64 = 0.25;
pub const LOAD_FLOOR: f64 = 2.0;
pub const SWAP_MOVED_MB: f64 = 8.0;
pub const SWAP_FULL: f64 = 0.9;
pub const MEMORY_FULL_PCT: f64 = 90.0;
/// linux's memory stall share over 10 s past which tasks wait on memory often enough to move a timing
pub const MEMORY_STALL_PCT: f64 = 10.0;

/// the quiet-machine gate's reading - what was read, the limits it was held to and why it is busy. a field the
/// platform cannot read stays empty and a note says so
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GateReading {
    /// utc, rfc 3339
    pub captured_at: String,
    pub window_ms: u64,
    pub logical_cpus: u32,
    /// processes whose own work is not held against the machine - the subject, the reference and the floor
    pub excluded_pids: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_avg: Option<[f64; 3]>,
    /// max(2, 0.25 x logical CPUs)
    pub load_limit: f64,
    /// what the excluded processes may add to the 1-minute load on top of the limit
    pub allowance: f64,
    /// the whole machine's busy cores over the window
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy_cores: Option<f64>,
    /// the excluded processes' share of busy_cores
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_cores: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_used_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_total_mb: Option<f64>,
    /// swapped in and out over the window
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_moved_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_load_pct: Option<f64>,
    /// macOS's kernel level - normal, warn or critical
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_pressure: Option<String>,
    /// linux's share of the last 10 s some task waited on memory
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_stall_pct: Option<f64>,
    /// the power plan on Windows, the source and low-power mode on macOS, the governor and turbo on Linux
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_battery: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low_power_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_saver: Option<bool>,
    /// nominal, or the warning the system reports
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thermal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub governor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turbo: Option<bool>,
    /// this process's priority class on Windows, its nice value elsewhere
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    pub extra: BTreeMap<String, String>,
    pub reasons: Vec<String>,
    pub notes: Vec<String>,
}

impl GateReading {
    pub fn quiet(&self) -> bool {
        self.reasons.is_empty()
    }
}

/// reads the machine over [`WINDOW`] - the excluded processes are the ones a session runs itself
pub fn quiet_gate(exclude_pids: &[u32]) -> GateReading {
    quiet_gate_over(exclude_pids, WINDOW)
}

/// [`quiet_gate`] over another window
pub fn quiet_gate_over(exclude_pids: &[u32], window: Duration) -> GateReading {
    let cpus = sys::logical_cpus();
    let ticks = sys::cpu_ticks();
    let swapped = sys::swap_moved_bytes();
    let own: Vec<Option<u64>> = exclude_pids.iter().map(|&pid| sys::process_cpu_ns(pid)).collect();
    let started = Instant::now();
    std::thread::sleep(window);
    let elapsed = started.elapsed();

    let mut g = GateReading {
        captured_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        window_ms: elapsed.as_millis() as u64,
        logical_cpus: cpus,
        excluded_pids: exclude_pids.to_vec(),
        load_limit: load_limit(cpus),
        ..GateReading::default()
    };
    if let (Some((busy0, total0)), Some((busy1, total1))) = (ticks, sys::cpu_ticks())
        && total1 > total0
    {
        let share = busy1.saturating_sub(busy0) as f64 / (total1 - total0) as f64;
        g.busy_cores = Some(round2(share * cpus as f64));
    }
    if !exclude_pids.is_empty() {
        let used: u64 = exclude_pids
            .iter()
            .zip(&own)
            .filter_map(|(&pid, before)| Some(sys::process_cpu_ns(pid)?.saturating_sub((*before)?)))
            .sum();
        g.excluded_cores = Some(round2(used as f64 / elapsed.as_nanos().max(1) as f64));
        // a closed loop keeps about one thread runnable - the client and the server take turns
        g.allowance = 1.0;
    }
    if let (Some(before), Some(after)) = (swapped, sys::swap_moved_bytes()) {
        g.swap_moved_mb = Some(crate::probe::mib(after.saturating_sub(before)));
    }
    sys::snapshot(&mut g);
    g.reasons = reasons(&g);
    g
}

pub fn load_limit(cpus: u32) -> f64 {
    LOAD_FLOOR.max(LOAD_SHARE * cpus as f64)
}

/// why the reading is busy - empty when it is quiet
pub fn reasons(g: &GateReading) -> Vec<String> {
    let mut out = Vec::new();
    if let Some([one, ..]) = g.load_avg {
        let limit = g.load_limit + g.allowance;
        if one > limit {
            out.push(format!("load {one:.2} above {limit:.2}"));
        }
    }
    if let Some(busy) = g.busy_cores {
        let others = (busy - g.excluded_cores.unwrap_or(0.0)).max(0.0);
        if others > g.load_limit {
            out.push(format!(
                "{others:.2} cores busy over {:.1} s besides the excluded processes, above {:.2}",
                g.window_ms as f64 / 1000.0,
                g.load_limit
            ));
        }
    }
    if let Some(moved) = g.swap_moved_mb
        && moved > SWAP_MOVED_MB
    {
        out.push(format!("{moved:.0} MB swapped in {:.1} s", g.window_ms as f64 / 1000.0));
    }
    if let (Some(used), Some(total)) = (g.swap_used_mb, g.swap_total_mb)
        && total > 0.0
        && used >= SWAP_FULL * total
    {
        out.push(format!("swap {used:.0} of {total:.0} MB in use"));
    }
    if let Some(pct) = g.memory_load_pct
        && pct >= MEMORY_FULL_PCT
    {
        out.push(format!("memory {pct:.0}% in use"));
    }
    if let Some(level) = g.memory_pressure.as_deref()
        && matches!(level, "warn" | "critical")
    {
        out.push(format!("memory pressure {level}"));
    }
    if let Some(stall) = g.memory_stall_pct
        && stall > MEMORY_STALL_PCT
    {
        out.push(format!("tasks waited on memory {stall:.1}% of the last 10 s"));
    }
    if g.on_battery == Some(true) {
        out.push("on battery power".into());
    }
    if g.low_power_mode == Some(true) {
        out.push("low power mode is on".into());
    }
    if g.power_saver == Some(true) {
        out.push("the power saver plan is active".into());
    }
    if let Some(thermal) = g.thermal.as_deref()
        && thermal != "nominal"
    {
        out.push(format!("thermal: {thermal}"));
    }
    out
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet_mac() -> GateReading {
        GateReading {
            logical_cpus: 10,
            load_avg: Some([1.5, 1.4, 1.3]),
            load_limit: load_limit(10),
            busy_cores: Some(0.8),
            swap_used_mb: Some(500.0),
            swap_total_mb: Some(2048.0),
            swap_moved_mb: Some(0.0),
            memory_pressure: Some("normal".into()),
            on_battery: Some(false),
            low_power_mode: Some(false),
            thermal: Some("nominal".into()),
            window_ms: 2000,
            ..GateReading::default()
        }
    }

    #[test]
    fn the_load_limit_is_speed_py_s() {
        assert_eq!(load_limit(4), 2.0);
        assert_eq!(load_limit(10), 2.5);
        assert_eq!(load_limit(12), 3.0);
        assert!(reasons(&quiet_mac()).is_empty());
    }

    #[test]
    fn each_condition_names_itself() {
        let busy = |f: fn(&mut GateReading)| {
            let mut g = quiet_mac();
            f(&mut g);
            reasons(&g)
        };
        assert_eq!(busy(|g| g.load_avg = Some([2.6, 1.0, 1.0])), vec!["load 2.60 above 2.50"]);
        assert!(busy(|g| g.busy_cores = Some(3.0))[0].starts_with("3.00 cores busy"));
        assert_eq!(busy(|g| g.swap_moved_mb = Some(9.0)), vec!["9 MB swapped in 2.0 s"]);
        assert_eq!(busy(|g| g.swap_used_mb = Some(1900.0)), vec!["swap 1900 of 2048 MB in use"]);
        assert_eq!(busy(|g| g.memory_pressure = Some("warn".into())), vec!["memory pressure warn"]);
        assert_eq!(busy(|g| g.on_battery = Some(true)), vec!["on battery power"]);
        assert_eq!(busy(|g| g.low_power_mode = Some(true)), vec!["low power mode is on"]);
        assert_eq!(busy(|g| g.thermal = Some("cpu speed limit 80%".into())), vec!["thermal: cpu speed limit 80%"]);
        assert_eq!(busy(|g| g.power_saver = Some(true)), vec!["the power saver plan is active"]);
        assert_eq!(busy(|g| g.memory_load_pct = Some(93.0)), vec!["memory 93% in use"]);
        assert_eq!(busy(|g| g.memory_stall_pct = Some(12.5)), vec!["tasks waited on memory 12.5% of the last 10 s"]);
    }

    #[test]
    fn the_excluded_processes_are_not_held_against_the_machine() {
        let mut g = quiet_mac();
        g.load_avg = Some([3.2, 1.0, 1.0]);
        g.busy_cores = Some(3.4);
        assert_eq!(reasons(&g).len(), 2);
        g.allowance = 1.0;
        g.excluded_cores = Some(1.2);
        assert!(reasons(&g).is_empty(), "{:?}", reasons(&g));
    }

    #[test]
    fn a_live_reading_fails_soft_and_serializes() {
        let g = quiet_gate_over(&[std::process::id(), u32::MAX - 7], Duration::from_millis(150));
        assert!(g.logical_cpus >= 1);
        assert!(g.window_ms >= 150);
        assert_eq!(g.allowance, 1.0);
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        {
            assert!(g.busy_cores.is_some(), "{g:?}");
            assert!(g.excluded_cores.is_some());
        }
        assert_eq!(g.quiet(), g.reasons.is_empty());
        let back: GateReading = serde_json::from_str(&serde_json::to_string(&g).unwrap()).unwrap();
        assert_eq!(back, g);
    }
}

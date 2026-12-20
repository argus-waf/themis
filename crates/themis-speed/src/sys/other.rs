use std::io;
use std::process::Child;

use themis_core::Machine;

use crate::gate::GateReading;

pub(crate) fn logical_cpus() -> u32 {
    super::fallback_cpus()
}

pub(crate) fn host_is_arm64() -> Option<bool> {
    None
}

pub(crate) fn fill(_m: &mut Machine) {}

pub(crate) fn snapshot(g: &mut GateReading) {
    g.notes.push(format!("{} has no gate probes - only the window was read", std::env::consts::OS));
}

pub(crate) fn cpu_ticks() -> Option<(u64, u64)> {
    None
}

pub(crate) fn swap_moved_bytes() -> Option<u64> {
    None
}

pub(crate) fn process_cpu_ns(_pid: u32) -> Option<u64> {
    None
}

pub(crate) fn process_translated(_pid: u32) -> Option<bool> {
    None
}

pub(crate) fn pin_thread(_cpu: usize) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn pin_process(_child: &Child, _cpu: usize) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn raise_process(_child: Option<&Child>) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn raise_thread() -> io::Result<bool> {
    Ok(false)
}

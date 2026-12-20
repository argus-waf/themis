//! where a speed reading's processes and the timing thread run. Ok(true) when it is done, Ok(false) when this system
//! or this user cannot do it (macOS never pins - its scheduler takes no affinity), and an error when it was tried and
//! failed

use std::io;
use std::process::Child;

use crate::sys;

/// keeps every thread of a started process on one logical CPU
pub fn pin_process(child: &Child, cpu: usize) -> io::Result<bool> {
    sys::pin_process(child, cpu)
}

/// keeps the calling thread on one logical CPU
pub fn pin_current_thread(cpu: usize) -> io::Result<bool> {
    sys::pin_thread(cpu)
}

/// this process at high priority - the Windows high priority class, nice -10 on Linux where the user may
pub fn raise_priority() -> io::Result<bool> {
    sys::raise_process(None)
}

/// a started process at high priority, as [`raise_priority`] does it
pub fn raise_process_priority(child: &Child) -> io::Result<bool> {
    sys::raise_process(Some(child))
}

/// the calling thread at the top of its process - THREAD_PRIORITY_HIGHEST on Windows, the user-interactive QoS class
/// on macOS
pub fn raise_thread_priority() -> io::Result<bool> {
    sys::raise_thread()
}

/// a process's CPU time so far, user and system, in nanoseconds - for a server's CPU per request over a pass
pub fn process_cpu_ns(pid: u32) -> Option<u64> {
    sys::process_cpu_ns(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timing_thread_can_be_placed() {
        let placed = std::thread::spawn(|| (pin_current_thread(0), raise_thread_priority())).join().unwrap();
        let (pinned, raised) = (placed.0.unwrap(), placed.1.unwrap());
        if cfg!(target_os = "macos") {
            assert!(!pinned && raised);
        }
        if cfg!(any(windows, target_os = "linux")) {
            assert!(pinned);
        }
        assert!(pin_current_thread(usize::MAX).is_err() || cfg!(target_os = "macos"));
    }

    #[test]
    fn this_process_reports_its_cpu_time() {
        let before = process_cpu_ns(std::process::id());
        let started = std::time::Instant::now();
        let mut x = 0u64;
        while started.elapsed() < std::time::Duration::from_millis(60) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        }
        std::hint::black_box(x);
        let after = process_cpu_ns(std::process::id());
        if cfg!(any(windows, target_os = "linux", target_os = "macos")) {
            let spent = after.unwrap() - before.unwrap();
            assert!((30_000_000..2_000_000_000).contains(&spent), "{spent} ns for 60 ms of spinning");
        }
        assert_eq!(process_cpu_ns(u32::MAX - 7), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_child_can_be_pinned_where_the_system_allows() {
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let pinned = pin_process(&child, 0);
        let raised = raise_process_priority(&child);
        child.kill().unwrap();
        child.wait().unwrap();
        if cfg!(target_os = "macos") {
            assert!(!pinned.unwrap());
            assert!(!raised.unwrap());
        } else {
            assert!(pinned.unwrap());
            assert!(raised.is_ok());
        }
    }
}

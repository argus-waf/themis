//! what each system reads and sets - the same functions on every one, each failing soft

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod other;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use other::*;

pub(crate) fn fallback_cpus() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| n.get() as u32)
}

/// the macOS and Linux load average
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn load_avg() -> Option<[f64; 3]> {
    let mut load = [0f64; 3];
    // SAFETY: getloadavg writes at most the 3 values it is asked for into the local array
    let n = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    (n == 3).then(|| load.map(|x| (x * 100.0).round() / 100.0))
}

/// this process's nice value
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn nice() -> Option<i32> {
    // SAFETY: getpriority reads the calling process's own nice value - -1 is also a valid value, hence errno
    unsafe {
        *errno() = 0;
        let n = libc::getpriority(libc::PRIO_PROCESS, 0);
        (n != -1 || *errno() == 0).then_some(n)
    }
}

#[cfg(target_os = "macos")]
unsafe fn errno() -> *mut libc::c_int {
    // SAFETY: the calling thread's own errno slot
    unsafe { libc::__error() }
}

#[cfg(target_os = "linux")]
unsafe fn errno() -> *mut libc::c_int {
    // SAFETY: the calling thread's own errno slot
    unsafe { libc::__errno_location() }
}

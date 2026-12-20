use std::ffi::CString;
use std::io;
use std::process::Child;
use std::sync::OnceLock;
use std::time::Duration;

use themis_core::{Gpu, Machine};

use crate::gate::GateReading;
use crate::probe::{gib, mib, run};

const QUICK: Duration = Duration::from_secs(5);

#[repr(C)]
#[derive(Default)]
struct Timebase {
    numer: u32,
    denom: u32,
}

// libc marks these two deprecated in favour of the mach2 crate - they are plain libSystem symbols
unsafe extern "C" {
    fn mach_host_self() -> libc::mach_port_t;
    fn mach_timebase_info(info: *mut Timebase) -> libc::c_int;
}

fn host() -> libc::mach_port_t {
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    // SAFETY: takes no arguments - the send right is kept for the process's life, so it is taken once
    *HOST.get_or_init(|| unsafe { mach_host_self() })
}

/// mach ticks to nanoseconds - 125/3 on Apple silicon, 1/1 on Intel
fn timebase() -> (u64, u64) {
    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    *TIMEBASE.get_or_init(|| {
        let mut tb = Timebase::default();
        // SAFETY: fills the local struct
        let rc = unsafe { mach_timebase_info(&mut tb) };
        if rc == 0 && tb.denom > 0 { (tb.numer as u64, tb.denom as u64) } else { (1, 1) }
    })
}

fn sysctl_raw(name: &str) -> Option<Vec<u8>> {
    let name = CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: a null buffer asks for the value's size only
    let rc = unsafe { libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: the buffer holds len bytes and sysctl writes at most len, reporting how many
    let rc = unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

fn sysctl_text(name: &str) -> Option<String> {
    let raw = sysctl_raw(name)?;
    let text = String::from_utf8_lossy(&raw).trim_end_matches('\0').trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn sysctl_int(name: &str) -> Option<u64> {
    let raw = sysctl_raw(name)?;
    match raw.len() {
        4 => Some(u32::from_ne_bytes(raw.try_into().ok()?) as u64),
        8 => Some(u64::from_ne_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

pub(crate) fn logical_cpus() -> u32 {
    sysctl_int("hw.logicalcpu").map_or_else(super::fallback_cpus, |n| n as u32)
}

pub(crate) fn host_is_arm64() -> Option<bool> {
    Some(sysctl_int("hw.optional.arm64") == Some(1))
}

pub(crate) fn fill(m: &mut Machine) {
    m.cpu = sysctl_text("machdep.cpu.brand_string").unwrap_or_default();
    m.physical_cores = sysctl_int("hw.physicalcpu").map(|n| n as u32);
    if sysctl_int("hw.nperflevels").unwrap_or(1) >= 2 {
        m.p_cores = sysctl_int("hw.perflevel0.physicalcpu").map(|n| n as u32);
        m.e_cores = sysctl_int("hw.perflevel1.physicalcpu").map(|n| n as u32);
    }
    m.ram_gb = sysctl_int("hw.memsize").map(gib);
    m.os_version = sysctl_text("kern.osproductversion").unwrap_or_default();
    m.os_build = sysctl_text("kern.osversion");
    if let Some(kernel) = sysctl_text("kern.osrelease") {
        m.extra.insert("kernel".into(), kernel);
    }
    // Themis itself may run translated, so the machine's arch is read from the hardware
    if host_is_arm64() == Some(true) {
        m.arch = "aarch64".into();
    }
    if let Some(translated) = sysctl_int("sysctl.proc_translated") {
        m.extra.insert("themis_translated".into(), (translated == 1).to_string());
    }
    m.gpus = apple_gpus();
    m.power = describe_power(power_source().as_deref(), low_power_mode());
}

fn apple_gpus() -> Vec<Gpu> {
    let Some(text) = run("system_profiler", &["SPDisplaysDataType", "-json"], QUICK) else {
        return Vec::new();
    };
    let Ok(found) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    found["SPDisplaysDataType"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|gpu| {
            let name = gpu["sppci_model"].as_str().or_else(|| gpu["_name"].as_str())?;
            let name = match gpu["sppci_cores"].as_str() {
                Some(cores) => format!("{name} ({cores}-core GPU)"),
                None => name.to_string(),
            };
            Some(Gpu { name, driver: None, cuda: None, memory_mb: None })
        })
        .collect()
}

fn power_source() -> Option<String> {
    let text = run("pmset", &["-g", "batt"], QUICK)?;
    let rest = &text[text.find("drawing from '")? + "drawing from '".len()..];
    Some(rest[..rest.find('\'')?].to_string())
}

/// newer Macs say powermode, where 1 is low power as with lowpowermode
fn low_power_mode() -> Option<bool> {
    let text = run("pmset", &["-g"], QUICK)?;
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        match words.next()? {
            "lowpowermode" | "powermode" => Some(words.next()? == "1"),
            _ => None,
        }
    })
}

fn describe_power(source: Option<&str>, low: Option<bool>) -> Option<String> {
    let low = low.map(|on| format!("low power mode {}", if on { "on" } else { "off" }));
    let parts: Vec<String> = source.map(str::to_string).into_iter().chain(low).collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn thermal(text: &str) -> String {
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("CPU_Speed_Limit")
            && let Some(limit) =
                rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim().parse::<u32>().ok()
            && limit < 100
        {
            return format!("cpu speed limit {limit}%");
        }
        if line.contains("warning level") && !line.starts_with("Note: No") {
            return line.to_lowercase();
        }
    }
    "nominal".into()
}

fn swap_usage() -> Option<(u64, u64)> {
    let raw = sysctl_raw("vm.swapusage")?;
    let word = |i: usize| Some(u64::from_ne_bytes(raw.get(i * 8..i * 8 + 8)?.try_into().ok()?));
    // xsw_usage - total, available, used
    Some((word(2)?, word(0)?))
}

pub(crate) fn snapshot(g: &mut GateReading) {
    g.load_avg = super::load_avg();
    if let Some((used, total)) = swap_usage() {
        g.swap_used_mb = Some(mib(used));
        g.swap_total_mb = Some(mib(total));
    }
    g.memory_pressure = sysctl_int("kern.memorystatus_vm_pressure_level").map(|level| match level {
        1 => "normal".to_string(),
        2 => "warn".to_string(),
        4 => "critical".to_string(),
        other => format!("level {other}"),
    });
    let source = power_source();
    let low = low_power_mode();
    g.on_battery = source.as_deref().map(|s| s == "Battery Power");
    g.low_power_mode = low;
    g.power = describe_power(source.as_deref(), low);
    g.thermal = run("pmset", &["-g", "therm"], QUICK).map(|text| thermal(&text));
    g.priority = super::nice().map(|n| format!("nice {n}"));
    for (missing, what) in [
        (g.load_avg.is_none(), "the load average"),
        (g.swap_total_mb.is_none(), "swap use"),
        (g.memory_pressure.is_none(), "memory pressure"),
        (g.on_battery.is_none(), "the power source"),
        (g.thermal.is_none(), "the thermal state"),
        (g.swap_moved_mb.is_none(), "swap traffic"),
    ] {
        if missing {
            g.notes.push(format!("{what} could not be read"));
        }
    }
}

pub(crate) fn cpu_ticks() -> Option<(u64, u64)> {
    let mut ticks = [0 as libc::natural_t; libc::CPU_STATE_MAX as usize];
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: the array has host_cpu_load_info's layout and count says how many natural_t it holds
    let rc = unsafe { libc::host_statistics(host(), libc::HOST_CPU_LOAD_INFO, ticks.as_mut_ptr().cast(), &mut count) };
    if rc != libc::KERN_SUCCESS {
        return None;
    }
    let t = |state: libc::c_int| ticks[state as usize] as u64;
    let busy = t(libc::CPU_STATE_USER) + t(libc::CPU_STATE_SYSTEM) + t(libc::CPU_STATE_NICE);
    Some((busy, busy + t(libc::CPU_STATE_IDLE)))
}

pub(crate) fn swap_moved_bytes() -> Option<u64> {
    // SAFETY: vm_statistics64 is plain counters - all zero is a valid value
    let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: stats is vm_statistics64 and count says how many integer_t it holds
    let rc = unsafe {
        libc::host_statistics64(
            host(),
            libc::HOST_VM_INFO64,
            (&mut stats as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS {
        return None;
    }
    Some((stats.swapins + stats.swapouts) * sysctl_int("hw.pagesize").unwrap_or(16384))
}

pub(crate) fn process_cpu_ns(pid: u32) -> Option<u64> {
    let pid = libc::c_int::try_from(pid).ok()?;
    // SAFETY: proc_taskinfo is plain counters - all zero is a valid value
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: the buffer is one proc_taskinfo and its size is passed
    let n = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, (&mut info as *mut libc::proc_taskinfo).cast(), size)
    };
    if n != size {
        return None;
    }
    // the totals come in mach ticks, not the nanoseconds the header promises
    let (numer, denom) = timebase();
    Some(((info.pti_total_user + info.pti_total_system) as u128 * numer as u128 / denom as u128) as u64)
}

pub(crate) fn process_translated(pid: u32) -> Option<bool> {
    // kinfo_proc on 64-bit macOS, and extern_proc's p_flag inside it
    const KINFO_PROC: usize = 648;
    const P_FLAG: usize = 32;
    const P_TRANSLATED: i32 = 0x0002_0000;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, libc::c_int::try_from(pid).ok()?];
    let mut buf = [0u8; KINFO_PROC];
    let mut len = buf.len();
    // SAFETY: the buffer holds len bytes - sysctl writes at most that and sets len to 0 for a missing pid
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if rc != 0 || len != KINFO_PROC {
        return None;
    }
    let flag = i32::from_ne_bytes(buf[P_FLAG..P_FLAG + 4].try_into().ok()?);
    Some(flag & P_TRANSLATED != 0)
}

pub(crate) fn pin_thread(_cpu: usize) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn pin_process(_child: &Child, _cpu: usize) -> io::Result<bool> {
    Ok(false)
}

/// nice below 0 needs root here - the timing thread's QoS class is the Mac's lever instead
pub(crate) fn raise_process(_child: Option<&Child>) -> io::Result<bool> {
    Ok(false)
}

pub(crate) fn raise_thread() -> io::Result<bool> {
    // SAFETY: sets the calling thread's own QoS class - no pointers involved
    let rc = unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0) };
    if rc == 0 { Ok(true) } else { Err(io::Error::from_raw_os_error(rc)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmset_texts_read() {
        assert_eq!(thermal("Note: No thermal warning level has been recorded\nNote: No CPU power status"), "nominal");
        assert_eq!(thermal("CPU_Scheduler_Limit \t= 100\nCPU_Speed_Limit \t= 72\n"), "cpu speed limit 72%");
        assert_eq!(thermal("CPU_Speed_Limit \t= 100\n"), "nominal");
        assert_eq!(thermal("Thermal warning level set to 2."), "thermal warning level set to 2.");
        assert_eq!(describe_power(Some("AC Power"), Some(false)).as_deref(), Some("AC Power, low power mode off"));
        assert_eq!(describe_power(None, None), None);
    }

    #[test]
    fn the_counters_read() {
        let (busy, total) = cpu_ticks().unwrap();
        assert!(total > busy && busy > 0);
        assert!(swap_moved_bytes().is_some());
        assert!(swap_usage().is_some());
        assert!(sysctl_int("hw.memsize").unwrap() > 1 << 30);
    }
}

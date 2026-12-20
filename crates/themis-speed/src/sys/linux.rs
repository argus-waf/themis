use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::process::Child;

use themis_core::Machine;

use crate::gate::GateReading;
use crate::probe::{field, gib, mib};

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn read_trimmed(path: &str) -> Option<String> {
    read(path).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// "0-3,8,10-11" as the CPUs it names
fn cpu_list(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in text.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                    out.extend(a..=b);
                }
            }
            None => out.extend(part.trim().parse::<usize>().ok()),
        }
    }
    out
}

/// the physical cores a set of logical CPUs sits on - by package and core id
fn cores_of(cpus: &[usize]) -> usize {
    let core = |cpu: usize| {
        let at = format!("/sys/devices/system/cpu/cpu{cpu}/topology");
        Some((read_trimmed(&format!("{at}/physical_package_id"))?, read_trimmed(&format!("{at}/core_id"))?))
    };
    cpus.iter().filter_map(|&cpu| core(cpu)).collect::<BTreeSet<_>>().len()
}

fn online() -> Vec<usize> {
    read("/sys/devices/system/cpu/online").map(|t| cpu_list(&t)).unwrap_or_default()
}

pub(crate) fn logical_cpus() -> u32 {
    // SAFETY: sysconf reads a system constant
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as u32 } else { super::fallback_cpus() }
}

pub(crate) fn host_is_arm64() -> Option<bool> {
    None
}

fn uname() -> Option<(String, String)> {
    // SAFETY: utsname is plain char arrays - all zero is valid - and uname fills it
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return None;
    }
    let text = |field: &[libc::c_char]| {
        let bytes: Vec<u8> = field.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Some((text(&u.release), text(&u.machine)))
}

pub(crate) fn fill(m: &mut Machine) {
    if let Some(info) = read("/proc/cpuinfo") {
        m.cpu = ["model name", "Hardware", "Model", "Processor"]
            .iter()
            .find_map(|key| field(&info, key, ':').filter(|v| !v.is_empty()))
            .unwrap_or_default()
            .to_string();
    }
    let cores = cores_of(&online());
    m.physical_cores = (cores > 0).then_some(cores as u32);
    // intel hybrid parts list their performance and efficiency CPUs apart
    if let (Some(p), Some(e)) = (read("/sys/devices/cpu_core/cpus"), read("/sys/devices/cpu_atom/cpus")) {
        m.p_cores = Some(cores_of(&cpu_list(&p)) as u32);
        m.e_cores = Some(cores_of(&cpu_list(&e)) as u32);
    }
    if let Some(info) = read("/proc/meminfo") {
        m.ram_gb = kib(&info, "MemTotal").map(|k| gib(k * 1024));
    }
    if let Some(release) = read("/etc/os-release") {
        m.os_version = field(&release, "PRETTY_NAME", '=').unwrap_or_default().trim_matches('"').to_string();
    }
    if let Some((kernel, arch)) = uname() {
        m.os_build = Some(kernel.clone());
        m.extra.insert("kernel".into(), kernel);
        m.arch = arch;
    }
    let (governor, turbo) = (governor(), turbo());
    m.power = describe_power(governor.as_deref(), turbo);
}

fn kib(meminfo: &str, key: &str) -> Option<u64> {
    field(meminfo, key, ':')?.split_whitespace().next()?.parse().ok()
}

fn governor() -> Option<String> {
    read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
}

fn turbo() -> Option<bool> {
    if let Some(off) = read_trimmed("/sys/devices/system/cpu/intel_pstate/no_turbo") {
        return Some(off == "0");
    }
    read_trimmed("/sys/devices/system/cpu/cpufreq/boost").map(|on| on == "1")
}

fn describe_power(governor: Option<&str>, turbo: Option<bool>) -> Option<String> {
    let parts: Vec<String> = governor
        .map(|g| format!("governor {g}"))
        .into_iter()
        .chain(turbo.map(|on| format!("turbo {}", if on { "on" } else { "off" })))
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

pub(crate) fn snapshot(g: &mut GateReading) {
    g.load_avg = super::load_avg();
    if let Some(info) = read("/proc/meminfo") {
        if let (Some(total), Some(free)) = (kib(&info, "SwapTotal"), kib(&info, "SwapFree")) {
            g.swap_used_mb = Some(mib(total.saturating_sub(free) * 1024));
            g.swap_total_mb = Some(mib(total * 1024));
        }
        if let (Some(total), Some(available)) = (kib(&info, "MemTotal"), kib(&info, "MemAvailable"))
            && total > 0
        {
            g.memory_load_pct = Some(((1.0 - available as f64 / total as f64) * 1000.0).round() / 10.0);
        }
    }
    g.memory_stall_pct = read("/proc/pressure/memory").and_then(|psi| {
        let some = psi.lines().find(|l| l.starts_with("some"))?;
        some.split_whitespace().find_map(|w| w.strip_prefix("avg10="))?.parse().ok()
    });
    g.governor = governor();
    g.turbo = turbo();
    g.power = describe_power(g.governor.as_deref(), g.turbo);
    g.priority = super::nice().map(|n| format!("nice {n}"));
    for (missing, what) in [
        (g.load_avg.is_none(), "the load average"),
        (g.swap_total_mb.is_none(), "swap use"),
        (g.memory_load_pct.is_none(), "memory use"),
        (g.swap_moved_mb.is_none(), "swap traffic"),
    ] {
        if missing {
            g.notes.push(format!("{what} could not be read"));
        }
    }
}

pub(crate) fn cpu_ticks() -> Option<(u64, u64)> {
    let stat = read("/proc/stat")?;
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    // user nice system idle iowait irq softirq steal - guest time is already inside user
    let total: u64 = v.iter().take(8).sum();
    let idle = v.get(3)? + v.get(4).copied().unwrap_or(0);
    Some((total.saturating_sub(idle), total))
}

pub(crate) fn swap_moved_bytes() -> Option<u64> {
    let stat = read("/proc/vmstat")?;
    let count = |key: &str| stat.lines().find_map(|l| l.strip_prefix(key)?.trim().parse::<u64>().ok());
    // SAFETY: sysconf reads a system constant
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    Some((count("pswpin ")? + count("pswpout ")?) * page)
}

pub(crate) fn process_cpu_ns(pid: u32) -> Option<u64> {
    let stat = read(&format!("/proc/{pid}/stat"))?;
    // the command name may hold spaces and parentheses - the fields start after the last one
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let (utime, stime): (u64, u64) = (fields.get(11)?.parse().ok()?, fields.get(12)?.parse().ok()?);
    // SAFETY: sysconf reads a system constant
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (hz > 0).then(|| (utime + stime) * 1_000_000_000 / hz as u64)
}

pub(crate) fn process_translated(_pid: u32) -> Option<bool> {
    None
}

fn affinity(tid: libc::pid_t, cpu: usize) -> io::Result<()> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("no cpu {cpu}")));
    }
    // SAFETY: a zeroed cpu_set_t is the empty set - CPU_SET and sched_setaffinity only touch that local set
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &set)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// a process's threads - sched_setaffinity and setpriority on a pid reach only its main thread
fn threads(pid: u32) -> Vec<libc::pid_t> {
    let listed: Vec<libc::pid_t> = fs::read_dir(format!("/proc/{pid}/task"))
        .map(|dir| dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default();
    if listed.is_empty() { vec![pid as libc::pid_t] } else { listed }
}

pub(crate) fn pin_thread(cpu: usize) -> io::Result<bool> {
    affinity(0, cpu).map(|()| true)
}

pub(crate) fn pin_process(child: &Child, cpu: usize) -> io::Result<bool> {
    for tid in threads(child.id()) {
        affinity(tid, cpu)?;
    }
    Ok(true)
}

fn nice_down(tid: libc::pid_t) -> io::Result<bool> {
    // SAFETY: changes one thread's nice value - no pointers involved
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, tid as libc::id_t, -10) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => Ok(false),
        _ => Err(err),
    }
}

pub(crate) fn raise_process(child: Option<&Child>) -> io::Result<bool> {
    let pid = child.map_or_else(std::process::id, Child::id);
    let mut raised = true;
    for tid in threads(pid) {
        raised &= nice_down(tid)?;
    }
    Ok(raised)
}

pub(crate) fn raise_thread() -> io::Result<bool> {
    // SAFETY: gettid has no arguments
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
    nice_down(tid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists_expand() {
        assert_eq!(cpu_list("0-3,8,10-11\n"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(cpu_list(""), Vec::<usize>::new());
    }
}

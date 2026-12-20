use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::process::Child;
use std::time::Duration;

use themis_core::{Gpu, Machine};

use crate::gate::GateReading;
use crate::probe::{gib, mib, run};

type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn ticks(self) -> u64 {
        (self.high as u64) << 32 | self.low as u64
    }
}

#[repr(C)]
#[derive(Default)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[repr(C)]
#[derive(Default)]
struct PowerStatus {
    ac_line: u8,
    battery_flag: u8,
    battery_percent: u8,
    system_status: u8,
    battery_life: u32,
    battery_full_life: u32,
}

const HIGH_PRIORITY_CLASS: u32 = 0x80;
const THREAD_PRIORITY_HIGHEST: i32 = 2;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const RELATION_PROCESSOR_CORE: i32 = 0;
const POWER_SAVER: &str = "a1841308-3538-4ab5-ab9a-9f1fe8b1a3da";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn SetProcessAffinityMask(process: Handle, mask: usize) -> i32;
    fn SetThreadAffinityMask(thread: Handle, mask: usize) -> usize;
    fn SetPriorityClass(process: Handle, class: u32) -> i32;
    fn GetPriorityClass(process: Handle) -> u32;
    fn SetThreadPriority(thread: Handle, priority: i32) -> i32;
    fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    fn GetSystemPowerStatus(status: *mut PowerStatus) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetProcessTimes(
        process: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn GetLogicalProcessorInformationEx(relationship: i32, buffer: *mut u8, length: *mut u32) -> i32;
}

const QUICK: Duration = Duration::from_secs(10);
/// PowerShell's first start on a cold machine takes seconds
const POWERSHELL: Duration = Duration::from_secs(30);

const CIM: &str = concat!(
    "$ErrorActionPreference='SilentlyContinue'; ",
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ",
    "$p=@(Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors); ",
    "$s=Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,NumberOfLogicalProcessors; ",
    "$o=Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber; ",
    "$v=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object DisplayVersion,UBR; ",
    "$g=@(Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion); ",
    "[pscustomobject]@{cpu=$p;system=$s;os=$o;nt=$v;gpu=$g} | ConvertTo-Json -Compress -Depth 4",
);

#[derive(Debug, PartialEq)]
struct Topology {
    cores: u32,
    logical: u32,
    /// performance and efficiency cores when the CPU has both
    hybrid: Option<(u32, u32)>,
}

/// cores by efficiency class from GetLogicalProcessorInformationEx
fn topology() -> Option<Topology> {
    let mut len = 0u32;
    // SAFETY: a null buffer asks for the size the records need
    unsafe { GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, std::ptr::null_mut(), &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: the buffer holds len bytes and the call writes at most len
    if unsafe { GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(read_topology(&buf))
}

/// SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records - Size at 4, then PROCESSOR_RELATIONSHIP at 8 whose
/// EfficiencyClass is at 9, GroupCount at 30 and the 16-byte GROUP_AFFINITY masks from 32
fn read_topology(buf: &[u8]) -> Topology {
    let u16_at = |at: usize| buf.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| buf.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let u64_at = |at: usize| buf.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    let (mut at, mut classes, mut logical) = (0usize, Vec::new(), 0u32);
    while at + 32 <= buf.len() {
        let size = u32_at(at + 4) as usize;
        if size == 0 {
            break;
        }
        classes.push(buf[at + 9]);
        for g in 0..u16_at(at + 30) as usize {
            logical += u64_at(at + 32 + 16 * g).count_ones();
        }
        at += size;
    }
    let top = classes.iter().copied().max().unwrap_or(0);
    let p = classes.iter().filter(|&&c| c == top).count() as u32;
    let cores = classes.len() as u32;
    Topology { cores, logical, hybrid: (p < cores).then(|| (p, cores - p)) }
}

pub(crate) fn logical_cpus() -> u32 {
    topology().map(|t| t.logical).filter(|&n| n > 0).unwrap_or_else(super::fallback_cpus)
}

pub(crate) fn host_is_arm64() -> Option<bool> {
    None
}

fn memory() -> Option<MemoryStatusEx> {
    let mut status = MemoryStatusEx { length: std::mem::size_of::<MemoryStatusEx>() as u32, ..Default::default() };
    // SAFETY: the struct's length field is set as the call requires
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0).then_some(status)
}

fn power_status() -> Option<PowerStatus> {
    let mut status = PowerStatus::default();
    // SAFETY: fills the local struct
    (unsafe { GetSystemPowerStatus(&mut status) } != 0).then_some(status)
}

/// powercfg's active scheme - its GUID and the name in parentheses after it
fn power_plan() -> Option<(String, String)> {
    let text = run("powercfg", &["/getactivescheme"], QUICK)?;
    parse_plan(&text)
}

fn parse_plan(text: &str) -> Option<(String, String)> {
    let guid = text.split_whitespace().find(|w| {
        let parts: Vec<&str> = w.split('-').collect();
        parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
            && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
    })?;
    let name = text.rfind('(').and_then(|a| Some(text[a + 1..a + 1 + text[a + 1..].find(')')?].trim().to_string()));
    Some((guid.to_ascii_lowercase(), name.unwrap_or_default()))
}

fn priority_name(class: u32) -> String {
    match class {
        0x20 => "normal".into(),
        0x40 => "idle".into(),
        0x80 => "high".into(),
        0x100 => "realtime".into(),
        0x4000 => "below normal".into(),
        0x8000 => "above normal".into(),
        other => format!("class {other:#x}"),
    }
}

pub(crate) fn fill(m: &mut Machine) {
    m.os_version = "unknown".into();
    if let Some(Topology { cores, logical, hybrid }) = topology() {
        m.physical_cores = Some(cores);
        if logical > 0 {
            m.logical_cpus = logical;
        }
        if let Some((p, e)) = hybrid {
            m.p_cores = Some(p);
            m.e_cores = Some(e);
        }
    }
    if let Some(status) = memory() {
        m.ram_gb = Some(gib(status.total_phys));
    }
    let cim = run("powershell", &["-NoProfile", "-NonInteractive", "-Command", CIM], POWERSHELL)
        .and_then(|text| serde_json::from_str::<serde_json::Value>(text.trim()).ok());
    if let Some(cim) = cim {
        let cpus = cim["cpu"].as_array().cloned().unwrap_or_default();
        if let Some(name) = cpus.first().and_then(|c| c["Name"].as_str()) {
            m.cpu = name.trim().to_string();
        }
        if m.physical_cores.is_none() {
            m.physical_cores = Some(cpus.iter().filter_map(|c| c["NumberOfCores"].as_u64()).sum::<u64>() as u32);
        }
        let caption = cim["os"]["Caption"].as_str().unwrap_or("Windows").trim();
        let display = cim["nt"]["DisplayVersion"].as_str().unwrap_or("").trim();
        m.os_version = format!("{caption} {display}").trim().to_string();
        if let Some(build) = cim["os"]["BuildNumber"].as_str() {
            m.os_build = Some(match cim["nt"]["UBR"].as_u64() {
                Some(ubr) => format!("{build}.{ubr}"),
                None => build.to_string(),
            });
        }
        if let Some(kernel) = cim["os"]["Version"].as_str() {
            m.extra.insert("kernel".into(), kernel.to_string());
        }
        // nvidia-smi names NVIDIA cards with their CUDA driver - the rest come from here
        for gpu in cim["gpu"].as_array().into_iter().flatten() {
            if let Some(name) = gpu["Name"].as_str().map(str::trim).filter(|n| !n.contains("NVIDIA")) {
                let driver = gpu["DriverVersion"].as_str().map(str::to_string);
                m.gpus.push(Gpu { name: name.to_string(), driver, cuda: None, memory_mb: None });
            }
        }
    } else {
        m.extra.insert("cim".into(), "unreadable".into());
    }
    m.power = power_plan().map(|(guid, name)| format!("{name} ({guid})").trim().to_string());
}

pub(crate) fn snapshot(g: &mut GateReading) {
    if let Some(status) = memory() {
        g.memory_load_pct = Some(status.memory_load as f64);
        g.extra.insert("commit_mb".into(), mib(status.total_page_file - status.avail_page_file).to_string());
        g.extra.insert("commit_limit_mb".into(), mib(status.total_page_file).to_string());
    }
    if let Some((guid, name)) = power_plan() {
        g.power_saver = Some(guid == POWER_SAVER);
        g.power = Some(format!("{name} ({guid})").trim().to_string());
    }
    if let Some(status) = power_status() {
        // 255 is unknown - a desktop without a battery reads online
        if status.ac_line != 255 {
            g.on_battery = Some(status.ac_line == 0);
        }
        g.low_power_mode = Some(status.system_status == 1);
    }
    // SAFETY: the pseudo handle of this process needs no closing
    let class = unsafe { GetPriorityClass(GetCurrentProcess()) };
    if class != 0 {
        g.priority = Some(priority_name(class));
    }
    g.notes.push("no load average on Windows - the busy cores over the window are read instead".into());
    g.notes.push("no swap traffic counter on Windows - memory load and commit are read instead".into());
    if g.power.is_none() {
        g.notes.push("the power plan could not be read".into());
    }
}

pub(crate) fn cpu_ticks() -> Option<(u64, u64)> {
    let (mut idle, mut kernel, mut user) = (FileTime::default(), FileTime::default(), FileTime::default());
    // SAFETY: fills three local FILETIMEs
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return None;
    }
    // kernel time includes the idle time
    let total = kernel.ticks() + user.ticks();
    Some((total.saturating_sub(idle.ticks()), total))
}

pub(crate) fn swap_moved_bytes() -> Option<u64> {
    None
}

pub(crate) fn process_cpu_ns(pid: u32) -> Option<u64> {
    // SAFETY: a query-only handle, closed below
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut times = [FileTime::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the handle is open and the four FILETIMEs are local
    let ok = unsafe { GetProcessTimes(handle, created, exited, kernel, user) } != 0;
    // SAFETY: the handle was opened above
    unsafe { CloseHandle(handle) };
    let [_, _, kernel, user] = times;
    ok.then(|| (kernel.ticks() + user.ticks()) * 100)
}

pub(crate) fn process_translated(_pid: u32) -> Option<bool> {
    None
}

fn mask(cpu: usize) -> io::Result<usize> {
    if cpu >= usize::BITS as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("no cpu {cpu} in the first processor group")));
    }
    Ok(1usize << cpu)
}

pub(crate) fn pin_thread(cpu: usize) -> io::Result<bool> {
    let mask = mask(cpu)?;
    // SAFETY: the pseudo handle of the calling thread
    if unsafe { SetThreadAffinityMask(GetCurrentThread(), mask) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

pub(crate) fn pin_process(child: &Child, cpu: usize) -> io::Result<bool> {
    let mask = mask(cpu)?;
    // SAFETY: the child's own process handle, held open by Child
    if unsafe { SetProcessAffinityMask(child.as_raw_handle(), mask) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

pub(crate) fn raise_process(child: Option<&Child>) -> io::Result<bool> {
    // SAFETY: the child's process handle held open by Child, or this process's pseudo handle
    let handle = child.map_or_else(|| unsafe { GetCurrentProcess() }, |c| c.as_raw_handle());
    // SAFETY: a valid process handle from above
    if unsafe { SetPriorityClass(handle, HIGH_PRIORITY_CLASS) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

pub(crate) fn raise_thread() -> io::Result<bool> {
    // SAFETY: the pseudo handle of the calling thread
    if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(class: u8, masks: &[u64]) -> Vec<u8> {
        let size = 32 + 16 * masks.len();
        let mut r = vec![0u8; size];
        r[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        r[9] = class;
        r[30..32].copy_from_slice(&(masks.len() as u16).to_le_bytes());
        for (i, m) in masks.iter().enumerate() {
            r[32 + 16 * i..40 + 16 * i].copy_from_slice(&m.to_le_bytes());
        }
        r
    }

    #[test]
    fn processor_records_count_cores_and_classes() {
        let flat: Vec<u8> = (0..6).flat_map(|i| record(0, &[0b11 << (2 * i)])).collect();
        assert_eq!(read_topology(&flat), Topology { cores: 6, logical: 12, hybrid: None });
        let hybrid: Vec<u8> = (0..2)
            .flat_map(|i| record(1, &[0b11 << (2 * i)]))
            .chain((0..4).flat_map(|i| record(0, &[1 << (4 + i)])))
            .collect();
        assert_eq!(read_topology(&hybrid), Topology { cores: 6, logical: 8, hybrid: Some((2, 4)) });
    }

    #[test]
    fn powercfg_names_its_plan() {
        let text = "Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)\r\n";
        assert_eq!(parse_plan(text), Some(("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(), "High performance".into())));
        assert_eq!(parse_plan("no plan here"), None);
    }
}

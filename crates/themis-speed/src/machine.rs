use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use themis_core::{Gpu, Machine};

use crate::probe::run;
use crate::sys;

const QUICK: Duration = Duration::from_secs(10);
/// importing torch cold on Windows takes seconds
const TORCH: Duration = Duration::from_secs(120);

/// the machine Themis runs on, read now - every probe has a timeout, and a field it cannot read stays empty
pub fn machine() -> Machine {
    let mut m = Machine {
        logical_cpus: sys::logical_cpus(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        ..Machine::default()
    };
    sys::fill(&mut m);
    if m.cpu.is_empty() {
        m.cpu = "unknown".into();
    }
    if !cfg!(target_os = "macos") {
        m.gpus.extend(nvidia());
    }
    m
}

/// every NVIDIA GPU nvidia-smi lists, with the driver and the CUDA version its header names
pub fn nvidia() -> Vec<Gpu> {
    let Some(list) =
        run("nvidia-smi", &["--query-gpu=name,driver_version,memory.total", "--format=csv,noheader,nounits"], QUICK)
    else {
        return Vec::new();
    };
    let cuda = run("nvidia-smi", &[], QUICK).and_then(|header| cuda_version(&header));
    parse_nvidia(&list, cuda)
}

fn parse_nvidia(list: &str, cuda: Option<String>) -> Vec<Gpu> {
    list.lines()
        .filter_map(|line| {
            let mut parts = line.split(',').map(str::trim);
            let name = parts.next().filter(|n| !n.is_empty())?;
            Some(Gpu {
                name: name.to_string(),
                driver: parts.next().filter(|d| !d.is_empty()).map(str::to_string),
                cuda: cuda.clone(),
                memory_mb: parts.next().and_then(|m| m.parse().ok()),
            })
        })
        .collect()
}

fn cuda_version(header: &str) -> Option<String> {
    let at = header.find("CUDA Version:")? + "CUDA Version:".len();
    let version: String = header[at..].trim_start().chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    (!version.is_empty()).then_some(version)
}

/// a short name a reader knows the machine by, such as "Apple M5, 10 cores, 24 GB, macos 26.6.2"
pub fn machine_name(m: &Machine) -> String {
    let mut parts = vec![m.cpu.clone()];
    match (m.physical_cores, m.p_cores, m.e_cores) {
        (Some(n), Some(p), Some(e)) => parts.push(format!("{n} cores ({p}P + {e}E)")),
        (Some(n), _, _) => parts.push(format!("{n} cores")),
        _ => parts.push(format!("{} logical CPUs", m.logical_cpus)),
    }
    if let Some(ram) = m.ram_gb {
        parts.push(format!("{ram:.0} GB"));
    }
    parts.push(format!("{} {}", m.os, m.os_version).trim().to_string());
    for gpu in &m.gpus {
        parts.push(gpu.name.clone());
    }
    parts.join(", ")
}

/// the sha256 of what makes the machine the same machine - hardware, system and GPU drivers, never its power state
pub fn fingerprint(m: &Machine) -> String {
    #[derive(Serialize)]
    struct Stable<'a> {
        cpu: &'a str,
        physical_cores: Option<u32>,
        logical_cpus: u32,
        p_cores: Option<u32>,
        e_cores: Option<u32>,
        ram_gb: Option<f64>,
        os: &'a str,
        os_version: &'a str,
        os_build: Option<&'a str>,
        arch: &'a str,
        gpus: &'a [Gpu],
    }
    let stable = Stable {
        cpu: &m.cpu,
        physical_cores: m.physical_cores,
        logical_cpus: m.logical_cpus,
        p_cores: m.p_cores,
        e_cores: m.e_cores,
        ram_gb: m.ram_gb,
        os: &m.os,
        os_version: &m.os_version,
        os_build: m.os_build.as_deref(),
        arch: &m.arch,
        gpus: &m.gpus,
    };
    hex::encode(Sha256::digest(serde_json::to_vec(&stable).expect("plain fields serialize")))
}

/// which tools to ask for their versions - each only when named
#[derive(Clone, Debug, Default)]
pub struct ToolQuery {
    /// a go binary, or "go" to take the one on PATH
    pub go: Option<PathBuf>,
    /// an interpreter to ask for its version
    pub python: Option<PathBuf>,
    /// also import torch under that interpreter - its version and the CUDA it was built for
    pub torch: bool,
}

/// versions keyed go, python, torch and torch_cuda - a tool that is missing or fails is left out
pub fn tool_versions(query: &ToolQuery) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(go) = &query.go
        && let Some(text) = run(go, &["version"], QUICK)
        && let Some(version) = text.split_whitespace().find(|w| w.starts_with("go1"))
    {
        out.insert("go".into(), version.to_string());
    }
    if let Some(python) = &query.python {
        let mut args = vec!["-I", "-c", PYTHON_PROBE];
        if query.torch {
            args.push("torch");
        }
        let timeout = if query.torch { TORCH } else { QUICK };
        if let Some(text) = run(python, &args, timeout)
            && let Ok(serde_json::Value::Object(found)) = serde_json::from_str(text.trim())
        {
            for (key, value) in found {
                if let Some(v) = value.as_str().filter(|v| !v.is_empty()) {
                    out.insert(key, v.to_string());
                }
            }
        }
    }
    out
}

const PYTHON_PROBE: &str = "import json, platform, sys
out = {'python': platform.python_version()}
if 'torch' in sys.argv[1:]:
    try:
        import torch
        out['torch'] = torch.__version__
        out['torch_cuda'] = torch.version.cuda or ''
    except Exception as e:
        out['torch_error'] = type(e).__name__
print(json.dumps(out))
";

/// whether a binary runs translated on this Mac - Some(true) for an x86_64-only Mach-O on Apple silicon (Rosetta),
/// Some(false) for one with a slice of this Mac's own architecture, None for anything else or on another system
pub fn is_translated(binary: &Path) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut head = vec![0u8; 4096];
    let n = std::io::Read::read(&mut std::fs::File::open(binary).ok()?, &mut head).ok()?;
    translated(&mach_o_cpus(&head[..n])?, sys::host_is_arm64()?)
}

/// whether a running process runs translated (Rosetta) - None off macOS or for a process that cannot be read
pub fn process_translated(pid: u32) -> Option<bool> {
    sys::process_translated(pid)
}

const CPU_X86_64: u32 = 0x0100_0007;
const CPU_ARM64: u32 = 0x0100_000c;

/// the CPU types a Mach-O file holds - one for a thin file, each slice of a universal one
fn mach_o_cpus(head: &[u8]) -> Option<Vec<u32>> {
    let word = |at: usize, big: bool| -> Option<u32> {
        let b: [u8; 4] = head.get(at..at + 4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    match word(0, true)? {
        0xcffa_edfe => Some(vec![word(4, false)?]),
        0xfeed_facf => Some(vec![word(4, true)?]),
        magic @ (0xcafe_babe | 0xcafe_babf) => {
            let count = word(4, true)? as usize;
            // a java class file shares the magic - its version reads as dozens of slices
            if count == 0 || count > 16 {
                return None;
            }
            let stride = if magic == 0xcafe_babe { 20 } else { 32 };
            (0..count).map(|i| word(8 + i * stride, true)).collect()
        }
        _ => None,
    }
}

fn translated(cpus: &[u32], host_arm64: bool) -> Option<bool> {
    let native = if host_arm64 { CPU_ARM64 } else { CPU_X86_64 };
    if cpus.contains(&native) {
        Some(false)
    } else if host_arm64 && cpus.contains(&CPU_X86_64) {
        Some(true)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvidia_smi_lines_parse() {
        let gpus = parse_nvidia("NVIDIA GeForce RTX 4060 Ti, 617.42, 8188\n", Some("13.0".into()));
        assert_eq!(
            gpus,
            vec![Gpu {
                name: "NVIDIA GeForce RTX 4060 Ti".into(),
                driver: Some("617.42".into()),
                cuda: Some("13.0".into()),
                memory_mb: Some(8188),
            }]
        );
        let header = "| NVIDIA-SMI 617.42      Driver Version: 617.42      CUDA Version: 13.0     |";
        assert_eq!(cuda_version(header).as_deref(), Some("13.0"));
        assert_eq!(cuda_version("no header"), None);
    }

    #[test]
    fn mach_o_headers_name_their_slices() {
        let thin = |cpu: u32| [0xcf, 0xfa, 0xed, 0xfe].into_iter().chain(cpu.to_le_bytes()).collect::<Vec<u8>>();
        assert_eq!(mach_o_cpus(&thin(CPU_X86_64)), Some(vec![CPU_X86_64]));
        let mut fat = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        for cpu in [CPU_X86_64, CPU_ARM64] {
            fat.extend(cpu.to_be_bytes());
            fat.extend([0u8; 16]);
        }
        assert_eq!(mach_o_cpus(&fat), Some(vec![CPU_X86_64, CPU_ARM64]));
        let java = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65];
        assert_eq!(mach_o_cpus(&java), None);
        assert_eq!(mach_o_cpus(b"#!/bin/sh\n"), None);

        assert_eq!(translated(&[CPU_X86_64], true), Some(true));
        assert_eq!(translated(&[CPU_X86_64, CPU_ARM64], true), Some(false));
        assert_eq!(translated(&[CPU_ARM64], true), Some(false));
        assert_eq!(translated(&[CPU_X86_64], false), Some(false));
        assert_eq!(translated(&[CPU_ARM64], false), None);
    }

    #[test]
    fn the_running_machine_reads_without_a_panic() {
        let m = machine();
        assert!(m.logical_cpus >= 1);
        assert!(!m.cpu.is_empty() && !m.os.is_empty() && !m.arch.is_empty());
        let name = machine_name(&m);
        assert!(name.starts_with(&m.cpu), "{name}");
        assert_eq!(fingerprint(&m), fingerprint(&m.clone()));
        let mut moved = m.clone();
        moved.power = Some("another plan".into());
        assert_eq!(fingerprint(&moved), fingerprint(&m), "the power state is not the machine");
        moved.cpu.push('x');
        assert_ne!(fingerprint(&moved), fingerprint(&m));
        #[cfg(target_os = "macos")]
        {
            assert!(m.physical_cores.is_some() && m.ram_gb.is_some() && m.os_build.is_some());
            assert!(m.power.is_some());
            let me = std::env::current_exe().unwrap();
            assert_eq!(is_translated(&me), Some(false));
            assert_eq!(process_translated(std::process::id()), Some(false));
        }
    }

    #[test]
    fn tools_are_asked_only_when_named() {
        assert!(tool_versions(&ToolQuery::default()).is_empty());
        let missing = ToolQuery { go: Some("themis-no-such-go".into()), python: None, torch: false };
        assert!(tool_versions(&missing).is_empty());
    }
}

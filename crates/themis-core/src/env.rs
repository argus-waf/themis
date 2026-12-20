use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Gpu {
    pub name: String,
    pub driver: Option<String>,
    pub cuda: Option<String>,
    pub memory_mb: Option<u64>,
}

/// the machine a run or a speed reading happened on - captured by Themis itself, never typed in
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Machine {
    pub cpu: String,
    pub physical_cores: Option<u32>,
    pub logical_cpus: u32,
    /// performance and efficiency cores where the CPU has both
    pub p_cores: Option<u32>,
    pub e_cores: Option<u32>,
    pub ram_gb: Option<f64>,
    pub os: String,
    pub os_version: String,
    pub os_build: Option<String>,
    pub arch: String,
    pub gpus: Vec<Gpu>,
    /// the power plan on Windows, the power source and low-power mode on macOS, the governor on Linux
    pub power: Option<String>,
    pub extra: BTreeMap<String, String>,
}

/// one subject as it ran - its manifest's hash and the facts its manifest and its server report
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SubjectEnv {
    pub name: String,
    pub version: String,
    pub manifest_sha256: String,
    /// model sha256s, thresholds, python, torch, go, coraza and crs versions - whatever the subject declares
    pub facts: BTreeMap<String, String>,
}

/// everything a reader needs to know about where and how a number was made - in every run.json, speed.json and on
/// every report page
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Environment {
    /// utc, rfc 3339
    pub captured_at: String,
    pub themis_version: String,
    pub themis_commit: Option<String>,
    pub machine: Machine,
    /// the quiet-machine gate's reading, when one was taken
    pub quiet_gate: Option<serde_json::Value>,
    pub subjects: Vec<SubjectEnv>,
    /// versions of tools Themis itself ran, such as go or python for a bundled subject
    pub tools: BTreeMap<String, String>,
}

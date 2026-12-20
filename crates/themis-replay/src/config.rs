use serde::{Deserialize, Serialize};

/// how a subject says yes - a verdict server answers for itself while a proxy WAF stands in front of themis-origin
/// and passes a request on to it
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Verdict,
    Proxy,
}

/// the answers that count as a block
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockProfile {
    pub status: Vec<u16>,
    /// when set a block also needs these bytes somewhere in the body
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<String>,
}

impl Default for BlockProfile {
    fn default() -> Self {
        BlockProfile { status: vec![403], body_contains: None }
    }
}

/// the answers that count as an allow in verdict mode - proxy mode allows on the run nonce alone
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowProfile {
    pub status: Vec<u16>,
}

impl Default for AllowProfile {
    fn default() -> Self {
        AllowProfile { status: vec![200] }
    }
}

/// the order rows go out in - stateful subjects (rate limits - learning - reputation) ask for the stored order
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Order {
    #[default]
    Shuffled,
    Stored,
}

/// how to reach one subject and read its answers - the replay part of a subject manifest
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplayConfig {
    pub mode: Mode,
    pub block: BlockProfile,
    pub allow: AllowProfile,
    /// the Host value sent instead of the subject URL's authority - for WAFs that match assets by host
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// from the first byte written to the last byte of the answer
    pub timeout_ms: u64,
    pub connect_timeout_ms: u64,
    /// workers with one connection each - none means the logical CPUs
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<usize>,
    pub order: Order,
    pub seed: String,
    /// the wait before the repair pass re-sends what is still unanswered
    pub repair_pause_ms: u64,
    /// the circuit breaker trips when more than this share of the last `breaker_window` rows fail
    pub breaker_share: f64,
    pub breaker_window: usize,
    pub breaker_pause_ms: u64,
    /// in proxy mode - compare the digest themis-origin answers with against the bytes sent - to count the requests
    /// the WAF changed on the way through
    pub check_origin_digest: bool,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        ReplayConfig {
            mode: Mode::Verdict,
            block: BlockProfile::default(),
            allow: AllowProfile::default(),
            host: None,
            timeout_ms: 30_000,
            connect_timeout_ms: 5_000,
            concurrency: None,
            order: Order::Shuffled,
            seed: "themis".to_string(),
            repair_pause_ms: 2_000,
            breaker_share: 0.05,
            breaker_window: 1_000,
            breaker_pause_ms: 2_000,
            check_origin_digest: false,
        }
    }
}

impl ReplayConfig {
    pub fn workers(&self) -> usize {
        self.concurrency.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)).max(1)
    }

    /// failures in the window past which the breaker trips - 50 of 1000 at the defaults so the 51st trips it
    pub fn breaker_limit(&self) -> usize {
        (self.breaker_window as f64 * self.breaker_share).floor() as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("proxy mode needs the run nonce themis-origin stamps on its answers")]
    NoNonce,
    #[error("the block profile names no status")]
    NoBlockStatus,
    #[error("the block profile's body_contains is empty")]
    EmptyMarker,
    #[error("concurrency must be at least 1")]
    NoWorkers,
    #[error("the breaker window must hold at least one row")]
    NoBreakerWindow,
    #[error("the timeouts must be above 0 ms")]
    ZeroTimeout,
    #[error("a cascade stage must answer for itself - proxy mode is not a stage")]
    ProxyStage,
    #[error("the host override {0:?} is empty or holds a control byte")]
    Host(String),
}

impl ReplayConfig {
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.block.status.is_empty() {
            return Err(ConfigError::NoBlockStatus);
        }
        if self.block.body_contains.as_deref() == Some("") {
            return Err(ConfigError::EmptyMarker);
        }
        if self.concurrency == Some(0) {
            return Err(ConfigError::NoWorkers);
        }
        if self.breaker_window == 0 {
            return Err(ConfigError::NoBreakerWindow);
        }
        if self.timeout_ms == 0 || self.connect_timeout_ms == 0 {
            return Err(ConfigError::ZeroTimeout);
        }
        Ok(())
    }
}

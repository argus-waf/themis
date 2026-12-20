use memchr::memmem::Finder;
use themis_core::{Outcome, Unanswered};

use crate::answer::{Answer, ReadOptions};
use crate::config::{AllowProfile, BlockProfile, ConfigError, Mode, ReplayConfig};
use crate::wire::Framing;

/// turns a complete answer into an outcome under one subject's declared mode
#[derive(Clone, Debug)]
pub struct Classifier {
    mode: Mode,
    block: Vec<u16>,
    allow: Vec<u16>,
    marker: Option<Finder<'static>>,
    nonce: Option<Vec<u8>>,
}

impl Classifier {
    /// the nonce is the run's themis-origin nonce - needed in proxy mode and ignored in verdict mode
    pub fn new(config: &ReplayConfig, nonce: Option<&str>) -> Result<Classifier, ConfigError> {
        config.check()?;
        let nonce = match config.mode {
            Mode::Proxy => Some(nonce.filter(|n| !n.is_empty()).ok_or(ConfigError::NoNonce)?.as_bytes().to_vec()),
            Mode::Verdict => None,
        };
        Ok(Classifier { mode: config.mode, nonce, ..Self::verdict(&config.block, &config.allow)? })
    }

    /// a verdict-mode classifier from the two profiles alone
    pub fn verdict(block: &BlockProfile, allow: &AllowProfile) -> Result<Classifier, ConfigError> {
        if block.status.is_empty() {
            return Err(ConfigError::NoBlockStatus);
        }
        let marker = match block.body_contains.as_deref() {
            Some("") => return Err(ConfigError::EmptyMarker),
            Some(m) => Some(Finder::new(m.as_bytes()).into_owned()),
            None => None,
        };
        Ok(Classifier {
            mode: Mode::Verdict,
            block: block.status.clone(),
            allow: allow.status.clone(),
            marker,
            nonce: None,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// what the reader needs for an answer to a request with this framing
    pub fn read_options(&self, framing: Framing) -> ReadOptions<'_> {
        ReadOptions { head: framing.head, marker: self.marker.as_ref() }
    }

    /// the verdict and status of a complete answer - attempts and latency are the caller's to add
    pub fn classify(&self, answer: &Answer) -> Outcome {
        let status = answer.status;
        if answer.stage_error().is_some() {
            return Outcome::unanswered(Unanswered::Stage).with_status(status);
        }
        // a cascade front passing a stage's odd answer back says so - it must not read as that stage's block or pass
        if answer.rejected_by().is_some() {
            return Outcome::rejected(status);
        }
        let blocks = self.block.contains(&status) && (self.marker.is_none() || answer.marker);
        let reached_origin = || matches!((&self.nonce, answer.origin()), (Some(n), Some(o)) if n.as_slice() == o);
        let outcome = match self.mode {
            Mode::Proxy if reached_origin() => Outcome::allowed(),
            _ if blocks => Outcome::blocked(),
            Mode::Verdict if self.allow.contains(&status) => Outcome::allowed(),
            _ => Outcome::rejected(status),
        };
        outcome.with_status(status)
    }
}

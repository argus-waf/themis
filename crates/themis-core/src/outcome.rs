use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// how one request ended for one subject
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Blocked,
    Allowed,
    Unanswered,
}

/// why a request got no decision - every request that is not blocked or allowed carries one, so none is lost silently.
/// The codes are stable: canonical decisions files store them
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Unanswered {
    /// the request cannot be framed as HTTP/1.1 - a CR or LF in its method, target or a header
    Unsendable = 1,
    /// no connection could be opened
    Connect = 2,
    /// the connection failed while the request was written
    Write = 3,
    /// no whole response within the timeout
    Timeout = 4,
    /// the connection was reset before a whole response, and the subject's rule does not read a reset as a block
    Reset = 5,
    /// the server closed the connection before a whole response
    Closed = 6,
    /// the response could not be read as HTTP/1.1
    Malformed = 7,
    /// a status the subject's rule names as an error rather than a decision
    ErrorStatus = 8,
    /// a decisions file names the request without a decision
    NoDecision = 9,
    /// a pipeline's flagger gave no answer, so its decider never saw the request
    Upstream = 10,
}

impl Unanswered {
    pub const ALL: [Unanswered; 10] = [
        Unanswered::Unsendable,
        Unanswered::Connect,
        Unanswered::Write,
        Unanswered::Timeout,
        Unanswered::Reset,
        Unanswered::Closed,
        Unanswered::Malformed,
        Unanswered::ErrorStatus,
        Unanswered::NoDecision,
        Unanswered::Upstream,
    ];

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Unanswered::Unsendable => "unsendable",
            Unanswered::Connect => "connect",
            Unanswered::Write => "write",
            Unanswered::Timeout => "timeout",
            Unanswered::Reset => "reset",
            Unanswered::Closed => "closed",
            Unanswered::Malformed => "malformed",
            Unanswered::ErrorStatus => "error-status",
            Unanswered::NoDecision => "no-decision",
            Unanswered::Upstream => "upstream",
        }
    }
}

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Unanswered {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL.into_iter().find(|r| r.as_str() == s).ok_or_else(|| format!("no unanswered reason named {s:?}"))
    }
}

/// one request's result for one subject - a live run fills status and latency, a decisions file may fill score
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// set exactly when the verdict is unanswered
    pub reason: Option<Unanswered>,
    /// the response status, when a response arrived
    pub status: Option<u16>,
    /// from the first byte written to the last byte read, on a monotonic clock
    pub latency_ns: Option<u64>,
    pub score: Option<f32>,
}

impl Outcome {
    pub fn blocked() -> Self {
        Outcome { verdict: Verdict::Blocked, reason: None, status: None, latency_ns: None, score: None }
    }

    pub fn allowed() -> Self {
        Outcome { verdict: Verdict::Allowed, reason: None, status: None, latency_ns: None, score: None }
    }

    pub fn unanswered(reason: Unanswered) -> Self {
        Outcome { verdict: Verdict::Unanswered, reason: Some(reason), status: None, latency_ns: None, score: None }
    }

    pub fn decided(blocked: bool) -> Self {
        if blocked { Self::blocked() } else { Self::allowed() }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_latency_ns(mut self, ns: u64) -> Self {
        self.latency_ns = Some(ns);
        self
    }

    pub fn with_score(mut self, score: f32) -> Self {
        self.score = Some(score);
        self
    }

    pub fn is_blocked(&self) -> bool {
        self.verdict == Verdict::Blocked
    }

    pub fn is_answered(&self) -> bool {
        self.verdict != Verdict::Unanswered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_round_trip() {
        for r in Unanswered::ALL {
            assert_eq!(Unanswered::from_code(r.code()), Some(r));
            assert_eq!(r.as_str().parse::<Unanswered>(), Ok(r));
        }
        assert_eq!(Unanswered::from_code(0), None);
    }
}

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// how one request ended for one subject. Allowed and blocked are the subject's decisions; rejected is any other
/// complete answer (a 400, 413, 414, 5xx, or in proxy mode an answer that never reached the origin); unanswered means
/// no complete answer, with its kind
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Allowed,
    Blocked,
    Rejected,
    Unanswered,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allowed => "allowed",
            Verdict::Blocked => "blocked",
            Verdict::Rejected => "rejected",
            Verdict::Unanswered => "unanswered",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// why a row got no complete answer - every row that is not allowed, blocked or rejected carries one, so none is lost
/// silently. The codes are stable: canonical decisions files store them
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Unanswered {
    /// the row cannot be framed as HTTP/1.1 - a control byte in a header value - so it is never sent
    Unsendable = 1,
    /// refused, unreachable or a connect timeout
    Connect = 2,
    /// a reused connection the server closed before any byte of the answer
    Stale = 3,
    /// the connection ended after the request was written, before a complete answer
    Reset = 4,
    /// no complete answer within the request timeout
    Timeout = 5,
    /// the answer could not be parsed
    BadAnswer = 6,
    /// a cascade front lost one of its stages and said so
    Stage = 7,
    /// a decisions file names the row without a decision
    NoDecision = 8,
    /// a client-side pipeline's flagger left the row unanswered, so its decider never saw it
    Upstream = 9,
    /// the run stopped before the row was sent - the circuit breaker found the subject down
    NotSent = 10,
}

impl Unanswered {
    pub const ALL: [Unanswered; 10] = [
        Unanswered::Unsendable,
        Unanswered::Connect,
        Unanswered::Stale,
        Unanswered::Reset,
        Unanswered::Timeout,
        Unanswered::BadAnswer,
        Unanswered::Stage,
        Unanswered::NoDecision,
        Unanswered::Upstream,
        Unanswered::NotSent,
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
            Unanswered::Stale => "stale",
            Unanswered::Reset => "reset",
            Unanswered::Timeout => "timeout",
            Unanswered::BadAnswer => "bad-answer",
            Unanswered::Stage => "stage",
            Unanswered::NoDecision => "no-decision",
            Unanswered::Upstream => "upstream",
            Unanswered::NotSent => "not-sent",
        }
    }

    /// whether the subject provably never saw the request, so one re-send in the pass cannot show it a request twice
    pub fn resendable(self) -> bool {
        matches!(self, Unanswered::Connect | Unanswered::Stale)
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
        Self::ALL.into_iter().find(|r| r.as_str() == s).ok_or_else(|| format!("no unanswered kind named {s:?}"))
    }
}

/// one row's result for one subject. A live run fills status, attempts and latency; a decisions file may fill score
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// set exactly when the verdict is unanswered
    pub reason: Option<Unanswered>,
    /// the answer's status, whenever a complete answer arrived
    pub status: Option<u16>,
    /// times the row was written to the subject - 0 for a row never sent or read from a file
    pub attempts: u8,
    /// from the first byte written to the last byte of the answer read, on a monotonic clock
    pub latency_ns: Option<u64>,
    pub score: Option<f32>,
}

impl Outcome {
    fn of(verdict: Verdict) -> Self {
        Outcome { verdict, reason: None, status: None, attempts: 0, latency_ns: None, score: None }
    }

    pub fn allowed() -> Self {
        Self::of(Verdict::Allowed)
    }

    pub fn blocked() -> Self {
        Self::of(Verdict::Blocked)
    }

    pub fn rejected(status: u16) -> Self {
        Self::of(Verdict::Rejected).with_status(status)
    }

    pub fn unanswered(reason: Unanswered) -> Self {
        Outcome { reason: Some(reason), ..Self::of(Verdict::Unanswered) }
    }

    pub fn decided(blocked: bool) -> Self {
        if blocked { Self::blocked() } else { Self::allowed() }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_attempts(mut self, attempts: u8) -> Self {
        self.attempts = attempts;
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

    /// a complete answer arrived - allowed, blocked or rejected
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
        assert!(Unanswered::Stale.resendable() && !Unanswered::Reset.resendable());
    }

    #[test]
    fn constructors_keep_invariants() {
        assert_eq!(Outcome::rejected(414).status, Some(414));
        assert_eq!(Outcome::unanswered(Unanswered::Timeout).reason, Some(Unanswered::Timeout));
        assert!(Outcome::rejected(400).is_answered());
        assert!(!Outcome::unanswered(Unanswered::Connect).is_answered());
    }
}

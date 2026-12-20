use std::net::SocketAddr;
use std::time::{Duration, Instant};

use themis_core::{Outcome, Unanswered};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::answer::{Answer, AnswerReader, ReadError};
use crate::classify::Classifier;
use crate::net;
use crate::wire::Framing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    pub connections: usize,
    pub idle_closed: usize,
    pub resends: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub origin_changed: usize,
}

pub(crate) enum Try {
    Answered { ns: u64 },
    Failed { kind: Unanswered, wrote: bool },
}

/// how one write-then-read ended before the answer's verdict is known
pub(crate) fn failure(read: ReadError, fresh: bool) -> Unanswered {
    match read {
        ReadError::TimedOut => Unanswered::Timeout,
        ReadError::Malformed(_) => Unanswered::BadAnswer,
        ReadError::Cut => Unanswered::Reset,
        ReadError::Closed if fresh => Unanswered::Reset,
        ReadError::Closed => Unanswered::Stale,
    }
}

/// one keep-alive connection to one server - dialed when needed and dropped after any error, a close or bytes out
/// of step
pub(crate) struct Link {
    addr: SocketAddr,
    timeout: Duration,
    connect_timeout: Duration,
    conn: Option<TcpStream>,
    served: u32,
    reader: AnswerReader,
    pub answer: Answer,
    pub counters: Counters,
    check_digest: bool,
}

impl Link {
    pub(crate) fn new(addr: SocketAddr, timeout: Duration, connect_timeout: Duration) -> Link {
        Link {
            addr,
            timeout,
            connect_timeout,
            conn: None,
            served: 0,
            reader: AnswerReader::new(),
            answer: Answer::default(),
            counters: Counters::default(),
            check_digest: false,
        }
    }

    pub(crate) fn checking_origin_digest(mut self, on: bool) -> Link {
        self.check_digest = on;
        self
    }

    fn note_origin(&mut self, bytes: &[u8], outcome: &Outcome) {
        if self.check_digest
            && outcome.verdict == themis_core::Verdict::Allowed
            && self.answer.origin().is_some()
            && self.answer.body_prefix() != crate::origin::digest_hex(bytes).as_bytes()
        {
            self.counters.origin_changed += 1;
        }
    }

    pub(crate) fn close(&mut self) {
        self.conn = None;
        self.served = 0;
        self.reader.clear();
    }

    /// one write and one read - the connection is dialed before the clock starts
    pub(crate) async fn try_once(&mut self, bytes: &[u8], framing: Framing, classifier: &Classifier) -> Try {
        if let Some(conn) = &self.conn
            && self.served > 0
            && net::closed_while_idle(conn)
        {
            self.counters.idle_closed += 1;
            self.close();
        }
        if self.conn.is_none() {
            match net::dial(self.addr, self.connect_timeout).await {
                Ok(s) => {
                    self.conn = Some(s);
                    self.counters.connections += 1;
                }
                Err(_) => return Try::Failed { kind: Unanswered::Connect, wrote: false },
            }
        }
        let fresh = self.served == 0;
        let stream = self.conn.as_mut().expect("dialed above");
        let reader = &mut self.reader;
        let answer = &mut self.answer;
        let opts = classifier.read_options(framing);
        let start = Instant::now();
        let exchange = async {
            // a server may answer and hang up before it reads the whole request - its answer still counts
            let wrote = stream.write_all(bytes).await.is_ok();
            (wrote, reader.read_async(stream, opts, answer).await)
        };
        let result = tokio::time::timeout_at((start + self.timeout).into(), exchange).await;
        self.counters.bytes_sent += bytes.len() as u64;
        self.counters.bytes_received += self.answer.wire_len;
        match result {
            Ok((wrote, Ok(()))) => {
                let ns = start.elapsed().as_nanos() as u64;
                self.served += 1;
                if self.answer.close || framing.close || !wrote {
                    self.close();
                }
                Try::Answered { ns }
            }
            Ok((_, Err(e))) => {
                self.close();
                Try::Failed { kind: failure(e, fresh), wrote: true }
            }
            Err(_) => {
                self.close();
                Try::Failed { kind: Unanswered::Timeout, wrote: true }
            }
        }
    }

    /// sends until an answer - re-sending once in the pass when the subject provably never saw the request
    pub(crate) async fn send(&mut self, bytes: &[u8], framing: Framing, classifier: &Classifier) -> Outcome {
        let mut attempts = 0u8;
        let mut resent = false;
        loop {
            match self.try_once(bytes, framing, classifier).await {
                Try::Answered { ns } => {
                    attempts += 1;
                    let outcome = classifier.classify(&self.answer).with_attempts(attempts).with_latency_ns(ns);
                    self.note_origin(bytes, &outcome);
                    return outcome;
                }
                Try::Failed { kind, wrote } => {
                    attempts += wrote as u8;
                    if kind.resendable() && !resent {
                        resent = true;
                        self.counters.resends += 1;
                        continue;
                    }
                    return Outcome::unanswered(kind).with_attempts(attempts);
                }
            }
        }
    }

    /// one try on a fresh connection with no re-send - the repair pass
    pub(crate) async fn send_fresh_once(&mut self, bytes: &[u8], framing: Framing, classifier: &Classifier) -> Outcome {
        self.close();
        match self.try_once(bytes, framing, classifier).await {
            Try::Answered { ns } => {
                let outcome = classifier.classify(&self.answer).with_attempts(1).with_latency_ns(ns);
                self.note_origin(bytes, &outcome);
                outcome
            }
            Try::Failed { kind, wrote } => Outcome::unanswered(kind).with_attempts(wrote as u8),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use themis_core::Verdict;

    use super::*;
    use crate::config::ReplayConfig;
    use crate::fault::{FaultOptions, FaultServer, standard};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_close_is_seen_before_the_next_write() {
        let options = FaultOptions { idle_close: Some(Duration::from_millis(20)) };
        let server = FaultServer::start_with(standard, options).await.unwrap();
        let classifier = Classifier::new(&ReplayConfig::default(), None).unwrap();
        let mut link = Link::new(server.addr(), Duration::from_secs(2), Duration::from_secs(2));
        let bytes = b"GET /allow HTTP/1.1\r\nHost: h\r\n\r\n";
        for _ in 0..3 {
            let o = link.send(bytes, Framing::default(), &classifier).await;
            assert_eq!((o.verdict, o.attempts), (Verdict::Allowed, 1));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!((link.counters.connections, link.counters.idle_closed, link.counters.resends), (3, 2, 0));
        assert_eq!(server.seen().len(), 3);
    }
}

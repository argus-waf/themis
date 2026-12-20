//! a server that misbehaves on request - for tests here and in the crates that drive the replayer. it records every
//! request's bytes exactly as they arrived - counts connections - and answers by a handler ([`standard`] answers by
//! path)

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::net::reset_on_drop;
use crate::server::{Incoming, Next, RequestReader, dechunk, reason};
use crate::wire::{Endpoint, push_decimal};

/// one request as the server received it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// the connection it came on - counted from 0 in accept order
    pub conn: usize,
    /// its place on that connection from 0 - above 0 the connection was reused
    pub nth: usize,
    /// head and body byte for byte as received
    pub raw: Vec<u8>,
    pub method: String,
    pub target: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// the body - de-chunked when it came chunked
    pub body: Vec<u8>,
}

impl Seen {
    fn parse(raw: &[u8], inc: &Incoming, conn: usize, nth: usize) -> Seen {
        let mut headers = [httparse::EMPTY_HEADER; 256];
        let mut req = httparse::Request::new(&mut headers);
        let _ = req.parse(raw);
        let body = &raw[inc.head_len..];
        Seen {
            conn,
            nth,
            raw: raw.to_vec(),
            method: req.method.unwrap_or_default().to_string(),
            target: req.path.unwrap_or_default().as_bytes().to_vec(),
            headers: req.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect(),
            body: if inc.chunked { dechunk(body) } else { body.to_vec() },
        }
    }

    /// the target up to its query as text
    pub fn path(&self) -> String {
        let t = String::from_utf8_lossy(&self.target).into_owned();
        t.split('?').next().unwrap_or_default().to_string()
    }

    pub fn target_has(&self, needle: &str) -> bool {
        memchr::memmem::find(&self.target, needle.as_bytes()).is_some()
    }

    /// every value of a header - matched ignoring case
    pub fn header_values(&self, name: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BodyFraming {
    #[default]
    Length,
    Chunked,
    /// no length - the body ends when the server closes
    Eof,
}

/// a whole answer
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub framing: BodyFraming,
    /// a `100 Continue` goes out first
    pub interim: bool,
    /// `Connection: close` and the server hangs up after
    pub close: bool,
    /// HTTP/1.0 with no keep-alive
    pub http10: bool,
}

impl Reply {
    pub fn new(status: u16) -> Reply {
        Reply {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            framing: BodyFraming::Length,
            interim: false,
            close: false,
            http10: false,
        }
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Reply {
        self.body = body.into();
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Reply {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn chunked(mut self) -> Reply {
        self.framing = BodyFraming::Chunked;
        self
    }

    pub fn close_delimited(mut self) -> Reply {
        self.framing = BodyFraming::Eof;
        self
    }

    pub fn interim(mut self) -> Reply {
        self.interim = true;
        self
    }

    pub fn close(mut self) -> Reply {
        self.close = true;
        self
    }

    pub fn http10(mut self) -> Reply {
        self.http10 = true;
        self
    }

    fn keeps_alive(&self) -> bool {
        !(self.close || self.http10 || self.framing == BodyFraming::Eof)
    }

    fn render(&self, head_request: bool, out: &mut Vec<u8>) {
        if self.interim {
            out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        out.extend_from_slice(if self.http10 { b"HTTP/1.0 " } else { b"HTTP/1.1 " });
        push_decimal(out, self.status as u64);
        out.push(b' ');
        out.extend_from_slice(reason(self.status).as_bytes());
        out.extend_from_slice(b"\r\n");
        for (n, v) in &self.headers {
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        match self.framing {
            BodyFraming::Length if self.status != 204 => {
                out.extend_from_slice(b"Content-Length: ");
                push_decimal(out, self.body.len() as u64);
                out.extend_from_slice(b"\r\n");
            }
            BodyFraming::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
            _ => {}
        }
        if self.close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if head_request || self.status == 204 || self.status == 304 || self.status < 200 {
            return;
        }
        match self.framing {
            BodyFraming::Chunked => {
                let mid = self.body.len() / 2;
                for (i, part) in [&self.body[..mid], &self.body[mid..]].into_iter().enumerate() {
                    if part.is_empty() {
                        continue;
                    }
                    out.extend_from_slice(format!("{:x}", part.len()).as_bytes());
                    if i == 0 {
                        out.extend_from_slice(b";part=first");
                    }
                    out.extend_from_slice(b"\r\n");
                    out.extend_from_slice(part);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\nX-Trailer: done\r\n\r\n");
            }
            _ => out.extend_from_slice(&self.body),
        }
    }
}

/// what the server does with one request
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Reply(Reply),
    /// these bytes exactly - then a close when `close` is set
    Raw {
        bytes: Vec<u8>,
        close: bool,
    },
    /// waits on a timer and then does the rest - a stall when the client gives up first
    Delay(Duration, Box<Action>),
    /// blocks the server's thread and then does the rest - sub-millisecond work a timer cannot time
    Busy(Duration, Box<Action>),
    /// writes these bytes one at a time with a pause before each - every read gets something, the answer never ends
    /// in time
    Trickle(Vec<u8>, Duration),
    /// hangs up without an answer
    Close,
    /// hangs up with a reset
    Reset,
}

impl From<Reply> for Action {
    fn from(r: Reply) -> Action {
        Action::Reply(r)
    }
}

pub type Handler = Arc<dyn Fn(&Seen) -> Action + Send + Sync>;

#[derive(Clone, Copy, Debug, Default)]
pub struct FaultOptions {
    /// hang up a kept-alive connection idle this long
    pub idle_close: Option<Duration>,
}

/// the path table:
/// - `/allow` 200 - `/block` 403 - `/block-marked` 403 with `blocked by policy` in its body
/// - `/status/<code>` that status - no body on 204 and 304
/// - `/slow/<ms>` answers 200 after that long
/// - `/reset` resets - `/close` hangs up without an answer - `/drop-reused` does that only on a reused connection
/// - `/partial` cuts the head - `/partial-body` cuts the body - `/garbage` is not HTTP
/// - `/extra` sends bytes past its end
/// - `/chunked` - `/eof` (close-delimited) - `/continue` (a 100 first) - `/conn-close` - `/http10` - `/big` (100 KB)
/// - `/stage-error/<first|second>` a cascade front's 502
/// - anything else 404
pub fn standard(seen: &Seen) -> Action {
    let path = seen.path();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let raw = |bytes: &[u8], close: bool| Action::Raw { bytes: bytes.to_vec(), close };
    match parts.as_slice() {
        ["allow"] | [""] => Reply::new(200).body("ok").into(),
        ["block"] => Reply::new(403).body("denied").into(),
        ["block-marked"] => Reply::new(403).body("<p>request blocked by policy</p>").into(),
        ["status", code] => match code.parse::<u16>() {
            Ok(c) if (200..600).contains(&c) => Reply::new(c).body("status").into(),
            _ => Reply::new(404).into(),
        },
        ["slow", ms] => Action::Delay(
            Duration::from_millis(ms.parse().unwrap_or(1000)),
            Box::new(Reply::new(200).body("late").into()),
        ),
        ["reset"] => Action::Reset,
        ["close"] => Action::Close,
        ["drop-reused"] if seen.nth > 0 => Action::Close,
        ["drop-reused"] => Reply::new(200).body("fresh").into(),
        ["partial"] => raw(b"HTTP/1.1 200 OK\r\nContent-Le", true),
        ["partial-body"] => raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort", true),
        ["garbage"] => raw(b"this is not http\r\n\r\n", true),
        ["extra"] => raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", false),
        ["chunked"] => Reply::new(200).body("chunked hello").chunked().into(),
        ["eof"] => Reply::new(200).body("until the end").close_delimited().into(),
        ["continue"] => Reply::new(200).body("after continue").interim().into(),
        ["conn-close"] => Reply::new(200).body("bye").close().into(),
        ["http10"] => Reply::new(200).body("old").http10().into(),
        ["big"] => Reply::new(200).body(vec![b'x'; 100_000]).into(),
        ["stage-error", which] => Reply::new(502).header("X-Themis-Stage-Error", which).into(),
        _ => Reply::new(404).body("no such path").into(),
    }
}

/// a first stage: 403 when the target holds `flag` - 400 for `f-reject` - no answer for `f-down` - else 200
pub fn flagger(seen: &Seen) -> Action {
    if seen.target_has("f-down") {
        Action::Close
    } else if seen.target_has("f-reject") {
        Reply::new(400).body("bad").into()
    } else if seen.target_has("flag") {
        Reply::new(403).body("flagged").into()
    } else {
        Reply::new(200).body("passed").into()
    }
}

/// a second stage: 403 when the target holds `block` - 413 for `d-reject` - no answer for `d-down` - else 200
pub fn decider(seen: &Seen) -> Action {
    if seen.target_has("d-down") {
        Action::Close
    } else if seen.target_has("d-reject") {
        Reply::new(413).body("too large").into()
    } else if seen.target_has("block") {
        Reply::new(403).body("blocked").into()
    } else {
        Reply::new(200).body("allowed").into()
    }
}

/// a running fault server - stops accepting when dropped
pub struct FaultServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for FaultServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FaultServer {
    pub async fn start(handler: impl Fn(&Seen) -> Action + Send + Sync + 'static) -> io::Result<FaultServer> {
        Self::start_with(handler, FaultOptions::default()).await
    }

    pub async fn start_with(
        handler: impl Fn(&Seen) -> Action + Send + Sync + 'static,
        options: FaultOptions,
    ) -> io::Result<FaultServer> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let handler: Handler = Arc::new(handler);
        let task = tokio::spawn({
            let seen = seen.clone();
            let connections = connections.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let _ = stream.set_nodelay(true);
                    let conn = connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve_conn(stream, conn, handler.clone(), seen.clone(), options));
                }
            }
        });
        Ok(FaultServer { addr, seen, connections, task })
    }

    /// answers by [`standard`]'s path table
    pub async fn paths() -> io::Result<FaultServer> {
        Self::start(standard).await
    }

    pub async fn flagger() -> io::Result<FaultServer> {
        Self::start(flagger).await
    }

    pub async fn decider() -> io::Result<FaultServer> {
        Self::start(decider).await
    }

    /// the path table behind `cost` of work on every request
    pub async fn costly(cost: Duration) -> io::Result<FaultServer> {
        Self::start(move |s| Action::Busy(cost, Box::new(standard(s)))).await
    }

    /// the path table behind `cost` of work paid only the first time a request's exact bytes arrive - a memo the
    /// warm-up fills
    pub async fn memo(cost: Duration) -> io::Result<FaultServer> {
        Self::memo_after(cost, 1).await
    }

    /// the path table behind `cost` of work paid until a request's exact bytes have arrived `sightings` times - the
    /// cache a speed reading must catch across its timed passes
    pub async fn memo_after(cost: Duration, sightings: usize) -> io::Result<FaultServer> {
        let known: Mutex<HashMap<[u8; 32], usize>> = Mutex::new(HashMap::new());
        Self::start(move |s| {
            let key: [u8; 32] = Sha256::digest(&s.raw).into();
            let mut known = known.lock().expect("memo poisoned");
            let seen = known.entry(key).or_insert(0);
            *seen += 1;
            if *seen <= sightings { Action::Busy(cost, Box::new(standard(s))) } else { standard(s) }
        })
        .await
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::new(self.addr)
    }

    /// every request received so far in arrival order
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("fault log poisoned").clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn clear(&self) {
        self.seen.lock().expect("fault log poisoned").clear();
    }
}

async fn serve_conn(
    mut stream: TcpStream,
    conn: usize,
    handler: Handler,
    log: Arc<Mutex<Vec<Seen>>>,
    options: FaultOptions,
) {
    let mut reader = RequestReader::new();
    let mut out = Vec::new();
    for nth in 0.. {
        let next = match options.idle_close {
            Some(idle) if nth > 0 => match tokio::time::timeout(idle, reader.next(&mut stream, false)).await {
                Ok(n) => n,
                Err(_) => return,
            },
            _ => reader.next(&mut stream, false).await,
        };
        let inc = match next {
            Ok(Next::Request(inc)) => inc,
            Ok(Next::Bad) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Ok(Next::Eof) | Err(_) => return,
        };
        let seen = Seen::parse(reader.raw(&inc), &inc, conn, nth);
        reader.consume(&inc);
        let mut action = handler(&seen);
        log.lock().expect("fault log poisoned").push(seen);
        let keep = loop {
            match action {
                Action::Delay(d, next) => {
                    tokio::time::sleep(d).await;
                    action = *next;
                }
                Action::Busy(d, next) => {
                    std::thread::sleep(d);
                    action = *next;
                }
                Action::Reply(r) => {
                    out.clear();
                    r.render(inc.head_request, &mut out);
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                    break r.keeps_alive() && !inc.close;
                }
                Action::Raw { bytes, close } => {
                    if stream.write_all(&bytes).await.is_err() {
                        return;
                    }
                    break !close;
                }
                Action::Trickle(bytes, pause) => {
                    for b in bytes {
                        tokio::time::sleep(pause).await;
                        if stream.write_all(&[b]).await.is_err() {
                            return;
                        }
                    }
                    break true;
                }
                Action::Close => {
                    let _ = stream.shutdown().await;
                    return;
                }
                Action::Reset => {
                    reset_on_drop(&stream);
                    return;
                }
            }
        };
        if !keep {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

use std::io::{self, Read};

use memchr::memmem::Finder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::wire::lists_token;

/// how much of a body is hashed - the rest is drained and only counted
pub const BODY_HASH_LIMIT: u64 = 64 * 1024;
/// how much of a body is kept as bytes
pub const BODY_PREFIX: usize = 256;
const MAX_HEAD: usize = 256 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_INTERIM: u16 = 16;
const MAX_CHUNK_LINE: usize = 4 * 1024;
const MAX_TRAILERS: usize = 64 * 1024;
const START_BUF: usize = 16 * 1024;

const FIELDS: usize = 9;
const FIELD_NAMES: [&[u8]; FIELDS] = [
    b"content-type",
    b"location",
    b"server",
    b"x-themis-origin",
    b"x-themis-stage-error",
    b"x-themis-stage",
    b"x-themis-rejected-by",
    b"x-themis-t-f-ns",
    b"x-themis-t-d-ns",
];
const CONTENT_TYPE: usize = 0;
const LOCATION: usize = 1;
const SERVER: usize = 2;
const ORIGIN: usize = 3;
const STAGE_ERROR: usize = 4;
const STAGE: usize = 5;
const REJECTED_BY: usize = 6;
const T_F: usize = 7;
const T_D: usize = 8;

/// one complete answer kept small - the status - the headers Themis reads - the body's length, digest and first
/// bytes. reused from answer to answer so a connection reads without allocating
#[derive(Clone, Debug, Default)]
pub struct Answer {
    pub status: u16,
    pub http10: bool,
    /// the connection cannot carry another request after this answer
    pub close: bool,
    /// interim 1xx answers skipped before this one
    pub interim: u16,
    pub content_length: Option<u64>,
    pub body_len: u64,
    /// sha256 of the body's first 64 KiB
    pub body_sha256: [u8; 32],
    /// the block profile's marker was found in the body
    pub marker: bool,
    /// bytes read off the connection for this answer - interim answers and framing included
    pub wire_len: u64,
    kept: Vec<u8>,
    spans: [Option<(u32, u32)>; FIELDS],
    prefix: Vec<u8>,
}

impl Answer {
    fn reset(&mut self) {
        self.status = 0;
        self.http10 = false;
        self.close = false;
        self.interim = 0;
        self.content_length = None;
        self.body_len = 0;
        self.body_sha256 = [0; 32];
        self.marker = false;
        self.wire_len = 0;
        self.kept.clear();
        self.spans = [None; FIELDS];
        self.prefix.clear();
    }

    fn field(&self, i: usize) -> Option<&[u8]> {
        self.spans[i].map(|(s, l)| &self.kept[s as usize..(s + l) as usize])
    }

    pub fn content_type(&self) -> Option<&[u8]> {
        self.field(CONTENT_TYPE)
    }

    pub fn location(&self) -> Option<&[u8]> {
        self.field(LOCATION)
    }

    pub fn server(&self) -> Option<&[u8]> {
        self.field(SERVER)
    }

    /// `X-Themis-Origin` - the run nonce when the request reached themis-origin
    pub fn origin(&self) -> Option<&[u8]> {
        self.field(ORIGIN)
    }

    /// `X-Themis-Stage-Error` - a cascade front lost a stage (`first` or `second`) or refused the request (`front`)
    pub fn stage_error(&self) -> Option<&[u8]> {
        self.field(STAGE_ERROR)
    }

    /// `X-Themis-Stage` - `d` when a cascade front's decider allowed the request
    pub fn stage(&self) -> Option<&[u8]> {
        self.field(STAGE)
    }

    /// `X-Themis-Rejected-By` - the cascade stage (`f` or `d`) whose answer was neither a block nor an allow
    pub fn rejected_by(&self) -> Option<&[u8]> {
        self.field(REJECTED_BY)
    }

    /// the flagger's and the decider's times a cascade front reports in nanoseconds
    pub fn stage_times(&self) -> (Option<u64>, Option<u64>) {
        let num = |i| self.field(i).and_then(|v| std::str::from_utf8(v).ok()?.parse().ok());
        (num(T_F), num(T_D))
    }

    /// the body's first bytes - up to 256
    pub fn body_prefix(&self) -> &[u8] {
        &self.prefix
    }

    pub fn body_sha256_hex(&self) -> String {
        hex::encode(self.body_sha256)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("the connection closed before any byte of the answer")]
    Closed,
    #[error("the connection closed in the middle of the answer")]
    Cut,
    #[error("the answer is not HTTP/1.x: {0}")]
    Malformed(&'static str),
    #[error("no complete answer before the read timeout")]
    TimedOut,
}

fn lost(e: io::Error, got: bool) -> ReadError {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ReadError::TimedOut,
        _ if got => ReadError::Cut,
        _ => ReadError::Closed,
    }
}

/// what reading an answer depends on besides the bytes
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadOptions<'a> {
    /// the request was a HEAD
    pub head: bool,
    /// the block profile's body marker - searched across the whole body
    pub marker: Option<&'a Finder<'static>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Head,
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers(usize),
    Eof,
    Done,
}

#[derive(Clone, Debug)]
struct Parser {
    state: State,
    hasher: Sha256,
    hashed: u64,
    carry: Vec<u8>,
    joint: Vec<u8>,
}

impl Parser {
    fn begin(&mut self, answer: &mut Answer) {
        answer.reset();
        self.state = State::Head;
        Digest::reset(&mut self.hasher);
        self.hashed = 0;
        self.carry.clear();
    }

    fn finish(&mut self, answer: &mut Answer) {
        answer.body_sha256 = self.hasher.finalize_reset().into();
        self.state = State::Done;
    }

    /// consumes what it can of `input` - returns the bytes used and whether the answer is complete
    fn advance(&mut self, input: &[u8], opts: &ReadOptions, answer: &mut Answer) -> Result<(usize, bool), ReadError> {
        let mut used = 0;
        loop {
            let rest = &input[used..];
            match self.state {
                State::Done => return Ok((used, true)),
                State::Head => match self.head(rest, opts, answer)? {
                    Some(n) => used += n,
                    None if rest.len() > MAX_HEAD => return Err(ReadError::Malformed("head over 256 KiB")),
                    None => return Ok((used, false)),
                },
                State::Length(left) | State::ChunkData(left) => {
                    let take = left.min(rest.len() as u64) as usize;
                    self.body(&rest[..take], opts, answer);
                    used += take;
                    let left = left - take as u64;
                    let chunked = matches!(self.state, State::ChunkData(_));
                    self.state = match (left, chunked) {
                        (0, true) => State::ChunkEnd,
                        (0, false) => {
                            self.finish(answer);
                            State::Done
                        }
                        (l, true) => State::ChunkData(l),
                        (l, false) => State::Length(l),
                    };
                    if left > 0 {
                        return Ok((used, false));
                    }
                }
                State::Eof => {
                    self.body(rest, opts, answer);
                    return Ok((input.len(), false));
                }
                State::ChunkSize => match httparse::parse_chunk_size(rest) {
                    Ok(httparse::Status::Complete((n, size))) => {
                        used += n;
                        self.state = if size == 0 { State::Trailers(0) } else { State::ChunkData(size) };
                    }
                    Ok(httparse::Status::Partial) if rest.len() > MAX_CHUNK_LINE => {
                        return Err(ReadError::Malformed("chunk size line too long"));
                    }
                    Ok(httparse::Status::Partial) => return Ok((used, false)),
                    Err(_) => return Err(ReadError::Malformed("bad chunk size")),
                },
                State::ChunkEnd => {
                    if rest.len() < 2 {
                        if rest.first().is_some_and(|&b| b != b'\r' && b != b'\n') {
                            return Err(ReadError::Malformed("chunk without its line end"));
                        }
                        if rest.first() == Some(&b'\n') {
                            used += 1;
                            self.state = State::ChunkSize;
                            continue;
                        }
                        return Ok((used, false));
                    }
                    used += match &rest[..2] {
                        b"\r\n" => 2,
                        [b'\n', _] => 1,
                        _ => return Err(ReadError::Malformed("chunk without its line end")),
                    };
                    self.state = State::ChunkSize;
                }
                State::Trailers(seen) => match memchr::memchr(b'\n', rest) {
                    Some(at) => {
                        let line = &rest[..at + 1];
                        used += line.len();
                        if line == b"\r\n" || line == b"\n" {
                            self.finish(answer);
                        } else if seen + line.len() > MAX_TRAILERS {
                            return Err(ReadError::Malformed("trailers over 64 KiB"));
                        } else {
                            self.state = State::Trailers(seen + line.len());
                        }
                    }
                    None if seen + rest.len() > MAX_TRAILERS => {
                        return Err(ReadError::Malformed("trailers over 64 KiB"));
                    }
                    None => return Ok((used, false)),
                },
            }
        }
    }

    /// parses one head if it is complete - an interim 1xx is skipped and leaves the state at Head
    fn head(&mut self, input: &[u8], opts: &ReadOptions, answer: &mut Answer) -> Result<Option<usize>, ReadError> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut resp = httparse::Response::new(&mut headers);
        let mut config = httparse::ParserConfig::default();
        config
            .allow_spaces_after_header_name_in_responses(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .ignore_invalid_headers_in_responses(true);
        let n = match config.parse_response(&mut resp, input) {
            Ok(httparse::Status::Complete(n)) => n,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(httparse::Error::TooManyHeaders) => return Err(ReadError::Malformed("over 128 headers")),
            Err(_) => return Err(ReadError::Malformed("bad status line or header")),
        };
        let status = resp.code.unwrap_or(0);
        if (100..200).contains(&status) && status != 101 {
            answer.interim += 1;
            if answer.interim > MAX_INTERIM {
                return Err(ReadError::Malformed("over 16 interim answers"));
            }
            return Ok(Some(n));
        }
        answer.status = status;
        answer.http10 = resp.version == Some(0);
        answer.kept.clear();
        answer.spans = [None; FIELDS];

        let (mut keep_alive, mut close) = (false, false);
        let (mut te, mut chunked) = (false, false);
        let mut length: Option<u64> = None;
        for h in resp.headers.iter() {
            let name = h.name.as_bytes();
            let value = h.value.trim_ascii();
            if name.eq_ignore_ascii_case(b"content-length") {
                let n = content_length(value).ok_or(ReadError::Malformed("bad Content-Length"))?;
                if length.is_some_and(|l| l != n) {
                    return Err(ReadError::Malformed("conflicting Content-Length"));
                }
                length = Some(n);
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                te = true;
                chunked = value
                    .rsplit(|&b| b == b',')
                    .next()
                    .is_some_and(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
            } else if name.eq_ignore_ascii_case(b"connection") {
                close |= lists_token(value, b"close");
                keep_alive |= lists_token(value, b"keep-alive");
            } else if let Some(i) = FIELD_NAMES.iter().position(|f| name.eq_ignore_ascii_case(f))
                && answer.spans[i].is_none()
            {
                let start = answer.kept.len() as u32;
                answer.kept.extend_from_slice(value);
                answer.spans[i] = Some((start, value.len() as u32));
            }
        }
        answer.content_length = length;
        answer.close = close || (answer.http10 && !keep_alive) || status == 101;

        let no_body = opts.head || status == 204 || status == 304 || status < 200;
        self.state = if no_body {
            State::Done
        } else if te {
            // a length beside a transfer coding is how requests get smuggled - read by the coding and hang up after
            answer.close |= length.is_some() || !chunked;
            if chunked { State::ChunkSize } else { State::Eof }
        } else {
            match length {
                Some(0) => State::Done,
                Some(l) => State::Length(l),
                None => {
                    answer.close = true;
                    State::Eof
                }
            }
        };
        if self.state == State::Done {
            self.finish(answer);
        }
        Ok(Some(n))
    }

    fn body(&mut self, data: &[u8], opts: &ReadOptions, answer: &mut Answer) {
        if data.is_empty() {
            return;
        }
        answer.body_len += data.len() as u64;
        if self.hashed < BODY_HASH_LIMIT {
            let take = (BODY_HASH_LIMIT - self.hashed).min(data.len() as u64) as usize;
            self.hasher.update(&data[..take]);
            self.hashed += take as u64;
        }
        if answer.prefix.len() < BODY_PREFIX {
            let take = (BODY_PREFIX - answer.prefix.len()).min(data.len());
            answer.prefix.extend_from_slice(&data[..take]);
        }
        if let Some(finder) = opts.marker
            && !answer.marker
        {
            answer.marker = self.scan(finder, data);
        }
    }

    /// finds the marker in a body that arrives in pieces - the last bytes of one piece are kept so a marker split
    /// across two reads is still seen
    fn scan(&mut self, finder: &Finder<'static>, data: &[u8]) -> bool {
        let keep = finder.needle().len().saturating_sub(1);
        if !self.carry.is_empty() {
            self.joint.clear();
            self.joint.extend_from_slice(&self.carry);
            self.joint.extend_from_slice(&data[..keep.min(data.len())]);
            if finder.find(&self.joint).is_some() {
                return true;
            }
        }
        if finder.find(data).is_some() {
            return true;
        }
        if data.len() >= keep {
            self.carry.clear();
            self.carry.extend_from_slice(&data[data.len() - keep..]);
        } else {
            self.carry.extend_from_slice(data);
            let over = self.carry.len().saturating_sub(keep);
            self.carry.drain(..over);
        }
        false
    }

    fn at_eof(&mut self, got: bool, answer: &mut Answer) -> Result<(), ReadError> {
        match self.state {
            State::Eof => {
                self.finish(answer);
                Ok(())
            }
            State::Head if !got => Err(ReadError::Closed),
            _ => Err(ReadError::Cut),
        }
    }
}

fn content_length(value: &[u8]) -> Option<u64> {
    let mut out: Option<u64> = None;
    for part in value.split(|&b| b == b',') {
        let part = part.trim_ascii();
        if part.is_empty() || part.len() > 19 || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n: u64 = std::str::from_utf8(part).ok()?.parse().ok()?;
        if out.is_some_and(|o| o != n) {
            return None;
        }
        out = Some(n);
    }
    out
}

/// reads answers off one connection over any byte source (a blocking socket, an async one, a slice in a test)
/// and holds the connection's read buffer - make one per connection and `clear` it when the connection is replaced
#[derive(Clone, Debug)]
pub struct AnswerReader {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    parser: Parser,
}

impl Default for AnswerReader {
    fn default() -> Self {
        Self::new()
    }
}

impl AnswerReader {
    pub fn new() -> Self {
        AnswerReader {
            buf: vec![0; START_BUF],
            start: 0,
            end: 0,
            parser: Parser {
                state: State::Head,
                hasher: Sha256::new(),
                hashed: 0,
                carry: Vec::new(),
                joint: Vec::new(),
            },
        }
    }

    /// forgets buffered bytes - for a new connection
    pub fn clear(&mut self) {
        self.start = 0;
        self.end = 0;
    }

    fn make_room(&mut self) -> Result<(), ReadError> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        if self.end == self.buf.len() {
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            } else if self.buf.len() > MAX_HEAD + START_BUF {
                return Err(ReadError::Malformed("head over 256 KiB"));
            } else {
                self.buf.resize(self.buf.len() * 2, 0);
            }
        }
        Ok(())
    }

    fn consume(&mut self, opts: &ReadOptions, answer: &mut Answer) -> Result<bool, ReadError> {
        if self.start == self.end {
            return Ok(false);
        }
        let (used, done) = self.parser.advance(&self.buf[self.start..self.end], opts, answer)?;
        self.start += used;
        if done && self.start < self.end {
            // bytes past the answer's end can only desync the next exchange
            answer.close = true;
            self.clear();
        }
        Ok(done)
    }

    /// reads one whole answer from a blocking source - read timeouts set on a socket come back as TimedOut
    pub fn read<R: Read>(&mut self, src: &mut R, opts: ReadOptions<'_>, answer: &mut Answer) -> Result<(), ReadError> {
        self.parser.begin(answer);
        let mut got = self.start < self.end;
        loop {
            if self.consume(&opts, answer)? {
                return Ok(());
            }
            self.make_room()?;
            let n = loop {
                match src.read(&mut self.buf[self.end..]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(lost(e, got)),
                }
            };
            if n == 0 {
                return self.parser.at_eof(got, answer);
            }
            self.end += n;
            answer.wire_len += n as u64;
            got = true;
        }
    }

    /// reads one whole answer from an async source - the caller bounds it with its own timeout
    pub async fn read_async<R: AsyncRead + Unpin>(
        &mut self,
        src: &mut R,
        opts: ReadOptions<'_>,
        answer: &mut Answer,
    ) -> Result<(), ReadError> {
        self.parser.begin(answer);
        let mut got = self.start < self.end;
        loop {
            if self.consume(&opts, answer)? {
                return Ok(());
            }
            self.make_room()?;
            let n = loop {
                match src.read(&mut self.buf[self.end..]).await {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(lost(e, got)),
                }
            };
            if n == 0 {
                return self.parser.at_eof(got, answer);
            }
            self.end += n;
            answer.wire_len += n as u64;
            got = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// hands out its bytes a few at a time so every split point gets exercised
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(self.data.len()).min(buf.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn read_all(data: &[u8], opts: ReadOptions) -> Vec<Result<Answer, String>> {
        let mut out = Vec::new();
        for step in [1, 2, 3, 7, 64, 100_000] {
            let mut reader = AnswerReader::new();
            let mut answer = Answer::default();
            let mut src = Trickle { data, step };
            out.push(reader.read(&mut src, opts, &mut answer).map(|_| answer).map_err(|e| e.to_string()));
        }
        out
    }

    fn one(data: &[u8], opts: ReadOptions) -> Result<Answer, String> {
        let all = read_all(data, opts);
        for r in &all[1..] {
            match (r, &all[0]) {
                (Ok(a), Ok(b)) => assert_eq!(
                    (a.status, a.body_len, a.body_sha256, a.close, a.marker),
                    (b.status, b.body_len, b.body_sha256, b.close, b.marker)
                ),
                (Err(a), Err(b)) => assert_eq!(a, b),
                _ => panic!("split points disagree: {r:?} against {:?}", all[0]),
            }
        }
        all.into_iter().next().unwrap()
    }

    fn sha(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[test]
    fn length_bodies_and_kept_fields() {
        let a = one(
            b"HTTP/1.1 403 Forbidden\r\nServer: probe\r\nContent-Type: text/html\r\nX-Themis-Origin:  n1 \r\nLocation: /x\r\nContent-Length: 5\r\n\r\nhello",
            ReadOptions::default(),
        )
        .unwrap();
        assert_eq!(a.status, 403);
        assert_eq!(a.body_len, 5);
        assert_eq!(a.body_sha256, sha(b"hello"));
        assert_eq!(a.server(), Some(&b"probe"[..]));
        assert_eq!(a.content_type(), Some(&b"text/html"[..]));
        assert_eq!(a.origin(), Some(&b"n1"[..]));
        assert_eq!(a.location(), Some(&b"/x"[..]));
        assert_eq!(a.body_prefix(), b"hello");
        assert!(!a.close);
    }

    #[test]
    fn interim_answers_are_skipped_but_101_is_final() {
        let a = one(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            ReadOptions::default(),
        )
        .unwrap();
        assert_eq!((a.status, a.interim, a.body_len), (200, 2, 2));
        let a = one(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", ReadOptions::default()).unwrap();
        assert_eq!(a.status, 101);
        assert!(a.close);
    }

    #[test]
    fn no_body_for_head_204_and_304() {
        let head = ReadOptions { head: true, marker: None };
        let a = one(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n", head).unwrap();
        assert_eq!((a.status, a.body_len, a.content_length), (200, 0, Some(50)));
        let a = one(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n", ReadOptions::default()).unwrap();
        assert_eq!((a.status, a.body_len), (304, 0));
        let a = one(b"HTTP/1.1 204 No Content\r\n\r\n", ReadOptions::default()).unwrap();
        assert_eq!((a.status, a.body_len, a.close), (204, 0, false));
    }

    #[test]
    fn chunked_with_extensions_and_trailers() {
        let a = one(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5;ext=1\r\nhello\r\n1\r\n \r\n5\r\nthere\r\n0\r\nX-Trailer: 1\r\nY: 2\r\n\r\n",
            ReadOptions::default(),
        )
        .unwrap();
        assert_eq!(a.body_len, 11);
        assert_eq!(a.body_sha256, sha(b"hello there"));
        assert!(!a.close);
        let bad = one(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", ReadOptions::default());
        assert!(bad.unwrap_err().contains("chunk size"));
    }

    #[test]
    fn close_delimited_bodies_read_to_the_end() {
        let a = one(b"HTTP/1.0 200 OK\r\n\r\nall of it", ReadOptions::default()).unwrap();
        assert_eq!((a.body_len, a.close, a.http10), (9, true, true));
        let a = one(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nzzz", ReadOptions::default()).unwrap();
        assert_eq!((a.body_len, a.close), (3, true));
    }

    #[test]
    fn connection_rules() {
        let a = one(b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n", ReadOptions::default())
            .unwrap();
        assert!(!a.close);
        let a =
            one(b"HTTP/1.1 200 OK\r\nConnection: Close\r\nContent-Length: 0\r\n\r\n", ReadOptions::default()).unwrap();
        assert!(a.close);
        let a = one(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ReadOptions::default(),
        )
        .unwrap();
        assert!(a.close);
    }

    #[test]
    fn broken_answers() {
        assert_eq!(one(b"", ReadOptions::default()).unwrap_err(), ReadError::Closed.to_string());
        assert_eq!(
            one(b"HTTP/1.1 200 OK\r\nContent-Le", ReadOptions::default()).unwrap_err(),
            ReadError::Cut.to_string()
        );
        assert_eq!(
            one(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", ReadOptions::default()).unwrap_err(),
            ReadError::Cut.to_string()
        );
        assert!(one(b"this is not http\r\n\r\n", ReadOptions::default()).unwrap_err().contains("not HTTP"));
        assert!(
            one(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nab", ReadOptions::default())
                .unwrap_err()
                .contains("conflicting")
        );
        let a = one(b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nab", ReadOptions::default()).unwrap();
        assert_eq!(a.body_len, 2);
    }

    #[test]
    fn leftover_bytes_close_the_connection() {
        // only bytes that came with the answer can be seen here - later ones are the idle peek's to catch
        let all = read_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", ReadOptions::default());
        assert!(all.last().unwrap().as_ref().unwrap().close);
    }

    #[test]
    fn large_bodies_hash_only_the_first_64_kib() {
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut data = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        data.extend_from_slice(&body);
        let a = one(&data, ReadOptions::default()).unwrap();
        assert_eq!(a.body_len, 200_000);
        assert_eq!(a.body_sha256, sha(&body[..64 * 1024]));
        assert_eq!(a.body_prefix(), &body[..BODY_PREFIX]);
    }

    #[test]
    fn the_marker_is_found_across_reads() {
        let finder = Finder::new(b"blocked by policy").into_owned();
        let opts = ReadOptions { head: false, marker: Some(&finder) };
        let mut body = vec![b'x'; 70_000];
        body.extend_from_slice(b"request blocked by policy.");
        let mut data = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        data.extend_from_slice(&body);
        assert!(one(&data, opts).unwrap().marker);
        let chunked =
            b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nblocked \r\n9\r\nby policy\r\n0\r\n\r\n";
        assert!(one(chunked, opts).unwrap().marker);
        let near = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\n\r\nblocked by polic";
        assert!(!one(near, opts).unwrap().marker);
    }

    #[test]
    fn a_reader_reads_answer_after_answer() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\n\r\nb";
        let mut reader = AnswerReader::new();
        let mut answer = Answer::default();
        let split = memchr::memmem::rfind(data, b"HTTP/").unwrap();
        let mut src = Trickle { data: &data[..split], step: 1000 };
        reader.read(&mut src, ReadOptions::default(), &mut answer).unwrap();
        assert_eq!(answer.status, 200);
        let mut src = Trickle { data: &data[split..], step: 1000 };
        reader.read(&mut src, ReadOptions::default(), &mut answer).unwrap();
        assert_eq!(answer.status, 403);
        assert_eq!(answer.body_prefix(), b"b");
    }
}

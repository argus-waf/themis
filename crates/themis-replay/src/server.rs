use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::wire::lists_token;

const MAX_HEAD: usize = 256 * 1024;
const MAX_REQUEST: usize = 64 * 1024 * 1024;
const START_BUF: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    None,
    Length(usize),
    Chunked,
}

#[derive(Clone, Copy, Debug)]
struct Head {
    len: usize,
    body: BodyFraming,
    head_request: bool,
    close: bool,
    expect_continue: bool,
}

/// one whole request sitting in the reader's buffer - head and body as they were framed on the wire
#[derive(Clone, Copy, Debug)]
pub(crate) struct Incoming {
    pub len: usize,
    pub head_len: usize,
    pub head_request: bool,
    /// the client asked to close after the answer or spoke HTTP/1.0 without keep-alive
    pub close: bool,
    pub chunked: bool,
}

pub(crate) enum Next {
    Request(Incoming),
    /// the client hung up between requests or in the middle of one
    Eof,
    /// not an HTTP/1.x request Themis's servers can frame
    Bad,
}

/// reads whole requests off one server-side connection and keeps their exact bytes
pub(crate) struct RequestReader {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    pending: Option<Head>,
}

impl RequestReader {
    pub(crate) fn new() -> Self {
        RequestReader { buf: vec![0; START_BUF], start: 0, end: 0, pending: None }
    }

    pub(crate) fn raw(&self, inc: &Incoming) -> &[u8] {
        &self.buf[self.start..self.start + inc.len]
    }

    pub(crate) fn consume(&mut self, inc: &Incoming) {
        self.start += inc.len;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
    }

    pub(crate) async fn next(&mut self, stream: &mut TcpStream, send_continue: bool) -> io::Result<Next> {
        let mut continued = false;
        loop {
            if self.start < self.end {
                let data = &self.buf[self.start..self.end];
                if self.pending.is_none() {
                    match parse_head(data) {
                        Ok(Some(h)) => self.pending = Some(h),
                        Ok(None) if data.len() > MAX_HEAD => return Ok(Next::Bad),
                        Ok(None) => {}
                        Err(()) => return Ok(Next::Bad),
                    }
                }
                if let Some(h) = self.pending {
                    let total = match h.body {
                        BodyFraming::None => Some(h.len),
                        BodyFraming::Length(n) => Some(h.len + n),
                        BodyFraming::Chunked => match chunked_len(&data[h.len..]) {
                            Ok(end) => end.map(|e| h.len + e),
                            Err(()) => return Ok(Next::Bad),
                        },
                    };
                    match total {
                        Some(t) if t > MAX_REQUEST => return Ok(Next::Bad),
                        Some(t) if t <= data.len() => {
                            self.pending = None;
                            return Ok(Next::Request(Incoming {
                                len: t,
                                head_len: h.len,
                                head_request: h.head_request,
                                close: h.close,
                                chunked: h.body == BodyFraming::Chunked,
                            }));
                        }
                        _ => {}
                    }
                    if send_continue && h.expect_continue && !continued {
                        continued = true;
                        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                    }
                }
            }
            self.make_room();
            let n = stream.read(&mut self.buf[self.end..]).await?;
            if n == 0 {
                return Ok(Next::Eof);
            }
            self.end += n;
        }
    }

    fn make_room(&mut self) {
        if self.end < self.buf.len() {
            return;
        }
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        } else {
            let grown = (self.buf.len() * 2).min(MAX_REQUEST + START_BUF);
            self.buf.resize(grown, 0);
        }
    }
}

fn parse_head(data: &[u8]) -> Result<Option<Head>, ()> {
    let mut headers = [httparse::EMPTY_HEADER; 256];
    let mut req = httparse::Request::new(&mut headers);
    let len = match req.parse(data) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(()),
    };
    let http10 = req.version == Some(0);
    let mut head = Head {
        len,
        body: BodyFraming::None,
        head_request: req.method == Some("HEAD"),
        close: false,
        expect_continue: false,
    };
    let (mut keep_alive, mut te) = (false, false);
    let mut length: Option<usize> = None;
    for h in req.headers.iter() {
        let name = h.name.as_bytes();
        let value = h.value.trim_ascii();
        if name.eq_ignore_ascii_case(b"content-length") {
            let n: usize = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok()).ok_or(())?;
            if length.is_some_and(|l| l != n) {
                return Err(());
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if !value.rsplit(|&b| b == b',').next().is_some_and(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked")) {
                return Err(());
            }
            te = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            head.close |= lists_token(value, b"close");
            keep_alive |= lists_token(value, b"keep-alive");
        } else if name.eq_ignore_ascii_case(b"expect") {
            head.expect_continue |= value.eq_ignore_ascii_case(b"100-continue");
        }
    }
    head.close |= (http10 && !keep_alive) || (te && length.is_some());
    head.body = match (te, length) {
        (true, _) => BodyFraming::Chunked,
        (false, Some(n)) if n > 0 => BodyFraming::Length(n),
        _ => BodyFraming::None,
    };
    Ok(Some(head))
}

/// where a chunked body ends (trailers included) - None while it is still arriving
fn chunked_len(data: &[u8]) -> Result<Option<usize>, ()> {
    let mut at = 0;
    loop {
        let (n, size) = match httparse::parse_chunk_size(&data[at..]) {
            Ok(httparse::Status::Complete(c)) => c,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(_) => return Err(()),
        };
        at += n;
        if size == 0 {
            loop {
                let Some(nl) = memchr::memchr(b'\n', &data[at..]) else { return Ok(None) };
                let line = &data[at..at + nl + 1];
                at += line.len();
                if line == b"\r\n" || line == b"\n" {
                    return Ok(Some(at));
                }
            }
        }
        let size = usize::try_from(size).map_err(|_| ())?;
        if size > MAX_REQUEST {
            return Err(());
        }
        if data.len() < at + size + 2 {
            return Ok(None);
        }
        at += size;
        if &data[at..at + 2] != b"\r\n" {
            return Err(());
        }
        at += 2;
    }
}

/// the body of a chunked request, decoded - for servers that look inside it
pub(crate) fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Ok(httparse::Status::Complete((n, size))) = httparse::parse_chunk_size(&data[at..]) {
        at += n;
        let size = size as usize;
        if size == 0 || at + size > data.len() {
            break;
        }
        out.extend_from_slice(&data[at..at + size]);
        at += size + 2;
    }
    out
}

pub(crate) fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        406 => "Not Acceptable",
        413 => "Content Too Large",
        414 => "URI Too Long",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_and_framing() {
        let h = parse_head(b"POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc").unwrap().unwrap();
        assert_eq!(h.body, BodyFraming::Length(3));
        assert!(!h.close);
        let h = parse_head(b"GET / HTTP/1.0\r\n\r\n").unwrap().unwrap();
        assert!(h.close);
        let h = parse_head(b"HEAD / HTTP/1.1\r\nConnection: close\r\nExpect: 100-continue\r\n\r\n").unwrap().unwrap();
        assert!(h.close && h.head_request && h.expect_continue);
        assert!(parse_head(b"GET / HTTP/1.1\r\nContent-Length: x\r\n\r\n").is_err());
        assert!(parse_head(b"GET / HTTP/1.1\r\nContent-Le").unwrap().is_none());
    }

    #[test]
    fn chunked_bodies_end_after_their_trailers() {
        let body = b"3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: 1\r\n\r\nNEXT";
        assert_eq!(chunked_len(body), Ok(Some(body.len() - 4)));
        assert_eq!(chunked_len(&body[..10]), Ok(None));
        assert_eq!(dechunk(body), b"abcde");
        assert_eq!(chunked_len(b"3\r\nabcX\r\n"), Err(()));
    }
}

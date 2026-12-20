use std::net::{SocketAddr, ToSocketAddrs};

use themis_core::{RequestRef, Requests};

/// where a subject listens and the Host value rows that carry no Host of their own are sent with
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub authority: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    #[error("{0:?} is not an http:// URL - Themis speaks plain HTTP/1.1 only")]
    Scheme(String),
    #[error("{0:?} has a path, a query or user info - a subject URL is http://host[:port][/]")]
    Shape(String),
    #[error("{0:?} has no valid port")]
    Port(String),
    #[error("{url:?} does not resolve: {reason}")]
    Resolve { url: String, reason: String },
    #[error("the Host override {0:?} is empty or holds a control byte")]
    Host(String),
}

impl Endpoint {
    pub fn new(addr: SocketAddr) -> Self {
        Endpoint { addr, authority: sent_host(&addr.ip().to_string(), addr.port()) }
    }

    /// `http://host[:port][/]` resolved now - the authority keeps a named host as written (lower-cased), sends an IP
    /// literal as localhost and drops port 80 the way requests does
    pub fn parse(url: &str) -> Result<Self, EndpointError> {
        let rest = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            _ => return Err(EndpointError::Scheme(url.to_string())),
        };
        let hostport = rest.strip_suffix('/').unwrap_or(rest);
        if hostport.is_empty() || hostport.contains(['/', '?', '#', '@']) {
            return Err(EndpointError::Shape(url.to_string()));
        }
        let (host, port) = split_host_port(hostport).ok_or_else(|| EndpointError::Port(url.to_string()))?;
        let host = host.to_ascii_lowercase();
        let addr = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| EndpointError::Resolve { url: url.to_string(), reason: e.to_string() })?
            .next()
            .ok_or_else(|| EndpointError::Resolve { url: url.to_string(), reason: "no address".to_string() })?;
        Ok(Endpoint { addr, authority: sent_host(&host, port) })
    }

    /// the authority replaced by a manifest's `host` when one is set
    pub fn with_host(mut self, host: Option<&str>) -> Result<Self, EndpointError> {
        if let Some(h) = host {
            if h.is_empty() || !value_sendable(h.as_bytes()) {
                return Err(EndpointError::Host(h.to_string()));
            }
            self.authority = h.to_string();
        }
        Ok(self)
    }
}

fn split_host_port(hostport: &str) -> Option<(&str, u16)> {
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (v6, after) = inner.split_once(']')?;
        (v6, after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => 80,
    };
    (!host.is_empty()).then_some((host, port))
}

/// the Host a row without its own is sent with when the manifest names none. an IP literal goes as localhost with its
/// port - a WAF must not be scored on the harness's own address, and some score a numeric Host on every request
pub fn sent_host(host: &str, port: u16) -> String {
    let literal = host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok();
    authority(if literal { "localhost" } else { host }, port)
}

/// `host:port` with the port left out when it is 80 - an IPv6 literal goes in brackets
pub fn authority(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    if port == 80 { host } else { format!("{host}:{port}") }
}

/// what the reader and the connection need to know about a request once its bytes are built
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Framing {
    /// a HEAD request - its answer has no body whatever its headers say
    pub head: bool,
    /// the request says `Connection: close` so the connection ends with its answer
    pub close: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    #[error("the method {0:?} is not an HTTP token")]
    Method(String),
    #[error("the target is empty or holds a byte outside 0x21-0x7e")]
    Target,
    #[error("header {index}'s name is not an HTTP token")]
    HeaderName { index: usize },
    #[error("header {index}'s value holds a control byte")]
    ControlByte { index: usize },
    #[error("header {index} is a stored {name} - Themis frames every request itself")]
    FramingHeader { index: usize, name: &'static str },
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// an RFC 9110 token - what a method and a header name must be
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| tchar(b))
}

/// whether a header value can go on the wire as it is - no CR, LF, NUL or other control byte besides HTAB (DEL
/// included) while obs-text (0x80-0xff) passes. a row failing this is unsendable
pub fn value_sendable(value: &[u8]) -> bool {
    value.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// whether a comma-separated header value lists `token` - ignoring case and spaces
pub(crate) fn lists_token(value: &[u8], token: &[u8]) -> bool {
    value.split(|&b| b == b',').any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

/// writes one request's bytes after `out`'s end - the request line - Host unless the row carries its own - the stored
/// headers in order and case as stored - Content-Length when the body is not empty or the method is not GET or HEAD -
/// then the body. on an error `out` is left as it was
pub fn encode(req: &RequestRef<'_>, host: &[u8], out: &mut Vec<u8>) -> Result<Framing, EncodeError> {
    let method = req.method.as_bytes();
    if !is_token(method) {
        return Err(EncodeError::Method(req.method.to_string()));
    }
    if req.target.is_empty() || !req.target.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
        return Err(EncodeError::Target);
    }
    let mut framing = Framing { head: method == b"HEAD", close: false };
    let mut host_field = false;
    for (index, (name, value)) in req.headers().enumerate() {
        if !is_token(name) {
            return Err(EncodeError::HeaderName { index });
        }
        if !value_sendable(value) {
            return Err(EncodeError::ControlByte { index });
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            return Err(EncodeError::FramingHeader { index, name: "Content-Length" });
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(EncodeError::FramingHeader { index, name: "Transfer-Encoding" });
        }
        host_field |= name.eq_ignore_ascii_case(b"host");
        framing.close |= name.eq_ignore_ascii_case(b"connection") && lists_token(value, b"close");
    }

    out.reserve(req.size() + req.header_count() * 4 + host.len() + 64);
    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(req.target);
    out.extend_from_slice(b" HTTP/1.1\r\n");
    if !host_field {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(host);
        out.extend_from_slice(b"\r\n");
    }
    for (name, value) in req.headers() {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if !req.body.is_empty() || !(method == b"GET" || method == b"HEAD") {
        out.extend_from_slice(b"Content-Length: ");
        push_decimal(out, req.body.len() as u64);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(req.body);
    Ok(framing)
}

pub(crate) fn push_decimal(out: &mut Vec<u8>, mut n: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// a run's requests built once before any is sent - every request's bytes in one buffer in the order the rows were
/// given so each send is one `write_all` of a slice
#[derive(Clone, Debug, Default)]
pub struct Prebuilt {
    bytes: Vec<u8>,
    ends: Vec<usize>,
    framing: Vec<Option<Framing>>,
    errors: Vec<(usize, EncodeError)>,
}

impl Prebuilt {
    /// panics when a row number is past the end of `requests`
    pub fn build(requests: &Requests, rows: &[u32], host: &[u8]) -> Prebuilt {
        let mut out = Prebuilt {
            bytes: Vec::with_capacity(requests.total_bytes() + rows.len() * (host.len() + 48)),
            ends: Vec::with_capacity(rows.len()),
            framing: Vec::with_capacity(rows.len()),
            errors: Vec::new(),
        };
        for (job, &row) in rows.iter().enumerate() {
            let req = requests.get(row as usize);
            match encode(&req, host, &mut out.bytes) {
                Ok(f) => out.framing.push(Some(f)),
                Err(e) => {
                    out.framing.push(None);
                    out.errors.push((job, e));
                }
            }
            out.ends.push(out.bytes.len());
        }
        out
    }

    pub fn single(req: &RequestRef<'_>, host: &[u8]) -> Result<Prebuilt, EncodeError> {
        let mut bytes = Vec::new();
        let f = encode(req, host, &mut bytes)?;
        Ok(Prebuilt { ends: vec![bytes.len()], bytes, framing: vec![Some(f)], errors: Vec::new() })
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// the bytes and framing of the request at this position - None when its row cannot be sent
    pub fn get(&self, job: usize) -> Option<(&[u8], Framing)> {
        let framing = self.framing[job]?;
        let start = if job == 0 { 0 } else { self.ends[job - 1] };
        Some((&self.bytes[start..self.ends[job]], framing))
    }

    /// the positions that could not be built and why
    pub fn errors(&self) -> &[(usize, EncodeError)] {
        &self.errors
    }

    pub fn total_bytes(&self) -> usize {
        self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_drops_the_default_port() {
        assert_eq!(authority("example.test", 80), "example.test");
        assert_eq!(authority("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(authority("::1", 9000), "[::1]:9000");
        assert_eq!(authority("::1", 80), "[::1]");
    }

    #[test]
    fn an_ip_literal_is_sent_as_localhost_with_its_port() {
        assert_eq!(sent_host("127.0.0.1", 9001), "localhost:9001");
        assert_eq!(sent_host("10.0.0.7", 80), "localhost");
        assert_eq!(sent_host("::1", 9000), "localhost:9000");
        assert_eq!(sent_host("[::1]", 9000), "localhost:9000");
        assert_eq!(sent_host("waf.internal", 8080), "waf.internal:8080");
        assert_eq!(sent_host("shop.test", 80), "shop.test");
    }

    #[test]
    fn urls_parse_into_endpoints() {
        let e = Endpoint::parse("http://127.0.0.1:8081/").unwrap();
        assert_eq!(e.addr, "127.0.0.1:8081".parse().unwrap());
        assert_eq!(e.authority, "localhost:8081");
        let e = Endpoint::parse("HTTP://LocalHost:80").unwrap();
        assert_eq!(e.authority, "localhost");
        assert_eq!(e.addr.port(), 80);
        let e = Endpoint::parse("http://[::1]:9000").unwrap();
        assert_eq!(e.authority, "localhost:9000");
        assert!(matches!(Endpoint::parse("https://x"), Err(EndpointError::Scheme(_))));
        assert!(matches!(Endpoint::parse("http://x/y"), Err(EndpointError::Shape(_))));
        assert!(matches!(Endpoint::parse("http://u@x"), Err(EndpointError::Shape(_))));
        assert!(matches!(Endpoint::parse("http://x:port"), Err(EndpointError::Port(_))));
        let e = Endpoint::parse("http://127.0.0.1:1").unwrap().with_host(Some("shop.test")).unwrap();
        assert_eq!(e.authority, "shop.test");
        assert!(Endpoint::new(e.addr).with_host(Some("a\r\nb")).is_err());
    }

    #[test]
    fn decimals() {
        for n in [0u64, 7, 10, 999, 1_000_000, u64::MAX] {
            let mut v = Vec::new();
            push_decimal(&mut v, n);
            assert_eq!(v, n.to_string().into_bytes());
        }
    }

    #[test]
    fn token_lists() {
        assert!(lists_token(b"keep-alive, Close", b"close"));
        assert!(!lists_token(b"closed", b"close"));
    }
}

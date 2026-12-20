use sha2::{Digest, Sha256};

/// one request as Themis writes it on the wire - the target, header names, header values and body are raw bytes, sent
/// exactly as they are held here
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn new(method: impl Into<String>, target: impl Into<Vec<u8>>) -> Self {
        Request { method: method.into(), target: target.into(), headers: Vec::new(), body: Vec::new() }
    }

    pub fn with_header(mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn as_ref(&self) -> RequestRef<'_> {
        RequestRef {
            method: &self.method,
            target: &self.target,
            headers: HeadersRef::Owned(&self.headers),
            body: &self.body,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Span {
    start: usize,
    len: u32,
}

impl Span {
    fn of(bytes: &[u8], span: Span) -> &[u8] {
        &bytes[span.start..span.start + span.len as usize]
    }
}

#[derive(Clone, Copy, Debug)]
enum HeadersRef<'a> {
    Arena { spans: &'a [(Span, Span)], bytes: &'a [u8] },
    Owned(&'a [(Vec<u8>, Vec<u8>)]),
}

/// a borrowed request - from a [`Requests`] store or an owned [`Request`]
#[derive(Clone, Copy, Debug)]
pub struct RequestRef<'a> {
    pub method: &'a str,
    pub target: &'a [u8],
    headers: HeadersRef<'a>,
    pub body: &'a [u8],
}

impl<'a> RequestRef<'a> {
    pub fn headers(&self) -> HeaderIter<'a> {
        HeaderIter { headers: self.headers, at: 0 }
    }

    pub fn header_count(&self) -> usize {
        match self.headers {
            HeadersRef::Arena { spans, .. } => spans.len(),
            HeadersRef::Owned(pairs) => pairs.len(),
        }
    }

    /// the first header of this name, matched ignoring ASCII case
    pub fn header(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.headers().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v)
    }

    pub fn to_owned(&self) -> Request {
        Request {
            method: self.method.to_string(),
            target: self.target.to_vec(),
            headers: self.headers().map(|(n, v)| (n.to_vec(), v.to_vec())).collect(),
            body: self.body.to_vec(),
        }
    }

    /// the bytes this request holds - target, header names and values, and body
    pub fn size(&self) -> usize {
        self.method.len()
            + self.target.len()
            + self.headers().map(|(n, v)| n.len() + v.len()).sum::<usize>()
            + self.body.len()
    }

    pub fn digest(&self) -> [u8; 32] {
        request_digest(self)
    }

    /// whether the request carries its own Host header - a Host-field row, whose Host is the value under test, so the
    /// writer must not add one
    pub fn host_field(&self) -> bool {
        self.headers().any(|(n, _)| n.eq_ignore_ascii_case(b"host"))
    }
}

impl PartialEq for RequestRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.method == other.method
            && self.target == other.target
            && self.body == other.body
            && self.header_count() == other.header_count()
            && self.headers().zip(other.headers()).all(|(a, b)| a == b)
    }
}

impl Eq for RequestRef<'_> {}

pub struct HeaderIter<'a> {
    headers: HeadersRef<'a>,
    at: usize,
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let found = match self.headers {
            HeadersRef::Arena { spans, bytes } => {
                spans.get(self.at).map(|&(n, v)| (Span::of(bytes, n), Span::of(bytes, v)))
            }
            HeadersRef::Owned(pairs) => pairs.get(self.at).map(|(n, v)| (n.as_slice(), v.as_slice())),
        };
        self.at += found.is_some() as usize;
        found
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let total = match self.headers {
            HeadersRef::Arena { spans, .. } => spans.len(),
            HeadersRef::Owned(pairs) => pairs.len(),
        };
        let left = total - self.at;
        (left, Some(left))
    }
}

impl ExactSizeIterator for HeaderIter<'_> {}

/// many requests in one arena - every byte in one buffer, so a set of hundreds of thousands of requests costs a handful
/// of allocations
#[derive(Clone, Debug, Default)]
pub struct Requests {
    bytes: Vec<u8>,
    methods: Vec<String>,
    method: Vec<u16>,
    target: Vec<Span>,
    body: Vec<Span>,
    header_end: Vec<u32>,
    headers: Vec<(Span, Span)>,
}

impl Requests {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(requests: usize, bytes: usize) -> Self {
        Requests {
            bytes: Vec::with_capacity(bytes),
            methods: Vec::new(),
            method: Vec::with_capacity(requests),
            target: Vec::with_capacity(requests),
            body: Vec::with_capacity(requests),
            header_end: Vec::with_capacity(requests),
            headers: Vec::with_capacity(requests * 8),
        }
    }

    pub fn len(&self) -> usize {
        self.method.len()
    }

    pub fn is_empty(&self) -> bool {
        self.method.is_empty()
    }

    /// bytes held across every request
    pub fn total_bytes(&self) -> usize {
        self.bytes.len()
    }

    fn intern(&mut self, method: &str) -> u16 {
        if let Some(i) = self.methods.iter().position(|m| m == method) {
            return i as u16;
        }
        assert!(self.methods.len() < u16::MAX as usize, "more distinct methods than one store holds");
        self.methods.push(method.to_string());
        (self.methods.len() - 1) as u16
    }

    fn store(&mut self, data: &[u8]) -> Span {
        let len = u32::try_from(data.len()).expect("a request part over 4 GiB");
        let span = Span { start: self.bytes.len(), len };
        self.bytes.extend_from_slice(data);
        span
    }

    pub fn push<I, N, V>(&mut self, method: &str, target: &[u8], headers: I, body: &[u8])
    where
        I: IntoIterator<Item = (N, V)>,
        N: AsRef<[u8]>,
        V: AsRef<[u8]>,
    {
        let m = self.intern(method);
        self.method.push(m);
        let t = self.store(target);
        self.target.push(t);
        for (name, value) in headers {
            let n = self.store(name.as_ref());
            let v = self.store(value.as_ref());
            self.headers.push((n, v));
        }
        self.header_end.push(u32::try_from(self.headers.len()).expect("over 4G headers in one store"));
        let b = self.store(body);
        self.body.push(b);
    }

    pub fn push_ref(&mut self, request: &RequestRef<'_>) {
        self.push(request.method, request.target, request.headers(), request.body);
    }

    pub fn get(&self, i: usize) -> RequestRef<'_> {
        let start = if i == 0 { 0 } else { self.header_end[i - 1] as usize };
        let end = self.header_end[i] as usize;
        RequestRef {
            method: &self.methods[self.method[i] as usize],
            target: Span::of(&self.bytes, self.target[i]),
            headers: HeadersRef::Arena { spans: &self.headers[start..end], bytes: &self.bytes },
            body: Span::of(&self.bytes, self.body[i]),
        }
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = RequestRef<'_>> + '_ {
        (0..self.len()).map(move |i| self.get(i))
    }

    /// moves every request of `other` to the end of this store, in order
    pub fn append(&mut self, other: Requests) {
        let base = self.bytes.len();
        let header_base = u32::try_from(self.headers.len()).expect("over 4G headers in one store");
        let remap: Vec<u16> = other.methods.iter().map(|m| self.intern(m)).collect();
        self.bytes.extend_from_slice(&other.bytes);
        let shift = |s: Span| Span { start: s.start + base, len: s.len };
        self.method.extend(other.method.iter().map(|&m| remap[m as usize]));
        self.target.extend(other.target.iter().map(|&s| shift(s)));
        self.body.extend(other.body.iter().map(|&s| shift(s)));
        self.headers.extend(other.headers.iter().map(|&(n, v)| (shift(n), shift(v))));
        self.header_end.extend(other.header_end.iter().map(|&e| e + header_base));
    }

    /// sha256 over every request's digest in order - two stores agree on it only when they hold the same requests,
    /// byte for byte, in the same order
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        for r in self.iter() {
            h.update(request_digest(&r));
        }
        hex::encode(h.finalize())
    }
}

impl FromIterator<Request> for Requests {
    fn from_iter<T: IntoIterator<Item = Request>>(iter: T) -> Self {
        let mut out = Requests::new();
        for r in iter {
            out.push_ref(&r.as_ref());
        }
        out
    }
}

/// a request's sha256, the way the engine's speed suite hashes one (waf-ml-engine scripts/speed.py digest) - the
/// header count, then each part with its length: method, target, every header name and value, body
pub fn request_digest(request: &RequestRef<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((request.header_count() as u64).to_le_bytes());
    let mut part = |data: &[u8]| {
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
    };
    part(request.method.as_bytes());
    part(request.target);
    for (name, value) in request.headers() {
        part(name);
        part(value);
    }
    part(request.body);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Request {
        Request::new("POST", b"/a?b=1".to_vec())
            .with_header("User-Agent", "probe")
            .with_header("content-type", "text/plain")
            .with_body(b"hello".to_vec())
    }

    #[test]
    fn store_round_trips_requests() {
        let a = sample();
        let b = Request::new("GET", b"/".to_vec());
        let store: Requests = [a.clone(), b.clone()].into_iter().collect();
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(0).to_owned(), a);
        assert_eq!(store.get(1).to_owned(), b);
        assert_eq!(store.get(0).header(b"CONTENT-TYPE"), Some(&b"text/plain"[..]));
        assert_eq!(store.get(0), a.as_ref());
    }

    #[test]
    fn append_keeps_order_and_bytes() {
        let mut first: Requests = [sample()].into_iter().collect();
        let second: Requests =
            [Request::new("PUT", b"/x".to_vec()).with_header("A", "1"), sample()].into_iter().collect();
        let joined_digest = {
            let all: Requests =
                [sample(), Request::new("PUT", b"/x".to_vec()).with_header("A", "1"), sample()].into_iter().collect();
            all.digest()
        };
        first.append(second);
        assert_eq!(first.len(), 3);
        assert_eq!(first.get(1).method, "PUT");
        assert_eq!(first.get(1).headers().collect::<Vec<_>>(), vec![(&b"A"[..], &b"1"[..])]);
        assert_eq!(first.digest(), joined_digest);
    }

    #[test]
    fn digest_matches_the_engine_speed_suite() {
        let a = Request::new("GET", b"/ab".to_vec());
        let b = Request::new("GET", b"/a".to_vec()).with_body(b"b".to_vec());
        assert_ne!(request_digest(&a.as_ref()), request_digest(&b.as_ref()));
        // values from scripts/speed.py's digest() run on the same requests
        assert_eq!(
            hex::encode(request_digest(&a.as_ref())),
            "2698b9bc0b18c5ce8643544c4bdeb271cabdc54a9a6e6ea7b6cb08a6f9b0909d"
        );
        assert_eq!(
            hex::encode(sample().as_ref().digest()),
            "7d590afccd1165fe35258cc4c95352bb5dfa6aa32203249cb5d38b588057ea5e"
        );
    }
}

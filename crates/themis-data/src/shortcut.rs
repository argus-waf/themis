use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use themis_core::{ATTACK, BENIGN, Label, RequestRef};

use crate::wire::sha256_hex;

/// a feature is a shortcut when its share among attacks and among benign rows differ by more than DIFFERENCE, or
/// when one share is above FACTOR times the other on at least MIN_ROWS rows
pub const DIFFERENCE: f64 = 0.2;
pub const FACTOR: f64 = 5.0;
pub const MIN_ROWS: u64 = 50;

const TOKEN_HEADERS: [&[u8]; 7] = [
    b"connection",
    b"accept",
    b"accept-encoding",
    b"accept-language",
    b"content-type",
    b"cache-control",
    b"upgrade-insecure-requests",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Feature {
    Method,
    HasBody,
    HeaderName,
    /// rows without the header name - reported when only the missing side passes the bound
    HeaderAbsent,
    /// name=value for a protocol-token header
    HeaderValue,
    /// a User-Agent value as its sha256 prefix and length
    UserAgent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    Difference,
    Factor,
}

/// a request feature whose share among attacks and among benign rows differs past the bound. key is the method,
/// true or false, a lowercase header name, name=value, or a hash - any value outside a plain token grammar shows as
/// its sha256 prefix and length, never as text
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shortcut {
    pub feature: Feature,
    pub key: String,
    pub attack_rows: u64,
    pub benign_rows: u64,
    pub why: Why,
}

impl Shortcut {
    /// the feature's share among attacks and among benign rows, given the set's attack and benign totals
    pub fn shares(&self, attacks: u64, benign: u64) -> (f64, f64) {
        (share(self.attack_rows, attacks), share(self.benign_rows, benign))
    }
}

fn share(rows: u64, total: u64) -> f64 {
    if total == 0 { 0.0 } else { rows as f64 / total as f64 }
}

fn hashed(v: &[u8]) -> String {
    format!("sha256:{} len {}", &sha256_hex(v)[..12], v.len())
}

fn word(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '*' || c == '?')
        && chars.all(|c| c.is_ascii_alphanumeric() || "*+.-".contains(c))
        && s.len() <= 64
}

/// a comma-separated list of tokens, media types or directives with q, charset, v or level parameters - the shape of
/// the protocol-token headers' own values and nothing that can carry free text
fn token_list(v: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(v) else { return false };
    let plain =
        |p: &str| p.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c)) && (1..=32).contains(&p.len());
    let item = |item: &str| {
        let mut parts = item.split(';');
        let head = parts.next().unwrap_or_default().trim_start_matches(' ');
        let head_ok = match head.split_once('/') {
            Some((a, b)) => word(a) && word(b),
            None => match head.split_once('=') {
                Some((a, b)) => word(a) && plain(b),
                None => word(head),
            },
        };
        head_ok
            && parts.all(|p| {
                p.trim_start_matches(' ')
                    .split_once('=')
                    .is_some_and(|(k, val)| ["q", "charset", "v", "level"].contains(&k) && plain(val))
            })
    };
    v.len() <= 256 && s.split(',').all(item)
}

fn shown_name(name: &[u8]) -> String {
    let plain = name.len() <= 64 && name.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if plain && !name.is_empty() { String::from_utf8_lossy(name).into_owned() } else { hashed(name) }
}

fn token_header(name: &[u8]) -> bool {
    TOKEN_HEADERS.contains(&name) || name.starts_with(b"sec-fetch-")
}

fn fires(attack: u64, attacks: u64, benign: u64, benigns: u64) -> Option<Why> {
    let (a, b) = (share(attack, attacks), share(benign, benigns));
    if (a - b).abs() > DIFFERENCE {
        return Some(Why::Difference);
    }
    let (high, low, rows) = if a >= b { (a, b, attack) } else { (b, a, benign) };
    (rows >= MIN_ROWS && high > FACTOR * low).then_some(Why::Factor)
}

/// the label-shortcut check on any rows - every method, has-body, header name and protocol-token name=value, and
/// every User-Agent by hash, counted once per row it appears in, kept when its shares pass the bound. Rows of one
/// label give none
pub fn shortcuts<'a>(rows: impl IntoIterator<Item = (Label, RequestRef<'a>)>) -> Vec<Shortcut> {
    let mut benigns = 0u64;
    let mut attacks = 0u64;
    let mut counts: BTreeMap<(Feature, String), (u64, u64)> = BTreeMap::new();
    for (label, r) in rows {
        let attack = match label {
            ATTACK => true,
            BENIGN => false,
            _ => continue,
        };
        if attack {
            attacks += 1;
        } else {
            benigns += 1;
        }
        let mut seen: BTreeSet<(Feature, String)> = BTreeSet::new();
        let method = r.method.as_bytes();
        let plain_method = !method.is_empty() && method.len() <= 16 && method.iter().all(u8::is_ascii_uppercase);
        seen.insert((Feature::Method, if plain_method { r.method.to_string() } else { hashed(method) }));
        seen.insert((Feature::HasBody, (!r.body.is_empty()).to_string()));
        for (n, v) in r.headers() {
            let name = n.to_ascii_lowercase();
            seen.insert((Feature::HeaderName, shown_name(&name)));
            if name == b"user-agent" {
                seen.insert((Feature::UserAgent, hashed(v)));
            } else if token_header(&name) {
                let value = if token_list(v) { String::from_utf8_lossy(v).into_owned() } else { hashed(v) };
                seen.insert((Feature::HeaderValue, format!("{}={value}", shown_name(&name))));
            }
        }
        for key in seen {
            let cell = counts.entry(key).or_default();
            if attack {
                cell.0 += 1;
            } else {
                cell.1 += 1;
            }
        }
    }
    if attacks == 0 || benigns == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for ((feature, key), (a, b)) in counts {
        if let Some(why) = fires(a, attacks, b, benigns) {
            out.push(Shortcut { feature, key, attack_rows: a, benign_rows: b, why });
        } else if feature == Feature::HeaderName {
            let (a, b) = (attacks - a, benigns - b);
            if let Some(why) = fires(a, attacks, b, benigns) {
                out.push(Shortcut { feature: Feature::HeaderAbsent, key, attack_rows: a, benign_rows: b, why });
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use themis_core::{Request, Requests};

    fn rows(spec: &[(Label, usize, Request)]) -> (Vec<Label>, Requests) {
        let mut labels = Vec::new();
        let mut all = Vec::new();
        for (label, n, r) in spec {
            for _ in 0..*n {
                labels.push(*label);
                all.push(r.clone());
            }
        }
        (labels, all.into_iter().collect())
    }

    fn check(spec: &[(Label, usize, Request)]) -> Vec<Shortcut> {
        let (labels, requests) = rows(spec);
        shortcuts(labels.iter().copied().zip(requests.iter()))
    }

    fn base() -> Request {
        Request::new("GET", b"/".to_vec()).with_header("Accept", "*/*").with_header("Accept-Language", "en-US,en;q=0.9")
    }

    fn keys(found: &[Shortcut]) -> Vec<(Feature, &str, Why)> {
        found.iter().map(|s| (s.feature, s.key.as_str(), s.why)).collect()
    }

    #[test]
    fn a_value_only_one_label_carries_is_flagged() {
        let found = check(&[
            (BENIGN, 100, base().with_header("Connection", "keep-alive")),
            (ATTACK, 100, base().with_header("Connection", "close")),
        ]);
        assert_eq!(
            keys(&found),
            vec![
                (Feature::HeaderValue, "connection=close", Why::Difference),
                (Feature::HeaderValue, "connection=keep-alive", Why::Difference),
            ]
        );
        assert_eq!(found[0].shares(100, 100), (1.0, 0.0));
    }

    #[test]
    fn the_factor_wants_fifty_rows_and_the_absent_side_counts() {
        let tagged = base().with_header("X-Seen", "1");
        let found = check(&[
            (BENIGN, 999, base()),
            (BENIGN, 1, tagged.clone()),
            (ATTACK, 940, base()),
            (ATTACK, 60, tagged.clone()),
        ]);
        assert_eq!(keys(&found), vec![(Feature::HeaderName, "x-seen", Why::Factor)]);
        assert!(
            check(&[(BENIGN, 999, base()), (BENIGN, 1, tagged.clone()), (ATTACK, 960, base()), (ATTACK, 40, tagged)])
                .is_empty()
        );
        let bare = Request::new("GET", b"/".to_vec()).with_header("Accept", "*/*");
        let found = check(&[(BENIGN, 900, base()), (BENIGN, 100, bare), (ATTACK, 1000, base())]);
        assert_eq!(keys(&found), vec![(Feature::HeaderAbsent, "accept-language", Why::Factor)]);
        assert_eq!((found[0].attack_rows, found[0].benign_rows), (0, 100));
    }

    #[test]
    fn free_text_shows_only_as_a_hash() {
        let odd = base().with_header("Accept", "probe value one").with_header("User-Agent", "probe-agent/1.0");
        let found = check(&[(BENIGN, 100, base()), (ATTACK, 100, odd)]);
        let shown: Vec<&str> = found.iter().map(|s| s.key.as_str()).collect();
        assert!(shown.iter().all(|k| !k.contains("probe")), "{shown:?}");
        assert!(shown.iter().any(|k| k.starts_with("accept=sha256:") && k.ends_with("len 15")), "{shown:?}");
        assert!(found.iter().any(|s| s.feature == Feature::UserAgent && s.key.starts_with("sha256:")));
        assert!(token_list(b"text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"));
        assert!(token_list(b"max-age=0") && token_list(b"?1") && token_list(b"gzip, deflate, br"));
        assert!(!token_list(b"a b") && !token_list(b"../x") && !token_list(b"x;y") && !token_list(b"x/y/z"));
    }

    #[test]
    fn one_label_gives_nothing_and_method_and_body_count() {
        assert!(check(&[(BENIGN, 100, base())]).is_empty());
        let mut post = base().with_body(b"k=1".to_vec());
        post.method = "POST".into();
        let found = check(&[(BENIGN, 100, base()), (ATTACK, 50, base()), (ATTACK, 50, post)]);
        assert_eq!(
            keys(&found),
            vec![
                (Feature::Method, "GET", Why::Difference),
                (Feature::Method, "POST", Why::Difference),
                (Feature::HasBody, "false", Why::Difference),
                (Feature::HasBody, "true", Why::Difference),
            ]
        );
    }
}

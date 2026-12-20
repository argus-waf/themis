use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};
use themis_core::{ATTACK, Bits, SetTable};
use themis_score::v10;

const SEED: u64 = 20261220;
const RANDOM: [(&str, f64); 4] = [("rand-p0.001", 0.001), ("rand-p0.01", 0.01), ("rand-p0.1", 0.1), ("rand-p0.5", 0.5)];
const SETS: [&str; 5] = ["crawl3-check", "gate", "placed-eval", "placed-twin", "wcp"];

struct Data {
    tables: Vec<SetTable>,
    placed: BTreeMap<String, (String, BTreeMap<String, usize>)>,
}

fn data() -> Option<&'static Data> {
    static DATA: OnceLock<Option<Data>> = OnceLock::new();
    DATA.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/v10");
        if !dir.join("manifest.json").exists() {
            return None;
        }
        let read =
            |file: &str, name: &str, cols: &[&str]| themis_data::read_table(&dir.join(file), name, cols).unwrap();
        let placed_cols = ["role", "attack_class", "payload_id", "location", "carrier_id"];
        let tables = vec![
            read("crawl3-check.parquet", "crawl3-check", &["site"]),
            read("gate.parquet", "gate", &["pack", "group", "location", "mode"]),
            read("placed-eval.parquet", "placed-eval", &placed_cols),
            read("placed-twin.parquet", "placed-twin", &placed_cols),
            read(
                "wcp_diag_keys.parquet",
                "wcp",
                &["test_name", "test_id", "kind", "site", "session", "attack_class", "payload_key"],
            ),
        ];
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
        let mut placed = BTreeMap::new();
        for name in ["placed-eval", "placed-twin"] {
            let about = &manifest["sets"][name];
            let which = about["placed_eval_set"].as_str().unwrap().to_string();
            let payloads = about["payloads"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap() as usize))
                .collect();
            placed.insert(name.to_string(), (which, payloads));
        }
        Some(Data { tables, placed })
    })
    .as_ref()
}

fn skip() -> Option<&'static Data> {
    let d = data();
    if d.is_none() {
        eprintln!("skipped - data/v10 is not here");
    }
    d
}

/// gen_decisions.py's draw: the first 8 bytes of a sha256, big-endian, over 2^64
fn u(profile: &str, key: &str) -> f64 {
    let h = Sha256::digest(format!("themis-fixture|{profile}|{SEED}|{key}").as_bytes());
    u64::from_be_bytes(h[..8].try_into().unwrap()) as f64 / 2f64.powi(64)
}

/// pandas read the int32 columns with nulls as float64, so their keys carry ".0"
fn float_text(t: &SetTable, col: &str, r: usize) -> String {
    t.column(col).unwrap().get(r).map(|v| format!("{v}.0")).unwrap_or_default()
}

fn cluster_key(t: &SetTable, r: usize) -> String {
    let get = |c: &str| t.column(c).unwrap().get(r).unwrap_or("").to_string();
    match t.name.as_str() {
        "crawl3-check" => format!("site:{}", get("site")),
        "gate" => format!("group:{}", get("group")),
        "wcp" if t.labels[r] == ATTACK => format!("payload:{}|{}", get("attack_class"), get("payload_key")),
        "wcp" => format!("site:{}", get("site")),
        name if get("role") == "carrier" => format!("{name}:carrier:{}", float_text(t, "carrier_id", r)),
        name => format!("{name}:payload:{}:{}", get("attack_class"), float_text(t, "payload_id", r)),
    }
}

fn decide(profile: &str, t: &SetTable) -> Bits {
    (0..t.rows())
        .map(|r| {
            let attack = t.labels[r] == ATTACK;
            let id = t.ids.get(r);
            match profile {
                "allow" => false,
                "block" => true,
                "oracle" => attack,
                "realistic" => u(profile, id) < if attack { 0.97 } else { 0.005 },
                "clustered" => {
                    let c = u("clustered/cluster", &cluster_key(t, r));
                    if attack { c >= 0.03 } else { c < 0.05 && u(profile, id) < 0.3 }
                }
                p => u(p, id) < RANDOM.iter().find(|x| x.0 == p).unwrap().1,
            }
        })
        .collect()
}

fn expected(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v10").join(format!("{name}.json"));
    let text = std::fs::read_to_string(path).unwrap();
    // python's json writes a bare NaN - read it as null, which is how NaN serializes here
    let text = text.replace("NaN", "null");
    serde_json::from_str(&text).unwrap()
}

fn differences(a: &Value, b: &Value, path: &str, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let (kx, ky): (Vec<_>, Vec<_>) = (x.keys().collect(), y.keys().collect());
            let mut kx = kx;
            let mut ky = ky;
            kx.sort();
            ky.sort();
            if kx != ky {
                out.push(format!("{path}: keys {kx:?} against {ky:?}"));
                return;
            }
            for (k, v) in x {
                differences(v, &y[k], &format!("{path}.{k}"), out);
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                differences(p, q, &format!("{path}[{i}]"), out);
            }
        }
        (Value::Number(x), Value::Number(y)) => {
            if x.as_f64() != y.as_f64() {
                out.push(format!("{path}: {x} against {y}"));
            }
        }
        _ if a == b => {}
        _ => out.push(format!("{path}: {a} against {b}")),
    }
}

fn canonical(decisions: &[Bits]) -> String {
    let mut h = Sha256::new();
    for (t, b) in data().unwrap().tables.iter().zip(decisions) {
        for r in 0..t.rows() {
            h.update(format!("{}\t{}\n", t.ids.get(r), b.get(r) as u8).as_bytes());
        }
    }
    hex::encode(h.finalize())
}

fn check(profile: &str) {
    let Some(d) = skip() else { return };
    let decisions: Vec<Bits> = d.tables.iter().map(|t| decide(profile, t)).collect();
    let index = expected("index");
    assert_eq!(
        canonical(&decisions),
        index["profiles"][profile]["canonical_sha256"].as_str().unwrap(),
        "{profile}: the ported decisions differ from gen_decisions.py's"
    );
    let mut sets = v10::Sets::default();
    for (t, b) in d.tables.iter().zip(&decisions) {
        match t.name.as_str() {
            "crawl3-check" => sets.crawl3_check = Some(v10::crawl3(t, b).unwrap()),
            "gate" => sets.gate = Some(v10::gate(t, b).unwrap()),
            "wcp" => sets.wcp = Some(v10::wcp(t, b).unwrap()),
            name => {
                let (which, payloads) = &d.placed[name];
                let p = Some(v10::placed(t, b, which, payloads).unwrap());
                if name == "placed-eval" { sets.placed_eval = p } else { sets.placed_twin = p }
            }
        }
    }
    let got = serde_json::to_value(&sets).unwrap();
    let want = &expected(profile)["sets"];
    let mut out = Vec::new();
    differences(&got, want, profile, &mut out);
    assert!(out.is_empty(), "{} differences, first ones:\n{}", out.len(), out[..out.len().min(10)].join("\n"));
    assert_eq!(got.as_object().unwrap().len(), SETS.len());
}

#[test]
fn v10_allow() {
    check("allow");
}

#[test]
fn v10_block() {
    check("block");
}

#[test]
fn v10_oracle() {
    check("oracle");
}

#[test]
fn v10_rand_p0_001() {
    check("rand-p0.001");
}

#[test]
fn v10_rand_p0_01() {
    check("rand-p0.01");
}

#[test]
fn v10_rand_p0_1() {
    check("rand-p0.1");
}

#[test]
fn v10_rand_p0_5() {
    check("rand-p0.5");
}

#[test]
fn v10_realistic() {
    check("realistic");
}

#[test]
fn v10_clustered() {
    check("clustered");
}

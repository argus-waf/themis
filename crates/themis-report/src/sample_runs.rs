//! synthetic runs for the report's tests and its sample PDF - stand-in subjects deciding by a hash of each row's id,
//! no model involved

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use themis_core::{
    ATTACK, BENIGN, Column, Declared, Environment, Gpu, Ids, Latency, Machine, Outcome, Policy, Ranged, Ratio, Role,
    SetClass, SetTable, SpeedSummary, SubjectEnv,
};
use themis_decisions::{Keep, SetDecisions};
use themis_score::{Components, RunInput, SetInput, SubjectRef, score};

use crate::{RunMeta, RunSummary};

const LOCATIONS: [&str; 7] = ["query", "form", "cookie", "header", "user_agent", "json", "path"];
const CLASSES: [(&str, usize); 4] = [("class-a", 30), ("class-b", 20), ("class-c", 12), ("class-d", 6)];

fn table(name: &str, columns: &[&str], rows: Vec<(u8, Vec<Option<String>>)>) -> SetTable {
    let ids: Vec<String> = (0..rows.len()).map(|i| format!("{name}:{i}")).collect();
    SetTable {
        name: name.into(),
        ids: ids.iter().map(String::as_str).collect::<Ids>(),
        labels: rows.iter().map(|r| r.0).collect(),
        columns: columns
            .iter()
            .enumerate()
            .map(|(k, c)| Column::from_values(*c, rows.iter().map(|r| r.1[k].clone())))
            .collect(),
    }
}

fn s(v: impl ToString) -> Option<String> {
    Some(v.to_string())
}

pub struct Sets {
    pub placed: SetTable,
    pub crawl: SetTable,
    pub gate: SetTable,
}

pub fn sets() -> Sets {
    let mut rows = Vec::new();
    for c in 0..60 {
        rows.push((BENIGN, vec![s("carrier"), None, None, None, s(c)]));
    }
    let mut k = 0;
    for (class, n) in CLASSES {
        for id in 0..n {
            rows.push((ATTACK, vec![s("native"), s(class), s(id), None, None]));
            for (l, loc) in LOCATIONS.iter().enumerate() {
                rows.push((ATTACK, vec![s("placed"), s(class), s(id), s(loc), s((k * 7 + l) % 60)]));
            }
            k += 1;
        }
    }
    let placed = table("placed-eval", &["role", "attack_class", "payload_id", "location", "carrier_id"], rows);
    let mut rows = Vec::new();
    for site in 0..60 {
        for i in 0..(20 + site * 3) {
            rows.push((BENIGN, vec![s(format!("place-{site}")), s(format!("{site}-{}", i / 2))]));
        }
    }
    let crawl = table("crawl3-check", &["site", "distinct"], rows);
    let mut rows = Vec::new();
    for i in 0..400 {
        let attack = i % 4 == 0;
        let group = if attack { format!("family-{}", i % 5) } else { format!("corpus-{}", i % 7) };
        rows.push((
            if attack { ATTACK } else { BENIGN },
            vec![
                s(if attack { "attack" } else { "benign" }),
                s(group),
                s(LOCATIONS[i % 6]),
                if attack { s("plain") } else { None },
            ],
        ));
    }
    let gate = table("gate", &["pack", "group", "location", "mode"], rows);
    Sets { placed, crawl, gate }
}

fn u(salt: &str, id: &str) -> f64 {
    let h = Sha256::digest(format!("themis-report-sample|{salt}|{id}").as_bytes());
    u64::from_be_bytes(h[..8].try_into().unwrap()) as f64 / 2f64.powi(64)
}

/// a stand-in subject - its block rate on attacks falls at the locations `weak` names, and it blocks benign rows at
/// `fa`
pub struct Stand {
    pub name: &'static str,
    pub role: Role,
    pub attack: f64,
    pub weak: f64,
    pub fa: f64,
}

fn decide(t: &SetTable, st: &Stand) -> SetDecisions {
    let loc = t.column("location");
    let outcomes: Vec<Outcome> = (0..t.rows())
        .map(|r| {
            let x = u(st.name, t.ids.get(r));
            let rate = if t.labels[r] == ATTACK {
                let weak = matches!(loc.and_then(|c| c.get(r)), Some("path" | "json"));
                if weak { st.weak } else { st.attack }
            } else {
                st.fa
            };
            Outcome::decided(x < rate)
        })
        .collect();
    SetDecisions::from_outcomes(&t.name, &t.ids.digest(), &outcomes, Keep::default())
}

fn environment(machine: &str, gpu: bool) -> Environment {
    Environment {
        captured_at: "2026-12-20T18:00:00Z".into(),
        themis_version: themis_core::THEMIS_VERSION.into(),
        themis_commit: Some("0123456789ab".into()),
        machine: Machine {
            cpu: machine.into(),
            physical_cores: Some(6),
            logical_cpus: 12,
            ram_gb: Some(32.0),
            os: "Windows".into(),
            os_version: "11".into(),
            os_build: Some("26100".into()),
            arch: "x86_64".into(),
            gpus: if gpu {
                vec![Gpu {
                    name: "a test GPU".into(),
                    driver: Some("1.0".into()),
                    cuda: Some("12.0".into()),
                    memory_mb: Some(16384),
                }]
            } else {
                Vec::new()
            },
            power: Some("high performance".into()),
            ..Machine::default()
        },
        quiet_gate: Some(serde_json::json!({ "passed": true })),
        subjects: vec![SubjectEnv {
            name: "stand-in".into(),
            version: "1".into(),
            manifest_sha256: "ab".repeat(32),
            facts: BTreeMap::from([("threshold".to_string(), "0.5".to_string())]),
        }],
        tools: BTreeMap::from([("python".to_string(), "3.12".to_string())]),
    }
}

fn speed(name: &str, p50: f64) -> SpeedSummary {
    let lat = |p: f64| Latency {
        requests: 5000,
        p50_ms: p,
        p90_ms: p * 1.6,
        p99_ms: p * 3.0,
        mean_ms: p * 1.2,
        max_ms: p * 9.0,
    };
    let r = p50 / 5.4;
    SpeedSummary {
        session: "s1".into(),
        subject: name.into(),
        subject_version: "1".into(),
        reference: "CRS PL1".into(),
        suite: "speed-suite".into(),
        suite_sha256: "cd".repeat(32),
        machine: "a test desktop, 6 cores, 32 GB, Windows 11".into(),
        fingerprint_sha256: "ef".repeat(32),
        kind: "browsing".into(),
        subject_latency: lat(p50),
        reference_latency: lat(5.4),
        ratio: Ratio {
            p50: Ranged { value: r, lo: Some(r * 0.97), hi: Some(r * 1.03) },
            mean: Ranged { value: r, lo: None, hi: None },
            p99: Ranged { value: r, lo: None, hi: None },
            per_request_median: r,
        },
        floor_p50_ms: Some(0.2),
        one_core: true,
        cache_suspected: false,
        busy: false,
        translated: false,
        headline: true,
        notes: Vec::new(),
        allow_dirty: false,
    }
}

pub fn summary(sets: &Sets, st: &Stand, third_party: bool, with_crawl: bool) -> RunSummary {
    let d: Vec<SetDecisions> = [&sets.placed, &sets.crawl, &sets.gate].iter().map(|t| decide(t, st)).collect();
    let mut inputs = vec![
        SetInput {
            name: "placed-eval",
            class: SetClass::Open,
            sha256: "sample-placed",
            table: &sets.placed,
            decisions: &d[0],
        },
        SetInput { name: "gate", class: SetClass::Open, sha256: "sample-gate", table: &sets.gate, decisions: &d[2] },
    ];
    if with_crawl {
        inputs.push(SetInput {
            name: "crawl3-check",
            class: SetClass::Open,
            sha256: "sample-crawl",
            table: &sets.crawl,
            decisions: &d[1],
        });
    }
    let subject =
        SubjectRef { name: st.name.into(), version: "1".into(), role: st.role, family: st.name.to_lowercase() };
    let components = (st.role == Role::Pipeline).then(|| Components {
        flagger: SubjectRef {
            name: "Hermes".into(),
            version: "1".into(),
            role: Role::Flagger,
            family: "hermes".into(),
        },
        decider: SubjectRef { name: "Titan".into(), version: "1".into(), role: Role::Decider, family: "titan".into() },
    });
    let input = RunInput {
        subject,
        data_version: "data-sample",
        policy: Policy::default(),
        declared: Declared::default(),
        sets: inputs,
        stored: Vec::new(),
        pipeline: None,
        components,
    };
    let score = score(&input).unwrap();
    RunSummary {
        waf: st.name.to_lowercase().replace(' ', "-"),
        display: st.name.into(),
        run_id: format!("{}-2026-12-20", st.name.to_lowercase().replace(' ', "-")),
        owner: "tester".into(),
        third_party,
        score,
        speed: (st.role != Role::Flagger).then(|| speed(st.name, 5.4 * (1.0 + st.attack * 4.0))),
        environment: environment(if third_party { "a vendor box" } else { "a test desktop CPU" }, !third_party),
        run: RunMeta {
            path: format!("results/{}/2026-12-20-sample", st.name.to_lowercase().replace(' ', "-")),
            runner: "tester".into(),
            data_manifest_sha256: "ab".repeat(32),
            wcp: "not_run".into(),
            ..RunMeta::default()
        },
    }
}

pub fn runs() -> Vec<RunSummary> {
    let sets = sets();
    let stands = [
        (Stand { name: "Titan", role: Role::Decider, attack: 0.97, weak: 0.9, fa: 0.004 }, false, true),
        (Stand { name: "Argus", role: Role::Pipeline, attack: 0.95, weak: 0.88, fa: 0.002 }, false, true),
        (Stand { name: "CRS PL1", role: Role::Decider, attack: 0.8, weak: 0.4, fa: 0.02 }, false, true),
        (Stand { name: "Hermes", role: Role::Flagger, attack: 0.99, weak: 0.97, fa: 0.08 }, false, true),
        (Stand { name: "Vendor X", role: Role::Decider, attack: 0.9, weak: 0.7, fa: 0.0 }, true, true),
        (Stand { name: "Partial", role: Role::Decider, attack: 0.9, weak: 0.9, fa: 0.01 }, false, false),
    ];
    stands.iter().map(|(st, third, crawl)| summary(&sets, st, *third, *crawl)).collect()
}

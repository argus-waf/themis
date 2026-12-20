use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};
use themis_core::{ATTACK, Declared, Outcome, Policy, Role, SetClass, SetTable};
use themis_decisions::{Keep, SetDecisions};
use themis_score::{
    CRAWL3_CHECK, ComparableRun, LOCATIONS, PLACED_EVAL, RunInput, SetInput, Status, SubjectRef, WCP_DIAG, compare,
    score,
};

fn data1() -> Option<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/data-1");
    if dir.join("placed-eval.parquet").exists() {
        Some(dir)
    } else {
        eprintln!("skipped - data/data-1 is not here (themis-data convert writes it)");
        None
    }
}

const BUILD: &str = if cfg!(debug_assertions) { "a debug build - time it with --release" } else { "release" };

const PLACED_COLS: [&str; 7] =
    ["role", "attack_class", "payload_id", "location", "carrier_id", "body_encoded", "long_target"];

fn load(dir: &Path, name: &str, columns: &[&str]) -> SetTable {
    themis_data::read_table(&dir.join(format!("{name}.parquet")), name, columns).unwrap()
}

/// a stand-in subject - each row blocked when a hash of its id falls under the rate its label and role give
fn u(salt: &str, set: &str, id: &str) -> f64 {
    let h = Sha256::digest(format!("themis-score-test|{salt}|{set}|{id}").as_bytes());
    u64::from_be_bytes(h[..8].try_into().unwrap()) as f64 / 2f64.powi(64)
}

fn decide(t: &SetTable, salt: &str, rate: impl Fn(usize) -> f64) -> SetDecisions {
    let outcomes: Vec<Outcome> =
        (0..t.rows()).map(|r| Outcome::decided(u(salt, &t.name, t.ids.get(r)) < rate(r))).collect();
    SetDecisions::from_outcomes(&t.name, &t.ids.digest(), &outcomes, Keep::default())
}

struct Sets {
    tables: Vec<(SetTable, SetClass)>,
}

fn sets(dir: &Path) -> Sets {
    let mut tables = vec![
        (load(dir, PLACED_EVAL, &PLACED_COLS), SetClass::Open),
        (load(dir, CRAWL3_CHECK, &["site", "distinct", "body_encoded", "long_target"]), SetClass::Budgeted),
        (load(dir, "gate", &["pack", "group", "location", "mode", "body_encoded", "long_target"]), SetClass::Open),
        (load(dir, "placed-twin", &PLACED_COLS), SetClass::Open),
    ];
    let wcp = dir.join("../v10/wcp_diag_keys.parquet");
    if wcp.exists() {
        let cols = ["test_name", "test_id", "kind", "site", "session", "category", "attack_class", "payload_key"];
        tables.push((themis_data::read_table(&wcp, WCP_DIAG, &cols).unwrap(), SetClass::Open));
    }
    Sets { tables }
}

fn rates(t: &SetTable, salt: &str) -> SetDecisions {
    let role = t.column("role");
    let tilt = if salt == "a" { 0.0 } else { 0.03 };
    decide(t, salt, |r| match (t.labels[r] == ATTACK, role.and_then(|c| c.get(r))) {
        (true, _) => 0.85 + tilt,
        (false, Some("carrier")) => 0.02,
        (false, _) if t.name == CRAWL3_CHECK => 0.003 + tilt / 10.0,
        (false, _) => 0.01,
    })
}

fn subject(name: &str) -> SubjectRef {
    SubjectRef { name: name.into(), version: "1".into(), role: Role::Decider, family: "stand-in".into() }
}

fn run<'a>(sets: &'a Sets, decisions: &'a [SetDecisions], name: &str) -> RunInput<'a> {
    RunInput {
        subject: subject(name),
        data_version: "data-1",
        policy: Policy::default(),
        declared: Declared::default(),
        sets: sets
            .tables
            .iter()
            .zip(decisions)
            .map(|((t, class), d)| SetInput { name: &t.name, class: *class, sha256: "pinned", table: t, decisions: d })
            .collect(),
        stored: Vec::new(),
        pipeline: None,
        components: None,
    }
}

/// R and F counted straight from the rows, apart from the scorer's own layout
fn by_hand(placed: &SetTable, dp: &SetDecisions, crawl: &SetTable, dc: &SetDecisions) -> (f64, f64) {
    let (pb, _) = dp.effective(&placed.labels, &Policy::default(), &Declared::default());
    let col = |n: &str| placed.column(n).unwrap();
    let (role, location, carrier) = (col("role"), col("location"), col("carrier_id"));
    let carriers: HashMap<&str, usize> =
        (0..placed.rows()).filter(|&r| role.get(r) == Some("carrier")).map(|r| (carrier.get(r).unwrap(), r)).collect();
    let (mut n, mut s) = ([0u64; 7], [0u64; 7]);
    for r in (0..placed.rows()).filter(|&r| role.get(r) == Some("placed")) {
        let Some(l) = LOCATIONS.iter().position(|l| Some(*l) == location.get(r)) else { continue };
        let c = carriers[carrier.get(r).unwrap()];
        n[l] += 1;
        s[l] += (pb.get(r) && !pb.get(c)) as u64;
    }
    let live: Vec<usize> = (0..7).filter(|&l| n[l] > 0).collect();
    let r = live.iter().map(|&l| s[l] as f64 / n[l] as f64).sum::<f64>() / live.len() as f64;
    let (cb, _) = dc.effective(&crawl.labels, &Policy::default(), &Declared::default());
    let (site, distinct) = (crawl.column("site").unwrap(), crawl.column("distinct").unwrap());
    let mut seen: HashMap<(&str, &str), bool> = HashMap::new();
    for row in 0..crawl.rows() {
        *seen.entry((site.get(row).unwrap(), distinct.get(row).unwrap())).or_default() |= cb.get(row);
    }
    let f = seen.values().filter(|b| **b).count() as f64 / seen.len() as f64;
    (r, f)
}

#[test]
fn data1_scores_like_the_rows_say() {
    let Some(dir) = data1() else { return };
    let sets = sets(&dir);
    let decisions: Vec<SetDecisions> = sets.tables.iter().map(|(t, _)| rates(t, "a")).collect();
    let started = Instant::now();
    let s = score(&run(&sets, &decisions, "stand-in-a")).unwrap();
    eprintln!("scored {} sets in {:.2?} ({BUILD})", sets.tables.len(), started.elapsed());
    assert_eq!(s.status, Status::Scored, "{:?}", s.notes);
    let h = s.headline.as_ref().unwrap();
    let (r, f) = by_hand(&sets.tables[0].0, &decisions[0], &sets.tables[1].0, &decisions[1]);
    assert!((h.r - r).abs() < 1e-12, "{} against {r}", h.r);
    assert!((h.f - f).abs() < 1e-15, "{} against {f}", h.f);
    let (lo, hi) = (h.ts.lo.unwrap(), h.ts.hi.unwrap());
    assert!(lo < h.ts.value.unwrap() && h.ts.value.unwrap() < hi, "{:?}", h.ts);
    let fa = s.false_alarms.as_ref().unwrap();
    assert_eq!(fa.sites, 446);
    assert_eq!(fa.histogram.iter().map(|b| b.sites).sum::<u64>(), 446);
    let recall = s.recall.as_ref().unwrap();
    assert_eq!(recall.by_location.len(), 7);
    assert_eq!(recall.carriers, 1000);
    assert!(recall.other_locations.is_empty(), "{:?}", recall.other_locations);
    let classes: HashSet<&str> = recall.by_class.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(classes.len(), 7);
    let gate = s.set("gate").unwrap();
    assert!(gate.family_mean.is_some());
    assert!(gate.splits.iter().any(|x| x.by == "family"));
    assert_eq!(s.stored.len(), 1);
    assert!(s.stored[0].joint.as_ref().unwrap().ts.is_some());

    let text = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<themis_score::Score>(&text).unwrap(), s);

    let mut later = run(&sets, &decisions, "stand-in-a");
    later.sets.retain(|x| x.name != CRAWL3_CHECK);
    later.stored = s.stored.clone();
    let again = score(&later).unwrap();
    assert_eq!(again.headline.as_ref().unwrap().ts.lo, h.ts.lo);
    assert_eq!(again.false_alarms, s.false_alarms);
}

#[test]
fn data1_compares_two_stand_ins() {
    let Some(dir) = data1() else { return };
    let sets = sets(&dir);
    let da: Vec<SetDecisions> = sets.tables.iter().map(|(t, _)| rates(t, "a")).collect();
    let db: Vec<SetDecisions> = sets.tables.iter().map(|(t, _)| rates(t, "b")).collect();
    let (ra, rb) = (run(&sets, &da, "stand-in-a"), run(&sets, &db, "stand-in-b"));
    let (sa, sb) = (score(&ra).unwrap(), score(&rb).unwrap());
    let started = Instant::now();
    let c = compare(&ComparableRun { score: &sa, sets: ra.sets.clone() }, &ComparableRun { score: &sb, sets: rb.sets })
        .unwrap();
    eprintln!("compared in {:.2?} ({BUILD})", started.elapsed());
    assert!(c.ts.paired && c.r.paired && c.f.paired);
    assert!(c.r.value.unwrap() < 0.0 && c.r.hi.unwrap() < 0.0, "{:?}", c.r);
    let flips = c.r_flips.unwrap();
    assert!(flips.attacks_a_only > 0 && flips.attacks_b_only > flips.attacks_a_only);
    assert_eq!(c.sets.len(), sets.tables.len());
    assert!(c.sets.iter().all(|d| d.paired));
}

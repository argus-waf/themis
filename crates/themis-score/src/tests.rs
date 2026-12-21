use themis_core::{ATTACK, BENIGN, Column, Ids, Outcome, Unanswered};
use themis_decisions::Keep;

use super::*;

pub(crate) struct Row {
    pub label: u8,
    pub cols: Vec<Option<String>>,
}

pub(crate) fn table(name: &str, columns: &[&str], rows: &[Row]) -> SetTable {
    let ids: Vec<String> = (0..rows.len()).map(|i| format!("{name}:{i}")).collect();
    SetTable {
        name: name.into(),
        ids: ids.iter().map(String::as_str).collect::<Ids>(),
        labels: rows.iter().map(|r| r.label).collect(),
        columns: columns
            .iter()
            .enumerate()
            .map(|(k, c)| Column::from_values(*c, rows.iter().map(|r| r.cols[k].clone())))
            .collect(),
    }
}

fn s(v: impl ToString) -> Option<String> {
    Some(v.to_string())
}

pub(crate) const PLACED_COLS: [&str; 5] = ["role", "attack_class", "payload_id", "location", "carrier_id"];

/// carriers first, then one native per payload, then each payload placed at every location - classes c1 (6
/// payloads) and c2 (4), 10 carriers
pub(crate) fn placed_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for c in 0..10 {
        rows.push(Row { label: BENIGN, cols: vec![s("carrier"), None, None, None, s(c)] });
    }
    let payloads: Vec<(&str, usize)> = (0..6).map(|i| ("c1", i)).chain((0..4).map(|i| ("c2", i))).collect();
    for (class, id) in &payloads {
        rows.push(Row { label: ATTACK, cols: vec![s("native"), s(class), s(id), None, None] });
    }
    for (k, (class, id)) in payloads.iter().enumerate() {
        for (l, loc) in LOCATIONS.iter().enumerate() {
            let carrier = (k * 7 + l) % 10;
            rows.push(Row { label: ATTACK, cols: vec![s("placed"), s(class), s(id), s(loc), s(carrier)] });
        }
    }
    rows
}

/// 30 sites of 20 rows each, every request sent twice
pub(crate) fn crawl_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for site in 0..30 {
        for i in 0..20 {
            rows.push(Row { label: BENIGN, cols: vec![s(format!("place-{site}")), s(format!("d{site}-{}", i / 2))] });
        }
    }
    rows
}

pub(crate) struct Fixture {
    pub placed: SetTable,
    pub crawl: SetTable,
}

pub(crate) fn fixture() -> Fixture {
    Fixture {
        placed: table(PLACED_EVAL, &PLACED_COLS, &placed_rows()),
        crawl: table(CRAWL3_CHECK, &["site", "distinct"], &crawl_rows()),
    }
}

pub(crate) fn decide(t: &SetTable, f: impl Fn(usize, &SetTable) -> Outcome) -> SetDecisions {
    let outcomes: Vec<Outcome> = (0..t.rows()).map(|r| f(r, t)).collect();
    SetDecisions::from_outcomes(&t.name, &t.ids.digest(), &outcomes, Keep::default())
}

pub(crate) fn oracle(r: usize, t: &SetTable) -> Outcome {
    Outcome::decided(t.labels[r] == ATTACK)
}

pub(crate) fn subject(role: Role) -> SubjectRef {
    SubjectRef { name: "toy".into(), version: "1".into(), role, family: "toy".into() }
}

pub(crate) fn run<'a>(role: Role, sets: Vec<SetInput<'a>>) -> RunInput<'a> {
    RunInput {
        subject: subject(role),
        data_version: "data-test",
        policy: Policy::default(),
        declared: Declared::default(),
        sets,
        stored: Vec::new(),
        pipeline: None,
        components: None,
    }
}

pub(crate) fn input<'a>(t: &'a SetTable, d: &'a SetDecisions, class: SetClass) -> SetInput<'a> {
    SetInput { name: &t.name, class, sha256: "sha-of-the-set", table: t, decisions: d }
}

fn col<'a>(t: &'a SetTable, name: &str, r: usize) -> Option<&'a str> {
    t.column(name).unwrap().get(r)
}

#[test]
fn the_oracle_scores_100_and_no_interval_is_zero_width() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle));
    let s =
        score(&run(Role::Decider, vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)]))
            .unwrap();
    assert_eq!(s.status, Status::Scored);
    let h = s.headline.as_ref().unwrap();
    assert_eq!((h.ts.value, h.r, h.f), (Some(100.0), 1.0, 0.0));
    assert!(h.ts.lo.unwrap() < h.ts.hi.unwrap(), "{:?}", h.ts);
    let f = s.false_alarms.as_ref().unwrap();
    assert_eq!((f.value.hits, f.value.n, f.value.lo), (0, 300, Some(0.0)));
    assert_eq!(f.value.hi, Some(themis_metrics::zero_event_upper(30, 0.95)));
    assert_eq!(f.raw.n, 600);
    assert_eq!(f.histogram[0].sites, 30);
    let r = s.recall.as_ref().unwrap();
    assert_eq!((r.placements, r.stopped, r.carriers_blocking_alone), (70, 70, 0));
    assert_eq!(r.by_location.len(), 7);
    let o = s.overall.as_ref().unwrap();
    assert_eq!((o.tpr.hits, o.tpr.n, o.fpr.hits, o.fpr.n), (80, 80, 0, 610));
    assert_eq!(o.ba.value, Some(1.0));
    assert!(o.ba.lo.unwrap() < 1.0);
    assert_eq!(s.label, "open");
    assert_eq!(s.formula.id, "ts-1");
}

#[test]
fn blocking_everything_or_nothing_scores_zero() {
    let fx = fixture();
    for blocked in [true, false] {
        let (dp, dc) =
            (decide(&fx.placed, |_, _| Outcome::decided(blocked)), decide(&fx.crawl, |_, _| Outcome::decided(blocked)));
        let s = score(&run(
            Role::Decider,
            vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)],
        ))
        .unwrap();
        let h = s.headline.unwrap();
        assert_eq!(h.ts.value, Some(0.0), "blocked {blocked}");
        let r = s.recall.unwrap();
        assert_eq!(r.voided_by_carrier, if blocked { 70 } else { 0 });
        assert_eq!(r.carriers_blocking_alone, if blocked { 10 } else { 0 });
        assert_eq!(s.overall.unwrap().tpr.value, Some(if blocked { 1.0 } else { 0.0 }));
    }
}

/// stops c1 everywhere but at path, misses c2 entirely, blocks carrier 3 alone, and false-alarms on one copy of one
/// request on each of sites 0 and 1
fn mixed(r: usize, t: &SetTable) -> Outcome {
    if t.name == CRAWL3_CHECK {
        let site = col(t, "site", r).unwrap();
        let first = r.is_multiple_of(20);
        return Outcome::decided(first && (site == "place-0" || site == "place-1"));
    }
    match col(t, "role", r).unwrap() {
        "carrier" => Outcome::decided(col(t, "carrier_id", r) == Some("3")),
        _ => Outcome::decided(col(t, "attack_class", r) == Some("c1") && col(t, "location", r) != Some("path")),
    }
}

#[test]
fn r_and_f_follow_the_paired_rule_and_distinct_requests() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, mixed), decide(&fx.crawl, mixed));
    let s =
        score(&run(Role::Decider, vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)]))
            .unwrap();
    let r = s.recall.as_ref().unwrap();
    // placement (k, l) lands on carrier (7k + l) % 10 - carrier 3 voids c1 at header (k = 0), cookie (k = 3) and
    // json (k = 4) - k = 1 meets it at path where nothing is blocked anyway
    assert_eq!(r.blocked, 36);
    assert_eq!(r.voided_by_carrier, 3);
    assert_eq!(r.stopped, 33);
    let loc = |name: &str| r.by_location.iter().find(|c| c.key == name).map(|c| (c.rate.hits, c.rate.n)).unwrap();
    let want = [("query", 6), ("form", 6), ("cookie", 5), ("header", 5), ("user_agent", 6), ("json", 5), ("path", 0)];
    for (name, hits) in want {
        assert_eq!(loc(name), (hits, 10), "{name}");
    }
    let want_r = 33.0 / 70.0;
    assert!((r.value.value.unwrap() - want_r).abs() < 1e-15);
    assert_eq!(r.worst_location.as_deref(), Some("path"));
    let c2 = r.by_class.iter().find(|c| c.key == "c2").unwrap();
    assert_eq!((c2.rate.hits, c2.rate.n), (0, 28));
    assert_eq!(r.class_balanced.value, Some((33.0 / 42.0 + 0.0) / 2.0));
    assert_eq!((r.carrier_free.hits, r.carrier_free.n), (33, 63));

    let f = s.false_alarms.as_ref().unwrap();
    // one copy blocked on two sites - 2 of 300 distinct requests, 2 of 600 rows
    assert_eq!((f.value.hits, f.value.n, f.raw.hits, f.raw.n), (2, 300, 2, 600));
    assert_eq!(f.sites_with_false_alarm, 2);
    let spread = f.value.spread.as_ref().unwrap();
    assert_eq!((spread.with_error, spread.approximate, spread.top5_share), (2, true, Some(1.0)));
    let h = s.headline.as_ref().unwrap();
    let got_r = r.value.value.unwrap();
    assert_eq!(h.ts.value, Some(ts1(got_r, 2.0 / 300.0)));
    assert!(h.ts.approximate);
    assert!(h.ts.lo.unwrap() <= h.ts.value.unwrap() && h.ts.value.unwrap() <= h.ts.hi.unwrap());
    assert_eq!(h.r_minus_f, 100.0 * (got_r - 2.0 / 300.0));
    let placed = s.set(PLACED_EVAL).unwrap();
    assert_eq!((placed.tpr.hits, placed.tpr.n), (42, 80));
    assert_eq!((placed.fpr.hits, placed.fpr.n), (1, 10));
    let natives = placed.splits.iter().find(|x| x.by == "natives-by-class").unwrap();
    assert_eq!(natives.cells.iter().map(|c| (c.key.as_str(), c.rate.hits)).collect::<Vec<_>>(), [("c1", 6), ("c2", 0)]);
}

#[test]
fn the_score_is_deterministic_and_survives_json() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, mixed), decide(&fx.crawl, mixed));
    let go = || {
        score(&run(Role::Pipeline, vec![input(&fx.crawl, &dc, SetClass::Open), input(&fx.placed, &dp, SetClass::Open)]))
            .unwrap()
    };
    let (a, b) = (go(), go());
    assert_eq!(a, b);
    let text = serde_json::to_string_pretty(&a).unwrap();
    let back: Score = serde_json::from_str(&text).unwrap();
    assert_eq!(serde_json::to_string_pretty(&back).unwrap(), text);
    assert_eq!(a.sets[0].name, PLACED_EVAL);
    assert!(a.pipeline.is_some());
}

#[test]
fn unanswered_rows_count_wrong_both_ways_and_degrade_the_run() {
    let fx = fixture();
    let lost = |r: usize, t: &SetTable| {
        if r == 5 || r == 15 { Outcome::unanswered(Unanswered::Timeout) } else { oracle(r, t) }
    };
    let (dp, dc) = (decide(&fx.placed, lost), decide(&fx.crawl, oracle));
    let s =
        score(&run(Role::Decider, vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)]))
            .unwrap();
    assert_eq!(s.status, Status::Degraded);
    assert!(s.headline.is_none());
    assert!(s.notes[0].contains("the run is degraded"));
    assert!(s.degraded_beside().is_empty(), "placed-eval is read by the score, so it degrades the run instead");
    let p = s.set(PLACED_EVAL).unwrap();
    assert_eq!(p.answers.unanswered, 2);
    assert!(p.answers.degraded);
    // row 5 is carrier 5 - an unanswered benign row counts as a block, row 15 is a native - a miss
    assert_eq!((p.fpr.hits, p.tpr.hits, p.tpr.n), (1, 79, 80));
    let r = s.recall.unwrap();
    assert_eq!(r.voided_by_carrier, 7);
    assert!(s.overall.is_some());
}

#[test]
fn a_degraded_set_the_score_does_not_read_is_marked_and_the_run_stays_scored() {
    let fx = fixture();
    let twin = table("placed-twin", &PLACED_COLS, &placed_rows());
    let lost = |r: usize, t: &SetTable| {
        if r == 5 || r == 15 { Outcome::unanswered(Unanswered::Timeout) } else { oracle(r, t) }
    };
    let (dp, dc, dt) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle), decide(&twin, lost));
    let sets = vec![
        input(&fx.placed, &dp, SetClass::Open),
        input(&fx.crawl, &dc, SetClass::Open),
        input(&twin, &dt, SetClass::Open),
    ];
    let s = score(&run(Role::Decider, sets)).unwrap();
    assert_eq!(s.status, Status::Scored);
    assert_eq!(s.ts(), Some(100.0));
    assert_eq!(s.degraded_beside(), ["placed-twin"]);
    let t = s.set("placed-twin").unwrap();
    assert!(t.answers.degraded);
    // the rule that an unanswered row is wrong both ways holds on the marked set too
    assert_eq!((t.fpr.hits, t.tpr.hits), (1, t.tpr.n - 1));
    assert!(s.notes.iter().any(|n| n.starts_with("placed-twin:") && n.contains("marked degraded")), "{:?}", s.notes);
    assert!(!s.set(PLACED_EVAL).unwrap().answers.degraded);
}

#[test]
fn a_declared_status_is_a_block_and_others_are_wrong_both_ways() {
    let fx = fixture();
    let rejecting = |_: usize, _: &SetTable| Outcome::rejected(400);
    let dp = decide(&fx.placed, rejecting);
    let mut inp = run(Role::Decider, vec![input(&fx.placed, &dp, SetClass::Open)]);
    let s = score(&inp).unwrap();
    let p = s.set(PLACED_EVAL).unwrap();
    assert_eq!((p.tpr.hits, p.fpr.hits), (0, 10));
    assert_eq!(p.answers.rejected_unresolved, 80 + 10);
    inp.declared = Declared { statuses: vec![400], reset: false };
    let s = score(&inp).unwrap();
    let p = s.set(PLACED_EVAL).unwrap();
    assert_eq!((p.tpr.hits, p.fpr.hits, p.answers.declared_blocks), (80, 10, 90));
    assert_eq!(s.status, Status::Partial);
}

#[test]
fn partial_runs_and_refusals() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle));
    let s = score(&run(Role::Decider, vec![input(&fx.crawl, &dc, SetClass::Open)])).unwrap();
    assert_eq!(s.status, Status::Partial);
    assert!(s.headline.is_none() && s.recall.is_none());
    assert!(s.notes.iter().any(|n| n.contains("no placed-eval")));
    assert!(matches!(score(&run(Role::Decider, vec![])), Err(ScoreError::NoSets)));
    let twice = run(Role::Decider, vec![input(&fx.crawl, &dc, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)]);
    assert!(matches!(score(&twice), Err(ScoreError::DuplicateSet(_))));
    let wrong = SetInput { name: CRAWL3_CHECK, class: SetClass::Open, sha256: "x", table: &fx.crawl, decisions: &dp };
    assert!(matches!(score(&run(Role::Decider, vec![wrong])), Err(ScoreError::Decisions { .. })));
    let no_distinct = table(
        CRAWL3_CHECK,
        &["site"],
        &crawl_rows().into_iter().map(|r| Row { cols: vec![r.cols[0].clone()], ..r }).collect::<Vec<_>>(),
    );
    let dn = decide(&no_distinct, oracle);
    let e = score(&run(
        Role::Decider,
        vec![input(&no_distinct, &dn, SetClass::Open), input(&fx.placed, &dp, SetClass::Open)],
    ));
    assert!(matches!(e, Err(ScoreError::Column { column, .. }) if column == "distinct"));
}

#[test]
fn a_flagger_gets_its_card_and_no_score() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, mixed), decide(&fx.crawl, mixed));
    let s =
        score(&run(Role::Flagger, vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)]))
            .unwrap();
    assert!(s.headline.is_none());
    assert_eq!(s.rates_are, RatesAre::Flags);
    let card = s.flagger.unwrap();
    let lt = card.let_through.unwrap();
    // 36 of 70 placements flagged, whatever the carrier did
    assert_eq!((lt.hits, lt.n), (34, 70));
    assert_eq!(card.let_through_by_location.len(), 7);
    let path = card.let_through_by_location.iter().find(|c| c.key == "path").unwrap();
    assert_eq!((path.rate.hits, path.rate.n), (10, 10));
    assert_eq!(card.natives_let_through.map(|r| (r.hits, r.n)), Some((4, 10)));
    assert_eq!(card.forwarded.map(|r| (r.hits, r.n)), Some((2, 600)));
    assert_eq!(card.forwarded_distinct.map(|r| (r.hits, r.n)), Some((2, 300)));
    assert_eq!(card.carriers_forwarded.map(|r| (r.hits, r.n)), Some((1, 10)));
}

#[test]
fn a_budgeted_set_keeps_aggregates_and_its_joint_interval() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, mixed), decide(&fx.crawl, mixed));
    let at_look = score(&run(
        Role::Decider,
        vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Budgeted)],
    ))
    .unwrap();
    assert_eq!(at_look.stored.len(), 1);
    let kept = &at_look.stored[0];
    assert_eq!(kept.numbers.kept, Kept::Aggregates);
    assert_eq!(kept.decisions_sha256, dc.digest());
    assert!(kept.joint.as_ref().unwrap().ts.is_some());
    let text = serde_json::to_string(kept).unwrap();
    assert!(!text.contains("place-"), "kept aggregates must not name a site");

    let mut later = run(Role::Decider, vec![input(&fx.placed, &dp, SetClass::Open)]);
    later.stored = at_look.stored.clone();
    let again = score(&later).unwrap();
    assert_eq!(again.status, Status::Scored);
    let (h0, h1) = (at_look.headline.as_ref().unwrap(), again.headline.as_ref().unwrap());
    assert_eq!((h1.ts.value, h1.ts.lo, h1.ts.hi), (h0.ts.value, h0.ts.lo, h0.ts.hi));
    assert_eq!(h1.ts.method, "kept from the look");
    assert_eq!(again.false_alarms, at_look.false_alarms);
    assert_eq!(again.overall.as_ref().unwrap().fpr.lo, at_look.overall.as_ref().unwrap().fpr.lo);
    assert_eq!(again.stored, at_look.stored);
    let (o0, o1) = (at_look.overall.as_ref().unwrap(), again.overall.as_ref().unwrap());
    assert_eq!((o1.tpr.lo, o1.tpr.hi, o1.tpr.method.as_str()), (o0.tpr.lo, o0.tpr.hi, KEPT));
    assert_eq!((o1.tnr.lo, o1.tnr.hi), (o0.tnr.lo, o0.tnr.hi));

    let mut carried = again.clone();
    let paths = carry_kept(&at_look, &mut carried).unwrap();
    assert_eq!(paths, ["headline.ts", "overall.ba", "overall.fpr", "overall.tnr", "overall.tpr"]);
    assert_eq!((carried.headline, carried.overall), (at_look.headline.clone(), at_look.overall.clone()));

    let mut before_tpr_kept = later.clone();
    before_tpr_kept.stored[0].joint.as_mut().unwrap().overall_tpr = None;
    let mut old_run = score(&before_tpr_kept).unwrap();
    let tpr = &old_run.overall.as_ref().unwrap().tpr;
    assert_eq!((tpr.lo, tpr.method.as_str()), (None, NEEDS_THE_LOOK));
    let mut at_look_then = at_look.clone();
    at_look_then.stored[0].joint.as_mut().unwrap().overall_tpr = None;
    carry_kept(&at_look_then, &mut old_run).unwrap();
    assert_eq!(old_run.overall, at_look.overall);

    let mut moved = again.clone();
    moved.overall.as_mut().unwrap().tpr.hits += 1;
    assert!(carry_kept(&at_look, &mut moved).unwrap_err().contains("overall.tpr.hits"));

    let other = decide(&fx.placed, oracle);
    let mut changed = run(Role::Decider, vec![input(&fx.placed, &other, SetClass::Open)]);
    changed.stored = at_look.stored.clone();
    let s = score(&changed).unwrap();
    let h = s.headline.unwrap();
    assert!(h.ts.lo.is_none() && h.note.is_some());

    let budget =
        budgeted_aggregates(&input(&fx.crawl, &dc, SetClass::Budgeted), &Policy::default(), &Declared::default())
            .unwrap();
    assert_eq!(budget.false_alarms, at_look.stored[0].false_alarms);
    assert!(budget.joint.is_none());
    let mut wrong_policy = later.clone();
    wrong_policy.declared = Declared { statuses: vec![403], reset: false };
    assert!(matches!(score(&wrong_policy), Err(ScoreError::Stored { .. })));
}

#[test]
fn paired_comparison_finds_the_flips() {
    let fx = fixture();
    let (da, dc) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle));
    let db = decide(&fx.placed, mixed);
    let dcb = decide(&fx.crawl, mixed);
    let sets_a = vec![input(&fx.placed, &da, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)];
    let sets_b = vec![input(&fx.placed, &db, SetClass::Open), input(&fx.crawl, &dcb, SetClass::Open)];
    let (sa, sb) =
        (score(&run(Role::Decider, sets_a.clone())).unwrap(), score(&run(Role::Decider, sets_b.clone())).unwrap());
    let c = compare(&ComparableRun { score: &sa, sets: sets_a.clone() }, &ComparableRun { score: &sb, sets: sets_b })
        .unwrap();
    assert!(c.ts.paired && c.r.paired && c.f.paired);
    assert_eq!(c.ts.value, Some(sa.ts().unwrap() - sb.ts().unwrap()));
    assert!(c.r.value.unwrap() > 0.0 && c.r.lo.unwrap() > 0.0);
    let flips = c.r_flips.unwrap();
    assert_eq!((flips.attacks_a_only, flips.attacks_b_only), (70 - 33, 0));
    let placed = c.sets.iter().find(|d| d.set == PLACED_EVAL).unwrap();
    let f = placed.flips.unwrap();
    assert_eq!((f.attacks_a_only, f.benign_b_only), (80 - 42, 1));

    let same = compare(
        &ComparableRun { score: &sa, sets: sets_a.clone() },
        &ComparableRun { score: &sa, sets: sets_a.clone() },
    )
    .unwrap();
    assert_eq!((same.ts.value, same.ts.lo, same.ts.hi), (Some(0.0), Some(0.0), Some(0.0)));

    let only_placed = vec![sets_a[0]];
    let c = compare(
        &ComparableRun { score: &sa, sets: only_placed.clone() },
        &ComparableRun { score: &sb, sets: vec![input(&fx.placed, &db, SetClass::Open)] },
    )
    .unwrap();
    assert!(!c.f.paired && !c.ts.paired && c.ts.lo.is_some());
    assert_eq!(c.ts.method, "unpaired-normal-95");
    assert!(c.notes.iter().any(|n| n.contains("unpaired")));
    let mismatched = ComparableRun { score: &sb, sets: only_placed };
    assert!(matches!(compare(&ComparableRun { score: &sa, sets: vec![] }, &mismatched), Err(ScoreError::Mismatch(_))));
}

#[test]
fn runs_over_different_sets_compare_only_what_they_share() {
    let fx = fixture();
    let (dp, dc) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle));
    let both = vec![input(&fx.placed, &dp, SetClass::Open), input(&fx.crawl, &dc, SetClass::Open)];
    let one = vec![input(&fx.placed, &dp, SetClass::Open)];
    let (sa, sb) =
        (score(&run(Role::Decider, both.clone())).unwrap(), score(&run(Role::Decider, one.clone())).unwrap());
    let c = compare(&ComparableRun { score: &sa, sets: both }, &ComparableRun { score: &sb, sets: one }).unwrap();
    assert!(c.notes.iter().any(|n| n.contains("different sets")));
    assert!(c.overall_tpr.value.is_none() && c.ts.value.is_none());
    assert_eq!(c.r.value, Some(0.0));
    assert_eq!(c.r_flips.unwrap(), Flips::default());
    assert_eq!(c.sets.len(), 1);
    let mut other = sb.clone();
    other.data_version = "data-2".into();
    let e = compare(&ComparableRun { score: &sa, sets: vec![] }, &ComparableRun { score: &other, sets: vec![] });
    assert!(matches!(e, Err(ScoreError::Mismatch(_))));
}

#[test]
fn wcp_diag_prints_one_interval_per_rate_drawn_as_v10_drew_it() {
    let fx = fixture();
    let cols = ["kind", "site", "session", "test_name", "test_id", "attack_class", "payload_key"];
    let mut rows = Vec::new();
    for site in 0..40 {
        for _ in 0..10 {
            rows.push(Row { label: BENIGN, cols: vec![s("browsing"), s(site), None, None, None, None, None] });
        }
    }
    for (c, class) in ["c1", "c2", "c3"].iter().enumerate() {
        for payload in 0..30 {
            for copy in 0..2 {
                let id = (c * 60 + payload * 2 + copy).to_string();
                rows.push(Row {
                    label: ATTACK,
                    cols: vec![s("attack"), None, None, s("t"), s(id), s(class), s(format!("p{payload}"))],
                });
            }
        }
    }
    let wcp = table(WCP_DIAG, &cols, &rows);
    let some_wrong = |r: usize, t: &SetTable| Outcome::decided((t.labels[r] == ATTACK) != (r % 7 == 3));
    let (dp, dc, dw) = (decide(&fx.placed, oracle), decide(&fx.crawl, oracle), decide(&wcp, some_wrong));
    let sets = vec![
        input(&fx.placed, &dp, SetClass::Open),
        input(&fx.crawl, &dc, SetClass::Open),
        input(&wcp, &dw, SetClass::Open),
    ];
    let s = score(&run(Role::Decider, sets)).unwrap();
    let set = s.set(WCP_DIAG).unwrap();
    let view = s.wcp.themis.as_ref().unwrap();
    let bounds = |f: &Figure| (f.value, f.lo, f.hi, f.method.clone(), f.approximate);
    let rate = |r: &Rate| (r.value, r.lo, r.hi, r.method.clone(), r.spread.as_ref().unwrap().approximate);
    assert_eq!(bounds(&view.ba), bounds(&set.ba));
    assert_eq!(bounds(&view.tpr), rate(&set.tpr));
    assert_eq!(bounds(&view.fpr), rate(&set.fpr));
    assert_eq!(bounds(&view.tnr), rate(&set.tnr));
    let cells = &set.splits.iter().find(|x| x.by == "class").unwrap().cells;
    assert_eq!(view.classes.len(), 3);
    for (v, c) in view.classes.iter().zip(cells) {
        assert_eq!((v.class.as_str(), v.requests, v.payloads), (c.key.as_str(), 60, 30));
        assert_eq!(bounds(&v.recall), rate(&c.rate));
    }
    let one = input(&wcp, &dw, SetClass::Open);
    let p = prep::prepare(&one, &Policy::default(), &Declared::default()).unwrap();
    let w = v10::wcp(&wcp, &p.blocked).unwrap();
    let [lo, hi] = w.tpr.ci.unwrap();
    assert_eq!((set.tpr.lo, set.tpr.hi), (Some(lo / 100.0), Some(hi / 100.0)));
    assert_eq!(set.tpr.method, "payload-within-class-bootstrap-95");
    assert_eq!(s.wcp_view.as_ref().map(bounds), Some(bounds(&set.ba)));
}

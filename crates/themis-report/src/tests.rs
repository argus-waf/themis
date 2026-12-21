use super::*;
use crate::sample_runs::runs;

fn clean(text: &str) {
    // the embedded fonts are base64, which may spell anything
    let text = match (text.find("<style>"), text.find("</style>")) {
        (Some(a), Some(b)) => format!("{}{}", &text[..a], &text[b..]),
        _ => text.to_string(),
    };
    assert!(!text.contains('\u{2014}'), "an em-dash in a report");
    assert!(!text.contains("NaN"), "a NaN in a report");
    assert!(!text.contains("place-"), "a site name in a report");
}

#[test]
fn the_scorecard_leads_with_the_score_and_the_plain_numbers() {
    let runs = runs();
    let titan = &runs[0];
    let md = scorecard_md(titan);
    clean(&md);
    let ts = titan.score.ts().unwrap();
    assert!(md.contains(&format!("Themis score TS-1: {ts:.1} [")), "{md}");
    assert!(md.contains("| overall |") && md.contains("overall pools placed-eval and crawl3-check"));
    assert!(md.contains("every number open"));
    assert!(md.contains("than CRS PL1 [") || md.contains("same as CRS PL1"), "{md}");
    assert!(md.contains("| crawl3-check | no attack rows |"), "{md}");
    let detail = detailed_md(titan);
    clean(&detail);
    for part in [
        "R - placed-eval's paired recall",
        "F - crawl3-check's false alarms",
        "## Environment",
        "### gate",
        "sites by their own rate",
    ] {
        assert!(detail.contains(part), "{part}");
    }
}

#[test]
fn runs_without_a_score_say_why() {
    let runs = runs();
    let hermes = scorecard_md(&runs[3]);
    assert!(hermes.contains("A flagger gets no Themis score"));
    assert!(detailed_md(&runs[3]).contains("placements let through"));
    let partial = scorecard_md(&runs[5]);
    assert!(partial.contains("Partial run"));
    assert!(scorecard_md(&runs[4]).contains("Internal"));
}

fn entry(run: &RunSummary, waf: &str, group: &str) -> Entry {
    Entry {
        waf: waf.into(),
        group: group.into(),
        label: run.display.clone(),
        note: String::new(),
        pinned: None,
        run: Some(run.clone()),
        flags: Vec::new(),
    }
}

fn lineup(runs: &[RunSummary]) -> Comparison {
    let groups = ["Argus", "Titan", "Hermes", "OWASP CRS", "Partner runs"].map(String::from).to_vec();
    let mut entries = vec![
        entry(&runs[1], "argus", "Argus"),
        entry(&runs[0], "titan", "Titan"),
        entry(&runs[3], "hermes", "Hermes"),
        entry(&runs[2], "crs-pl1", "OWASP CRS"),
        entry(&runs[4], "vendor-x", "Partner runs"),
        entry(&runs[5], "partial", "Partner runs"),
    ];
    entries.push(Entry {
        run: None,
        label: "CRS PL4".into(),
        note: "later".into(),
        ..entry(&runs[2], "crs-pl4", "OWASP CRS")
    });
    let published = Published {
        source: "the authors' table".into(),
        edition: "2025-2026".into(),
        wafs: vec![PublishedWaf { name: "A product - default".into(), tpr: 90.0, tnr: 95.0, ba: 92.5 }],
        ..Published::default()
    };
    Comparison::new(groups, entries, Some(published), "2026-12-20".into())
}

#[test]
fn the_comparison_ranks_by_score_and_prices_the_flagger() {
    let runs = runs();
    let c = lineup(&runs);
    let md = c.markdown();
    clean(&md);
    let order: Vec<usize> = ["| Titan |", "| Argus |", "| CRS PL1 |", "| Vendor X |"]
        .iter()
        .map(|n| md.find(n).unwrap_or_else(|| panic!("{n} in {md}")))
        .collect();
    let mut by_score: Vec<(f64, usize)> =
        [0, 1, 2, 4].iter().zip(&order).map(|(&i, &at)| (runs[i].score.ts().unwrap(), at)).collect();
    by_score.sort_by(|a, b| b.0.total_cmp(&a.0));
    assert!(by_score.windows(2).all(|w| w[0].1 < w[1].1), "ranked by TS-1");
    let (argus, titan) = (runs[1].score.ts().unwrap(), runs[0].score.ts().unwrap());
    let (verb, gap) = if titan >= argus { ("costs", titan - argus) } else { ("adds", argus - titan) };
    assert!(md.contains(&format!("Hermes {verb} {gap:.1} points against Titan alone")), "{md}");
    assert!(md.contains("## Flaggers") && md.contains("| Hermes |"), "a flagger gets its own table");
    assert!(md.contains("## Not run yet") && md.contains("| CRS PL4 | results/crs-pl4 |"));
    assert!(md.contains("are never ranked with them"));
    assert!(!md.contains("> Published by"), "the caveat is said once, under the table");
}

#[test]
fn the_comparison_flags_what_makes_a_row_unlike_the_others() {
    let mut runs = runs();
    runs[2].score.data_version = "data-0".into();
    runs[0].score.themis_version = "0.0.9".into();
    let c = lineup(&runs);
    let flags = |waf: &str| c.entries.iter().find(|e| e.waf == waf).unwrap().flags.join("; ");
    assert!(flags("crs-pl1").contains("other data version - data-0"), "{}", flags("crs-pl1"));
    assert!(flags("titan").contains("scored by Themis 0.0.9"), "{}", flags("titan"));
    assert!(flags("partial").contains("partial"), "{}", flags("partial"));
    assert!(flags("partial").contains("crawl3-check"), "{}", flags("partial"));
    assert!(flags("argus").contains("WCP not run"));
    assert!(!flags("argus").contains("data"), "{}", flags("argus"));
    assert!(c.entries.iter().find(|e| e.waf == "crs-pl4").unwrap().flags.is_empty());
}

#[test]
fn a_timeout_other_than_the_default_is_shown_and_flagged() {
    let mut runs = runs();
    let all = |sets: &[&str]| sets.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    runs[0].run.runner = "tester".into();
    runs[2].run.runner = "tester".into();
    runs[0].run.timeouts = [(30, all(&["placed-eval", "gate"])), (120, all(&["wcp-diag"]))].into_iter().collect();
    runs[2].run.timeouts = [(30, all(&["placed-eval", "gate", "wcp-diag"]))].into_iter().collect();
    runs[3].run.timeouts = [(60, all(&["placed-eval"]))].into_iter().collect();
    let md = detailed_md(&runs[0]);
    assert!(md.contains("30 s per request on placed-eval, gate - 120 s per request on wcp-diag"), "{md}");
    assert!(detailed_md(&runs[2]).contains("- timeout: 30 s per request\n"));
    let c = lineup(&runs);
    let flags = |waf: &str| c.entries.iter().find(|e| e.waf == waf).unwrap().flags.join("; ");
    assert!(
        flags("titan").contains("timeout 120 s on wcp-diag per request, not the default 30 s"),
        "{}",
        flags("titan")
    );
    assert!(flags("hermes").contains("timeout 60 s per request, not the default 30 s"), "{}", flags("hermes"));
    assert!(!flags("crs-pl1").contains("timeout"), "{}", flags("crs-pl1"));
    assert!(!flags("argus").contains("timeout"), "a run from before --timeout carries no flag");
}

#[test]
fn a_section_that_fits_a_page_prints_whole_and_a_long_one_flows() {
    use crate::doc::Block;
    let table = |n: usize| Block::Table {
        head: vec!["WAF".into(), "flags".into()],
        rows: (0..n).map(|i| vec![format!("WAF {i}"), "WCP not run".into()]).collect(),
        note: Some("a note".into()),
    };
    let short = || vec![Block::Heading(2, "What differs".into()), Block::Para("shared by every run".into()), table(1)];
    assert_eq!(html::render(&short()), format!(r#"<div class="keep">{}</div>"#, html::flow(&short())));
    let long = vec![Block::Heading(2, "Side by side".into()), Block::Para("each column".into()), table(60)];
    assert_eq!(html::render(&long), html::flow(&long));
    let mut both = short();
    both.push(Block::Heading(2, "Next".into()));
    both.push(Block::Para("after".into()));
    let html = html::render(&both);
    assert!(html.starts_with(r#"<div class="keep"><div class="keep"><h2>What differs</h2>"#), "{html}");
    assert_eq!(html.matches("<h2>").count(), 2);
}

#[test]
fn the_runs_table_is_short_and_the_reference_names_itself() {
    let mut runs = runs();
    runs[2].speed = None;
    runs[0].environment.machine.cpu = "Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz".into();
    let c = lineup(&runs);
    let md = c.markdown();
    assert!(md.contains("| WAF | run | runner | started | machine | Themis |\n"), "{md}");
    let html = c.html();
    assert!(
        html.contains("first\u{2060}-\u{2060}read") || !html.contains("first-read"),
        "a run breaks only at a slash"
    );
    assert!(md.contains("| Intel Core i7-8700K, a test GPU |"), "{md}");
    assert_eq!(
        super::compare::short_machine(
            "Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz, 6 cores, 32 GB, windows 11, NVIDIA GeForce RTX 4060 Ti"
        ),
        "Intel Core i7-8700K, RTX 4060 Ti"
    );
    assert!(!md.contains("threads |"));
    let row = md.lines().find(|l| l.contains("| CRS PL1 |") && l.contains("%")).unwrap();
    assert!(row.ends_with("| reference |"), "{row}");
    let titan = md.lines().find(|l| l.contains("| Titan |") && l.contains("%")).unwrap();
    assert!(!titan.ends_with("| reference |"), "{titan}");
}

#[test]
fn the_run_group_names_the_host_each_stage_was_sent() {
    let mut runs = runs();
    runs[0].run.runner = "tester".into();
    runs[0].run.hosts = vec![("titan".into(), "localhost:8082".into())];
    assert!(detailed_md(&runs[0]).contains("- Host sent: localhost:8082 - on rows without their own\n"));
    runs[1].run.runner = "tester".into();
    runs[1].run.hosts = vec![("hermes".into(), "localhost:8081".into()), ("titan".into(), "localhost:8082".into())];
    assert!(detailed_md(&runs[1]).contains("- Host sent: hermes localhost:8081, titan localhost:8082 - on rows"));
}

#[test]
fn a_dirty_build_is_shown_and_flagged() {
    let mut runs = runs();
    runs[0].run.runner = "tester".into();
    runs[0].run.allow_dirty = true;
    runs[2].speed.as_mut().unwrap().allow_dirty = true;
    assert!(detailed_md(&runs[0]).contains("- build: uncommitted changes, run under --allow-dirty"));
    let c = lineup(&runs);
    let flags = |waf: &str| c.entries.iter().find(|e| e.waf == waf).unwrap().flags.join("; ");
    assert!(flags("titan").contains("built from uncommitted code (--allow-dirty)"), "{}", flags("titan"));
    assert!(flags("crs-pl1").contains("speed timed by uncommitted code"), "{}", flags("crs-pl1"));
    assert!(!flags("argus").contains("uncommitted"));
}

#[test]
fn a_degraded_set_beside_the_score_is_marked_and_the_score_stands() {
    let mut runs = runs();
    let gate = runs[0].score.sets.iter_mut().find(|s| s.name == "gate").unwrap();
    gate.answers.degraded = true;
    assert!(runs[0].score.ts().is_some());
    let line = doc::status_line(&runs[0].score).unwrap();
    assert!(line.starts_with("gate has more than 0.1%") && line.contains("does not read it"), "{line}");
    let md = detailed_md(&runs[0]);
    assert!(md.contains("| gate (degraded) |"), "the plain row is marked");
    assert!(md.contains("Themis score TS-1"), "the score still prints");
    let c = lineup(&runs);
    let flags = |waf: &str| c.entries.iter().find(|e| e.waf == waf).unwrap().flags.join("; ");
    assert!(flags("titan").contains("gate degraded - over 0.1% of its rows unanswered"), "{}", flags("titan"));
    assert!(!flags("titan").starts_with("degraded"), "{}", flags("titan"));
    assert!(!flags("crs-pl1").contains("degraded"));
    let html = c.html();
    assert!(
        html.contains("* degraded - over 0.1% of the set&#39;s rows unanswered")
            || html.contains("* degraded - over 0.1% of the set's rows unanswered")
    );
}

#[test]
fn a_wide_comparison_cuts_its_matrices_and_keeps_group_colors() {
    let runs = runs();
    let mut c = lineup(&runs);
    let extra: Vec<Entry> = (0..6)
        .map(|i| Entry { label: format!("Copy {i}"), ..entry(&runs[0], &format!("copy-{i}"), "Titan") })
        .collect();
    c.entries.extend(extra);
    let html = c.html();
    clean(&html);
    let matrices = html.matches(r#"<table class="matrix""#).count();
    assert!(matrices >= 8 && matrices.is_multiple_of(2), "every matrix of ten deciders is cut in two - {matrices}");
    let titan = c.color(&c.entries[1]);
    assert!(c.entries.iter().filter(|e| e.group == "Titan").all(|e| c.color(e) == titan));
    assert_eq!(c.color(&c.entries[0]), compare::PALETTE[0]);
    assert_ne!(c.color(&c.entries[0]), titan);
    assert_eq!(c.json()["slots"].as_array().unwrap().len(), c.entries.len());
}

#[test]
fn the_html_stands_alone() {
    let runs = runs();
    let one = report_html(&runs[0]);
    clean(&one);
    assert!(one.starts_with("<!DOCTYPE html>"));
    assert!(one.contains("data:font/woff2;base64,"));
    assert!(!one.contains("src=\"http") && !one.contains("href=\"http"));
    assert_eq!(one.matches("<svg").count(), 2);
    assert!(one.contains(r#"<section class="page"><div class="keep"><h1>Methods</h1>"#));
    assert!(report_html(&runs[4]).contains("Internal - not for publication"));
    let all = lineup(&runs).html();
    clean(&all);
    assert!(all.starts_with("<!DOCTYPE html>"));
    assert!(all.contains("Attacks stopped (R) against false alarms (F)"));
    assert!(all.matches("<svg").count() >= 4, "TS-1 bars, the scatter, the published WCP and speed");
}

#[test]
fn a_wide_matrix_is_cut_evenly() {
    let lens = |n| compare::balanced(n, compare::COLUMNS).iter().map(|c| c.1).collect::<Vec<_>>();
    assert_eq!(lens(8), [8]);
    assert_eq!(lens(9), [5, 4]);
    assert_eq!(lens(10), [5, 5]);
    assert_eq!(lens(12), [6, 6]);
    assert_eq!(lens(17), [6, 6, 5]);
    assert_eq!(compare::balanced(9, 8)[1], (5, 4));
}

#[test]
fn base64_matches_the_standard() {
    assert_eq!(html::base64(b""), "");
    assert_eq!(html::base64(b"f"), "Zg==");
    assert_eq!(html::base64(b"fo"), "Zm8=");
    assert_eq!(html::base64(b"foobar"), "Zm9vYmFy");
}

#[test]
fn without_a_browser_the_html_is_kept() {
    let dir = std::env::temp_dir().join(format!("themis-report-test-{}", std::process::id()));
    let out = dir.join("report.pdf");
    let r = pdf::print("<!DOCTYPE html><p>x</p>", &out, None).unwrap();
    match r {
        PdfOutcome::HtmlOnly(page, why) => {
            assert!(page.ends_with("report.html") && page.exists());
            assert!(why.contains("THEMIS_BROWSER"));
        }
        other => panic!("{other:?}"),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_summary_survives_json() {
    let runs = runs();
    let text = serde_json::to_string(&runs[1]).unwrap();
    assert_eq!(serde_json::from_str::<RunSummary>(&text).unwrap(), runs[1]);
}

#[test]
fn a_group_header_keeps_its_first_rows_and_notes_print_once() {
    use crate::doc::Block;
    let rows = |n: usize| (0..n).map(|i| (format!("k{i}"), format!("v{i}"))).collect::<Vec<_>>();
    let groups = Block::Groups { groups: vec![("Short".into(), rows(4)), ("Long".into(), rows(30))], note: None };
    let html = html::flow(&[groups]);
    let long = &html[html.find("Long").unwrap()..];
    let kept = &long[..long.find("</div>").unwrap()];
    assert!(kept.contains("k2") && !kept.contains("k3"), "{kept}");
    let short = &html[html.find("Short").unwrap()..html.find("Long").unwrap()];
    assert!(short.contains("k3"), "a short group stays whole");

    let mut runs = runs();
    let twice = "the same note".to_string();
    runs[0].run.notes = vec![twice.clone(), twice.clone()];
    runs[0].score.notes.push(twice);
    assert_eq!(detailed_md(&runs[0]).matches("the same note").count(), 1);
    assert_eq!(crate::fmt::key("user_agent"), "user-agent");
    assert_eq!(crate::fmt::key("user agent"), "user-agent");
    assert_eq!(crate::fmt::key("code_injection"), "code injection");
}

#[test]
fn the_comparison_leads_with_one_line_and_bolds_only_two_sided_tables() {
    let runs = runs();
    let c = lineup(&runs);
    let lead = c.lead().unwrap();
    assert!(lead.contains(" at ") && lead.contains("The best outside WAF"), "{lead}");
    let md = c.markdown();
    let ba = md.find("### Balanced accuracy (BA) by set").unwrap();
    let tpr = md.find("### Attacks blocked (TPR) by set").unwrap();
    let fpr = md.find("### False alarms (FPR) by set").unwrap();
    let r = md.find("### R by attack class").unwrap();
    assert!(ba < tpr && tpr < fpr && fpr < r);
    assert!(md[ba..tpr].contains("**"), "BA keeps bold-best");
    assert!(!md[tpr..r].contains("**"), "one-sided tables have no bold");
    assert!(md[r..].contains("**"));
    assert!(!md.contains("Degraded: over 0.1% of wcp-diag"), "the caption only with a marked row");
    let one = Comparison::new(vec!["Argus".into()], vec![entry(&runs[1], "argus", "Argus")], None, "x".into());
    assert!(one.lead().is_none());
}

#[test]
fn the_comparison_draws_the_butterfly_and_the_wcp_scatter() {
    let mut runs = runs();
    let fig =
        |v: f64| themis_score::Figure { value: Some(v), lo: None, hi: None, method: "test".into(), approximate: false };
    runs[0].score.wcp.themis = Some(themis_score::WcpThemisView {
        ba: fig(0.99),
        tpr: fig(0.985),
        tnr: fig(0.995),
        fpr: fig(0.005),
        attacks: 10,
        browsing: 10,
        classes: Vec::new(),
    });
    let mut c = lineup(&runs);
    let more =
        PublishedWaf { name: "open-appsec / a product - Critical Confidence".into(), tpr: 99.0, tnr: 99.5, ba: 99.25 };
    c.published.as_mut().unwrap().wafs.push(more);
    let html = c.html();
    clean(&html);
    let scatter = html.find("Attacks stopped (R) against false alarms (F)").unwrap();
    let wings = html.find("Attacks blocked and false alarms").unwrap();
    assert!(scatter < wings, "the butterfly follows the scatter");
    let wcp = html.find("WCP attacks blocked (TPR) against false alarms (FPR)").unwrap();
    assert!(wcp < html.find("Published by the WCP").unwrap(), "between the Themis-run table and the published panel");
    assert!(html[wcp..].contains("not ranked together"));
    assert_eq!(super::compare::short_name("NGINX ModSecurity - Default (CRS 4.20.0 Ruleset)"), "ModSecurity CRS");
}

#[test]
fn a_run_without_crawl3_check_has_no_overall_row_anywhere() {
    let runs = runs();
    let partial =
        runs.iter().find(|r| r.score.overall.is_some() && r.score.pooled().is_none()).expect("a partial sample");
    let md = detailed_md(partial);
    assert!(!md.contains("| overall |"), "{md}");
    assert!(md.contains("No overall row - it needs both placed-eval and crawl3-check."));
    let c = lineup(&runs);
    let md = c.markdown();
    let label = &c.entries.iter().find(|e| e.run.as_ref().is_some_and(|r| r.run_id == partial.run_id)).unwrap().label;
    let row = md.lines().find(|l| l.contains(&format!("| {label} |")) && l.starts_with("| -")).unwrap();
    let cells: Vec<&str> = row.split(" | ").collect();
    assert_eq!(&cells[5..8], ["-", "-", "-"], "{row}");
    assert!(md.contains(&format!("{label} is left out - no crawl3-check read yet.")), "{md}");
}

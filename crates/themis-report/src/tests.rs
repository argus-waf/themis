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
    assert!(md.contains("| overall (placed-eval + crawl3-check) |"));
    assert!(md.contains("every number open"));
    assert!(md.contains("x [") && md.contains("CRS PL1"));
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

#[test]
fn the_comparison_ranks_by_score_and_prices_the_flagger() {
    let runs = runs();
    let md = comparison_md(&runs);
    clean(&md);
    let order: Vec<usize> =
        ["| Titan", "| Argus", "| CRS PL1", "| Vendor X"].iter().map(|n| md.find(n).unwrap()).collect();
    let mut by_score: Vec<(f64, usize)> =
        [0, 1, 2, 4].iter().zip(&order).map(|(&i, &at)| (runs[i].score.ts().unwrap(), at)).collect();
    by_score.sort_by(|a, b| b.0.total_cmp(&a.0));
    assert!(by_score.windows(2).all(|w| w[0].1 < w[1].1), "ranked by TS-1");
    let (argus, titan) = (runs[1].score.ts().unwrap(), runs[0].score.ts().unwrap());
    let (verb, gap) = if titan >= argus { ("costs", titan - argus) } else { ("adds", argus - titan) };
    assert!(md.contains(&format!("Hermes {verb} {gap:.1} points against Titan alone")), "{md}");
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
    let all = comparison_html(&runs);
    clean(&all);
    assert_eq!(all.matches(r#"<section class="page">"#).count(), runs.len() + 2);
    assert!(all.contains("Attacks stopped against false alarms"));
    assert!(all.contains("Internal - not for publication"));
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

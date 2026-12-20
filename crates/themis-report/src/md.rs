use crate::RunSummary;
use crate::doc::{self, Block, byline};

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn render(blocks: &[Block]) -> String {
    let mut out = String::new();
    for b in blocks {
        match b {
            Block::Heading(level, text) => out.push_str(&format!("{} {text}\n\n", "#".repeat(*level as usize))),
            Block::Para(text) => out.push_str(&format!("{text}\n\n")),
            Block::Callout(text) => out.push_str(&format!("**{text}**\n\n")),
            Block::Table { head, rows, note } => {
                out.push_str(&format!("| {} |\n", head.iter().map(|h| cell(h)).collect::<Vec<_>>().join(" | ")));
                out.push_str(&format!("|{}\n", "---|".repeat(head.len())));
                for row in rows {
                    out.push_str(&format!("| {} |\n", row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | ")));
                }
                out.push('\n');
                if let Some(n) = note {
                    out.push_str(&format!("{n}\n\n"));
                }
            }
            Block::Pairs(pairs) => {
                for (k, v) in pairs {
                    out.push_str(&format!("- {k}: {v}\n"));
                }
                out.push('\n');
            }
        }
    }
    out
}

fn title(run: &RunSummary, what: &str) -> String {
    format!("# {} - {what}\n\n{}\n\n", run.display, byline(run))
}

pub fn scorecard(run: &RunSummary) -> String {
    title(run, "Themis scorecard") + &render(&doc::card(run))
}

pub fn detailed(run: &RunSummary) -> String {
    title(run, "Themis report") + &render(&doc::detail(run))
}

pub fn comparison(runs: &[RunSummary]) -> String {
    let mut out = String::from("# Themis comparison\n\n");
    out.push_str(&render(&[crate::html::ranking(runs)]));
    for line in crate::html::hermes_cost(runs) {
        out.push_str(&format!("{line}\n\n"));
    }
    for run in runs {
        if let Some(line) = doc::status_line(&run.score) {
            out.push_str(&format!("- {}: {line}\n", run.display));
        }
    }
    out
}

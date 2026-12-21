use crate::RunSummary;
use crate::doc::{self, Block, byline};

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ").replace(['\u{2060}', '\u{200b}'], "").replace('\u{a0}', " ")
}

fn table(out: &mut String, head: &[String], rows: &[Vec<String>], note: &Option<String>) {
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

pub fn render(blocks: &[Block]) -> String {
    let mut out = String::new();
    for b in blocks {
        match b {
            Block::Heading(level, text) => out.push_str(&format!("{} {text}\n\n", "#".repeat(*level as usize))),
            Block::Para(text) => out.push_str(&format!("{text}\n\n")),
            Block::Callout(text) => out.push_str(&format!("**{text}**\n\n")),
            Block::Table { head, rows, note } => table(&mut out, head, rows, note),
            Block::Chart { table: Some(t), .. } => out.push_str(&render(std::slice::from_ref(t))),
            Block::Chart { table: None, .. } | Block::Page => {}
            Block::Matrix { head, rows, note } => {
                let rows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|(name, cells)| {
                        let mut row = vec![name.clone()];
                        row.extend(
                            cells.iter().map(|c| if c.best { format!("**{}**", c.text) } else { c.text.clone() }),
                        );
                        row
                    })
                    .collect();
                table(&mut out, head, &rows, note);
            }
            Block::Pairs(pairs) => {
                for (k, v) in pairs {
                    out.push_str(&format!("- {k}: {v}\n"));
                }
                out.push('\n');
            }
            Block::Groups { groups, note } => {
                for (name, rows) in groups {
                    out.push_str(&format!("**{name}**\n\n"));
                    for (k, v) in rows {
                        out.push_str(&format!("- {k}: {v}\n"));
                    }
                    out.push('\n');
                }
                if let Some(n) = note {
                    out.push_str(&format!("{n}\n\n"));
                }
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

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::Context;

#[derive(Clone, Debug, PartialEq)]
pub enum PdfOutcome {
    Pdf(PathBuf),
    /// the HTML was written, but no PDF - and why
    HtmlOnly(PathBuf, String),
}

const WAIT: Duration = Duration::from_secs(120);

fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    if cfg!(windows) {
        let pf86 = env("ProgramFiles(x86)").unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
        let pf = env("ProgramFiles").unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        for root in [&pf86, &pf] {
            out.push(root.join(r"Microsoft\Edge\Application\msedge.exe"));
        }
        for root in [&pf, &pf86] {
            out.push(root.join(r"Google\Chrome\Application\chrome.exe"));
        }
        if let Some(local) = env("LOCALAPPDATA") {
            out.push(local.join(r"Google\Chrome\Application\chrome.exe"));
            out.push(local.join(r"Chromium\Application\chrome.exe"));
        }
    } else if cfg!(target_os = "macos") {
        let apps = [
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Chromium.app/Contents/MacOS/Chromium",
        ];
        for app in apps {
            out.push(Path::new("/Applications").join(app));
            if let Some(home) = env("HOME") {
                out.push(home.join("Applications").join(app));
            }
        }
    } else if let Some(path) = std::env::var_os("PATH") {
        for name in ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge"] {
            out.extend(std::env::split_paths(&path).map(|d| d.join(name)));
        }
    }
    out
}

/// THEMIS_BROWSER first, then Edge, Chrome and Chromium where each platform installs them
pub fn find_browser() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("THEMIS_BROWSER").map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    candidates().into_iter().find(|p| p.is_file())
}

fn file_url(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    let s = s.replace(' ', "%20").replace('#', "%23");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

pub fn print(html: &str, out: &Path, browser: Option<PathBuf>) -> anyhow::Result<PdfOutcome> {
    let page = out.with_extension("html");
    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    std::fs::write(&page, html).with_context(|| format!("writing {}", page.display()))?;
    let Some(browser) = browser else {
        return Ok(PdfOutcome::HtmlOnly(
            page,
            "no Edge, Chrome or Chromium found - set THEMIS_BROWSER to one to print the PDF".into(),
        ));
    };
    let page = std::path::absolute(&page)?;
    let out = std::path::absolute(out)?;
    // printed beside the old pdf and moved over it only once it holds bytes - a browser that dies leaves the old one
    let part = out.with_extension("pdf.part");
    let _ = std::fs::remove_file(&part);
    // its own profile, so a browser the user has open never takes the job
    let profile = std::env::temp_dir().join(format!("themis-print-{}", std::process::id()));
    let mut child = Command::new(&browser)
        .arg("--headless")
        .arg("--disable-gpu")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-pdf-header-footer")
        .arg(format!("--print-to-pdf={}", part.display()))
        .arg(file_url(&page))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", browser.display()))?;
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if started.elapsed() > WAIT {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = std::fs::remove_dir_all(&profile);
    let printed = std::fs::metadata(&part).map(|m| m.len() > 0).unwrap_or(false);
    if printed {
        std::fs::rename(&part, &out).with_context(|| format!("moving {} to {}", part.display(), out.display()))?;
    } else {
        let _ = std::fs::remove_file(&part);
    }
    Ok(match (status, printed) {
        (_, true) => PdfOutcome::Pdf(out),
        (None, false) => {
            PdfOutcome::HtmlOnly(page, format!("{} did not finish within {}s", browser.display(), WAIT.as_secs()))
        }
        (Some(s), false) => PdfOutcome::HtmlOnly(page, format!("{} printed nothing ({s})", browser.display())),
    })
}

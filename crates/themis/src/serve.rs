//! servers `themis speed` starts itself from each manifest, so a reading's settings are right by construction

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use themis_speed::ServerRecord;
use themis_subjects::{Loaded, Speed, resolve};

use crate::repo::Places;

/// the ports the desktop keeps its accuracy servers on - a started copy stays well clear of them
const KEPT: std::ops::RangeInclusive<u16> = 9000..=9400;
/// one coraza process serves PL1 to PL4 and libinjection on five ports from its base
const LAYOUT: u16 = 5;

struct Process {
    key: String,
    base: u16,
    child: Child,
    record: ServerRecord,
    log: PathBuf,
}

/// every server this reading started - stopped when dropped
#[derive(Default)]
pub struct Servers {
    started: Vec<Process>,
    pub records: Vec<ServerRecord>,
}

impl Drop for Servers {
    fn drop(&mut self) {
        for p in &mut self.started {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
    }
}

fn free(port: u16) -> bool {
    let v6 = match TcpListener::bind(("::1", port)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::AddrInUse,
    };
    !KEPT.contains(&port)
        && v6
        && TcpListener::bind(("127.0.0.1", port)).is_ok()
        && TcpListener::bind(("0.0.0.0", port)).is_ok()
}

/// `width` free ports in a row, away from the kept ones
fn free_ports(width: u16, taken: &[u16]) -> Result<u16> {
    let seed = (std::process::id() as u16 % 2000) * 10;
    for i in 0..4000u16 {
        let base = 20000 + (seed + i * 7) % 20000;
        if (base..base + width).all(|p| free(p) && !taken.contains(&p)) {
            return Ok(base);
        }
    }
    bail!("no {width} free ports in a row between 20000 and 40000")
}

/// where an argument list names its port - `{port}`, or a literal number after -port / --port
fn port_slot(args: &[String]) -> Option<(usize, Option<u16>)> {
    if let Some(i) = args.iter().position(|a| a.contains("{port}")) {
        return Some((i, None));
    }
    let i = args.iter().position(|a| a == "-port" || a == "--port")? + 1;
    args.get(i)?.parse::<u16>().ok().map(|n| (i, Some(n)))
}

fn manifest_port(l: &Loaded) -> Option<u16> {
    let url = &l.subject.http.as_ref()?.url;
    url.rsplit(':').next()?.trim_end_matches('/').parse().ok()
}

fn program(places: &Places, text: &str) -> Result<String> {
    let p = resolve(text, &places.repo, &places.root, None)?;
    if cfg!(windows) && !Path::new(&p).exists() && Path::new(&format!("{p}.exe")).exists() {
        return Ok(format!("{p}.exe"));
    }
    Ok(p)
}

/// answers anything over http on `addr` - the server is up
fn answers(addr: SocketAddr, path: &str) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let ask = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    if s.write_all(ask.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0u8; 5];
    s.read_exact(&mut head).is_ok() && &head == b"HTTP/"
}

fn tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(12)..].join("\n")
}

impl Servers {
    /// starts `l` from its manifest - [speed]'s arguments and environment, or [start]'s when `as_served` - on free
    /// ports, and returns the url it answers on. Two subjects one command serves share one process
    pub fn start(&mut self, places: &Places, l: &Loaded, as_served: bool) -> Result<String> {
        let (repo, root) = (places.repo.as_path(), places.root.as_path());
        let s = &l.subject;
        let start = s.start.as_ref().with_context(|| format!("{}: its manifest has no [start] block", s.name))?;
        let (args, env, settings) = if as_served {
            (start.args.clone(), start.env.clone(), "start")
        } else {
            let sp = s.speed.as_ref().with_context(|| {
                format!("{}: its manifest has no [speed] block - time it with --as-served or --use-running", s.name)
            })?;
            (sp.args.clone(), sp.env.clone(), "speed")
        };
        let (slot, literal) = port_slot(&args).with_context(|| {
            format!("{}: its {settings} arguments name no port, so a copy cannot start beside the kept servers", s.name)
        })?;
        let offset = match literal {
            Some(n) => manifest_port(l)
                .and_then(|u| u.checked_sub(n))
                .filter(|o| *o < LAYOUT)
                .with_context(|| format!("{}: its url's port is not within {LAYOUT} of -port {n}", s.name))?,
            None => 0,
        };
        let mut shape = args.clone();
        shape[slot] = "{base}".into();
        let key = format!("{}|{:?}|{:?}|{}", start.program, shape, env, start.cwd);
        let health = s.http.as_ref().map(|h| h.health.clone()).filter(|h| !h.is_empty()).unwrap_or_else(|| "/".into());
        if let Some(p) = self.started.iter_mut().find(|p| p.key == key) {
            p.record.subjects.push(s.name.clone());
            return Ok(format!("http://127.0.0.1:{}", p.base + offset));
        }
        let taken: Vec<u16> = self.started.iter().flat_map(|p| p.base..p.base + LAYOUT).collect();
        let width = if literal.is_some() { LAYOUT } else { 1 };
        let base = free_ports(width, &taken)?;
        let argv: Vec<String> =
            args.iter()
                .enumerate()
                .map(|(i, a)| {
                    if i == slot && literal.is_some() {
                        Ok(base.to_string())
                    } else {
                        resolve(a, repo, root, Some(base))
                    }
                })
                .collect::<Result<_>>()?;
        let prog = program(places, &start.program)?;
        let cwd = resolve(&start.cwd, repo, root, Some(base))?;
        ensure!(Path::new(&cwd).is_dir(), "{}: its working folder {cwd} does not exist", s.name);
        let logs = std::env::temp_dir().join(format!("themis-speed-{}", std::process::id()));
        std::fs::create_dir_all(&logs)?;
        let log = logs.join(format!("{}.log", s.name));
        let out = std::fs::File::create(&log)?;
        let child = Command::new(&prog)
            .args(&argv)
            .envs(&env)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(out.try_clone()?)
            .stderr(out)
            .spawn()
            .with_context(|| format!("{}: starting {prog}", s.name))?;
        let mut full = vec![prog];
        full.extend(argv);
        let record = ServerRecord {
            subjects: vec![s.name.clone()],
            started: "started by themis speed".into(),
            settings: settings.into(),
            url: format!("http://127.0.0.1:{}", base + offset),
            argv: full.iter().map(|a| shown(places, a)).collect(),
            env: env.iter().map(|(k, v)| (k.clone(), shown(places, v))).collect(),
            cwd: shown(places, &cwd),
            info: String::new(),
        };
        self.started.push(Process { key, base, child, record, log });
        let addr: SocketAddr = ([127, 0, 0, 1], base + offset).into();
        let wait = Duration::from_secs(start.ready_timeout_s.max(10));
        let t0 = Instant::now();
        println!("{}: starting on port {} from its [{settings}] settings", s.name, base + offset);
        loop {
            let p = self.started.last_mut().expect("pushed above");
            if let Some(status) = p.child.try_wait()? {
                bail!("{}: the server ended before it answered ({status}) - its log:\n{}", s.name, tail(&p.log));
            }
            if answers(addr, &health) {
                break;
            }
            if t0.elapsed() > wait {
                bail!("{}: no answer within {} s - its log:\n{}", s.name, wait.as_secs(), tail(&p.log));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(format!("http://127.0.0.1:{}", base + offset))
    }

    /// the records, with each started server's /info verdict
    pub fn finish(&mut self) -> Vec<ServerRecord> {
        let mut out: Vec<ServerRecord> = self.started.iter().map(|p| p.record.clone()).collect();
        out.extend(self.records.iter().cloned());
        out
    }

    pub fn note_info(&mut self, subject: &str, info: String) {
        for p in self.started.iter_mut().filter(|p| p.record.subjects.iter().any(|n| n == subject)) {
            p.record.info = info.clone();
        }
        for r in self.records.iter_mut().filter(|r| r.subjects.iter().any(|n| n == subject)) {
            r.info = info.clone();
        }
    }
}

/// speed.json is committed - the checkout, the results repo and the home folder are written as {repo}, {results_repo}
/// and ~ so no account name lands in git
fn shown(places: &Places, text: &str) -> String {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok().filter(|h| h.len() > 1);
    let mut out = text.to_string();
    if places.root != places.repo {
        out = out.replace(&places.root.display().to_string(), "{results_repo}");
    }
    let out = out.replace(&places.repo.display().to_string(), "{repo}");
    match home {
        Some(h) => out.replace(&h, "~"),
        None => out,
    }
}

fn arg_after<'a>(args: &'a [String], flags: &[&str]) -> Option<&'a str> {
    let i = args.iter().position(|a| flags.contains(&a.as_str()))?;
    args.get(i + 1).map(String::as_str)
}

/// where a running server's /info contradicts its manifest's [speed] block - memo, threads or device
pub fn contradictions(speed: &Speed, info: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let flag = |k: &str| info.get(k).or_else(|| info.pointer(&format!("/flags/{k}")));
    if speed.memo_off && info.get("memo").and_then(|v| v.as_bool()) == Some(true) {
        out.push("its memo is on and the manifest's [speed] turns it off".to_string());
    }
    if let Some(want) = arg_after(&speed.args, &["--threads", "-threads"]) {
        let got = flag("threads").map(|v| v.to_string().trim_matches('"').to_string());
        if got.as_deref() != Some(want) {
            out.push(format!(
                "it serves with {} threads and [speed] asks {want}",
                got.unwrap_or_else(|| "unset".into())
            ));
        }
    }
    if let Some(want) = arg_after(&speed.args, &["--device", "-device"]) {
        let got = info.get("device").and_then(|v| v.as_str()).unwrap_or("unset");
        if got != want {
            out.push(format!("it serves on {got} and [speed] asks {want}"));
        }
    }
    out
}

/// a server someone started by hand, as speed.json records it
pub fn by_hand(subject: &str, url: &str, why: &str) -> ServerRecord {
    ServerRecord {
        subjects: vec![subject.to_string()],
        started: why.into(),
        url: url.to_string(),
        ..ServerRecord::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn speed(args: &[&str], memo_off: bool) -> Speed {
        Speed { args: args.iter().map(|a| a.to_string()).collect(), memo_off, ..Speed::default() }
    }

    #[test]
    fn a_running_server_that_contradicts_its_speed_block_is_named() {
        let titan = speed(&["serve.py", "--no-memo", "--threads", "1", "--device", "cpu"], true);
        let hand = serde_json::json!({"memo": true, "device": "cuda", "flags": {"threads": null, "no_memo": false}});
        let c = contradictions(&titan, &hand);
        assert_eq!(c.len(), 3, "{c:?}");
        assert!(c[0].contains("memo is on"));
        assert!(c[1].contains("unset threads") || c[1].contains("null threads"), "{c:?}");
        assert!(c[2].contains("serves on cuda"));
        let right = serde_json::json!({"memo": false, "device": "cpu", "flags": {"threads": 1}});
        assert!(contradictions(&titan, &right).is_empty());
        let coraza = speed(&["-port", "9001"], true);
        assert!(contradictions(&coraza, &serde_json::json!({})).is_empty());
    }

    #[test]
    fn recorded_paths_name_the_repo_and_never_the_home_folder() {
        let local = Places::local(Path::new("/srv/x/themis"));
        assert_eq!(shown(&local, "/srv/x/themis/bin/coraza-standard"), "{repo}/bin/coraza-standard");
        assert_eq!(shown(&local, "-port"), "-port");
        let split = Places { root: "/srv/x/themis-results".into(), clone: true, ..local };
        assert_eq!(shown(&split, "/srv/x/themis-results/tools/a.py"), "{results_repo}/tools/a.py");
        assert_eq!(shown(&split, "/srv/x/themis/bin/b"), "{repo}/bin/b");
    }

    #[test]
    fn a_port_is_found_by_placeholder_or_after_its_flag() {
        let s = |v: &[&str]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(port_slot(&s(&["--port", "{port}", "--x"])), Some((1, None)));
        assert_eq!(port_slot(&s(&["-crs", "a", "-port", "9001"])), Some((3, Some(9001))));
        assert_eq!(port_slot(&s(&["-crs", "a"])), None);
    }

    #[test]
    fn started_copies_keep_off_the_kept_ports() {
        let base = free_ports(LAYOUT, &[]).unwrap();
        assert!(base >= 20000 && !(base..base + LAYOUT).any(|p| KEPT.contains(&p)));
        assert!(!free(9001) && !free(9101) && !free(9200));
    }
}

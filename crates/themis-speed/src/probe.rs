use std::ffi::OsStr;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// a command's stdout when it exits 0 within the timeout - None for a missing program, a failure or a timeout, after
/// which the command is killed
pub(crate) fn run(program: impl AsRef<OsStr>, args: &[&str], timeout: Duration) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    hide_window(&mut command);
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // a grandchild holding the pipe open must not hold the probe past its deadline
                let out = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?;
                return status.success().then(|| String::from_utf8_lossy(&out).into_owned());
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(windows)]
fn hide_window(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_: &mut Command) {}

/// the value after `key` on the first line holding it, split at `sep` - for `key: value` and `key = value` dumps
#[cfg(any(target_os = "linux", test))]
pub(crate) fn field<'a>(text: &'a str, key: &str, sep: char) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(sep)?;
        (k.trim() == key).then(|| v.trim())
    })
}

pub(crate) fn gib(bytes: u64) -> f64 {
    (bytes as f64 / (1u64 << 30) as f64 * 10.0).round() / 10.0
}

pub(crate) fn mib(bytes: u64) -> f64 {
    (bytes as f64 / (1u64 << 20) as f64 * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_programs_and_timeouts_fail_soft() {
        assert_eq!(run("themis-no-such-program", &[], Duration::from_secs(1)), None);
        #[cfg(unix)]
        {
            let started = Instant::now();
            assert_eq!(run("sleep", &["5"], Duration::from_millis(200)), None);
            assert!(started.elapsed() < Duration::from_secs(3));
            assert_eq!(
                run("sh", &["-c", "echo probe-value-1"], Duration::from_secs(5)).as_deref(),
                Some("probe-value-1\n")
            );
            assert_eq!(run("sh", &["-c", "echo x; exit 3"], Duration::from_secs(5)), None);
        }
    }

    #[test]
    fn fields_split_at_their_separator() {
        let text = "model name\t: Probe CPU 1\nflags : a b\n";
        assert_eq!(field(text, "model name", ':'), Some("Probe CPU 1"));
        assert_eq!(field("lowpowermode = 1", "lowpowermode", '='), Some("1"));
        assert_eq!(field(text, "absent", ':'), None);
        assert_eq!(gib(24 << 30), 24.0);
        assert_eq!(mib(3 << 19), 1.5);
    }
}

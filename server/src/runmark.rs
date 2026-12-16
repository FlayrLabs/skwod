//! Cheap crash evidence for a host that keeps no crash report (`skwod run`).
//!
//! A crash (SIGSEGV, an abort), a kill or a power loss leaves no line in the server's own log,
//! and the system's crash report may be gone by the time anyone looks. So each run writes a
//! small mark in the data directory when it starts and removes it on a clean shutdown. A mark
//! found at start means the previous run did not end cleanly: that is said in the log, with the
//! previous run's version, process id and start time. Nothing else is in the mark: no address,
//! name, token or path.
//!
//! Also here: the open-files limit is raised to what the system allows (up to 10,240). macOS
//! starts a LaunchAgent with a soft limit of 256, which a busy host can reach, and some system
//! libraries fail badly when it is reached.

use std::path::{Path, PathBuf};

/// The mark's file name in the data directory.
pub const FILE: &str = "run.mark";
/// The open-files limit asked for (macOS refuses more than `OPEN_MAX`, 10,240).
pub const WANT_OPEN_FILES: u64 = 10_240;

/// The mark of this run; [`Mark::clean_exit`] removes it.
pub struct Mark {
    path: PathBuf,
}

impl Mark {
    /// Write this run's mark. Returns it, and a sentence about the previous run if that one
    /// left its mark behind (did not shut down cleanly). A data directory that cannot be
    /// written to is not this module's to report: no mark, no sentence about it.
    pub fn begin(data: &Path, version: &str, pid: u32, now_unix: i64) -> (Option<Mark>, Option<String>) {
        let path = data.join(FILE);
        let previous = std::fs::read_to_string(&path).ok().map(|s| describe_previous(&s));
        let body = format!("version={}\npid={pid}\nstarted={now_unix}\n", clean(version));
        let mark = std::fs::write(&path, body).ok().map(|_| Mark { path });
        (mark, previous)
    }

    /// The run is ending cleanly.
    pub fn clean_exit(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A value from the mark, as plain short text (the file is ours, but it is read back from disk).
fn clean(v: &str) -> String {
    v.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_')).take(40).collect()
}

/// The sentence for a mark the previous run left.
pub fn describe_previous(mark: &str) -> String {
    let field = |k: &str| mark.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('='))).map(clean).filter(|v| !v.is_empty());
    let version = field("version").unwrap_or_else(|| "unknown".into());
    let pid = field("pid").unwrap_or_else(|| "unknown".into());
    let started = field("started").and_then(|s| s.parse::<i64>().ok()).map(utc).unwrap_or_else(|| "an unknown time".into());
    format!(
        "[skwod] The previous run (version {version}, process {pid}, started {started}) did not shut down cleanly: it crashed, was killed, or the machine lost power. \
         On a Mac a crash leaves a report in ~/Library/Logs/DiagnosticReports (skwod-*.ips); keep it for the developers."
    )
}

/// `2026-12-10 21:41:44 UTC` from unix seconds.
fn utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Raise the soft open-files limit toward [`WANT_OPEN_FILES`] (never above the hard limit).
/// Returns `(before, after)`, or `None` where there is no such limit or it cannot be read.
#[cfg(unix)]
pub fn raise_open_files() -> Option<(u64, u64)> {
    use nix::sys::resource::{getrlimit, setrlimit, Resource};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).ok()?;
    let want = target_open_files(soft, hard);
    if want > soft && setrlimit(Resource::RLIMIT_NOFILE, want, hard).is_ok() {
        return Some((soft, want));
    }
    Some((soft, soft))
}

#[cfg(not(unix))]
pub fn raise_open_files() -> Option<(u64, u64)> {
    None
}

/// The soft limit to ask for: [`WANT_OPEN_FILES`], never above the hard limit, never lower than
/// what is already allowed.
pub fn target_open_files(soft: u64, hard: u64) -> u64 {
    WANT_OPEN_FILES.min(hard).max(soft)
}

/// Below this much free space on the data directory's disk the log says so (with
/// `SKWOD_BLOB_FREE_FLOOR_MB`, whichever is larger). The Dec 10 crashes on a Mac mini came while
/// macOS was purging caches at "high" urgency on a nearly full disk.
pub const LOW_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// What to log about free disk space now, given whether it was low at the last look. Once when
/// it goes low, once when it recovers; nothing in between.
pub fn disk_note(was_low: bool, free: u64, floor: u64) -> (bool, Option<String>) {
    let low = free < floor.max(LOW_DISK_BYTES);
    let mb = free / (1024 * 1024);
    match (was_low, low) {
        (false, true) => (true, Some(format!("[skwod] The disk that holds this server's data has only {mb} MB free. Free up space: a full disk can stop or crash the server (and macOS itself)."))),
        (true, false) => (false, Some(format!("[skwod] The data disk has {mb} MB free again."))),
        _ => (low, None),
    }
}

/// Look at the data directory's disk every minute and say when it runs low (`disk_note`).
pub fn spawn_disk_watch(data: PathBuf, floor: u64) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut low = false;
        loop {
            if let Some(free) = crate::blobs::free_space(&data) {
                let (now_low, note) = disk_note(low, free, floor);
                low = now_low;
                if let Some(n) = note {
                    eprintln!("{n}");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_that_ends_cleanly_leaves_no_mark_and_one_that_does_not_is_reported() {
        let dir = std::env::temp_dir().join(format!("skwod-runmark-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // First start: nothing to report.
        let (mark, previous) = Mark::begin(&dir, "0.57.0", 111, 1_765_402_904);
        assert!(previous.is_none());
        mark.unwrap().clean_exit();
        assert!(!dir.join(FILE).exists());
        // A clean exit before: still nothing. Then a run that "crashes" (its mark stays).
        let (mark, previous) = Mark::begin(&dir, "0.57.0", 222, 1_765_402_904);
        assert!(previous.is_none());
        std::mem::forget(mark);
        let (mark, previous) = Mark::begin(&dir, "0.58.0", 333, 1_765_402_999);
        let said = previous.expect("an unclean end was not reported");
        assert!(said.contains("version 0.57.0") && said.contains("process 222") && said.contains("2025-12-10 21:41:44 UTC"), "{said}");
        assert!(said.contains("did not shut down cleanly"));
        // The new mark is this run's.
        let body = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(body.contains("pid=333") && body.contains("version=0.58.0"));
        mark.unwrap().clean_exit();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_or_hostile_mark_is_reported_as_plain_text() {
        let said = describe_previous("version=0.57\u{1b}[31m\npid=12;rm -rf\nstarted=nope\n");
        assert!(said.contains("version 0.5731m") && said.contains("process 12rm-rf") && said.contains("an unknown time"), "{said}");
        let said = describe_previous("");
        assert!(said.contains("version unknown") && said.contains("process unknown"));
    }

    #[test]
    fn the_open_files_limit_goes_up_to_what_is_allowed_never_down() {
        assert_eq!(target_open_files(256, u64::MAX), 10_240);
        assert_eq!(target_open_files(256, 4_096), 4_096);
        assert_eq!(target_open_files(65_536, u64::MAX), 65_536);
        assert_eq!(target_open_files(256, 256), 256);
    }

    #[cfg(unix)]
    #[test]
    fn raising_the_limit_never_lowers_it() {
        let (before, after) = raise_open_files().expect("a unix limit");
        assert!(after >= before);
    }

    #[test]
    fn a_low_disk_is_said_once_and_its_recovery_once() {
        let gb = 1024 * 1024 * 1024;
        assert_eq!(disk_note(false, 5 * gb, 512 << 20), (false, None));
        let (low, note) = disk_note(false, 300 << 20, 512 << 20);
        assert!(low && note.unwrap().contains("only 300 MB free"));
        assert_eq!(disk_note(true, 200 << 20, 512 << 20), (true, None), "not again while still low");
        let (low, note) = disk_note(true, 3 * gb, 512 << 20);
        assert!(!low && note.unwrap().contains("free again"));
        // A floor above the default counts.
        assert!(disk_note(false, 2 * gb, 4 * gb).0);
    }
}

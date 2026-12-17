//! What `run` prints when SIGTERM stops it, with `[session]
//! sample-resources`: hosted runners lost minutes into a run end with
//! `stopped by SIGTERM` and nothing that says who sent it (tracker#2056).
//!
//! The job log is public, so the report holds only fixed facts in our own
//! words and numbers, never a string read from the system: the state,
//! result and exit status of the outermost unit `run` is in as the system
//! manager has it (the runner's service, or for a user service its user
//! manager's), its memory and the host's; the free space where the agent
//! works and where the supervisor writes; and for each of `EVENTS`, how
//! many entries of this boot's journal match it and when the last did.
//! Only root's and the kernel's entries count: the agent is this process's
//! user and could write entries of its own. A match is not a cause: the
//! counts cannot say who stopped the runner.
//!
//! The report never holds up the end of a run. `Report::start` reads
//! everything on a thread of its own while `run` cleans up and says how it
//! ended as it would without it. `print`, the last thing before the
//! process exits, waits for those reads until `LIMIT` after the signal at
//! most, says "not read" of a fact not read by then (but counts complete
//! journal entries from an incomplete read), and writes the report
//! in one piece of at most `MAX_REPORT` bytes, waiting `WRITE_LIMIT` at
//! most for a standard error nobody reads any more. `systemctl` and
//! `journalctl` are taken from `HELPER_DIRS`, never from `PATH`.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::session::sampler::{free_mib, kib_field};

/// From the signal, for all the reads.
const LIMIT: Duration = Duration::from_secs(2);
/// Of `LIMIT`, what the unit's state may take: a PID 1 that is shutting
/// down must not cost the journal its turn.
const UNIT_LIMIT: Duration = Duration::from_millis(500);
/// For a read that ends at `LIMIT` to say so before `print` gives up.
const SETTLE: Duration = Duration::from_millis(100);
const WRITE_LIMIT: Duration = Duration::from_millis(250);
/// How often a helper that has closed its output is checked for its exit.
const POLL: Duration = Duration::from_millis(10);
/// Where `systemctl` and `journalctl` are looked for, in this order.
const HELPER_DIRS: &[&str] = &["/usr/bin", "/bin"];
/// In a debug build, as the CLI tests run, the directory with fake helpers
/// and a cgroup fixture.
#[cfg(debug_assertions)]
const TEST_HELPERS: &str = "AGENTIC_JOB_TEST_POSTMORTEM_HELPERS";
const MAX_REPORT: usize = 2 << 10;
const CUT: &str = "SIGTERM report: cut at 2 KiB\n";
const PREFIX: &str = "SIGTERM report";
const JOURNAL_ENTRIES: usize = 5000;
const JOURNAL_BYTES: u64 = 4 << 20;
const UNIT_BYTES: u64 = 4 << 10;
const UNIT_PROPERTIES: &str = "ActiveState,SubState,Result,ExecMainStatus";
/// What is said of a state that is none of the known ones.
const OTHER: &str = "other";
/// systemd's `ActiveState` values.
const ACTIVE_STATES: &[&str] = &[
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
    "maintenance",
    "refreshing",
];
/// systemd's `SubState` values of a service and a scope.
const SUB_STATES: &[&str] = &[
    "dead",
    "condition",
    "start-pre",
    "start-chown",
    "start",
    "start-post",
    "running",
    "exited",
    "reload",
    "reload-signal",
    "reload-notify",
    "reload-post",
    "mounting",
    "stop",
    "stop-watchdog",
    "stop-sigterm",
    "stop-sigkill",
    "stop-post",
    "final-watchdog",
    "final-sigterm",
    "final-sigkill",
    "abandoned",
    "failed",
    "dead-before-auto-restart",
    "failed-before-auto-restart",
    "dead-resources-pinned",
    "auto-restart",
    "auto-restart-queued",
    "cleaning",
];
/// systemd's `Result` values of a service and a scope.
const RESULTS: &[&str] = &[
    "success",
    "resources",
    "protocol",
    "timeout",
    "exit-code",
    "signal",
    "core-dump",
    "watchdog",
    "start-limit-hit",
    "oom-kill",
    "skip-condition",
];
/// Unit types whose name a cgroup path has.
const UNIT_SUFFIXES: &[&str] = &[".service", ".scope"];
const CGROUP_SELF: &str = "/proc/self/cgroup";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MEMINFO: &str = "/proc/meminfo";
const MIB: u64 = 1 << 20;
const KIB_PER_MIB: u64 = 1024;

const EVENT_KINDS: usize = 5;
/// The kinds of journal entry counted, by what their message says.
static EVENTS: LazyLock<[(&str, Regex); EVENT_KINDS]> = LazyLock::new(|| {
    [
        (
            "OOM kills",
            r"(?i)out of memory|oom[-_ ]kill|killed by the oom killer",
        ),
        ("units stopping", r"^Stopping\b"),
        (
            "SIGTERM or shutdown requests",
            r"(?i)received sigterm|shutdown (is )?(requested|scheduled)|power key pressed|(reboot|power-?off) requested",
        ),
        (
            "host shutdown or reboot",
            r"(?i)system is (powering (off|down)|rebooting|halting)|reached target .*\b(shutdown|reboot|power-?off|halt)\b|^reboot: (restarting system|power down)",
        ),
        (
            "network links down",
            r"(?i)\blink is down\b|\blost carrier\b|\blink down\b",
        ),
    ]
    .map(|(kind, pattern)| (kind, Regex::new(pattern).expect("a valid pattern")))
});

/// The facts of the report, in its order.
#[derive(Clone, Copy)]
enum Fact {
    Unit,
    UnitMemory,
    HostMemory,
    FreeSpace,
    Journal,
}

/// What the report says of each `Fact` it has not read.
const NOT_READ: [&str; 5] = [
    "outer system unit: not read",
    "outer system unit memory: not read",
    "host memory: not read",
    "free space: not read",
    "journal: not read",
];

/// What has been read so far.
#[derive(Default)]
struct Collected {
    /// By `Fact`, its lines once read.
    facts: [Option<Vec<String>>; NOT_READ.len()],
    done: bool,
}

struct Pending {
    collected: Arc<(Mutex<Collected>, Condvar)>,
    /// Until when `print` waits for it.
    deadline: Instant,
}

static PENDING: OnceLock<Pending> = OnceLock::new();

/// Where the run works and writes, for their free space.
pub(super) struct Report {
    /// Where the agent's checkout is.
    pub work: PathBuf,
    /// Where the supervisor writes.
    pub out: PathBuf,
}

impl Report {
    /// Starts reading on a thread of its own, for `print`.
    pub fn start(self) {
        let deadline = Instant::now() + LIMIT;
        let collected = Arc::new((Mutex::new(Collected::default()), Condvar::new()));
        let shared = Arc::clone(&collected);
        let spawned = std::thread::Builder::new().spawn(move || {
            let (lock, ready) = &*shared;
            let found = |fact: Fact, lines: Vec<String>| {
                lock.lock().unwrap_or_else(PoisonError::into_inner).facts[fact as usize] =
                    Some(lines);
            };
            self.read(deadline, found);
            lock.lock().unwrap_or_else(PoisonError::into_inner).done = true;
            ready.notify_all();
        });
        if spawned.is_ok() {
            let _ = PENDING.set(Pending {
                collected,
                deadline: deadline + SETTLE,
            });
        }
    }

    fn read(&self, deadline: Instant, found: impl Fn(Fact, Vec<String>)) {
        found(
            Fact::HostMemory,
            vec![host_memory(
                &std::fs::read_to_string(MEMINFO).unwrap_or_default(),
            )],
        );
        let cgroup = std::fs::read_to_string(cgroup_path()).unwrap_or_default();
        match own_unit(&cgroup) {
            Some((unit, dir)) => {
                found(Fact::UnitMemory, vec![unit_memory(&dir)]);
                let until = deadline.min(Instant::now() + UNIT_LIMIT);
                found(Fact::Unit, vec![unit_state(&unit, until)]);
            }
            None => {
                found(
                    Fact::Unit,
                    vec!["outer system unit: none, not in a systemd unit".to_owned()],
                );
                found(Fact::UnitMemory, Vec::new());
            }
        }
        found(Fact::Journal, journal(deadline));
        // Last: a filesystem that hangs costs no other fact.
        found(
            Fact::FreeSpace,
            vec![format!(
                "free space: {} where the agent works, {} where the supervisor writes",
                mib(free_mib(&self.work)),
                mib(free_mib(&self.out))
            )],
        );
    }
}

/// Writes the report `Report::start` started, if it did: the last thing
/// before the process exits.
pub fn print() {
    let Some(pending) = PENDING.get() else {
        return;
    };
    let (lock, ready) = &*pending.collected;
    let collected = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let wait = pending.deadline.saturating_duration_since(Instant::now());
    let (collected, _) = ready
        .wait_timeout_while(collected, wait, |collected| !collected.done)
        .unwrap_or_else(PoisonError::into_inner);
    let lines: Vec<String> = collected
        .facts
        .iter()
        .zip(NOT_READ)
        .flat_map(|(fact, not_read)| fact.clone().unwrap_or_else(|| vec![not_read.to_owned()]))
        .collect();
    drop(collected);
    write(render(&lines));
}

fn mib(n: Option<u64>) -> String {
    n.map_or_else(|| "unknown".to_owned(), |n| format!("{n} MiB"))
}

/// LINES, each with the prefix, cut to `MAX_REPORT` bytes.
fn render(lines: &[String]) -> String {
    let mut text = String::new();
    for line in lines {
        let line = format!("{PREFIX}: {line}\n");
        if text.len() + line.len() + CUT.len() > MAX_REPORT {
            text.push_str(CUT);
            break;
        }
        text.push_str(&line);
    }
    text
}

/// Writes TEXT to standard error in one piece, waiting `WRITE_LIMIT` at
/// most. It writes to a copy of standard error rather than through
/// `std::io::stderr`, whose lock it would hold while blocked; a report
/// smaller than a pipe's atomic write goes in whole or not at all.
fn write(text: String) {
    let Ok(out) = std::io::stderr().as_fd().try_clone_to_owned() else {
        return;
    };
    let (done, written) = mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        let _ = File::from(out).write_all(text.as_bytes());
        let _ = done.send(());
    });
    if spawned.is_ok() {
        let _ = written.recv_timeout(WRITE_LIMIT);
    }
}

/// What a helper wrote.
struct Output<T> {
    data: T,
    /// It wrote all it was read: what was left was not read.
    full: bool,
    /// How it exited; none if it was stopped.
    status: Option<ExitStatus>,
}

/// Where NAME is among `HELPER_DIRS`.
fn helper(name: &str) -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os(TEST_HELPERS) {
        return Some(Path::new(&dir).join(name));
    }
    HELPER_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

fn cgroup_path() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os(TEST_HELPERS) {
        return Path::new(&dir).join("cgroup");
    }
    PathBuf::from(CGROUP_SELF)
}

/// Collects what READ makes of the first MAX bytes NAME writes, until
/// DEADLINE. READ publishes progress without holding the lock during I/O.
fn run_helper<T: Default + Send + 'static>(
    name: &str,
    args: &[&str],
    max: u64,
    deadline: Instant,
    read: impl FnOnce(&mut dyn BufRead, &Mutex<T>) -> io::Result<()> + Send + 'static,
) -> Result<Output<T>, String> {
    let path = helper(name).ok_or_else(|| format!("no {name}"))?;
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| format!("{name} did not start"))?;
    let stdout = child.stdout.take().expect("a piped output");
    let (send, received) = mpsc::channel();
    let data = Arc::new(Mutex::new(T::default()));
    let shared = Arc::clone(&data);
    if std::thread::Builder::new()
        .spawn(move || {
            let mut stdout = BufReader::new(stdout.take(max));
            let result = read(&mut stdout, &shared);
            let _ = send.send(result.map(|()| stdout.get_ref().limit() == 0));
        })
        .is_err()
    {
        stop(child);
        return Err(format!("{name}'s output was not read"));
    }
    let (full, timed_out) =
        match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(full)) => (full, false),
            Err(mpsc::RecvTimeoutError::Timeout) => (false, true),
            _ => {
                stop(child);
                return Err(format!("{name}'s output was not read"));
            }
        };
    let data = std::mem::take(&mut *data.lock().unwrap_or_else(PoisonError::into_inner));
    let status = if full || timed_out {
        stop(child);
        None
    } else {
        wait_until(child, deadline)
    };
    Ok(Output { data, full, status })
}

/// How CHILD exits by DEADLINE; none if it is stopped then.
fn wait_until(mut child: Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            _ => {
                stop(child);
                return None;
            }
        }
    }
}

fn stop(mut child: Child) {
    let _ = child.kill();
    // A helper stuck in I/O may not exit immediately even after SIGKILL.
    // Reap it without making the report wait for it.
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

/// How a helper ended, in fixed words.
fn ended(status: Option<ExitStatus>) -> String {
    status.map_or_else(
        || format!("stopped at {}s", LIMIT.as_secs()),
        |status| status.to_string(),
    )
}

/// The unit this process is in, and its cgroup, from a cgroup v2 path:
/// the outermost, the runner's service rather than a scope inside it, and
/// for a user service its user manager, `user@UID.service`, the unit the
/// system manager knows.
fn own_unit(cgroup: &str) -> Option<(String, String)> {
    let path = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    let mut dir = String::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        dir = format!("{dir}/{part}");
        if UNIT_SUFFIXES.iter().any(|suffix| part.ends_with(suffix)) {
            return Some((part.to_owned(), dir));
        }
    }
    None
}

/// The unit's state, result and exit status, without its name, which is
/// not ours.
fn unit_state(unit: &str, deadline: Instant) -> String {
    let args = [
        "show",
        "--no-pager",
        "--property",
        UNIT_PROPERTIES,
        "--",
        unit,
    ];
    let text = match run_helper("systemctl", &args, UNIT_BYTES, deadline, |stdout, data| {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes)?;
        *data.lock().unwrap_or_else(PoisonError::into_inner) = bytes;
        Ok(())
    }) {
        Ok(out) if !out.full && out.status.is_some_and(|status| status.success()) => {
            String::from_utf8_lossy(&out.data).into_owned()
        }
        Ok(out) if out.full => return "outer system unit: not read, output cut short".to_owned(),
        Ok(out) if out.status.is_none() => {
            return "outer system unit: not read, systemctl did not end in time".to_owned();
        }
        Ok(out) => return format!("outer system unit: not read ({})", ended(out.status)),
        Err(why) => return format!("outer system unit: not read, {why}"),
    };
    let property = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
    };
    let known = |key, values: &[&'static str]| {
        property(key)
            .and_then(|value| values.iter().find(|known| **known == value))
            .copied()
            .unwrap_or(OTHER)
    };
    let status = property("ExecMainStatus")
        .and_then(|value| value.parse::<i32>().ok())
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    format!(
        "outer system unit: {}/{}, result {}, exit status {status}",
        known("ActiveState", ACTIVE_STATES),
        known("SubState", SUB_STATES),
        known("Result", RESULTS)
    )
}

/// The memory the cgroup at DIR uses, and its OOM events.
fn unit_memory(dir: &str) -> String {
    let read = |file: &str| std::fs::read_to_string(format!("{CGROUP_ROOT}{dir}/{file}")).ok();
    let bytes = |file| {
        mib(read(file)
            .and_then(|text| text.trim().parse::<u64>().ok())
            .map(|n| n / MIB))
    };
    let events = read("memory.events").unwrap_or_default();
    let event = |key: &str| {
        events
            .lines()
            .find_map(|line| {
                line.strip_prefix(key)?
                    .strip_prefix(' ')?
                    .parse::<u64>()
                    .ok()
            })
            .map_or_else(|| "unknown".to_owned(), |n| n.to_string())
    };
    format!(
        "outer system unit memory: {}, peak {}, OOM events {}, OOM kills {}",
        bytes("memory.current"),
        bytes("memory.peak"),
        event("oom"),
        event("oom_kill")
    )
}

fn host_memory(meminfo: &str) -> String {
    let kib = |key| mib(kib_field(meminfo, key).map(|n| n / KIB_PER_MIB));
    format!(
        "host memory: {} available of {}, swap free {}",
        kib("MemAvailable:"),
        kib("MemTotal:"),
        kib("SwapFree:")
    )
}

/// What the journal's entries say, as counted so far.
#[derive(Clone, Copy, Default)]
struct Journal {
    entries: usize,
    /// For each of `EVENTS`, how many, and the time of the newest in
    /// microseconds since the epoch.
    events: [(usize, Option<i64>); EVENT_KINDS],
}

impl Journal {
    /// Counts an entry, a line of `journalctl --output=json`.
    fn add(&mut self, line: &[u8]) {
        self.entries += 1;
        let Ok(entry) = serde_json::from_slice::<Value>(line) else {
            return;
        };
        // A binary message is an array of bytes: it is none of the kinds.
        let Some(message) = entry.get("MESSAGE").and_then(Value::as_str) else {
            return;
        };
        let time = entry
            .get("__REALTIME_TIMESTAMP")
            .and_then(Value::as_str)
            .and_then(|micros| micros.parse().ok());
        for ((_, pattern), (count, last)) in EVENTS.iter().zip(&mut self.events) {
            if pattern.is_match(message) {
                *count += 1;
                *last = (*last).max(time);
            }
        }
    }

    /// The report's lines of it, after a header that says what was read.
    fn lines(&self, header: String) -> Vec<String> {
        let mut lines = vec![header];
        for ((kind, _), (count, last)) in EVENTS.iter().zip(&self.events) {
            let last = last
                .and_then(chrono::DateTime::from_timestamp_micros)
                .map(|time| format!(", the last at {}", time.format("%Y-%m-%dT%H:%M:%SZ")))
                .unwrap_or_default();
            lines.push(format!("entries about {kind}: {count}{last}"));
        }
        lines
    }
}

/// The journal's entries of this boot, newest first, read until DEADLINE.
fn journal(deadline: Instant) -> Vec<String> {
    let entries = JOURNAL_ENTRIES.to_string();
    let args = [
        "--boot",
        "--reverse",
        "--no-pager",
        "--quiet",
        "--output=json",
        "--output-fields=MESSAGE",
        "--lines",
        &entries,
        "_UID=0",
        "+",
        "_TRANSPORT=kernel",
    ];
    let out = match run_helper(
        "journalctl",
        &args,
        JOURNAL_BYTES,
        deadline,
        |stdout, data| {
            let mut journal = Journal::default();
            let mut line = Vec::new();
            // A line cut at the deadline or JOURNAL_BYTES is not an entry.
            while stdout.read_until(b'\n', &mut line)? != 0 && line.ends_with(b"\n") {
                // Count entries as they arrive so there is nothing left to parse
                // at the deadline. Publish only the counts, not the journal text.
                journal.add(&line);
                *data.lock().unwrap_or_else(PoisonError::into_inner) = journal;
                line.clear();
            }
            Ok(())
        },
    ) {
        Ok(out) => out,
        Err(why) => return vec![format!("journal: not read, {why}")],
    };
    let journal = out.data;
    let succeeded = out.status.is_some_and(|status| status.success());
    let cut = if out.full {
        Some(format!("cut at {} MiB", JOURNAL_BYTES / MIB))
    } else if !succeeded && journal.entries > 0 {
        Some(format!("incomplete ({})", ended(out.status)))
    } else if journal.entries >= JOURNAL_ENTRIES {
        Some(format!("cut at {JOURNAL_ENTRIES} entries"))
    } else {
        None
    };
    if journal.entries == 0 {
        return vec![if succeeded {
            // A boot's journal has kernel entries: none is one not
            // visible to this user, which `journalctl` need not fail on.
            "journal: not read, no entries visible".to_owned()
        } else {
            format!("journal: not read ({})", ended(out.status))
        }];
    }
    let read = format!(
        "journal: {} root and kernel entries of this boot read, newest first",
        journal.entries
    );
    journal.lines(match cut {
        Some(cut) => format!("{read}, {cut}"),
        None => read,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_outermost_unit() {
        let cases = [
            (
                "0::/system.slice/actions.runner.example.service\n",
                Some((
                    "actions.runner.example.service",
                    "/system.slice/actions.runner.example.service",
                )),
            ),
            (
                "0::/system.slice/runner.service/run-x.scope\n",
                Some(("runner.service", "/system.slice/runner.service")),
            ),
            (
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Some((
                    "session-3.scope",
                    "/user.slice/user-1000.slice/session-3.scope",
                )),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/runner.service\n",
                Some((
                    "user@1000.service",
                    "/user.slice/user-1000.slice/user@1000.service",
                )),
            ),
            ("0::/\n", None),
            ("1:name=systemd:/x.service\n", None),
        ];
        for (cgroup, want) in cases {
            let got = own_unit(cgroup);
            let want = want.map(|(unit, dir)| (unit.to_owned(), dir.to_owned()));
            assert_eq!(got, want, "{cgroup}");
        }
    }
}

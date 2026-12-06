//! The opt-in resource sampler (`[session] sample-resources`): late in a
//! run, small numbered snapshots of what the agent and the host have
//! left, for the runs whose hosted runner is lost minutes after a budget
//! notice and that leave no step result (tracker#2056).
//!
//! From `FROM` into the session, every `EVERY`, it counts the agent's
//! processes (its process group's, and all of the user's) and their
//! resident memory, and reads the host's free memory and swap, its OOM
//! kills, its CPU pressure and the free space where the agent works and
//! where the run writes. Each snapshot is one line of the job's log,
//! which GitHub streams to an observer while the step runs, and is kept
//! in memory (`Samples`), which a run that ends packs into its transcript
//! as `resources.jsonl`. Nothing is written to or read back from a
//! directory the agent can write, which it could have replaced with a
//! link or a FIFO. Whether GitHub's archived log keeps the lines of a step whose
//! runner was lost is not established: an observer of the live log has
//! them either way. Only counts: no command line, path, address or
//! prompt.
//!
//! It publishes no artifact while the agent runs: the agent is the runner's
//! user and can read anything `run` holds, and a token for the artifact
//! service would let it write the job's caches too.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::process::Pid;
use serde::Serialize;
use tokio::time::{Instant, MissedTickBehavior};

/// In the transcript.
pub const RESOURCES_FILE: &str = "resources.jsonl";
/// The runs were lost 46 to 48 minutes into the agent's step.
const FROM: Duration = Duration::from_secs(40 * 60);
const EVERY: Duration = Duration::from_secs(2 * 60);
/// Minutes 40 to 360, the default job's: the file stays near 50 KiB.
const MAX_SNAPSHOTS: u32 = 160;
const PROC: &str = "/proc";
const KIB_PER_MIB: u64 = 1024;
const MIB: u64 = 1 << 20;

/// One snapshot. A value that could not be read is left out.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Snapshot {
    pub n: u32,
    pub minute: u64,
    /// In the agent's process group, and of the user overall: the agent is
    /// the runner's user, and a tool may leave the group.
    pub agent_processes: usize,
    pub user_processes: usize,
    /// The sum of the group's `VmRSS`: pages they share count once each.
    pub agent_rss_mib: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_available_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_free_mib: Option<u64>,
    /// The host's, since boot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kills: Option<u64>,
    /// `some avg10` and `avg60` of `/proc/pressure/cpu`, in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_some_avg10: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_some_avg60: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_free_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_free_mib: Option<u64>,
}

/// The snapshots taken so far, shared by the sampler and whoever writes
/// them out once the session is over.
#[derive(Clone, Debug, Default)]
pub struct Samples(Arc<Mutex<Vec<Snapshot>>>);

impl Samples {
    fn push(&self, snapshot: Snapshot) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(snapshot);
    }

    /// Them as JSON lines, for the transcript's packer to add as
    /// `RESOURCES_FILE`; none if there are none, as for a run that ended
    /// before the first. Never written to a file first: the agent can
    /// write where the transcript is staged.
    pub fn jsonl(&self) -> Option<Vec<u8>> {
        let snapshots = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if snapshots.is_empty() {
            return None;
        }
        let mut text = Vec::new();
        for snapshot in snapshots.iter() {
            // Numbers and options of them only: it cannot fail.
            serde_json::to_writer(&mut text, snapshot).ok()?;
            text.push(b'\n');
        }
        Some(text)
    }
}

/// What a sampler watches.
pub(super) struct Sampler {
    /// The agent's process group.
    pub group: Option<Pid>,
    /// Where the agent works.
    pub work: PathBuf,
    /// The session's output directory.
    pub out: PathBuf,
    /// Where each snapshot goes.
    pub samples: Samples,
}

impl Sampler {
    /// Samples from `FROM` after STARTED until `MAX_SNAPSHOTS`, or until
    /// the task is aborted, passing each line to LOG. A host too loaded to
    /// keep time delays the next snapshot rather than bunching them up.
    pub async fn run(self, started: Instant, log: impl Fn(&[String])) {
        let sampler = Arc::new(self);
        let mut tick = tokio::time::interval_at(started + FROM, EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        for n in 1..=MAX_SNAPSHOTS {
            tick.tick().await;
            let elapsed = started.elapsed();
            // Off the runtime: the scan of /proc and statvfs block, and
            // the session's stops must not wait on them.
            let sampler = sampler.clone();
            let lines = tokio::task::spawn_blocking(move || sampler.record(n, elapsed))
                .await
                .unwrap_or_else(|e| vec![format!("resources #{n}: {e}")]);
            log(&lines);
        }
    }

    /// Takes snapshot N, keeps it, and returns the lines for the log.
    fn record(&self, n: u32, elapsed: Duration) -> Vec<String> {
        let snapshot = self.take(n, elapsed);
        // Numbers and options of them only: it cannot fail.
        let json = serde_json::to_string(&snapshot).unwrap_or_default();
        let line = format!("resources #{n} at minute {}: {json}", snapshot.minute);
        self.samples.push(snapshot);
        vec![line]
    }

    fn take(&self, n: u32, elapsed: Duration) -> Snapshot {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let meminfo = read("/proc/meminfo");
        let pressure = cpu_pressure(&read("/proc/pressure/cpu"));
        let (agent_processes, user_processes, agent_rss_mib) = processes(self.group);
        Snapshot {
            n,
            minute: elapsed.as_secs() / 60,
            agent_processes,
            user_processes,
            agent_rss_mib,
            mem_available_mib: kib_field(&meminfo, "MemAvailable:").map(|k| k / KIB_PER_MIB),
            swap_free_mib: kib_field(&meminfo, "SwapFree:").map(|k| k / KIB_PER_MIB),
            oom_kills: vmstat_field(&read("/proc/vmstat"), "oom_kill"),
            cpu_some_avg10: pressure.map(|p| p.0),
            cpu_some_avg60: pressure.map(|p| p.1),
            work_free_mib: free_mib(&self.work),
            out_free_mib: free_mib(&self.out),
        }
    }
}

/// The processes of GROUP, those of this user, and GROUP's resident
/// memory. A process may be gone between reads; it is then not counted.
fn processes(group: Option<Pid>) -> (usize, usize, u64) {
    let uid = rustix::process::getuid().as_raw();
    let group = group.map(|g| g.as_raw_nonzero().get());
    let (mut agent, mut user, mut rss_kib) = (0, 0, 0);
    let Ok(entries) = std::fs::read_dir(PROC) else {
        return (0, 0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        if entry.metadata().is_ok_and(|m| m.uid() == uid) {
            user += 1;
        }
        let dir = entry.path();
        let in_group = std::fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|stat| stat_group(&stat))
            .is_some_and(|g| Some(g) == group);
        if in_group {
            agent += 1;
            let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
            rss_kib += kib_field(&status, "VmRSS:").unwrap_or(0);
        }
    }
    (agent, user, rss_kib / KIB_PER_MIB)
}

/// The process group in `/proc/PID/stat`: the third field after the
/// command, whose parentheses may hold anything.
fn stat_group(stat: &str) -> Option<i32> {
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(2)?.parse().ok()
}

/// A `KEY: N kB` line of `/proc/meminfo` or `/proc/PID/status`.
fn kib_field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn vmstat_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok()).flatten()
    })
}

/// `avg10` and `avg60` of the `some` line of a PSI file.
fn cpu_pressure(text: &str) -> Option<(f64, f64)> {
    let some = text.lines().find_map(|line| line.strip_prefix("some "))?;
    let avg = |key: &str| {
        some.split_whitespace()
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))?
            .parse()
            .ok()
    };
    Some((avg("avg10")?, avg("avg60")?))
}

fn free_mib(path: &Path) -> Option<u64> {
    let fs = rustix::fs::statvfs(path).ok()?;
    Some(fs.f_bavail.saturating_mul(fs.f_frsize) / MIB)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn parses_proc_files() {
        let meminfo = "MemTotal:       16384000 kB\nMemAvailable:    2097152 kB\nSwapFree: 0 kB\n";
        assert_eq!(kib_field(meminfo, "MemAvailable:"), Some(2_097_152));
        assert_eq!(kib_field(meminfo, "SwapFree:"), Some(0));
        assert_eq!(kib_field(meminfo, "Cached:"), None);
        let vmstat = "oom_kill_other 9\noom_kill 3\n";
        assert_eq!(vmstat_field(vmstat, "oom_kill"), Some(3));
        assert_eq!(vmstat_field("", "oom_kill"), None);
        let psi = "some avg10=12.50 avg60=3.00 avg300=1.00 total=99\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(cpu_pressure(psi), Some((12.5, 3.0)));
        assert_eq!(cpu_pressure("full avg10=1.00 avg60=1.00\n"), None);
        let cases = [
            ("42 (node) S 1 4242 4242 0 -1", Some(4242)),
            ("42 (a) b) c) R 1 7 7 0", Some(7)),
            ("42 (node", None),
        ];
        for (stat, want) in cases {
            assert_eq!(stat_group(stat), want, "{stat}");
        }
    }

    /// The first snapshot comes at `FROM`, then one every `EVERY`, each
    /// numbered in the log and the samples, and no more than `MAX_SNAPSHOTS`.
    #[tokio::test(start_paused = true)]
    async fn samples_late_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let samples = Samples::default();
        assert_eq!(samples.jsonl(), None);
        let sampler = Sampler {
            group: rustix::process::getpgrp().into(),
            work: dir.path().to_owned(),
            out: dir.path().to_owned(),
            samples: samples.clone(),
        };
        let lines = Mutex::new(Vec::new());
        let started = Instant::now();
        let run = sampler.run(started, |l: &[String]| {
            lines.lock().unwrap().extend_from_slice(l)
        });
        tokio::pin!(run);
        let pending = tokio::time::timeout(FROM - EVERY / 2, &mut run).await;
        assert!(pending.is_err() && lines.lock().unwrap().is_empty());
        tokio::time::timeout(EVERY, &mut run).await.unwrap_err();
        assert_eq!(lines.lock().unwrap().len(), 1);
        run.await;
        let lines = lines.lock().unwrap().clone();
        assert_eq!(lines.len(), MAX_SNAPSHOTS as usize);
        assert!(lines[0].starts_with("resources #1 at minute 40: {\"n\":1,"));
        assert!(lines[1].starts_with("resources #2 at minute 42: "));
        let file = String::from_utf8(samples.jsonl().unwrap()).unwrap();
        let first: serde_json::Value = serde_json::from_str(file.lines().next().unwrap()).unwrap();
        assert!(first["agent_processes"].as_u64().unwrap() >= 1);
        assert!(first["out_free_mib"].is_u64());
        assert_eq!(file.lines().count(), MAX_SNAPSHOTS as usize);
    }
}

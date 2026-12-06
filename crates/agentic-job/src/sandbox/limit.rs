//! `agentic-job sandbox limit`: run a command, the run action's `agentic-job
//! run`, under a memory limit, so that an agent whose processes run the host
//! out of memory is killed and the runner's own processes are not. A hosted
//! runner starved of memory stops answering GitHub, which ends the job with
//! no log and no artifacts: nothing says what happened.
//!
//! The command runs in a transient scope of the runner's user's systemd
//! manager, with `MemoryMax` a share of the host's memory and no swap.
//! `OOMPolicy=continue` has the kernel kill only the process it picks, the
//! largest, so that `run` can still hand back what the agent left. Inside
//! the scope, `sandbox limit-scope` checks that the kernel holds the limit
//! before the command starts, and counts its kills when it ends.
//!
//! While the command runs, free memory, free swap, load and the free space
//! of the filesystems named are sampled into the step's log and a file of
//! tab-separated values: numbers and the names given here, nothing of the
//! environment or of any process. When the command fails after the limit
//! killed one of its processes, or a filesystem filled up, an error
//! annotation names that; when it succeeds, a warning does.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tokio::signal::unix::{Signal, SignalKind, signal};

use super::preflight::meminfo_bytes;
use crate::exit::Exit;

/// The hidden command that runs inside the scope.
pub const SCOPE_COMMAND: &str = "limit-scope";

/// What makes the scope, in the runner's user's own systemd manager.
const SYSTEMD_RUN: &str = "systemd-run";

/// Where the user manager's bus is, which systemd-run needs.
const RUNTIME_DIR: &str = "XDG_RUNTIME_DIR";

const MEMINFO: &str = "/proc/meminfo";

const LOADAVG: &str = "/proc/loadavg";

const OWN_CGROUP: &str = "/proc/self/cgroup";

/// The cgroup2 hierarchy, where systemd mounts it.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The least and most of the host's memory the command may be given, in
/// percent: below, an agent cannot work; above, the runner has no room.
const MIN_PERCENT: u8 = 10;
const MAX_PERCENT: u8 = 95;

/// How often the filesystems are looked at for filling up, between the
/// samples that are logged: a run that fills one may free it before it ends.
const TICK: Duration = Duration::from_secs(5);

/// Most samples written to the file; at the default interval, days.
const MAX_SAMPLES: usize = 4096;

/// Most filesystems watched.
const MAX_DISKS: usize = 8;

/// A filesystem counts as full below this many free bytes, or below a
/// hundredth of its size where that is less.
const FULL_BELOW: u64 = 64 * MIB;

const MIB: u64 = 1024 * 1024;

/// What the step log's lines of this command start with.
const PREFIX: &str = "limit:";

/// The report's lines, written by `limit-scope` for `limit`.
const VERIFIED: &str = "verified";
const OOM_KILL: &str = "oom_kill";

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Percent of the host's memory the command's processes may use together, 10 to 95; they get no swap
    #[arg(long, value_parser = clap::value_parser!(u8).range(i64::from(MIN_PERCENT)..=i64::from(MAX_PERCENT)))]
    pub memory_max: u8,
    /// The file the samples are written to, as tab-separated values
    #[arg(long)]
    pub samples: PathBuf,
    /// A filesystem to sample and watch for filling up, as NAME=PATH
    #[arg(long = "disk", value_parser = Disk::parse)]
    pub disks: Vec<Disk>,
    /// Seconds between samples
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(10..=3600))]
    pub every: u64,
    /// The command and its arguments
    #[arg(last = true, required = true)]
    pub command: Vec<OsString>,
}

#[derive(Debug, clap::Args)]
pub struct ScopeArgs {
    /// The limit this process's cgroup must have, in bytes
    #[arg(long)]
    pub memory_max: u64,
    /// The file to say in that the limit holds and, at the end, how many processes it killed
    #[arg(long)]
    pub report: PathBuf,
    /// Leave XDG_RUNTIME_DIR out of the command's environment: `limit` set it for systemd-run alone
    #[arg(long)]
    pub drop_runtime_dir: bool,
    /// The command and its arguments
    #[arg(last = true, required = true)]
    pub command: Vec<OsString>,
}

/// A filesystem to watch, by the name the samples give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    name: String,
    path: PathBuf,
}

impl Disk {
    fn parse(value: &str) -> Result<Self, String> {
        let (name, path) = value
            .split_once('=')
            .ok_or_else(|| format!("{value:?} is not NAME=PATH"))?;
        let named = (1..=32).contains(&name.len())
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !named {
            return Err(format!(
                "{name:?} is not a name of 1 to 32 lowercase letters, digits and dashes"
            ));
        }
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(format!("{} is not an absolute path", path.display()));
        }
        Ok(Self {
            name: name.to_owned(),
            path,
        })
    }
}

/// Runs `args.command` in a memory-limited scope, sampling as it goes, and
/// returns its exit status.
pub fn run(args: &Args) -> Result<Exit> {
    ensure!(
        args.disks.len() <= MAX_DISKS,
        "at most {MAX_DISKS} filesystems can be watched"
    );
    let meminfo = std::fs::read_to_string(MEMINFO).with_context(|| format!("reading {MEMINFO}"))?;
    let total =
        meminfo_bytes(&meminfo, "MemTotal").with_context(|| format!("no MemTotal in {MEMINFO}"))?;
    let max = limit_bytes(total, args.memory_max);
    // A step need not have the variable: the hosted images set it in
    // /etc/environment, which secure-host empties.
    let given = std::env::var_os(RUNTIME_DIR).filter(|dir| !dir.is_empty());
    let runtime = given.clone().map_or_else(
        || PathBuf::from(format!("/run/user/{}", rustix::process::getuid().as_raw())),
        PathBuf::from,
    );
    // On the user manager's own small filesystem, not one the command may
    // fill.
    let report = tempfile::Builder::new()
        .prefix("agentic-job-limit-")
        .tempfile_in(&runtime)
        .with_context(|| {
            format!(
                "creating the scope's report in {}: is there a systemd manager for this user?",
                runtime.display()
            )
        })?;
    let exe = std::env::current_exe().context("finding this program")?;
    let mut command = tokio::process::Command::new(SYSTEMD_RUN);
    command
        .args(["--user", "--scope", "--quiet"])
        .arg(format!("--property=MemoryMax={max}"))
        .args([
            "--property=MemorySwapMax=0",
            "--property=OOMPolicy=continue",
        ])
        .arg("--")
        .arg(exe)
        .args(["sandbox", SCOPE_COMMAND, "--memory-max"])
        .arg(max.to_string())
        .arg("--report")
        .arg(report.path());
    if given.is_none() {
        command.env(RUNTIME_DIR, &runtime).arg("--drop-runtime-dir");
    }
    command.arg("--").args(&args.command);
    let mut sampler = Sampler::create(&args.samples, &args.disks, args.every)?;
    eprintln!(
        "{PREFIX} the command may use {} MiB, {}% of the host's memory, and no swap",
        max / MIB,
        args.memory_max
    );
    let status = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?
        .block_on(supervise(command, &mut sampler))?;
    sampler.sample();
    let code = exit_code(status);
    let report = Report::parse(&std::fs::read_to_string(report.path()).unwrap_or_default());
    for line in verdict(code, &report, &sampler.full(), args.memory_max, max) {
        println!("{line}");
    }
    // A host that gives no scope is not the agent failing: what `run`
    // exits with when its arguments or the host are wrong.
    if !report.verified {
        return Ok(Exit::Command(crate::exit::ERROR));
    }
    Ok(Exit::Command(code))
}

/// Inside the scope: checks that the kernel holds this process's cgroup
/// to MEMORY_MAX with no swap, runs the command, and reports how many
/// processes the limit killed.
pub fn scope(args: &ScopeArgs) -> Result<Exit> {
    let own =
        std::fs::read_to_string(OWN_CGROUP).with_context(|| format!("reading {OWN_CGROUP}"))?;
    let dir = cgroup_dir(&own)?;
    let read = |name: &str| {
        let file = dir.join(name);
        std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))
    };
    let found = read("memory.max")?;
    let found = found.trim();
    ensure!(
        found
            .parse::<u64>()
            .is_ok_and(|bytes| bytes > 0 && bytes <= args.memory_max),
        "the scope's memory.max is {found:?}, not the {} bytes asked for",
        args.memory_max
    );
    let swap = read("memory.swap.max")?;
    ensure!(
        swap.trim() == "0",
        "the scope's memory.swap.max is {:?}, not 0",
        swap.trim()
    );
    std::fs::write(&args.report, format!("{VERIFIED}\n"))
        .with_context(|| format!("writing {}", args.report.display()))?;
    let (program, rest) = args.command.split_first().context("no command")?;
    let mut command = tokio::process::Command::new(program);
    command.args(rest);
    if args.drop_runtime_dir {
        command.env_remove(RUNTIME_DIR);
    }
    let status = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?
        .block_on(wait(command))?;
    // Still the command's status if the count cannot be had: `limit` says so.
    match read("memory.events").map(|events| oom_kills(&events)) {
        Ok(Some(kills)) => {
            let written = std::fs::write(&args.report, format!("{VERIFIED}\n{OOM_KILL} {kills}\n"));
            if let Err(err) = written {
                eprintln!("{PREFIX} writing {}: {err}", args.report.display());
            }
        }
        Ok(None) => eprintln!("{PREFIX} no {OOM_KILL} in the scope's memory.events"),
        Err(err) => eprintln!("{PREFIX} {err:#}"),
    }
    Ok(Exit::Command(exit_code(status)))
}

/// PERCENT of TOTAL bytes.
fn limit_bytes(total: u64, percent: u8) -> u64 {
    total / 100 * u64::from(percent)
}

/// The cgroup directory of the process whose /proc/PID/cgroup is OWN: a
/// scope's, on cgroup2.
fn cgroup_dir(own: &str) -> Result<PathBuf> {
    let path = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("not in a cgroup2 hierarchy")?;
    let path = Path::new(path);
    ensure!(
        path.is_absolute()
            && !path.components().any(|c| c == Component::ParentDir)
            && path.extension().is_some_and(|ext| ext == "scope"),
        "not in a scope: {}",
        path.display()
    );
    Ok(Path::new(CGROUP_ROOT).join(path.strip_prefix("/")?))
}

/// The `oom_kill` count of a cgroup's memory.events.
fn oom_kills(events: &str) -> Option<u64> {
    events.lines().find_map(|line| {
        line.strip_prefix(OOM_KILL)?
            .strip_prefix(' ')?
            .trim()
            .parse()
            .ok()
    })
}

/// A status as a shell gives it: a signal's is 128 and its number.
fn exit_code(status: ExitStatus) -> u8 {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1)
}

/// The signals that ask a step to stop. Held here, a signal for the
/// step's process group, which the command gets too, no longer ends this
/// process first and leaves the command running unwaited for. They are
/// not passed on: `run` would get a group's signal twice, and a second
/// one while it finishes withdraws its results.
struct Signals([Signal; 3]);

impl Signals {
    fn new() -> Result<Self> {
        let listen = |kind| signal(kind).context("listening for signals");
        Ok(Self([
            listen(SignalKind::terminate())?,
            listen(SignalKind::interrupt())?,
            listen(SignalKind::hangup())?,
        ]))
    }

    async fn next(&mut self) {
        let [terminate, interrupt, hangup] = &mut self.0;
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
            _ = hangup.recv() => {}
        }
    }
}

/// Starts COMMAND and waits for it.
async fn wait(mut command: tokio::process::Command) -> Result<ExitStatus> {
    let mut signals = Signals::new()?;
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {:?}", command.as_std().get_program()))?;
    loop {
        tokio::select! {
            status = child.wait() => return status.context("waiting for the command"),
            () = signals.next() => {}
        }
    }
}

/// Starts COMMAND and waits for it, sampling meanwhile.
async fn supervise(
    mut command: tokio::process::Command,
    sampler: &mut Sampler,
) -> Result<ExitStatus> {
    let mut signals = Signals::new()?;
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {SYSTEMD_RUN}"))?;
    let mut tick = tokio::time::interval(TICK);
    loop {
        tokio::select! {
            status = child.wait() => return status.context("waiting for the command"),
            _ = tick.tick() => sampler.tick(),
            () = signals.next() => {}
        }
    }
}

/// What `limit-scope` reported.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    /// The kernel held the scope to the limit, and the command started.
    verified: bool,
    /// How many of the command's processes the limit killed, where known.
    oom_kills: Option<u64>,
}

impl Report {
    fn parse(text: &str) -> Self {
        let mut report = Self::default();
        for line in text.lines() {
            if line == VERIFIED {
                report.verified = true;
            } else if let Some(count) = line
                .strip_prefix(OOM_KILL)
                .and_then(|rest| rest.strip_prefix(' '))
            {
                report.oom_kills = count.parse().ok();
            }
        }
        report
    }
}

/// The annotations for a command that exited with CODE, after REPORT, the
/// filesystems that filled up being FULL. Each is one line of fixed words,
/// numbers and the names `--disk` admitted.
fn verdict(code: u8, report: &Report, full: &[(&str, u64)], percent: u8, max: u64) -> Vec<String> {
    if !report.verified {
        return vec![format!(
            "::error::the agent did not start: {SYSTEMD_RUN} gave it no memory-limited scope (exit state {code}; its message is above)"
        )];
    }
    let level = if code == 0 { "warning" } else { "error" };
    let mut lines = Vec::new();
    match report.oom_kills {
        Some(0) => {}
        Some(kills) => lines.push(format!(
            "::{level}::the agent's processes reached their memory limit of {} MiB ({percent}% of the host's memory): the kernel killed {kills} of them",
            max / MIB
        )),
        None => lines.push(format!(
            "::warning::whether the memory limit of {} MiB killed any of the agent's processes is not known",
            max / MIB
        )),
    }
    for (name, least) in full {
        lines.push(format!(
            "::{level}::the {name} filesystem filled up while the agent ran ({} MiB free at the least)",
            least / MIB
        ));
    }
    lines
}

/// Whether a filesystem with AVAILABLE of TOTAL bytes free is full.
fn is_full(available: u64, total: u64) -> bool {
    available < FULL_BELOW.min(total / 100)
}

/// One sample of the host, each number where it could be read.
#[derive(Debug, PartialEq)]
struct Sample {
    mem_available: Option<u64>,
    swap_free: Option<u64>,
    load: Option<[f64; 3]>,
    /// Each disk's free and total bytes.
    disks: Vec<Option<(u64, u64)>>,
}

impl Sample {
    fn take(disks: &[Disk]) -> Self {
        let meminfo = std::fs::read_to_string(MEMINFO).unwrap_or_default();
        let loadavg = std::fs::read_to_string(LOADAVG).unwrap_or_default();
        let disks = disks
            .iter()
            .map(|disk| {
                rustix::fs::statvfs(&disk.path).ok().map(|stat| {
                    (
                        stat.f_bavail.saturating_mul(stat.f_frsize),
                        stat.f_blocks.saturating_mul(stat.f_frsize),
                    )
                })
            })
            .collect();
        Self::from_parts(&meminfo, &loadavg, disks)
    }

    fn from_parts(meminfo: &str, loadavg: &str, disks: Vec<Option<(u64, u64)>>) -> Self {
        let mut loads = loadavg
            .split_whitespace()
            .map(|load| load.parse::<f64>().ok().filter(|load| load.is_finite()));
        let load = match (loads.next(), loads.next(), loads.next()) {
            (Some(Some(one)), Some(Some(five)), Some(Some(fifteen))) => Some([one, five, fifteen]),
            _ => None,
        };
        Self {
            mem_available: meminfo_bytes(meminfo, "MemAvailable"),
            swap_free: meminfo_bytes(meminfo, "SwapFree"),
            load,
            disks,
        }
    }

    /// The values, in the order of [`header`], unknown ones empty.
    fn values(&self) -> Vec<String> {
        let mib = |bytes: Option<u64>| {
            bytes
                .map(|bytes| (bytes / MIB).to_string())
                .unwrap_or_default()
        };
        let mut values = vec![mib(self.mem_available), mib(self.swap_free)];
        for i in 0..3 {
            values.push(
                self.load
                    .map(|load| format!("{:.2}", load[i]))
                    .unwrap_or_default(),
            );
        }
        values.extend(
            self.disks
                .iter()
                .map(|disk| mib(disk.map(|(free, _)| free))),
        );
        values
    }
}

/// The column names of the samples file, after `time`.
fn header(disks: &[Disk]) -> Vec<String> {
    [
        "mem_available_mib",
        "swap_free_mib",
        "load1",
        "load5",
        "load15",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(disks.iter().map(|disk| format!("{}_free_mib", disk.name)))
    .collect()
}

/// Takes samples, logs every so often, and remembers the least free
/// space each filesystem had.
struct Sampler {
    disks: Vec<Disk>,
    header: Vec<String>,
    file: Option<File>,
    written: usize,
    every: Duration,
    next: Instant,
    /// The least free bytes each disk had, and whether that was full.
    least: Vec<Option<(u64, bool)>>,
}

impl Sampler {
    fn create(path: &Path, disks: &[Disk], every: u64) -> Result<Self> {
        let header = header(disks);
        let mut file =
            File::create(path).with_context(|| format!("creating {}", path.display()))?;
        writeln!(file, "time\t{}", header.join("\t"))
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(Self {
            disks: disks.to_vec(),
            header,
            file: Some(file),
            written: 0,
            every: Duration::from_secs(every),
            next: Instant::now(),
            least: vec![None; disks.len()],
        })
    }

    /// Takes a sample, and logs it when one is due.
    fn tick(&mut self) {
        let sample = self.watch();
        if Instant::now() >= self.next {
            self.log(&sample);
        }
    }

    /// Takes a sample and logs it.
    fn sample(&mut self) {
        let sample = self.watch();
        self.log(&sample);
    }

    fn watch(&mut self) -> Sample {
        let sample = Sample::take(&self.disks);
        for (least, disk) in self.least.iter_mut().zip(&sample.disks) {
            if let Some((free, total)) = *disk {
                let full = is_full(free, total);
                *least = Some(match *least {
                    Some((before, was)) if before <= free => (before, was || full),
                    Some((_, was)) => (free, was || full),
                    None => (free, full),
                });
            }
        }
        sample
    }

    fn log(&mut self, sample: &Sample) {
        self.next = Instant::now() + self.every;
        let time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let values = sample.values();
        let pairs: Vec<String> = self
            .header
            .iter()
            .zip(&values)
            .map(|(name, value)| format!("{name}={}", if value.is_empty() { "?" } else { value }))
            .collect();
        eprintln!("{PREFIX} {time} {}", pairs.join(" "));
        if self.written >= MAX_SAMPLES {
            return;
        }
        self.written += 1;
        if let Some(file) = &mut self.file
            && let Err(err) = writeln!(file, "{time}\t{}", values.join("\t"))
        {
            // A full disk may be what is being sampled: log on without it.
            eprintln!("{PREFIX} no more samples written to the file: {err}");
            self.file = None;
        }
    }

    /// The filesystems that were full at some sample, with the least free
    /// space each had: each filesystem once, by the first name given for
    /// it, as the workspace and the temporary directories often share one.
    fn full(&self) -> Vec<(&str, u64)> {
        let mut seen = Vec::new();
        self.disks
            .iter()
            .zip(&self.least)
            .filter_map(|(disk, least)| match least {
                Some((free, true)) => {
                    let device = rustix::fs::stat(&disk.path).ok().map(|stat| stat.st_dev);
                    if device.is_some() && seen.contains(&device) {
                        return None;
                    }
                    seen.push(device);
                    Some((disk.name.as_str(), *free))
                }
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disks_are_named_absolute_paths() {
        for (value, want) in [
            (
                "workspace=/home/runner/work",
                Ok(("workspace", "/home/runner/work")),
            ),
            ("tmp=/tmp", Ok(("tmp", "/tmp"))),
            ("a-1=/", Ok(("a-1", "/"))),
            ("tmp=relative", Err("not an absolute path")),
            ("tmp=", Err("not an absolute path")),
            ("=/tmp", Err("not a name")),
            ("Tmp=/tmp", Err("not a name")),
            ("1tmp=/tmp", Err("not a name")),
            ("t mp=/tmp", Err("not a name")),
            ("t::error::=/tmp", Err("not a name")),
            (&format!("{}=/tmp", "a".repeat(33)), Err("not a name")),
            ("/tmp", Err("not NAME=PATH")),
        ] {
            let got = Disk::parse(value);
            match want {
                Ok((name, path)) => assert_eq!(
                    got,
                    Ok(Disk {
                        name: name.to_owned(),
                        path: path.into()
                    }),
                    "{value}"
                ),
                Err(why) => assert!(got.unwrap_err().contains(why), "{value}"),
            }
        }
    }

    #[test]
    fn the_limit_is_a_share_of_the_host() {
        assert_eq!(limit_bytes(16 << 30, 85), (16 << 30) / 100 * 85);
        assert_eq!(limit_bytes(u64::MAX, 95), u64::MAX / 100 * 95);
        assert_eq!(limit_bytes(0, 50), 0);
    }

    #[test]
    fn only_a_scope_on_cgroup2_is_taken() {
        assert_eq!(
            cgroup_dir("0::/user.slice/user-1001.slice/user@1001.service/app.slice/run-r1.scope\n")
                .unwrap(),
            Path::new(
                "/sys/fs/cgroup/user.slice/user-1001.slice/user@1001.service/app.slice/run-r1.scope"
            )
        );
        for own in [
            "",
            "0::/system.slice/hosted-compute-agent.service\n",
            "0::/user.slice/../run-r1.scope\n",
            "0::run-r1.scope\n",
            "1:memory:/run-r1.scope\n",
        ] {
            assert!(cgroup_dir(own).is_err(), "{own:?}");
        }
    }

    #[test]
    fn kills_are_read_from_memory_events() {
        let events = "low 0\nhigh 0\nmax 12\noom 2\noom_kill 1\noom_group_kill 0\n";
        assert_eq!(oom_kills(events), Some(1));
        assert_eq!(oom_kills("oom 2\noom_group_kill 3\n"), None);
        assert_eq!(oom_kills(""), None);
    }

    #[test]
    fn statuses_are_as_a_shell_gives_them() {
        for (raw, want) in [
            (0, 0),
            (1 << 8, 1),
            (3 << 8, 3),
            (124 << 8, 124),
            (9, 137),
            (15, 143),
        ] {
            assert_eq!(exit_code(ExitStatus::from_raw(raw)), want, "{raw}");
        }
    }

    #[test]
    fn the_report_says_what_the_scope_found() {
        for (text, verified, oom_kills) in [
            ("", false, None),
            ("verified\n", true, None),
            ("verified\noom_kill 0\n", true, Some(0)),
            ("verified\noom_kill 3\n", true, Some(3)),
            ("verified\noom_kill lots\n", true, None),
            ("oom_kill 3\n", false, Some(3)),
        ] {
            assert_eq!(
                Report::parse(text),
                Report {
                    verified,
                    oom_kills
                },
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_verdict_names_the_cause() {
        let max = 1024 * MIB;
        let report = |oom_kills| Report {
            verified: true,
            oom_kills,
        };
        type Full<'a> = &'a [(&'a str, u64)];
        let cases: &[(u8, Report, Full, &[&str])] = &[
            (0, report(Some(0)), &[], &[]),
            (1, report(Some(0)), &[], &[]),
            (
                137,
                report(Some(2)),
                &[],
                &[
                    "::error::the agent's processes reached their memory limit of 1024 MiB (85% of the host's memory): the kernel killed 2 of them",
                ],
            ),
            (
                0,
                report(Some(1)),
                &[],
                &[
                    "::warning::the agent's processes reached their memory limit of 1024 MiB (85% of the host's memory): the kernel killed 1 of them",
                ],
            ),
            (
                1,
                report(Some(0)),
                &[("tmp", 0)],
                &[
                    "::error::the tmp filesystem filled up while the agent ran (0 MiB free at the least)",
                ],
            ),
            (
                1,
                report(None),
                &[("workspace", 3 * MIB)],
                &[
                    "::warning::whether the memory limit of 1024 MiB killed any of the agent's processes is not known",
                    "::error::the workspace filesystem filled up while the agent ran (3 MiB free at the least)",
                ],
            ),
            (
                1,
                Report::default(),
                &[("tmp", 0)],
                &[
                    "::error::the agent did not start: systemd-run gave it no memory-limited scope (exit state 1; its message is above)",
                ],
            ),
        ];
        for (code, report, full, want) in cases {
            assert_eq!(
                verdict(*code, report, full, 85, max),
                *want,
                "{code} {report:?} {full:?}"
            );
        }
    }

    #[test]
    fn full_is_little_left_for_the_size() {
        for (available, total, full) in [
            (0, 16 * MIB, true),
            (100 * 1024, 16 * MIB, true),
            (200 * 1024, 16 * MIB, false),
            (63 * MIB, 145 << 30, true),
            (65 * MIB, 145 << 30, false),
            (0, 0, false),
        ] {
            assert_eq!(is_full(available, total), full, "{available} of {total}");
        }
    }

    #[test]
    fn samples_keep_only_numbers() {
        let meminfo =
            "MemTotal: 16000000 kB\nMemAvailable:  2097152 kB\nSwapFree: 0 kB\nSwapFreeX: 9 kB\n";
        let disks = vec![
            Disk::parse("workspace=/w").unwrap(),
            Disk::parse("tmp=/tmp").unwrap(),
        ];
        let sample = Sample::from_parts(
            meminfo,
            "1.50 0.75 0.25 2/345 6789\n",
            vec![Some((5 * MIB, 10 * MIB)), None],
        );
        assert_eq!(
            header(&disks),
            [
                "mem_available_mib",
                "swap_free_mib",
                "load1",
                "load5",
                "load15",
                "workspace_free_mib",
                "tmp_free_mib"
            ]
        );
        assert_eq!(
            sample.values(),
            ["2048", "0", "1.50", "0.75", "0.25", "5", ""]
        );
        let unknown = Sample::from_parts("", "1.0 nan\n", vec![]);
        assert_eq!(unknown.values(), ["", "", "", "", ""]);
    }

    #[test]
    fn the_least_free_space_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let samples = dir.path().join("samples.tsv");
        // Two names for one filesystem.
        let disks = ["here", "there"]
            .map(|name| Disk::parse(&format!("{name}={}", dir.path().display())).unwrap());
        let mut sampler = Sampler::create(&samples, &disks, 10).unwrap();
        sampler.tick();
        sampler.sample();
        assert!(sampler.least[0].is_some());
        // A test machine's filesystem with room to spare.
        assert_eq!(sampler.full(), []);
        sampler.least = vec![Some((0, true)); 2];
        sampler.watch();
        assert_eq!(sampler.full(), [("here", 0)]);
        let text = std::fs::read_to_string(&samples).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines[0],
            "time\tmem_available_mib\tswap_free_mib\tload1\tload5\tload15\there_free_mib\tthere_free_mib"
        );
        // The first tick and the last sample are logged; the second
        // sample within the interval is not.
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[1..].iter().all(|line| line.split('\t').count() == 8),
            "{text}"
        );
    }
}

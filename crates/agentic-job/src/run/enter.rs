//! What `run` does as the agent: one command at a time as the runner's
//! own user, the only agent user since agentic-job#2989, through
//! `env -i` in the home `run --runner-home` gives, with the variables
//! `[host] env` adds. The job is the unit of trust
//! (secure-host/README.md): the agent can read whatever the
//! runner's user can anyway.
//!
//! This adds what `run` needs on top: a limit on what a command may
//! write back, since the agent's files are read through it; the same
//! command line as a wrapper for the session, which appends the agent to
//! it; and commands that inherit none of the job's own settings.
//!
//! `run` reads and writes the agent's files only through this, which
//! keeps `run`'s own variables out of what the agent's commands get.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use anyhow::{Context, Result, bail, ensure};

use crate::config::Config;
use crate::sandbox::root::Root;
use crate::session::Launch;

/// How much of a command's standard error is kept, for an error message.
const MAX_STDERR_BYTES: u64 = 64 << 10;
/// What clears the environment of a command run as this process's own
/// user, and moves it to its directory.
const ENV: &str = "env";
const LANG: &str = "C.UTF-8";
/// The agent's home: private to the runner's user.
const OWN_HOME_MODE: u32 = 0o700;

/// The agent: this process's own user, in its own home, with `env`
/// (`NAME=VALUE`) and nothing else of this process's environment. No uid
/// is between the agent and `run`: the agent can read what `run` holds,
/// and reading its files this way only keeps `run`'s own variables out.
#[derive(Debug, Clone)]
pub struct Sandbox {
    pub user: String,
    pub uid: u32,
    pub home: PathBuf,
    env: Vec<String>,
}

/// What a command run in the sandbox left.
#[derive(Debug)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.status.success()
    }

    /// Standard output as text, without the newline at its end.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim_end().to_owned()
    }

    /// The command's own words on why it failed, on one line.
    pub fn error(&self) -> String {
        let stderr = String::from_utf8_lossy(&self.stderr);
        format!("{}: {}", self.status, one_line(stderr.trim()))
    }
}

/// TEXT on one line and without control characters: what a repository or
/// the agent wrote must not act as a command to the CI system's log.
/// Both of the runner's command syntaxes are broken up: the runner only
/// reads them at the start of a line, but mid-line too, as defense in depth.
pub fn one_line(text: &str) -> String {
    crate::workflow_commands::escaped(
        &text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>(),
    )
}

/// Runs one command at a time and gives back what it wrote: the way
/// `run` reads the agent's files and its checkout.
pub trait Runner {
    /// Runs ARGV with INPUT on its standard input; its standard output
    /// may be at most MAX_OUTPUT bytes.
    fn run(&self, argv: &[&str], input: &[u8], max_output: usize) -> Result<Output>;
}

impl Runner for Sandbox {
    fn run(&self, argv: &[&str], input: &[u8], max_output: usize) -> Result<Output> {
        Sandbox::run(self, argv, input, max_output)
    }
}

/// Runs commands as this process's own user, with its environment. For
/// tests of what `run` does with a checkout: a run itself reads the
/// agent's files only through [`Sandbox`].
#[derive(Debug, Clone, Copy)]
pub struct Unconfined;

impl Runner for Unconfined {
    fn run(&self, argv: &[&str], input: &[u8], max_output: usize) -> Result<Output> {
        let argv: Vec<String> = argv.iter().map(|&arg| arg.to_owned()).collect();
        over_sockets(&argv, input, max_output)
    }
}

impl Sandbox {
    /// This process's own user, with HOME, which is made private to it,
    /// as the agent's home. Commands get the variables `[host] env` of
    /// CONFIG sets over a fixed language, PATH and the user's names. On a
    /// prepared managed host, the full CLI precedes even a configured PATH.
    pub fn own(config: &Config, home: &Path) -> Result<Self> {
        let user = crate::sandbox::host::User::current()?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(OWN_HOME_MODE)
            .create(home)
            .with_context(|| format!("creating {}", home.display()))?;
        // The mode by itself, not by the umask, and of a directory that
        // was there already.
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(OWN_HOME_MODE))
            .with_context(|| format!("making {} private", home.display()))?;
        let home = home
            .canonicalize()
            .with_context(|| format!("resolving {}", home.display()))?;
        let home_text = home.to_str().context("the agent's home is not UTF-8")?;
        let fixed = [
            ("LANG", LANG),
            ("PATH", &crate::sandbox::host::PATH_DIRS.join(":")),
            ("HOME", home_text),
            ("USER", &user.name),
            ("LOGNAME", &user.name),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        // Under `egress.write-policy` the agent's HTTPS goes through the
        // proxy, which ends TLS with its per-job authority. The system's
        // store has it (curl, git, OpenSSL); Node and Python's requests
        // read only these, which the step's environment got from the
        // action's GITHUB_ENV and `env -i` would drop.
        let ca = crate::sandbox::egress::runner_ca_vars()
            .into_iter()
            .filter(|_| {
                config.egress.write_policy
                    && config.sandbox.isolation != crate::config::Isolation::External
            })
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let mut env: std::collections::BTreeMap<String, String> = fixed
            .into_iter()
            .chain(ca)
            .chain(config.sandbox.env.clone())
            .collect();
        // `sandbox prepare` installed the policy binary as the helper.
        // The image keeps that copy on a prepared host but installs its
        // host-only alias in /usr/local/bin. On other hosts the helper
        // may be stale or host-only; leave their command search unchanged.
        if config.sandbox.prepared.is_some()
            && config.sandbox.isolation != crate::config::Isolation::External
        {
            let helper_dir = Path::new(crate::sandbox::setup::SELF_COPY)
                .parent()
                .and_then(Path::to_str)
                .context("finding the prepared helper's directory")?;
            let path = &env["PATH"];
            env.insert("PATH".to_owned(), format!("{helper_dir}:{path}"));
        }
        // After the agent, the next check probes.
        crate::sandbox::check::forget_passed()?;
        Ok(Self {
            user: user.name,
            uid: user.uid,
            home,
            env: env
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect(),
        })
    }

    /// Gives the agent's commands NAME=VALUE, or no NAME for no VALUE,
    /// over any `[host] env` of that name.
    pub fn set_var(&mut self, name: &str, value: Option<&str>) {
        let prefix = format!("{name}=");
        self.env.retain(|var| !var.starts_with(&prefix));
        self.env
            .extend(value.map(|value| format!("{prefix}{value}")));
    }

    /// How root is had for what a run needs of it.
    pub fn root(&self) -> Root {
        Root::detect()
    }

    /// The command line that runs what is appended to it as the agent,
    /// in CWD: for the session, which appends the agent's own.
    pub fn wrapper(&self, cwd: &Path) -> Result<Vec<String>> {
        let cwd = cwd.to_str().context("the directory is not UTF-8")?;
        Ok([ENV, "-i", "-C", cwd]
            .into_iter()
            .map(str::to_owned)
            .chain(self.env.iter().cloned())
            .collect())
    }

    /// How the session starts the agent, in the home. `env` takes the last
    /// assignment, so an explicit identity overrides the host's entries.
    pub fn launch(&self, identity: impl IntoIterator<Item = String>) -> Result<Launch> {
        // The agent works where the session tells it to; the wrapper only
        // needs somewhere that exists.
        let mut wrapper = self.wrapper(&self.home)?;
        wrapper.extend(identity);
        Ok(Launch::Own { wrapper })
    }

    /// Runs ARGV as the agent in its home, with INPUT on its
    /// standard input, and returns what it wrote, of which standard
    /// output may be at most MAX_OUTPUT bytes.
    pub fn run(&self, argv: &[&str], input: &[u8], max_output: usize) -> Result<Output> {
        let mut command = self.wrapper(&self.home)?;
        command.extend(argv.iter().map(|&arg| arg.to_owned()));
        let what = argv.first().copied().unwrap_or_default();
        over_sockets(&command, input, max_output)
            .with_context(|| format!("running {what} as {}", self.user))
    }

    /// As [`Sandbox::run`], and an error if the command fails.
    pub fn checked(&self, argv: &[&str], input: &[u8], max_output: usize) -> Result<Output> {
        let out = self.run(argv, input, max_output)?;
        ensure!(
            out.success(),
            "{} as {} failed ({})",
            argv.first().copied().unwrap_or_default(),
            self.user,
            out.error()
        );
        Ok(out)
    }
}

/// A command that gets none of this process's variables that nothing it
/// starts may inherit: the job's identity-token request among them.
/// Everything `run` starts is made with this, also what runs as the
/// runner's user or as root and holds those already.
pub fn command(program: &str) -> Command {
    // By the session's own list too, whether or not `main` has given it
    // to secure-host's `bare` yet.
    let mut command = crate::sandbox::host::bare(program);
    for name in crate::session::process::inherited_settings() {
        command.env_remove(name);
    }
    command
}

/// A connected pair: this process's end, and the one the child inherits.
fn socket_pair() -> std::io::Result<(UnixStream, OwnedFd)> {
    let (ours, theirs) = UnixStream::pair()?;
    Ok((ours, theirs.into()))
}

/// Runs ARGV with its standard streams on sockets, not pipes, as
/// `session::process::spawn` starts the agent.
fn over_sockets(argv: &[String], input: &[u8], max_output: usize) -> Result<Output> {
    let (program, args) = argv.split_first().context("the command is empty")?;
    let (mut stdin, child_stdin) = socket_pair()?;
    let (stdout, child_stdout) = socket_pair()?;
    let (mut stderr, child_stderr) = socket_pair()?;
    let mut child = {
        let mut command = command(program);
        command
            .args(args)
            .stdin(Stdio::from(child_stdin))
            .stdout(Stdio::from(child_stdout))
            .stderr(Stdio::from(child_stderr));
        // The command owns the child's ends until it is dropped, at the
        // end of this block: kept longer, reading would never end.
        command
            .spawn()
            .with_context(|| format!("starting {program}"))?
    };
    let limit = u64::try_from(max_output)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let (out, err) = std::thread::scope(|scope| {
        scope.spawn(move || {
            // A command that does not read its input closes it early.
            let _ = stdin.write_all(input);
        });
        let err = scope.spawn(move || {
            // The start of it is kept; the rest is read and dropped, so
            // that the command is never left waiting to write.
            let mut err = Vec::new();
            let _ = Read::by_ref(&mut stderr)
                .take(MAX_STDERR_BYTES)
                .read_to_end(&mut err);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            err
        });
        let mut out = Vec::new();
        let read = stdout.take(limit).read_to_end(&mut out);
        if out.len() > max_output {
            // Whatever writes this much is not waited for.
            let _ = child.kill();
        }
        (read.map(|_| out), err.join().unwrap_or_default())
    });
    let status = child.wait().context("waiting for the command")?;
    let stdout = out.context("reading the command's output")?;
    if stdout.len() > max_output {
        bail!("it wrote more than {max_output} bytes");
    }
    Ok(Output {
        status,
        stdout,
        stderr: err,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn commands_run_over_sockets() {
        let out = over_sockets(
            &argv(&[
                "sh",
                "-c",
                "test -S /dev/stdin && test -S /dev/stdout && cat && echo oops >&2 && exit 3",
            ]),
            b"hello",
            16,
        )
        .unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.status.code(), Some(3));
        assert!(out.error().ends_with(": oops"), "{}", out.error());
        // Input nobody reads, and output past the cap.
        let out = over_sockets(&argv(&["true"]), &vec![b'x'; 1 << 20], 16).unwrap();
        assert!(out.success());
        let err = over_sockets(&argv(&["sh", "-c", "yes | head -c 100000"]), b"", 16).unwrap_err();
        assert!(format!("{err:#}").contains("more than 16 bytes"), "{err:#}");
        assert!(over_sockets(&[], b"", 16).is_err());
        // More standard error than is kept does not stall the command.
        let noisy = "head -c 300000 /dev/zero | tr '\\0' e >&2; echo done";
        let out = over_sockets(&argv(&["sh", "-c", noisy]), b"", 16).unwrap();
        assert_eq!(out.stdout, b"done\n");
        assert_eq!(u64::try_from(out.stderr.len()).unwrap(), MAX_STDERR_BYTES);
    }

    /// Commands are this user's, in a private home, with the fixed
    /// variables and the configuration's over them, and nothing of this
    /// process's own.
    #[test]
    fn the_own_way_in_clears_the_environment() {
        let dir = std::env::temp_dir().join(format!("agentic-job-own-{}", std::process::id()));
        let home = dir.join("home");
        let config =
            Config::parse("[host]\nenv = { LANG = \"en_US.UTF-8\", X = \"1\" }\n").unwrap();
        let sandbox = Sandbox::own(&config, &home).unwrap();
        assert!(matches!(sandbox.launch([]).unwrap(), Launch::Own { .. }));
        let home = home.canonicalize().unwrap();
        assert_eq!(sandbox.home, home);
        let mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, OWN_HOME_MODE);
        let wrapper = sandbox.wrapper(Path::new("/somewhere")).unwrap();
        assert_eq!(wrapper[..4], argv(&[ENV, "-i", "-C", "/somewhere"]));
        let out = sandbox.checked(&["env"], b"", 1 << 16).unwrap().text();
        let mut got: Vec<&str> = out
            .lines()
            .filter(|line| !line.starts_with("PWD="))
            .collect();
        got.sort_unstable();
        let user = crate::sandbox::host::User::current().unwrap().name;
        let want = [
            format!("HOME={}", home.display()),
            "LANG=en_US.UTF-8".to_owned(),
            format!("LOGNAME={user}"),
            format!("PATH={}", crate::sandbox::host::PATH_DIRS.join(":")),
            format!("USER={user}"),
            "X=1".to_owned(),
        ];
        assert_eq!(got, want);
        let pwd = sandbox.checked(&["pwd"], b"", 1 << 10).unwrap().text();
        assert_eq!(Path::new(&pwd), home);
        // Under egress.write-policy, the proxy's authority for Node and
        // Python too, and still nothing of this process's own.
        let config = Config::parse("[egress]\nwrite-policy = true\n").unwrap();
        let sandbox = Sandbox::own(&config, &home).unwrap();
        let out = sandbox.checked(&["env"], b"", 1 << 16).unwrap().text();
        let ca: Vec<&str> = out.lines().filter(|line| line.contains("CA_")).collect();
        assert_eq!(
            ca,
            [
                "NODE_EXTRA_CA_CERTS=/etc/egress-proxy/ca.pem",
                "REQUESTS_CA_BUNDLE=/etc/egress-proxy/ca-bundle.pem"
            ]
        );
        // The five fixed ones (HOME, LANG, LOGNAME, PATH, USER) and these.
        assert_eq!(
            out.lines().filter(|line| !line.starts_with("PWD=")).count(),
            5 + ca.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_prepared_managed_hosts_prefer_the_full_cli() {
        let home = tempfile::tempdir().unwrap();
        for (host, prepared, prefix) in [
            ("", "[host.prepared]", "/usr/local/libexec:"),
            ("", "", ""),
            ("isolation = 'external'", "[host.prepared]", ""),
        ] {
            for path in [None, Some("/opt/tools:/usr/local/bin:/usr/bin:/bin")] {
                let env = path.map_or_else(String::new, |path| format!("env.PATH = '{path}'"));
                let config = Config::parse(&format!("[host]\n{host}\n{env}\n{prepared}")).unwrap();
                let sandbox = Sandbox::own(&config, home.path()).unwrap();
                let path = path.unwrap_or("/usr/local/bin:/usr/bin:/bin");
                assert!(sandbox.env.contains(&format!("PATH={prefix}{path}")));
            }
        }
    }

    #[test]
    fn log_lines_stay_one_line() {
        assert_eq!(one_line("a\nb\r::error::c\x1b[0m"), "a b : :error: :c [0m");
        // The form the runner acts on in the middle of a line.
        assert_eq!(
            one_line("x ##[error]y ##[group]"),
            "x ## [error]y ## [group]"
        );
    }
}

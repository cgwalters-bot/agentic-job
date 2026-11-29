//! `secure-host setup` and `agentic-job sandbox setup`: harden the
//! runner's own user, the only one an agent runs as, and close its routes
//! to credentials and root.
//! Run as root, once, on a machine that is thrown away after the job. It
//! creates no other user: the second, sandbox user went with
//! agentic-job#2989, and the runner's user is the agent's.
//!
//! The rest closes what runner images leave open to every local user.
//!
//! Setup is the last thing that runs as root with the runner's user's own
//! sudo. It ends by taking that away ([`lock_runner`]): every step after
//! it, the supervisor (`sandbox check`, `run`) and the job's own, runs as
//! an unprivileged user that has root do only what the helper allows
//! ([`crate::helper`]). cgwalters-forge/actions's secure-host/docs/setup.md
//! says what that closes, and its probes.md how the probes prove it.
//!
//! What the program built on this crate adds (agentic-job's agents and
//! managed settings) comes in through [`Program`], at fixed points of
//! [`run`]'s order; or the program does it in a root step of its own
//! before, and the file says so ([`config::Prepared`]), as before the
//! secure-host binary's setup ([`run_host`]), which reads no program's
//! tables.

use std::fs;
use std::io::{ErrorKind, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::Mode;

use crate::config::{self, HostFile, Sandbox};
use crate::host::{self, User};
use crate::network::{self, Direct};
use crate::{egress, helper, worker_diagnostics};

mod privileged_binaries;
pub mod resolved;

/// What setup takes from the program's configuration file, which the
/// program read and checked before setup changes anything.
pub struct Plan<P> {
    /// The file as written, which setup installs ([`config::ROOT_COPY`]).
    pub text: String,
    pub program: P,
    /// Where the runner's user connects without the egress proxy under
    /// `egress.write-policy`.
    pub direct: Vec<Direct>,
    /// What the egress proxy refuses whatever its policy says.
    pub refused: Vec<(String, u16)>,
    /// A port a later step serves on the tailnet: setup writes where
    /// ([`SERVE_ENDPOINT`]).
    pub served_port: Option<u16>,
    /// `[setup] packages`: names for the host's package manager.
    pub packages: Vec<String>,
}

/// The program's own stages, each at a fixed point of setup. Each that
/// is timed times itself ([`timed`]), under its own stage name.
pub trait Program {
    type File: HostFile;

    /// The proxy of `[egress]`, as the program's binary and image run it.
    const PROXY: egress::ProxyBinary;

    fn file(&self) -> &Self::File;

    /// Refuses, in the preflight and so before the first change, what the
    /// program needs of the host and it lacks.
    fn preflight(&self) -> Result<()> {
        Ok(())
    }

    /// Installs as root, on the open network, after the packages and
    /// before any privilege is taken away.
    fn install(&self) -> Result<()> {
        Ok(())
    }

    /// Root's files the program reads later, written just before the
    /// configuration's root-owned copy.
    fn configure(&self) -> Result<()> {
        Ok(())
    }
}

/// The proxy of `[egress]`, as the secure-host binary's root-owned copy
/// and its image (`secure-host/Containerfile`) run it: `sandbox
/// egress-proxy`, which agentic-job answers too, since with
/// [`config::Prepared`] the copy at [`SELF_COPY`] is that program's.
pub const PROXY: egress::ProxyBinary = egress::ProxyBinary {
    host: SELF_COPY,
    image: crate::image::IMAGE_BINARY,
    command: &["sandbox", "egress-proxy"],
};

/// The secure-host binary's own [`Program`]: nothing but the host's
/// tables ([`config::Host`]).
struct Host(config::Host);

impl Program for Host {
    type File = config::Host;

    const PROXY: egress::ProxyBinary = PROXY;

    fn file(&self) -> &config::Host {
        &self.0
    }
}

/// `secure-host setup`: the host's setup from CONFIG, a host's file or a
/// prepared job's ([`config::Host`]), with the egress proxy from
/// EGRESS_IMAGE.
pub fn run_host(config: &Path, egress_image: Option<&str>) -> Result<()> {
    run(|| read_host(config), egress_image)
}

fn read_host(config: &Path) -> Result<Plan<Host>> {
    let text =
        fs::read_to_string(config).with_context(|| format!("reading {}", config.display()))?;
    let host = config::Host::parse(&text).with_context(|| format!("in {}", config.display()))?;
    let direct = host
        .check()
        .with_context(|| format!("in {}", config.display()))?;
    let keys = host.program_keys();
    if !keys.is_empty() {
        println!(
            "host.prepared: left to the program whose file this is: {}",
            keys.join(", ")
        );
    }
    let prepared = host.sandbox.prepared.as_ref();
    Ok(Plan {
        text,
        direct,
        refused: prepared.map(config::Prepared::refused).unwrap_or_default(),
        served_port: prepared.and_then(|prepared| prepared.serve_port),
        packages: host.setup.packages.clone(),
        program: Host(host),
    })
}

/// Where setup leaves the address a client reaches [`Plan::served_port`]
/// at, `wss://NAME/` for the runner's tailnet name, for the job to
/// publish: agentic-job's session bridge.
pub const SERVE_ENDPOINT: &str = crate::runtime::name(
    "/etc/secure-host/session-endpoint",
    "/etc/agentic-job/session-endpoint",
);

pub const HTTPS_DISABLED: &str =
    "the tailnet has HTTPS certificates disabled; enable them in the admin console";

/// Writes [`SERVE_ENDPOINT`]. What serves the port later (agentic-job's
/// helper, `session-serve`) does so only while its step holds the
/// listener, and revokes it before releasing the port.
fn serve_endpoint() -> Result<()> {
    let status: serde_json::Value = serde_json::from_str(&host::run(
        Command::new("tailscale").args(["status", "--json"]),
    )?)
    .context("reading tailscale status")?;
    let endpoint = format!("wss://{}/", tailnet_name(&status)?);
    install_file(
        Path::new(SERVE_ENDPOINT),
        format!("{endpoint}\n").as_bytes(),
        MODE_FILE,
        None,
    )?;
    println!("The session's client connects at {endpoint}");
    Ok(())
}

/// This machine's tailnet name, which must have a certificate: without
/// one, `tailscale serve --https` waits for a capability that never comes,
/// so the run would only time out later with no cause.
fn tailnet_name(status: &serde_json::Value) -> Result<&str> {
    let name = status["Self"]["DNSName"]
        .as_str()
        .map(|name| name.trim_end_matches('.'))
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        })
        .context("tailscale status names no DNS name for this machine")?;
    let certified = status["CertDomains"]
        .as_array()
        .is_some_and(|domains| domains.iter().any(|domain| domain.as_str() == Some(name)));
    ensure!(certified, "{HTTPS_DISABLED}");
    Ok(name)
}

/// Root's: the configuration `run` reads, and what else setup leaves for
/// the supervisor. That it exists also says setup ran here before.
pub const CONFIG_DIR: &str = crate::runtime::name(
    crate::runtime::CONFIG_DIRS[0],
    crate::runtime::CONFIG_DIRS[1],
);

/// The copy of this program that the helper's sudo rule names, at the
/// path callers know.
pub use crate::helper::SELF_COPY;

/// Root-owned, world-writable and not sticky, on the root filesystem, with
/// [`WORLD_WRITE_PROBE_FILE`] in it: what the world-write policy must keep
/// every other user from changing, which `sandbox check` tries.
pub const WORLD_WRITE_PROBE_DIR: &str = crate::runtime::name(
    "/etc/secure-host/world-write-probe",
    "/etc/agentic-job/world-write-probe",
);

/// Root-owned, mode 0666.
pub const WORLD_WRITE_PROBE_FILE: &str = crate::runtime::name(
    "/etc/secure-host/world-write-probe/file",
    "/etc/agentic-job/world-write-probe/file",
);

/// Where secure-host's loader (`secure-host world-write`) pins the
/// world-write policy, and its programs' links.
pub use crate::world_write::{WORLD_WRITE_LINKS, WORLD_WRITE_PIN};

/// The last matching sudoers rule wins, and this file is read last.
/// No dot in the name: sudo skips such files.
const SUDOERS_DENY: &str = crate::runtime::name(
    "/etc/sudoers.d/zz-secure-host-sandbox",
    "/etc/sudoers.d/zz-agentic-job-sandbox",
);

const VISUDO_CHECK: &[&str] = &["visudo", "-q", "-c", "-f"];

/// polkit takes the first rule that answers, and reads this file first;
/// that also covers `pkexec`, and lingering, which is a polkit action.
const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";

/// polkit sorts rule files by name, bytewise; the neutral name sorts before
/// the legacy one, so it precedes every host rule that one preceded.
const POLKIT_DENY: &str = crate::runtime::name(
    "/etc/polkit-1/rules.d/00-0-secure-host-sandbox.rules",
    "/etc/polkit-1/rules.d/00-agentic-job-sandbox.rules",
);

/// A group that is root by another name, through a daemon that does as
/// its members ask or a device they may write. A process keeps the groups
/// it started with whatever the user database says later, so what the
/// group leads to is closed instead, and `sandbox check` tries it.
#[derive(Debug)]
pub struct RootGroup {
    pub name: &'static str,
    /// What membership opens, for the probe's words.
    pub grants: &'static str,
    /// The units stopped when the runner's user is in the group.
    pub units: &'static [&'static str],
    /// The sockets the daemon takes orders on, which the probe tries.
    pub sockets: &'static [&'static str],
}

pub const DISK_GROUP: &str = "disk";

pub const SHADOW_GROUP: &str = "shadow";

pub const ROOT_GROUPS: &[RootGroup] = &[
    RootGroup {
        name: "docker",
        grants: "the container daemon, which starts root containers",
        units: &["docker.socket", "docker.service", "containerd.service"],
        sockets: &["/var/run/docker.sock", "/run/containerd/containerd.sock"],
    },
    RootGroup {
        name: "podman",
        grants: "root's podman service",
        units: &["podman.socket", "podman.service"],
        sockets: &["/run/podman/podman.sock"],
    },
    RootGroup {
        name: "lxd",
        grants: "the LXD daemon, which starts privileged containers",
        units: &[
            "snap.lxd.daemon.unix.socket",
            "snap.lxd.daemon.service",
            "lxd.socket",
            "lxd.service",
        ],
        sockets: &[
            "/var/snap/lxd/common/lxd/unix.socket",
            "/var/lib/lxd/unix.socket",
        ],
    },
    RootGroup {
        name: "incus",
        grants: "the Incus daemon",
        units: &["incus.socket", "incus.service"],
        sockets: &["/var/lib/incus/unix.socket"],
    },
    RootGroup {
        name: "incus-admin",
        grants: "the Incus daemon",
        units: &["incus.socket", "incus.service"],
        sockets: &["/var/lib/incus/unix.socket"],
    },
    RootGroup {
        name: "libvirt",
        grants: "libvirt's system instance, which runs VMs as root",
        units: &[
            "libvirtd.socket",
            "libvirtd.service",
            "virtqemud.socket",
            "virtqemud.service",
        ],
        sockets: &[
            "/var/run/libvirt/libvirt-sock",
            "/run/libvirt/virtqemud-sock",
        ],
    },
    RootGroup {
        name: DISK_GROUP,
        grants: "the block devices, root's filesystem among them",
        units: &[],
        sockets: &[],
    },
    RootGroup {
        name: SHADOW_GROUP,
        grants: "the password hashes",
        units: &[],
        sockets: &[],
    },
];

/// Groups that read the host's logs: a way to secrets others wrote
/// there, not to root. Noted, not closed.
pub const READ_ONLY_GROUPS: &[&str] = &["adm", "systemd-journal"];

/// Where the block devices are, for the `disk` group's closure.
const DEV: &str = "/dev";

const SHADOW_FILES: &[&str] = &["/etc/shadow", "/etc/gshadow"];

const NSSWITCH: &str = "/etc/nsswitch.conf";

/// What `passwd -S` prints for an account with no password at all, on
/// which `su` would ask nothing.
const NO_PASSWORD: &str = "NP";

/// The system crypto policy, which ssh, TLS libraries and others read.
/// Some images leave its files group- or world-writable (RHEL 10's runner
/// image has `back-ends/openssh.config` mode 0646): ssh then refuses its
/// included configuration, so plain ssh and git over ssh fail for every
/// user but the one the image was built for, and any user could weaken
/// what every program on the host accepts.
pub const CRYPTO_POLICIES: &str = "/etc/crypto-policies";

/// Most entries looked at under [`CRYPTO_POLICIES`]; a real one has tens.
const MAX_CRYPTO_POLICY_ENTRIES: usize = 4096;

const GROUP_WRITE: u32 = 0o020;

pub const OTHER_WRITE: u32 = 0o002;

/// The permission bits of a mode, without the file type.
const MODE_BITS: u32 = 0o7777;

/// Some images set `XDG_RUNTIME_DIR` to the runner's here, and PAM hands
/// it to every session, which breaks other users' session bus and
/// rootless podman (actions/runner-images#14649). The hosted images also
/// set an `ACTIONS_*` variable here, a path and no secret; it goes too,
/// so that "no session gets an `ACTIONS_*` variable" has no exception to
/// argue about. The runner itself has long read the file.
const ENVIRONMENT: &str = "/etc/environment";

const IMAGE_ENV_VARS: &[&str] = &["XDG_RUNTIME_DIR"];

pub const SUBUID: &str = "/etc/subuid";

const RESOLV_CONF: &str = "/etc/resolv.conf";

const PRIVATE_MODE: u32 = 0o700;

/// Root's files that every user reads, and the programs and directories
/// every user enters.
pub const MODE_FILE: u32 = 0o644;

const MODE_PROGRAM: u32 = 0o755;

/// What sudo wants of a file in sudoers.d.
const MODE_SUDOERS: u32 = 0o440;

pub const ROOT_UMASK: u32 = 0o022;

/// Package mirrors time out now and then, and one timeout would
/// otherwise fail the whole run.
const INSTALL_ATTEMPTS: u32 = 4;

const INSTALL_PAUSE: Duration = Duration::from_secs(20);

/// One budget for apt's downloads and index refresh, DNS waits included:
/// about 90 MB of toolchain at 150 kB/s. A 45-second one failed every run
/// while the main archive was slow but still sending (tracker#1769). Once
/// the `apt` stage has run, a stalled connection fails sooner, on the
/// transport timeout it configures ([`crate::apt::NETWORK_CONFIG`]).
const APT_DOWNLOAD_SECONDS: u64 = 600;

/// What timeout gives a command that ignores TERM, past the budget, before
/// it kills it.
const APT_KILL_AFTER_SECONDS: u64 = 5;

/// What apt's bounded acquisition fails with when its deadline passes, in
/// its error and its failure annotation.
pub const APT_DEADLINE_EXCEEDED: &str = "apt download deadline exceeded";

/// What it fails with when apt itself fails, likewise.
pub const APT_DOWNLOAD_FAILED: &str = "apt download failed";

/// Sets the host up. READ reads and checks the program's configuration
/// as the preflight's first step; EGRESS_IMAGE is the podman image ID,
/// if any, the egress proxy runs from in root podman.
pub fn run<P: Program>(
    read: impl FnOnce() -> Result<Plan<P>>,
    egress_image: Option<&str>,
) -> Result<()> {
    let started = Instant::now();
    // Every stage is timed, so that the log accounts for all of setup's
    // time and not only for the stages that were thought slow.
    let result = setup(read, egress_image, Path::new(SELF_COPY));
    println!(
        "Sandbox setup total: {:.3}s ({})",
        started.elapsed().as_secs_f64(),
        if result.is_ok() { "ok" } else { "failed" }
    );
    result
}

/// What the preflight read and decided, before setup changes anything.
struct Preflight<P> {
    plan: Plan<P>,
    runner: User,
    /// The resolvers the egress proxy may use: none without it.
    resolvers: Vec<IpAddr>,
}

/// HELPER is [`SELF_COPY`], which tests replace only for the prepared
/// helper's checks.
fn setup<P: Program>(
    read: impl FnOnce() -> Result<Plan<P>>,
    egress_image: Option<&str>,
    helper: &Path,
) -> Result<()> {
    let Preflight {
        plan,
        runner,
        resolvers,
    } = timed("preflight", || {
        let plan = read()?;
        let file = plan.program.file();
        let (config, egress_config) = (file.sandbox(), file.egress());
        ensure!(
            config.isolation != crate::config::Isolation::External,
            "host.isolation = external: skip secure-host and sandbox setup; the runner host owns isolation"
        );
        // A prepared helper that is not there would otherwise be found
        // only after the first changes, leaving a host that a retry
        // refuses (CONFIG_DIR) and that cannot be finished.
        if config.prepared.is_some() {
            check_program_helper(helper)?;
        }
        if let Some(image) = egress_image {
            egress::check_image_id(image)?;
            ensure!(
                !egress_config.proxy || egress_config.rust_proxy,
                "--egress-image runs the Rust proxy alone: egress.rust-proxy = false cannot run from it"
            );
        }
        ensure!(host::is_root(), "`sandbox setup` must run as root");
        // Root's umask is the caller's, and some images build with 000.
        rustix::process::umask(Mode::from_raw_mode(ROOT_UMASK));
        // Before anything else is decided: a machine that was set up before
        // is refused whoever asks, and however.
        crate::runtime::refuse_prepared(prepared_markers())?;
        // Every refusal comes before the first change.
        let runner = runner_user(config)?;
        plan.program.preflight()?;
        ensure!(
            plan.served_port.is_none() || host::has_program("tailscale"),
            "a served port needs tailscale (session.listen): the session's client reaches it over the tailnet"
        );
        if config.close_resolved {
            resolved::bus_policy(&runner.name)?;
        }
        require_world_write_policy(Path::new(WORLD_WRITE_PIN))?;
        let mut resolvers = Vec::new();
        if egress_config.proxy {
            let resolv_conf = match fs::read_to_string(RESOLV_CONF) {
                Ok(text) => text,
                Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
                Err(err) => return Err(err).with_context(|| format!("reading {RESOLV_CONF}")),
            };
            resolvers = network::resolvers(&resolv_conf)
                .with_context(|| format!("reading resolvers from {RESOLV_CONF}"))?;
            // A local stub (resolved's) passes on what the proxy asks to
            // its own upstream, which may be the tailnet's resolver; the
            // proxy then resolves the tailnet's names, though it cannot
            // reach them. Other stubs (dnsmasq) keep their upstream
            // elsewhere and are not read.
            for path in [RESOLV_CONF, resolved::UPSTREAM_RESOLV_CONF] {
                let text = match fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err) => return Err(err).with_context(|| format!("reading {path}")),
                };
                let on_tailnet = network::tailnet_resolvers(&text);
                ensure!(
                    on_tailnet.is_empty(),
                    "{path} names {} on the tailnet, which the egress proxy may not reach: join the tailnet without its DNS (tailscale up --accept-dns=false)",
                    on_tailnet.join(", ")
                );
            }
        }
        Ok(Preflight {
            plan,
            runner,
            resolvers,
        })
    })?;
    let program = &plan.program;
    let (config, egress_config) = (program.file().sandbox(), program.file().egress());
    timed("config-dir", || {
        fs::create_dir(CONFIG_DIR).with_context(|| format!("creating {CONFIG_DIR}"))?;
        fs::set_permissions(CONFIG_DIR, fs::Permissions::from_mode(MODE_PROGRAM))
            .with_context(|| format!("setting the mode of {CONFIG_DIR}"))
    })?;
    timed("proc-hidepid", hide_other_processes)?;
    let (runner_uids, write_uids) = timed("environment-and-private-dirs", || {
        let text = fs::read_to_string(SUBUID).with_context(|| format!("reading {SUBUID}"))?;
        let all_runner: Vec<String> = std::iter::once(runner.uid.to_string())
            .chain(subordinate_ranges(&runner, &text))
            .collect();
        let of = |on: bool| if on { all_runner.clone() } else { Vec::new() };
        let runner_uids = of(config.deny_runner_metadata());
        let write_uids = of(egress_config.write_policy);
        drop_image_environment()?;
        close_private_dirs(config, &runner)?;
        Ok((runner_uids, write_uids))
    })?;
    timed("stop-services", || stop_services(&config.stop_services))?;
    if config.close_resolved {
        timed("close-resolved", || resolved::close(&runner.name))?;
    }
    timed("install-self", || {
        if config.prepared.is_some() {
            keep_program_helper(helper)?;
        } else {
            install_self()?;
        }
        // The helper's copy, the configuration it reads and the programs it
        // runs are what the runner's one sudo rule gives root to: their
        // directories are made root's alone first, or setup refuses.
        for path in std::iter::once(SELF_COPY)
            .chain(std::iter::once(CONFIG_DIR))
            .chain(host::PATH_DIRS.iter().copied())
            .chain(host::SBIN_DIRS.iter().copied())
            .filter(|path| Path::new(path).exists())
        {
            make_roots_alone(Path::new(path))?;
        }
        Ok(())
    })?;
    timed("packages", || install_packages(&plan.packages))?;
    timed("privileged-binary-allowlist", privileged_binaries::check)?;
    program.install()?;
    // After the packages: one of them may be what a rule is for (polkit,
    // at), and a rule is written only for what is there. The runner's
    // rules take effect now too, which nothing running needs: the job's
    // step is waiting on this process, root already.
    if config.lock_runner {
        timed("deny-privileges", || deny_privileges(&runner.name))?;
    }
    // The proxy first, since the rules name its uid; and both after the
    // installs, which root does on the open network.
    let proxy_uid = egress_config
        .proxy
        .then(|| {
            timed("egress-proxy", || {
                egress::start(egress_config, P::PROXY, egress_image, &plan.refused)
            })
        })
        .transpose()?;
    timed("network-rules", || {
        // No second user's uids: the runner's rules alone.
        network::apply(&network::rules_with_resolvers(
            &[],
            &plan.direct,
            proxy_uid,
            &resolvers,
            &runner_uids,
            &write_uids,
        ))
    })?;
    if plan.served_port.is_some() {
        timed("session-serve", serve_endpoint)?;
    }
    if !write_uids.is_empty() {
        println!(
            "{} (uids {}) writes only where the egress proxy's rules allow: egress.write-policy",
            runner.name,
            write_uids.join(", ")
        );
    }
    if !runner_uids.is_empty() {
        println!(
            "{} (uids {}) can't reach the metadata service either: host.deny-runner-metadata",
            runner.name,
            runner_uids.join(", ")
        );
    }
    timed("probe-dirs", || {
        // Writable by DAC, so that the probes prove the world-write
        // policy. Root owns both, and the policy has no exemption but the owner's.
        fs::create_dir(WORLD_WRITE_PROBE_DIR).context("creating world-write probe directory")?;
        fs::set_permissions(WORLD_WRITE_PROBE_DIR, fs::Permissions::from_mode(0o777))?;
        install_file(Path::new(WORLD_WRITE_PROBE_FILE), b"", 0o666, None)
    })?;
    timed("ssh-and-ptrace", || {
        fix_crypto_policies(Path::new(CRYPTO_POLICIES))?;
        crate::world_write::restrict_ptrace()
    })?;
    if config.deny_runner_reads() {
        timed("core-dumps", discard_core_dumps)?;
    }
    if config.unlink_worker_diagnostics() {
        timed("worker-diagnostics", worker_diagnostics::unlink)?;
    }
    timed("configuration", || {
        program.configure()?;
        // Late, so a setup that failed leaves nothing `sandbox check` and
        // `run` would take for a finished one; before the lock, whose proof
        // runs the helper, which reads it.
        install_file(
            Path::new(config::ROOT_COPY),
            plan.text.as_bytes(),
            MODE_FILE,
            None,
        )
    })?;
    if config.lock_runner {
        timed("lock-runner", || lock_runner(&runner))?;
    } else {
        println!(
            "host.lock-runner = false: {} keeps its sudo, and every step after this one has root",
            runner.name
        );
    }
    for line in config.runner_rule_opt_outs(&runner.name) {
        println!("{line}");
    }
    Ok(())
}

/// The user whose job this is: the one that called sudo, unless the
/// configuration names it.
fn runner_user(config: &Sandbox) -> Result<User> {
    let name = match &config.runner_user {
        Some(name) => name.clone(),
        None => std::env::var("SUDO_USER").ok().filter(|name| name != "root").context(
            "whose job is this? Start `sandbox setup` with sudo as the runner's user, or set host.runner-user",
        )?,
    };
    let runner = User::lookup(&name)?.with_context(|| format!("no user {name}"))?;
    ensure!(
        runner.uid != 0,
        "the runner user {name} is root: there is nothing to take root away from"
    );
    Ok(runner)
}

/// The subordinate uid ranges of `user`, each as `START-END`: containers
/// it starts run as these, so the network rules name them. None is an
/// answer: the runner's user may have no rootless containers to cover.
pub fn subordinate_ranges(user: &User, subuid: &str) -> Vec<String> {
    // subuid(5) names the owner or gives its uid.
    let uid = user.uid.to_string();
    subuid
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let (name, start, count) = (fields.next()?, fields.next()?, fields.next()?);
            let (start, count) = (
                start.parse::<u64>().ok()?,
                count.trim().parse::<u64>().ok()?,
            );
            ((name == user.name || name == uid) && count > 0)
                .then(|| format!("{start}-{}", start + count - 1))
        })
        .collect()
}

/// The sudoers rules: the locked runner's user has nothing but the
/// helper. The last matching rule wins, so the grant follows the denial.
fn sudoers_rules(runner: &str) -> String {
    format!(
        "{runner} ALL=(ALL:ALL) !ALL\n{runner} ALL=(root) NOPASSWD: {}\n",
        helper::sudoers_command()
    )
}

/// What `sudo -l` lists for the locked runner's user, and nothing else:
/// the probe compares.
pub fn runner_sudo_rules() -> Vec<String> {
    vec![
        "(ALL : ALL) !ALL".to_owned(),
        format!("(root) NOPASSWD: {}", helper::sudoers_command()),
    ]
}

/// One rule for every user named: polkit takes the first rule that
/// answers.
fn polkit_deny(users: &[&str]) -> String {
    let test = users
        .iter()
        .map(|user| format!("subject.user == \"{user}\""))
        .collect::<Vec<_>>()
        .join(" || ");
    format!(
        "polkit.addRule(function(action, subject) {{\n  if ({test}) return polkit.Result.NO;\n}});\n"
    )
}

/// Takes away the locked runner's user's sudo, but for the helper, and
/// its polkit actions.
fn deny_privileges(runner: &str) -> Result<()> {
    install_file(
        Path::new(SUDOERS_DENY),
        sudoers_rules(runner).as_bytes(),
        MODE_SUDOERS,
        Some(VISUDO_CHECK),
    )?;
    if Path::new(POLKIT_RULES_DIR).is_dir() {
        install_file(
            Path::new(POLKIT_DENY),
            polkit_deny(&[runner]).as_bytes(),
            MODE_FILE,
            None,
        )?;
    }
    Ok(())
}

/// Whether a variable the image sets for every session is one no
/// session must get.
fn image_variable(name: &str) -> bool {
    IMAGE_ENV_VARS.contains(&name) || name.starts_with(Sandbox::FORBIDDEN_ENV_PREFIX)
}

/// `text`, which is environment(5) lines, without those that set a
/// variable `dropped` names; and the names that went.
fn without_variables(text: &str, dropped: impl Fn(&str) -> bool) -> Option<(String, Vec<String>)> {
    let name = |line: &str| -> Option<String> {
        let line = line.trim_start();
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let (name, _) = line.split_once('=')?;
        dropped(name).then(|| name.to_owned())
    };
    let (gone, kept): (Vec<&str>, Vec<&str>) =
        text.split('\n').partition(|line| name(line).is_some());
    let names: Vec<String> = gone.into_iter().filter_map(name).collect();
    (!names.is_empty()).then(|| (kept.join("\n"), names))
}

fn drop_image_environment() -> Result<()> {
    let path = Path::new(ENVIRONMENT);
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        // Left unread, its variables would stay.
        Err(err) => return Err(err).with_context(|| format!("reading {ENVIRONMENT}")),
    };
    if let Some((kept, names)) = without_variables(&text, image_variable) {
        let mode = fs::metadata(path)
            .with_context(|| format!("reading the mode of {ENVIRONMENT}"))?
            .permissions()
            .mode()
            & MODE_BITS;
        install_file(path, kept.as_bytes(), mode, None)?;
        println!("Dropped {} from {ENVIRONMENT}", names.join(", "));
    }
    Ok(())
}

/// The directories other local users must not see into: the runner's home,
/// which holds the runner's credentials and the job's files; the ones
/// every runner of the old tree had closed; and the configured ones. The
/// configuration adds to the list and cannot shorten it.
pub fn private_dirs(config: &Sandbox, runner: &User) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::iter::once(runner.home.clone())
        .chain(Sandbox::ALWAYS_PRIVATE_DIRS.iter().map(PathBuf::from))
        .chain(config.private_dirs.iter().cloned())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    dirs.retain(|dir| seen.insert(dir.clone()));
    dirs
}

fn close_private_dirs(config: &Sandbox, runner: &User) -> Result<()> {
    for dir in private_dirs(config, runner)
        .iter()
        .filter(|dir| dir.is_dir())
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_MODE))
            .with_context(|| format!("closing {}", dir.display()))?;
    }
    Ok(())
}

/// What setup refuses to find: either layout's setup marker, and the other
/// layout's policy pins. Its own pins are the loader's, which it requires.
fn prepared_markers() -> impl Iterator<Item = &'static str> {
    crate::runtime::CONFIG_DIRS.into_iter().chain(
        crate::runtime::PIN_DIRS
            .into_iter()
            .filter(|pin| *pin != WORLD_WRITE_PIN),
    )
}

/// Nothing in setup takes world write away: the world-write policy,
/// loaded before it, refuses another user's change at access time. A
/// host without it is refused, as the walk that did this before refused
/// one it could not finish. Its loader proved it took effect.
fn require_world_write_policy(pin: &Path) -> Result<()> {
    let missing: Vec<&str> = WORLD_WRITE_LINKS
        .iter()
        .copied()
        .filter(|name| !pin.join("links").join(name).exists())
        .collect();
    ensure!(
        missing.is_empty(),
        "the world-write policy is not loaded ({} has no link for {}): load it first with `secure-host world-write`",
        pin.display(),
        missing.join(", ")
    );
    Ok(())
}

pub use crate::timed::stage;

/// A [`stage`] of setup.
pub fn timed<T>(name: &str, run: impl FnOnce() -> Result<T>) -> Result<T> {
    stage("setup", name, run)
}

/// The groups of USER, from the user database: the ones its running
/// processes carry too.
fn groups_of(user: &str) -> Result<Vec<String>> {
    let listing = host::run(Command::new("id").args(["-Gn", "--", user]))?;
    Ok(listing.split_whitespace().map(str::to_owned).collect())
}

/// `passwd -S` for USER: the account's status field, such as `NP`.
fn password_status(user: &str) -> Result<String> {
    let line = host::run(Command::new("passwd").args(["-S", "--", user]))?;
    line.split_whitespace()
        .nth(1)
        .map(str::to_owned)
        .with_context(|| format!("passwd -S printed {line:?} for {user}"))
}

/// Takes root away from the runner's user, whose sudo was all that let
/// setup itself run: its sudoers deny rule and the helper's grant are in
/// place already ([`deny_privileges`]); this closes what its groups lead
/// to, makes sure `su` asks for a password nobody has, and proves it,
/// as that user.
fn lock_runner(runner: &User) -> Result<()> {
    let groups = groups_of(&runner.name)?;
    for group in ROOT_GROUPS
        .iter()
        .filter(|group| groups.iter().any(|name| name == group.name))
    {
        let units: Vec<String> = group.units.iter().map(|&unit| unit.to_owned()).collect();
        if !units.is_empty() {
            println!(
                "{} is in {}, which leads to {}: stopping its daemon",
                runner.name, group.name, group.grants
            );
            stop_services(&units)?;
        }
        if group.name == DISK_GROUP {
            host::run(Command::new("find").args([
                DEV, "-xdev", "-type", "b", "-exec", "chmod", "go-rw", "{}", "+",
            ]))?;
            println!(
                "{} is in {DISK_GROUP}: block devices are root's alone now",
                runner.name
            );
        }
        if group.name == SHADOW_GROUP {
            for file in SHADOW_FILES.iter().filter(|file| Path::new(file).exists()) {
                fs::set_permissions(file, fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("closing {file}"))?;
            }
            println!(
                "{} is in {SHADOW_GROUP}: the password files are root's alone now",
                runner.name
            );
        }
    }
    helper::roots_alone(Path::new(SELF_COPY))?;
    if let Some(sources) = sudoers_sources_besides_files()? {
        println!(
            "note: {NSSWITCH} takes sudo rules from {sources} after the files; a rule there for {} would win over the deny rule. The proof below is of this machine as it is",
            runner.name
        );
    }
    let after: Vec<String> = sudoers_after_ours()?;
    ensure!(
        after.is_empty(),
        "{} sorts after {SUDOERS_DENY} in {}, and sudo would read it later: a rule there for {} would win. Remove it, or set host.lock-runner = false",
        after.join(", "),
        Path::new(SUDOERS_DENY)
            .parent()
            .map(Path::display)
            .map_or_else(String::new, |p| p.to_string()),
        runner.name
    );
    match password_status("root")?.as_str() {
        NO_PASSWORD => {
            host::run(Command::new("passwd").args(["-l", "root"]))?;
            println!("root had no password, on which su would have asked nothing: locked");
        }
        status if status.starts_with('P') => println!(
            "note: root has a password ({status}); whoever knows it can become root with su"
        ),
        _ => {}
    }
    for root_process in root_processes_in_our_cgroup()? {
        println!("note: a root process in this job's cgroup besides setup's own: {root_process}");
    }
    // The proof, as the runner's user: no sudo, then the helper.
    let as_runner = |argv: &[&str]| -> Result<bool> {
        Ok(host::succeeds(
            Command::new("runuser")
                .args(["-u", &runner.name, "--"])
                .args(argv),
        ))
    };
    ensure!(
        !as_runner(&["sudo", "-n", "true"])?,
        "{} still has sudo after the lock",
        runner.name
    );
    ensure!(
        as_runner(&["sudo", "-n", "--", SELF_COPY, helper::COMMAND, "ping"])?,
        "{} cannot run the helper through sudo after the lock",
        runner.name
    );
    let listing = host::run(Command::new("sudo").args(["-l", "-U", &runner.name]))?;
    println!(
        "{} has no root now but the helper ({SELF_COPY} {}); sudo lists:\n{listing}",
        runner.name,
        helper::COMMAND
    );
    Ok(())
}

/// Where sudo takes its rules from besides the files, as nsswitch.conf
/// says (`sss` on hosts joined to a domain): `None` for nowhere.
fn sudoers_sources_besides_files() -> Result<Option<String>> {
    let text = match fs::read_to_string(NSSWITCH) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("reading {NSSWITCH}")),
    };
    let others: Vec<&str> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("sudoers:"))
        .flat_map(str::split_whitespace)
        .filter(|source| *source != "files" && !source.starts_with('['))
        .collect();
    Ok((!others.is_empty()).then(|| others.join(", ")))
}

/// The files of sudoers.d that sudo reads after ours (lexically later,
/// and not skipped for a dot or a trailing tilde).
fn sudoers_after_ours() -> Result<Vec<String>> {
    let ours = Path::new(SUDOERS_DENY);
    let (dir, name) = (
        ours.parent().context("the sudoers rule has no directory")?,
        ours.file_name().context("the sudoers rule has no name")?,
    );
    let mut after = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry?;
        let other = entry.file_name();
        let text = other.to_string_lossy();
        if other.as_os_str() > name && !text.contains('.') && !text.ends_with('~') {
            after.push(entry.path().display().to_string());
        }
    }
    after.sort();
    Ok(after)
}

/// The processes running as root in the cgroup this one is in, but for
/// this process and its ancestors (sudo): a root process the job started
/// and left, which the runner's user may still be able to talk to.
/// Listed, since what such a process does cannot be known from here.
fn root_processes_in_our_cgroup() -> Result<Vec<String>> {
    let cgroup = fs::read_to_string("/proc/self/cgroup").context("reading /proc/self/cgroup")?;
    // cgroup v2: one line, `0::/path`.
    let Some(path) = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
    else {
        return Ok(Vec::new());
    };
    let procs = fs::read_to_string(format!("/sys/fs/cgroup{path}/cgroup.procs"))
        .with_context(|| format!("listing the processes of the cgroup {path}"))?;
    let mut ancestors = std::collections::BTreeSet::new();
    let mut pid = std::process::id();
    while pid > 1 {
        ancestors.insert(pid);
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        pid = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|ppid| ppid.trim().parse().ok())
            .unwrap_or(0);
    }
    let mut found = Vec::new();
    for pid in procs
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
    {
        if ancestors.contains(&pid) {
            continue;
        }
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let uid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().next())
            .and_then(|uid| uid.parse::<u32>().ok());
        if uid == Some(0) {
            let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            found.push(format!("{pid} {}", cmdline.trim()));
        }
    }
    Ok(found)
}

/// What under ROOT, ROOT included, is a file or directory that its
/// group or other users may write, with its mode. A symbolic link counts
/// by what it points to, which is what a reader opens (the back-ends are
/// links into `/usr/share/crypto-policies` on Fedora and RHEL), and is not
/// descended into. An absent ROOT has none.
pub fn writable_crypto_policies(root: &Path) -> Result<Vec<(PathBuf, u32)>> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0;
    while let Some(path) = pending.pop() {
        seen += 1;
        ensure!(
            seen <= MAX_CRYPTO_POLICY_ENTRIES,
            "more than {MAX_CRYPTO_POLICY_ENTRIES} entries under {}",
            root.display()
        );
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound && path == root => return Ok(found),
            Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
        };
        let meta = if meta.is_symlink() {
            // A dangling link has nothing to write.
            let Ok(target) = fs::metadata(&path) else {
                continue;
            };
            target
        } else {
            if meta.is_dir() {
                for entry in
                    fs::read_dir(&path).with_context(|| format!("listing {}", path.display()))?
                {
                    pending.push(entry?.path());
                }
            }
            meta
        };
        let mode = meta.permissions().mode() & MODE_BITS;
        if (meta.is_file() || meta.is_dir()) && mode & (GROUP_WRITE | OTHER_WRITE) != 0 {
            found.push((path, mode));
        }
    }
    found.sort();
    Ok(found)
}

/// Takes group and other write off every file and directory of the
/// crypto policy under ROOT. Through a link this changes its target.
/// The mode is changed on what is opened, from that file's own mode, so
/// a link swapped since the walk gets write taken away and nothing else
/// (a mode read before the swap could set a planted file's setuid bit on
/// the new target).
fn fix_crypto_policies(root: &Path) -> Result<()> {
    for (path, _) in writable_crypto_policies(root)? {
        // Non-blocking, so that a FIFO swapped in does not hang setup.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags((rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOCTTY).bits() as i32)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let meta = file.metadata()?;
        if !(meta.is_file() || meta.is_dir()) {
            continue;
        }
        let mode = meta.permissions().mode() & MODE_BITS;
        let wanted = mode & !(GROUP_WRITE | OTHER_WRITE);
        file.set_permissions(fs::Permissions::from_mode(wanted))
            .with_context(|| format!("setting the mode of {}", path.display()))?;
        println!(
            "Made {} writable by its owner only (mode {mode:o} to {wanted:o})",
            path.display()
        );
    }
    Ok(())
}

/// Apply to the host, not just one entry path. Reset any image-provided
/// exemption to root's group, which the runner's user cannot belong to.
fn hide_other_processes() -> Result<()> {
    host::run(Command::new("mount").args(["-o", "remount,hidepid=invisible,gid=0", "/proc"]))
        .context("hiding other users' processes on the host /proc")?;
    Ok(())
}

/// The kernel's pattern for every core dump on the host. Under the
/// runner-read rule and Yama, a step still raises another of its user's
/// processes' core limit (`prlimit`) and kills it with SIGSEGV, which
/// need only the same uid, and reads the dump systemd-coredump keeps
/// for that uid: the environment and memory of its own step's shell, of
/// `run` or of the Worker (agentic-job#1618). Only root in the initial
/// user namespace writes it, and it holds in every namespace.
pub const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";

/// A pipe to a program that reads nothing: no file is written, and no
/// handler keeps the dump. The kernel starts it as root in the host's
/// own namespaces, so a step's mount namespace cannot change what runs.
pub const DISCARD_CORES: &str = "|/bin/false";

/// Whether `pattern`, as [`CORE_PATTERN`] reads, discards every dump.
pub fn discards_cores(pattern: &str) -> bool {
    pattern.strip_suffix('\n').unwrap_or(pattern) == DISCARD_CORES
}

/// Every job on the host loses its core dumps, deterministic ones too.
fn discard_core_dumps() -> Result<()> {
    fs::write(CORE_PATTERN, format!("{DISCARD_CORES}\n"))
        .with_context(|| format!("writing {CORE_PATTERN}"))?;
    let pattern =
        fs::read_to_string(CORE_PATTERN).with_context(|| format!("reading {CORE_PATTERN}"))?;
    ensure!(
        discards_cores(&pattern),
        "{CORE_PATTERN} is {pattern:?} after writing {DISCARD_CORES:?}"
    );
    println!(
        "Core dumps are discarded host-wide ({CORE_PATTERN} is {DISCARD_CORES}): host.deny-runner-reads"
    );
    Ok(())
}

/// Stops `units` and masks them until reboot, with the units that
/// trigger them: stopped alone, a unit is started again by its socket, a
/// path or timer, or a dependency, after `sandbox check` found it
/// stopped. A unit that is not on the machine is skipped.
fn stop_services(units: &[String]) -> Result<()> {
    let (present, absent): (Vec<&String>, Vec<&String>) = units.iter().partition(|unit| {
        host::succeeds(Command::new("systemctl").args(["cat", "--", unit.as_str()]))
    });
    if !absent.is_empty() {
        let names: Vec<&str> = absent.iter().map(|unit| unit.as_str()).collect();
        println!("Not on this machine, so not stopped: {}", names.join(", "));
    }
    let mut stopped: Vec<String> = Vec::new();
    for unit in present {
        let triggers = host::run(Command::new("systemctl").args([
            "show",
            "--property=TriggeredBy",
            "--value",
            "--",
            unit,
        ]))?;
        for name in std::iter::once(unit.as_str()).chain(triggers.split_whitespace()) {
            if !stopped.iter().any(|seen| seen == name) {
                stopped.push(name.to_owned());
            }
        }
    }
    if !stopped.is_empty() {
        host::run(
            Command::new("systemctl")
                .args(["stop", "--"])
                .args(&stopped),
        )?;
        host::run(
            Command::new("systemctl")
                .args(["mask", "--runtime", "--"])
                .args(&stopped),
        )?;
        // A runtime mask is below `/etc/systemd/system` in the load path,
        // so a unit file there still loads, and the unit can start.
        let mut unmasked = Vec::new();
        for unit in &stopped {
            let state = host::run(Command::new("systemctl").args([
                "show",
                "--property=LoadState",
                "--value",
                "--",
                unit,
            ]))?;
            if state != "masked" {
                unmasked.push(format!("{unit} ({state})"));
            }
        }
        ensure!(
            unmasked.is_empty(),
            "host.stop-services: masking left {} startable; a unit file in /etc/systemd/system overrides a runtime mask: remove it, or mask the unit there",
            unmasked.join(", ")
        );
        println!("Stopped and masked until reboot: {}", stopped.join(", "));
    }
    Ok(())
}

/// The systemd version `--version` printed first: `systemd 259 (259.5-1)`.
fn systemd_version(text: &str) -> Option<u32> {
    let mut words = text.lines().next()?.split_whitespace();
    (words.next()? == "systemd").then_some(())?;
    words.next()?.parse().ok()
}

/// Makes PATH and every directory above it root's alone, as the helper
/// requires of what root runs or reads ([`helper::roots_alone`]): group
/// write by a group other than root's goes (Debian's `staff` on
/// `/usr/local`), as does other write; something not owned by root
/// cannot be made right from here and refuses setup.
pub fn make_roots_alone(path: &Path) -> Result<()> {
    for prefix in path.ancestors() {
        let meta = fs::symlink_metadata(prefix)
            .with_context(|| format!("reading {}", prefix.display()))?;
        ensure!(
            meta.uid() == 0,
            "{} is owned by uid {}, and the helper's {} must be root's alone: this image cannot be locked",
            prefix.display(),
            meta.uid(),
            path.display()
        );
        if meta.is_symlink() {
            continue;
        }
        let mode = meta.permissions().mode() & MODE_BITS;
        let mut wanted = mode & !OTHER_WRITE;
        if meta.gid() != 0 {
            wanted &= !GROUP_WRITE;
        }
        if wanted != mode {
            fs::set_permissions(prefix, fs::Permissions::from_mode(wanted))
                .with_context(|| format!("setting the mode of {}", prefix.display()))?;
            println!(
                "Made {} root's alone (mode {mode:o} to {wanted:o})",
                prefix.display()
            );
        }
    }
    helper::roots_alone(path)
}

/// With [`config::Prepared`]: the program's step installed its own
/// binary at PATH as the helper, which the runner's one sudo rule will
/// name. It must be there as a file of its own, not a link; the caller
/// then makes it root's alone with its directories, or refuses. The
/// preflight checks it first ([`check_program_helper`]); this checks
/// again, just before its directories are made root's alone.
fn keep_program_helper(path: &Path) -> Result<()> {
    check_program_helper(path)?;
    println!(
        "host.prepared: the helper is the program's, which its step installed at {}",
        path.display()
    );
    Ok(())
}

/// Refuses, changing nothing, a prepared helper at PATH that is missing
/// or not a regular file of its own.
fn check_program_helper(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| {
        format!(
            "{}: host.prepared says a program's step installed the helper there, and none did",
            path.display()
        )
    })?;
    ensure!(
        meta.is_file(),
        "{} is not a regular file: host.prepared keeps it as the helper",
        path.display()
    );
    Ok(())
}

/// Installs this program as the helper, at [`SELF_COPY`]: setup's own,
/// or a program's step before it ([`config::Prepared`]).
pub fn install_self() -> Result<()> {
    let own = std::env::current_exe().context("finding this program's own file")?;
    let bytes = fs::read(&own).with_context(|| format!("reading {}", own.display()))?;
    let dest = Path::new(SELF_COPY);
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    install_file(dest, &bytes, MODE_PROGRAM, None)
}

/// How the host installs packages, and what makes a failed attempt worth
/// repeating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageManager {
    Dnf,
    Apt,
}

impl PackageManager {
    fn detect() -> Option<Self> {
        [(Self::Dnf, "dnf"), (Self::Apt, "apt-get")]
            .into_iter()
            .find_map(|(manager, program)| host::has_program(program).then_some(manager))
    }

    fn install(self, packages: &[String]) -> Command {
        let mut command = match self {
            Self::Dnf => {
                let mut command = Command::new("dnf");
                command.args(["install", "-y", "--"]);
                command
            }
            Self::Apt => {
                let mut command = Command::new("apt-get");
                command.env("DEBIAN_FRONTEND", "noninteractive");
                // needrestart's process scan after dpkg took about 10 s on
                // slow hosted runners. Suspended, a service whose library
                // an install upgrades keeps the old one until it restarts,
                // which on a runner that lasts one job is the job.
                command.env("NEEDRESTART_SUSPEND", "1");
                command.args([
                    "install",
                    "-y",
                    "--no-install-recommends",
                    "--no-download",
                    "--",
                ]);
                command
            }
        };
        command.args(packages);
        command
    }

    /// Only after a failed install: try the image's existing index first.
    fn refresh(self) -> Command {
        let (program, args): (&str, &[&str]) = match self {
            Self::Dnf => ("dnf", &["clean", "expire-cache"]),
            Self::Apt => ("apt-get", &["update", "-q"]),
        };
        let mut command = Command::new(program);
        command.args(args);
        command
    }

    fn refresh_before(self, attempt: u32) -> bool {
        attempt > 1
    }

    fn download(packages: &[String]) -> Command {
        let mut command = Command::new("apt-get");
        command.env("DEBIAN_FRONTEND", "noninteractive");
        command.args([
            "install",
            "-y",
            "--no-install-recommends",
            "--download-only",
            "--",
        ]);
        command.args(packages);
        command
    }

    fn needed(self, package: &str) -> bool {
        self.needed_with(package, |package| {
            Command::new("dpkg-query")
                .args(["--show", "--showformat=${Status}", "--", package])
                .output()
                .is_ok_and(|out| out.status.success() && out.stdout == b"install ok installed")
        })
    }

    fn needed_with(self, package: &str, installed: impl FnOnce(&str) -> bool) -> bool {
        if self != Self::Apt || !plain_deb_name(package) {
            return true;
        }
        // Query package state, not PATH: a runner's private toolchain is
        // not necessarily on root's. Version/release requests,
        // local .debs and apt patterns go to apt unchanged.
        !installed(package)
    }
}

fn plain_deb_name(package: &str) -> bool {
    !package.is_empty()
        && package
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"+.-:".contains(&c))
}

/// Bound acquisition, not dpkg: killing an install could leave half-configured
/// packages. Both commands share a deadline, so a slow mirror cannot multiply
/// the wait by the number of packages, mirrors or outer retries.
fn download_apt_packages(download: &Command, refresh: &Command) -> Result<()> {
    download_apt_packages_within(download, refresh, Duration::from_secs(APT_DOWNLOAD_SECONDS))
}

fn download_apt_packages_within(
    download: &Command,
    refresh: &Command,
    budget: Duration,
) -> Result<()> {
    let started = Instant::now();
    for (command, is_download) in [(download, true), (refresh, false), (download, true)] {
        let remaining = budget.saturating_sub(started.elapsed());
        ensure!(!remaining.is_zero(), "{}", apt_deadline_exceeded(budget));
        let status = Command::new("timeout")
            .arg(format!("--kill-after={APT_KILL_AFTER_SECONDS}"))
            .arg(remaining.as_secs_f64().to_string())
            .arg(command.get_program())
            .args(command.get_args())
            .envs(
                command
                    .get_envs()
                    .filter_map(|(key, value)| value.map(|value| (key, value))),
            )
            .status()
            .context("packages: running bounded apt download/refresh")?;
        ensure!(
            started.elapsed() < budget && !matches!(status.code(), Some(124 | 137)),
            "{}",
            apt_deadline_exceeded(budget)
        );
        if is_download && status.success() {
            return Ok(());
        }
    }
    bail!(
        "packages: {APT_DOWNLOAD_FAILED}; check mirror name resolution/DNS and connectivity (see apt output above); not retrying"
    )
}

/// The deadline names no cause: apt may have been downloading slowly,
/// processing indexes or running a hook as well as waiting on a name or a
/// connection.
fn apt_deadline_exceeded(budget: Duration) -> String {
    format!(
        "packages: {APT_DEADLINE_EXCEEDED} ({}s, then up to {APT_KILL_AFTER_SECONDS}s to stop apt); see apt output above for what it was doing; not retrying",
        budget.as_secs()
    )
}

pub fn install_packages(packages: &[String]) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let manager = PackageManager::detect()
        .context("setup.packages: this host has neither dnf nor apt-get")?;
    let packages: Vec<String> = packages
        .iter()
        .filter(|package| manager.needed(package))
        .cloned()
        .collect();
    if packages.is_empty() {
        return Ok(());
    }
    if manager == PackageManager::Apt {
        download_apt_packages(&PackageManager::download(&packages), &manager.refresh())?;
        let status = manager
            .install(&packages)
            .status()
            .context("packages: installing downloaded apt packages")?;
        ensure!(
            status.success(),
            "packages: installing downloaded apt packages failed ({status})"
        );
        return Ok(());
    }
    for attempt in 1..=INSTALL_ATTEMPTS {
        if manager.refresh_before(attempt) {
            let _ = host::output(&mut manager.refresh());
        }
        // Its output is the job log's: what was installed, or why not.
        if manager
            .install(&packages)
            .status()
            .is_ok_and(|status| status.success())
        {
            return Ok(());
        }
        eprintln!("warning: installing packages failed (attempt {attempt} of {INSTALL_ATTEMPTS})");
        if attempt < INSTALL_ATTEMPTS {
            std::thread::sleep(INSTALL_PAUSE * attempt);
        }
    }
    bail!(
        "installing {} failed {INSTALL_ATTEMPTS} times",
        packages.join(" ")
    )
}

/// Installs a root-owned file with `mode`, once `validate` (a command the
/// path is appended to), if given, accepts it. Written beside the
/// destination and renamed, so a reader never sees half of it.
pub fn install_file(
    path: &Path,
    content: &[u8],
    mode: u32,
    validate: Option<&[&str]>,
) -> Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let tmp = PathBuf::from(name);
    let written = (|| -> Result<()> {
        // Not through a link someone left at that name.
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(content)?;
        // The mode given at creation went through the umask.
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        drop(file);
        if let Some(validate) = validate {
            host::run(host::command(validate)?.arg(&tmp))
                .with_context(|| format!("{} would not be valid", path.display()))?;
        }
        fs::rename(&tmp, path).with_context(|| format!("installing {}", path.display()))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written?;
    // SELinux: give the new file the label its place calls for.
    if host::has_program("restorecon") {
        host::run(Command::new("restorecon").arg(path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_refuses_either_layouts_setup_and_the_other_layouts_pins() {
        let other_pins = if cfg!(feature = "legacy-runtime") {
            "/sys/fs/bpf/secure-host-world-write"
        } else {
            "/sys/fs/bpf/agentic-job-world-write"
        };
        assert_eq!(
            prepared_markers().collect::<Vec<_>>(),
            ["/etc/secure-host", "/etc/agentic-job", other_pins]
        );
    }

    /// With `[host.prepared]` the helper is the program's file, and
    /// setup refuses rather than go on without one, or through a link:
    /// in its preflight, before the root check that a test not run as
    /// root stops at, and so before any change to the host.
    #[test]
    fn a_prepared_host_keeps_only_a_helper_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("agentic-job");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&helper, &link).unwrap();
        let config = dir.path().join("config.toml");
        fs::write(&config, "[host.prepared]\n").unwrap();
        for (path, refused) in [
            (helper.as_path(), "none did"),
            (link.as_path(), "not a regular file"),
            (dir.path(), "not a regular file"),
        ] {
            let err = keep_program_helper(path).unwrap_err();
            assert!(format!("{err:#}").contains(refused), "{err:#}");
            // As root, a regression would go on to change this host.
            if !host::is_root() {
                let err = setup(|| read_host(&config), None, path).unwrap_err();
                assert!(format!("{err:#}").contains(refused), "{err:#}");
            }
        }
        fs::write(&helper, "binary").unwrap();
        check_program_helper(&helper).unwrap();
        keep_program_helper(&helper).unwrap();
        // A link to a helper that is there is refused too.
        let err = check_program_helper(&link).unwrap_err();
        assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
    }

    /// The secure-host binary's plan: a prepared file's refusals reach
    /// the proxy and its served port the endpoint, its program's tables
    /// are kept in the copy and read by nothing here.
    #[test]
    fn a_hosts_plan_takes_what_the_prepared_table_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for (text, refused, port) in [
            ("[setup]\npackages = [\"git\"]\n", &[][..], None),
            (
                "[agent]\nname = \"fake\"\n[host.prepared]\nserve-port = 7790\n\
                 [[host.prepared.refuse]]\nhost = \"100.64.0.1\"\nport = 18080\n\
                 [setup]\npackages = [\"git\"]\nagents = [\"x@1\"]\n",
                &[("100.64.0.1", 18080)][..],
                Some(7790),
            ),
        ] {
            fs::write(&path, text).unwrap();
            let plan = read_host(&path).unwrap();
            assert_eq!(plan.text, text);
            assert_eq!(plan.packages, ["git"]);
            let want: Vec<(String, u16)> = refused
                .iter()
                .map(|&(host, port)| (host.to_owned(), port))
                .collect();
            assert_eq!(plan.refused, want, "{text}");
            assert_eq!(plan.served_port, port, "{text}");
        }
        fs::write(&path, "[agent]\nname = \"fake\"\n").unwrap();
        let err = read_host(&path).err().unwrap();
        assert!(format!("{err:#}").contains("set nothing here"), "{err:#}");
    }

    #[test]
    fn the_served_name_needs_a_dns_name_with_a_certificate() {
        let name = "runner.tail1234.ts.net";
        let status = |dns: &str, certs: serde_json::Value| serde_json::json!({"Self": {"DNSName": dns}, "CertDomains": certs});
        let disabled = Err("HTTPS certificates disabled");
        for (status, wanted) in [
            (
                status("runner.tail1234.ts.net.", serde_json::json!([name])),
                Ok(name),
            ),
            (
                status("runner.tail1234.ts.net.", serde_json::Value::Null),
                disabled,
            ),
            (
                status("runner.tail1234.ts.net.", serde_json::json!(["other"])),
                disabled,
            ),
            (
                status("Runner!.", serde_json::json!(["Runner!"])),
                Err("no DNS name"),
            ),
        ] {
            match (tailnet_name(&status), wanted) {
                (Ok(got), Ok(wanted)) => assert_eq!(got, wanted),
                (Err(error), Err(wanted)) => {
                    assert!(format!("{error:#}").contains(wanted), "{error:#}")
                }
                (got, wanted) => panic!("{status}: got {got:?}, wanted {wanted:?}"),
            }
        }
    }

    #[test]
    fn crypto_policies_are_left_writable_by_their_owner_only() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("crypto-policies");
        let outside = dir.path().join("share");
        fs::create_dir_all(root.join("back-ends")).unwrap();
        fs::create_dir(&outside).unwrap();
        // Path under ROOT (or beside it), its mode, and whether it is found.
        let files = [
            ("back-ends/openssh.config", 0o646, true),
            ("back-ends/gnutls.config", 0o664, true),
            ("config", 0o644, false),
            ("../share/opensslcnf.txt", 0o666, true),
            ("../share/nss.txt", 0o644, false),
        ];
        for (name, mode, _) in files {
            let path = root.join(name);
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        symlink(
            "../../share/opensslcnf.txt",
            root.join("back-ends/opensslcnf.config"),
        )
        .unwrap();
        symlink("../../share/nss.txt", root.join("back-ends/nss.config")).unwrap();
        symlink("absent", root.join("back-ends/dangling.config")).unwrap();
        // A linked directory counts itself, and is not walked into.
        let linked = dir.path().join("linked");
        fs::create_dir(&linked).unwrap();
        fs::write(linked.join("inside"), "").unwrap();
        fs::set_permissions(linked.join("inside"), fs::Permissions::from_mode(0o666)).unwrap();
        symlink(&linked, root.join("linked")).unwrap();
        for (path, mode) in [
            (&root, 0o755),
            (&root.join("back-ends"), 0o777),
            (&linked, 0o775),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }

        let mut want: Vec<(PathBuf, u32)> = files
            .iter()
            .filter(|(name, _, found)| *found && !name.starts_with(".."))
            .map(|(name, mode, _)| (root.join(name), *mode))
            .chain([
                (root.join("back-ends"), 0o777),
                (root.join("back-ends/opensslcnf.config"), 0o666),
                (root.join("linked"), 0o775),
            ])
            .collect();
        want.sort();
        assert_eq!(writable_crypto_policies(&root).unwrap(), want);

        fix_crypto_policies(&root).unwrap();
        assert_eq!(writable_crypto_policies(&root).unwrap(), []);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & MODE_BITS;
        assert_eq!(mode(&root.join("back-ends/openssh.config")), 0o644);
        assert_eq!(mode(&outside.join("opensslcnf.txt")), 0o644);
        assert_eq!(mode(&root.join("back-ends")), 0o755);
        assert_eq!(mode(&linked), 0o755);
        assert_eq!(mode(&linked.join("inside")), 0o666);

        // A host without a crypto policy has nothing to fix; one that is
        // too large to look at is refused, not passed.
        assert_eq!(
            writable_crypto_policies(&dir.path().join("absent")).unwrap(),
            []
        );
        let large = dir.path().join("large");
        fs::create_dir(&large).unwrap();
        for index in 0..MAX_CRYPTO_POLICY_ENTRIES {
            fs::write(large.join(index.to_string()), "").unwrap();
        }
        assert!(writable_crypto_policies(&large).is_err());
    }

    #[test]
    fn systemd_versions() {
        let cases = [
            ("systemd 259 (259.5-0ubuntu3.4)\n+PAM +AUDIT", Some(259)),
            ("systemd 257 (257.9-1.el10)", Some(257)),
            ("systemd 256", Some(256)),
            ("systemd 257.1 (x)", None),
            ("run0 257", None),
            ("", None),
            ("systemd", None),
        ];
        for (text, want) in cases {
            assert_eq!(systemd_version(text), want, "{text:?}");
        }
    }

    #[test]
    fn only_the_discarding_core_pattern_discards() {
        let cases = [
            ("|/bin/false\n", true),
            ("|/bin/false", true),
            // Ubuntu's and RHEL's default, which keeps the dump for its uid.
            (
                "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F\n",
                false,
            ),
            ("core\n", false),
            ("|/bin/false %p\n", false),
            ("|/bin/false\n\n", false),
            ("", false),
        ];
        for (pattern, discards) in cases {
            assert_eq!(discards_cores(pattern), discards, "{pattern:?}");
        }
    }

    #[test]
    fn subordinate_uid_ranges() {
        let runner = |name: &str| User {
            name: name.to_owned(),
            uid: 1001,
            gid: 1001,
            home: "/home/runner".into(),
        };
        let subuid = "other:100000:65536\nrunner:165536:65536\n1001:300000:1000\nx:1:1\n";
        assert_eq!(
            subordinate_ranges(&runner("runner"), subuid),
            ["165536-231071", "300000-300999"]
        );
        // The runner's user may have none; that is no refusal.
        for (user, text) in [
            ("runner", ""),
            ("runner", "runner:x:1\n"),
            ("runne", "runner:165536:65536\n"),
            ("runner", "runner:5:0\n"),
        ] {
            assert!(
                subordinate_ranges(&runner(user), text).is_empty(),
                "{user} in {text:?}"
            );
        }
    }

    #[test]
    fn private_directories_add_to_the_defaults() {
        let runner = User {
            name: "runner".into(),
            uid: 1001,
            gid: 1001,
            home: "/home/runner".into(),
        };
        let config: Sandbox =
            toml::from_str("private-dirs = [\"/srv/work\", \"/opt/hca\"]").unwrap();
        let dirs: Vec<String> = private_dirs(&config, &runner)
            .iter()
            .map(|dir| dir.display().to_string())
            .collect();
        assert_eq!(
            dirs,
            [
                "/home/runner",
                "/opt/hca",
                "/var/run/tailscale",
                "/srv/work"
            ]
        );
    }

    #[test]
    fn deny_files() {
        // The lock alone: there is no second user to write a rule for.
        assert_eq!(
            sudoers_rules("runner"),
            format!(
                "runner ALL=(ALL:ALL) !ALL\nrunner ALL=(root) NOPASSWD: {} helper *\n",
                helper::SELF_COPY
            )
        );
        assert_eq!(
            polkit_deny(&["runner"]),
            "polkit.addRule(function(action, subject) {\n  if (subject.user == \"runner\") return polkit.Result.NO;\n});\n"
        );
        // A host's allow rule the legacy deny preceded must not answer first.
        assert!(POLKIT_DENY <= "/etc/polkit-1/rules.d/00-agentic-job-sandbox.rules");
        assert!(POLKIT_DENY < "/etc/polkit-1/rules.d/00-ci-allow.rules");
    }

    #[test]
    fn image_variables_are_dropped_and_nothing_else() {
        let cases = [
            (
                "PATH=/usr/bin\nXDG_RUNTIME_DIR=/run/user/1001\nLANG=C\n",
                Some(("PATH=/usr/bin\nLANG=C\n", vec!["XDG_RUNTIME_DIR"])),
            ),
            ("  XDG_RUNTIME_DIR=/x", Some(("", vec!["XDG_RUNTIME_DIR"]))),
            (
                "A=1\nexport ACTIONS_RUNNER_ACTION_ARCHIVE_CACHE=/opt/cache\nACTIONS_X=\"y\"\n",
                Some((
                    "A=1\n",
                    vec!["ACTIONS_RUNNER_ACTION_ARCHIVE_CACHE", "ACTIONS_X"],
                )),
            ),
            ("PATH=/usr/bin\n", None),
            ("XDG_RUNTIME_DIR_OTHER=1\n", None),
            ("GITHUB_ACTIONS_X=1\nNOTE=ACTIONS_=1\n", None),
            ("# XDG_RUNTIME_DIR=/x\n", None),
        ];
        for (text, want) in cases {
            let got = without_variables(text, image_variable);
            let want = want.map(|(kept, names): (&str, Vec<&str>)| {
                (
                    kept.to_owned(),
                    names.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                )
            });
            assert_eq!(got, want, "{text:?}");
        }
    }

    #[test]
    fn setup_requires_every_world_write_link() {
        let temp = tempfile::tempdir().unwrap();
        let links = temp.path().join("links");
        let refused = |pin: &Path| require_world_write_policy(pin).err().map(|e| e.to_string());
        assert!(
            refused(temp.path())
                .unwrap()
                .contains("world_write_permission")
        );
        fs::create_dir(&links).unwrap();
        for (index, name) in WORLD_WRITE_LINKS.iter().enumerate() {
            let error = refused(temp.path()).unwrap();
            assert!(error.contains(name), "{error}");
            assert!(error.contains("not loaded"), "{error}");
            fs::write(links.join(name), b"").unwrap();
            assert_eq!(
                refused(temp.path()).is_none(),
                index == WORLD_WRITE_LINKS.len() - 1
            );
        }
    }

    #[test]
    fn setup_timing_preserves_results() {
        assert_eq!(timed("test", || Ok(42)).unwrap(), 42);
        let error = timed::<()>("test", || bail!("stage failure")).unwrap_err();
        assert_eq!(error.to_string(), "stage failure");
    }

    #[test]
    fn the_runner_keeps_exactly_the_helper() {
        assert_eq!(
            runner_sudo_rules(),
            [
                "(ALL : ALL) !ALL",
                &format!("(root) NOPASSWD: {} helper *", helper::SELF_COPY)
            ]
        );
    }

    #[test]
    fn package_commands() {
        let packages = ["just".to_owned(), "gcc".to_owned()];
        let args = |command: &Command| -> Vec<String> {
            command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(
            args(&PackageManager::Dnf.install(&packages)),
            ["install", "-y", "--", "just", "gcc"]
        );
        assert_eq!(
            args(&PackageManager::Apt.install(&packages)),
            [
                "install",
                "-y",
                "--no-install-recommends",
                "--no-download",
                "--",
                "just",
                "gcc"
            ]
        );
        assert_eq!(
            args(&PackageManager::download(&packages)),
            [
                "install",
                "-y",
                "--no-install-recommends",
                "--download-only",
                "--",
                "just",
                "gcc"
            ]
        );
        let envs = |command: &Command| -> Vec<(String, String)> {
            command
                .get_envs()
                .filter_map(|(key, value)| {
                    Some((
                        key.to_string_lossy().into_owned(),
                        value?.to_string_lossy().into_owned(),
                    ))
                })
                .collect()
        };
        assert!(envs(&PackageManager::Dnf.install(&packages)).is_empty());
        let mut apt = envs(&PackageManager::Apt.install(&packages));
        apt.sort();
        assert_eq!(
            apt,
            [
                ("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned()),
                ("NEEDRESTART_SUSPEND".to_owned(), "1".to_owned())
            ]
        );
    }

    #[test]
    fn apt_download_harness_success_and_failure() {
        let mut success = Command::new("true");
        success.env("DEBIAN_FRONTEND", "noninteractive");
        let failure = Command::new("false");
        let unexpected_refresh = Command::new("/nonexistent/apt-refresh-must-not-run");
        download_apt_packages(&success, &unexpected_refresh).unwrap();
        let error = download_apt_packages(&failure, &success).unwrap_err();
        assert!(error.to_string().contains("apt download failed"));

        let dir = tempfile::tempdir().unwrap();
        let mut stale_index = Command::new("sh");
        stale_index.args([
            "-c",
            "if test -e \"$1\"; then exit 0; fi; touch \"$1\"; exit 100",
            "download",
        ]);
        stale_index.arg(dir.path().join("attempted"));
        download_apt_packages(&stale_index, &success).unwrap();
    }

    #[test]
    fn apt_download_real_name_resolution_failure() {
        const HELPER: &str = "/usr/lib/apt/apt-helper";
        if !Path::new(HELPER).exists() {
            eprintln!("skipped: no {HELPER}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut download = Command::new(HELPER);
        download.args([
            "-o",
            "Acquire::http::Proxy=DIRECT",
            "-o",
            "Acquire::Retries=0",
            "download-file",
            "http://mirror.invalid/package.deb",
        ]);
        download.arg(dir.path().join("package.deb"));
        let started = Instant::now();
        // A resolver that hangs instead of failing waits out this budget,
        // not production's.
        let error =
            download_apt_packages_within(&download, &Command::new("true"), Duration::from_secs(45))
                .unwrap_err();
        eprintln!(
            "Real apt DNS failure: {error}; stopped after {:.3?}",
            started.elapsed()
        );
        assert!(error.to_string().contains("name resolution/DNS"));
        assert!(started.elapsed() < Duration::from_secs(55));
    }

    /// A shell command running SCRIPT with ARGS as `$1`...
    fn sh(script: &str, args: &[&Path]) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script, "sh"]).args(args);
        command
    }

    /// Exercise the deadline, shortened, with a DNS-failing acquisition
    /// method that stays stuck and ignores TERM. Never run dpkg or change
    /// the host.
    #[test]
    fn apt_download_dns_failure_harness_stops_at_the_deadline() {
        let download = sh(
            "trap '' TERM; printf \"Temporary failure resolving 'mirror.invalid' (harness)\\n\" >&2; exec sleep 120",
            &[],
        );
        let refresh = Command::new("false");
        let budget = Duration::from_secs(2);
        let started = Instant::now();
        let error = download_apt_packages_within(&download, &refresh, budget).unwrap_err();
        let elapsed = started.elapsed();
        eprintln!("DNS failure harness: {error}; stopped after {elapsed:.3?}");
        assert!(error.to_string().contains(APT_DEADLINE_EXCEEDED), "{error}");
        assert!(
            elapsed < budget + Duration::from_secs(APT_KILL_AFTER_SECONDS + 3),
            "{elapsed:?}"
        );
    }

    /// Only the deadline stops a step that works for a while without
    /// writing where apt usually does, as a download to a relocated cache or
    /// a refresh running a slow hook would.
    #[test]
    fn apt_download_quiet_steps_run_to_completion() {
        let dir = tempfile::tempdir().unwrap();
        let attempted = dir.path().join("attempted");
        let download = sh(
            "sleep 2; if test -e \"$1\"; then exit 0; fi; touch \"$1\"; exit 100",
            &[&attempted],
        );
        let refresh = sh("sleep 2", &[]);
        download_apt_packages_within(&download, &refresh, Duration::from_secs(30)).unwrap();
    }

    #[test]
    fn only_missing_plain_deb_packages_need_installation() {
        for manager in [PackageManager::Apt, PackageManager::Dnf] {
            for (package, installed, needed) in [
                ("nftables", true, false),
                ("python3-venv", false, true),
                ("libfoo1:amd64", true, false),
                ("tool=1.2", true, true),
                ("tool/stable", true, true),
                ("./tool.deb", true, true),
                ("tool*", true, true),
                ("?installed", true, true),
            ] {
                assert_eq!(
                    manager.needed_with(package, |_| installed),
                    manager == PackageManager::Dnf || needed,
                    "{manager:?}: {package}"
                );
            }
            assert!(!manager.refresh_before(1));
            assert!(manager.refresh_before(2));
        }
    }
}

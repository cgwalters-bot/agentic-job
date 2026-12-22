//! The command line: the table in docs/plan.md, and nothing else.
//!
//! Each command's arguments live in its own module; this file only names
//! the commands and dispatches to them.

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::config::compose;
use crate::exit::Exit;
use crate::{
    acp_drive, audit, check, collect, event, policy, run, sandbox, secure_host, workflows,
};

#[derive(Debug, Parser)]
#[command(name = "agentic-job", version, about, propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Consume an admitted command label before starting the agent
    Activate(crate::activate::Args),
    /// Build and locally validate outputs before handing them back
    #[command(subcommand)]
    Handback(crate::handback::Command),
    /// Inspect downloaded run artifacts without executing or applying them
    Audit(audit::Args),
    /// Check one run's request against the caller's bounds and print policy.json
    Policy(Box<policy::Args>),
    /// Prepare and probe the host the agent runs on
    #[command(subcommand)]
    Sandbox(sandbox::Command),
    /// The steps of the secure-host action: host admission, apt, the world-write policy, setup from a host's file, its probes
    #[command(subcommand)]
    SecureHost(secure_host::Command),
    /// Run the agent in the sandbox and take what it hands back
    Run(run::Args),
    /// Protect all artifacts of the current run; this cannot be undone
    FlagSecurityFinding,
    /// Upload staged resource snapshots after the primary artifacts are safe
    UploadEvidence(run::evidence::Upload),
    /// Talk to a session run's agent over its endpoint
    #[command(subcommand)]
    Session(crate::session::Command),
    /// Check the provider's API key that `register = "api-key"` needs, before the host is secured
    CheckKey(run::key_check::Args),
    /// Check SAFE_OUTPUTS_PAT, from the environment, before the agent runs: it must be able to apply to the output repository
    CheckApplyToken(crate::apply_token::Args),
    /// Register a `github-oidc` run at the inference proxy for a later job's `run`, in a job that runs nothing else
    Register(run::register::Args),
    /// Validate and sanitize handed-back requests as gh-aw's collector does, for `check --collected`
    Collect(collect::Args),
    /// Check handed-back outputs and patch against the policy
    Check(check::Args),
    /// Capture bounded public-base secret evidence in the trusted policy job
    CaptureBaseSecrets(check::base::Args),
    /// Replay a checked endpoint-redacted primary patch against its verified base
    ReplayTrial(check::replay::Args),
    /// Inspect checked proposals with a bounded model request before apply
    Detect(crate::detect::Args),
    /// Publish checked outputs, and the caller's commit status, to a Forgejo repository
    Apply(crate::apply::Args),
    /// Print, as step outputs, the repositories and permissions of the App installation token apply mints for each role bound to an App
    AppTokenScope(crate::apply::app_token::Args),
    /// Link checked pull requests to the caller's issue before publication
    LinkIssue(crate::apply::issue_reference::Args),
    /// Hold checked test evidence to the tree apply's trial made of the patch, and count its outcomes in the pull request
    TestEvidence(crate::apply::test_evidence::Args),
    /// Leave out of apply's checked outputs what an earlier attempt applied, and name the rest
    Applied(crate::apply::applied::Args),
    /// Say in step outputs and the job summary where what apply made is, or why a run made nothing, from applied.json
    Result(crate::apply::result::Args),
    /// Publish on GitHub, as gh-aw's handlers would, the checked outputs the policy's native_handlers route here
    Publish(crate::apply::publish::Args),
    /// Open the policy's checked secondary pull request on GitHub, from SAFE_OUTPUTS_PAT's fork, after apply's handlers
    SecondaryPullRequest(crate::apply::secondary::Args),
    /// Rebuild and push a checked replacement series of a pull request's branch
    #[command(subcommand)]
    Replacement(crate::apply::replacement::Command),
    /// Read, with GH_TOKEN, the pull request a run pushes to and the repository its commit may go to
    #[command(subcommand)]
    Push(crate::apply::push::Command),
    /// Write a run's status in the one marked comment on its item, from the workflow step's environment
    Status(crate::apply::status::Args),
    /// Annotate why check refused outputs or apply's handlers failed them, bounded and neutralized
    #[command(subcommand)]
    Diagnostics(crate::diagnostics::Command),
    /// Decide whether the event that started the workflow may start a run, and write its task
    Event(event::Args),
    /// Check a dispatch.yml run's inputs and item, and write its agent, skills and task, before any policy job
    Dispatch(crate::dispatch::Args),
    /// Correlate and fetch an external hand-back using a caller-owned dispatch record (read only)
    ExternalFetch(crate::external::Args),
    /// Refuse external apply unless this caller's trusted check and detection succeeded
    ExternalRelease(crate::external::ReleaseArgs),
    /// Run one Testing Farm request and fetch its bounded hand-back, the token kept out of the request
    TestingFarmLaunch(crate::testing_farm::Args),
    /// Cancel the request a stopped testing-farm-launch left live, from its ID file
    TestingFarmCancel(crate::testing_farm::CancelArgs),
    /// Resolve trusted workflow review routing without running reviewed code
    #[command(subcommand)]
    Review(crate::review::Command),
    /// Write a run's configuration from a file and settings given one at a time
    Config(compose::Args),
    /// Check a repository's workflow files for the job shape that keeps untrusted steps sandboxed
    #[command(subcommand)]
    Workflows(workflows::Command),
    /// Start a second agent over ACP and drive it, as a run's agent: see docs/harness.md
    #[command(name = acp_drive::COMMAND, subcommand)]
    AcpDrive(acp_drive::Command),
    /// Become the agent, as the sandbox user: what `run` has the session start
    #[command(name = run::launch::COMMAND, hide = true)]
    LaunchAgent(run::launch::Args),
    /// The privileged operations the runner's user keeps after `sandbox setup`, run as root through its one sudo rule
    #[command(name = sandbox::helper::COMMAND, hide = true, subcommand)]
    Helper(sandbox::helper::Op),
}

impl Command {
    pub fn run(&self) -> Result<Exit> {
        match self {
            Self::Activate(args) => crate::activate::run(args),
            Self::Handback(command) => command.run(),
            Self::Audit(args) => audit::run(args),
            Self::Policy(args) => policy::run(args),
            Self::Sandbox(command) => command.run(),
            Self::SecureHost(command) => command.run(),
            Self::Run(args) => run::run(args),
            Self::FlagSecurityFinding => run::finding::flag().map(|()| Exit::Success),
            Self::UploadEvidence(args) => {
                args.run();
                Ok(Exit::Success)
            }
            Self::Session(command) => command.run(),
            Self::CheckKey(args) => run::key_check::run(args),
            Self::CheckApplyToken(args) => crate::apply_token::run(args),
            Self::Register(args) => run::register::run(args),
            Self::Collect(args) => collect::run(args),
            Self::Check(args) => check::run(args),
            Self::CaptureBaseSecrets(args) => check::base::run(args),
            Self::ReplayTrial(args) => check::replay::run(args),
            Self::Detect(args) => crate::detect::run(args),
            Self::Apply(args) => crate::apply::run(args),
            Self::AppTokenScope(args) => crate::apply::app_token::run(args),
            Self::LinkIssue(args) => crate::apply::issue_reference::run(args),
            Self::TestEvidence(args) => crate::apply::test_evidence::run(args),
            Self::Applied(args) => crate::apply::applied::run(args),
            Self::Result(args) => crate::apply::result::run(args),
            Self::Publish(args) => crate::apply::publish::run(args),
            Self::SecondaryPullRequest(args) => crate::apply::secondary::run(args),
            Self::Replacement(command) => command.run(),
            Self::Push(command) => command.run(),
            Self::Status(args) => crate::apply::status::run(args),
            Self::Diagnostics(command) => command.run(),
            Self::Event(args) => event::run(args),
            Self::Dispatch(args) => crate::dispatch::run(args),
            Self::ExternalFetch(args) => crate::external::run(args),
            Self::ExternalRelease(args) => crate::external::release(args),
            Self::TestingFarmLaunch(args) => crate::testing_farm::run(args),
            Self::TestingFarmCancel(args) => crate::testing_farm::cancel(args),
            Self::Review(command) => command.run(),
            Self::Config(args) => compose::run(args),
            Self::Workflows(command) => command.run(),
            Self::AcpDrive(command) => command.run(),
            Self::LaunchAgent(args) => run::launch::run(args),
            Self::Helper(op) => sandbox::helper::run(op),
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    /// The command lines of the plan's table.
    const PLAN: &[&[&str]] = &[
        &[
            "policy",
            "--allow",
            "allow.toml",
            "--repo",
            "owner/name",
            "--clone-url",
            "https://example.org/owner/name",
            "--base",
            "main",
            "--kind",
            "branch",
            "--outputs",
            "create_pull_request,noop",
            "--max-outputs",
            "2",
        ],
        &["sandbox", "setup", "--config", "c.toml"],
        &["sandbox", "prepare", "--config", "c.toml"],
        &["sandbox", "check"],
        &["check-key", "--config", "c.toml"],
        &["register", "--config", "c.toml", "--output", "out"],
        &[
            "run", "--policy", "p.json", "--task", "task.md", "--meta", "m.json", "--out", "out",
        ],
        &[
            "collect",
            "--policy",
            "p.json",
            "--outputs",
            "dir",
            "--collected",
            "agent_output.json",
        ],
        &[
            "check",
            "--policy",
            "p.json",
            "--outputs",
            "dir",
            "--collected",
            "agent_output.json",
        ],
        &[
            "check",
            "--policy",
            "p.json",
            "--outputs",
            "dir",
            "--collected",
            "agent_output.json",
            "--report",
            "r.json",
        ],
        &[
            "apply",
            "--forge",
            "forgejo",
            "--server",
            "https://forge.example",
            "--repo",
            "owner/name",
            "--policy",
            "p.json",
            "--checked",
            "dir",
            "--run-url",
            "https://forge.example/owner/name/actions/runs/1",
            "--comment-target",
            "5",
            "--push-repo",
            "bot/name",
            "--status",
            "success",
            "--status-sha",
            "1111111111111111111111111111111111111111",
        ],
        &[
            "secondary-pull-request",
            "--policy",
            "p.json",
            "--checked",
            "dir",
            "--run-id",
            "7",
            "--run-url",
            "https://github.com/owner/name/actions/runs/7",
        ],
    ];

    #[test]
    fn plan_commands_parse() {
        for args in PLAN {
            Cli::try_parse_from(std::iter::once(&"agentic-job").chain(*args))
                .unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
    }

    #[test]
    fn gitlab_status_context_flags() {
        let base = [
            "agentic-job",
            "apply",
            "--forge",
            "gitlab",
            "--server",
            "https://gitlab.example",
            "--repo",
            "owner/name",
            "--policy",
            "p.json",
            "--checked",
            "dir",
            "--run-url",
            "https://gitlab.example/run/7",
            "--status",
            "success",
            "--status-sha",
            "1111111111111111111111111111111111111111",
        ];
        for (extra, accepted) in [
            (vec![], true), // Legacy syntax parses, but preflight explains the missing context.
            (vec!["--status-ref", "main"], false),
            (vec!["--status-pipeline-id", "7"], false),
            (
                vec!["--status-ref", "main", "--status-pipeline-id", "0"],
                false,
            ),
            (
                vec!["--status-ref", "main", "--status-pipeline-id", "7"],
                true,
            ),
        ] {
            assert_eq!(
                Cli::try_parse_from(base.into_iter().chain(extra.clone())).is_ok(),
                accepted,
                "{extra:?}"
            );
        }
    }

    /// Not in the plan's table: what a workflow writes the configuration
    /// with, from inputs that may hold anything.
    #[test]
    fn the_configuration_writer_parses() {
        let cli = Cli::try_parse_from([
            "agentic-job",
            "config",
            "--from",
            "caller.toml",
            "--string",
            "agent.model=--help",
            "--string",
            "inference.url=",
            "--integer",
            "limits.budget=500",
            "--list",
            "setup.packages=just jq",
            // As prepare passes its input: a value, whatever it begins with.
            "--inference-address=--help",
        ]);
        cli.unwrap();
    }

    /// Not in the plan's table: a host's configuration. A job's steps run
    /// as the runner's user; there is no command to enter a second one.
    #[test]
    fn a_job_without_an_agent_parses() {
        Cli::try_parse_from([
            "agentic-job",
            "config",
            "--host",
            "--boolean",
            "sandbox.lock-runner=true",
        ])
        .unwrap();
        assert!(Cli::try_parse_from(["agentic-job", "sandbox", "exec", "--", "true"]).is_err());
    }

    /// Not in the plan's table: the secure-host action's steps before setup.
    #[test]
    fn the_secure_host_steps_parse() {
        let lines: &[&[&str]] = &[
            &["supported"],
            &["apt"],
            &["world-write", "/tmp/bin/world_write.bpf.o"],
            &[
                "world-write",
                "/tmp/bin/world_write.bpf.o",
                "--deny-runner-reads",
            ],
            &["inference", "/tmp/secure-host/config.toml"],
        ];
        for args in lines {
            Cli::try_parse_from(["agentic-job", "secure-host"].iter().chain(*args))
                .unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
        for bad in [
            &["secure-host"][..],
            &["secure-host", "world-write"],
            &["secure-host", "inference"],
            // The image's entrypoint is the secure-host binary's.
            &["secure-host", "image", "/tmp/secure-host/config.toml"],
            &["secure-host", "supported", "/etc/os-release"],
        ] {
            assert!(
                Cli::try_parse_from(["agentic-job"].iter().chain(bad)).is_err(),
                "{bad:?} parsed"
            );
        }
    }

    /// `sandbox check` ran it as the removed sandbox user (agentic-job#2989).
    #[test]
    fn the_sandbox_users_prober_is_gone() {
        assert!(Cli::try_parse_from(["agentic-job", "sandbox", "probe-local"]).is_err());
    }

    /// Not in the plan's table: what the runner's user has root do after
    /// setup, each operation as `sandbox::root` spells it.
    #[test]
    fn the_helper_parses() {
        let ops: &[&[&str]] = &[
            &["ping"],
            &["egress-log-size"],
            &["egress-log", "--from", "0"],
            &["tailscale-status"],
        ];
        for op in ops {
            Cli::try_parse_from(["agentic-job", "helper"].iter().chain(*op))
                .unwrap_or_else(|err| panic!("{op:?}: {err}"));
        }
        // The second user's operations went with it (agentic-job#2989).
        for bad in [
            &["helper"][..],
            &["helper", "enter", "--chdir", "/home/agent", "--", "true"],
            &["helper", "egress-log"],
            &["helper", "reap"],
            &["helper", "disable-linger"],
            &["helper", "crontab-remove"],
            &["helper", "pkexec-control"],
        ] {
            assert!(
                Cli::try_parse_from(["agentic-job"].iter().chain(bad)).is_err(),
                "{bad:?} parsed"
            );
        }
    }

    /// Not in the plan's table: what a run's agent drives a child with.
    #[test]
    fn the_driver_parses() {
        let lines: &[&[&str]] = &[
            &["start", "--agent", "vibe"],
            &["start", "--agent", "vibe", "--model", "m", "--cwd", "/w"],
            &["prompt", "--timeout", "100", "What is your task?"],
            &["prompt", "--", "--help"],
            &["events"],
            &["events", "--since", "12"],
            &["cancel"],
            &["stop"],
            &["status"],
        ];
        for args in lines {
            Cli::try_parse_from(["agentic-job", "acp-drive"].iter().chain(*args))
                .unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
        for bad in [
            &["acp-drive"][..],
            &["acp-drive", "start"],
            &["acp-drive", "prompt"],
            &["acp-drive", "prompt", "--timeout", "0", "x"],
            &["acp-drive", "events", "--since", "-1"],
        ] {
            assert!(
                Cli::try_parse_from(["agentic-job"].iter().chain(bad)).is_err(),
                "{bad:?} parsed"
            );
        }
    }

    #[test]
    fn bad_command_lines_are_refused() {
        let cases: &[&[&str]] = &[
            &[],
            &["egress", "serve"],
            &["policy"],
            &[
                "policy", "--allow", "a", "--repo", "r", "--base", "b", "--kind", "other",
            ],
            &["sandbox"],
            &["sandbox", "setup"],
            &["sandbox", "check", "--config", "c.toml"],
            &["run", "--policy", "p.json"],
            &["check", "--outputs", "dir"],
            &["check", "--policy", "p.json", "--outputs", "dir"],
            &["collect", "--policy", "p.json", "--outputs", "dir"],
            &["collect", "--policy", "p.json", "--unported"],
            &["launch-agent"],
            // GitHub's apply is still gh-aw's handlers in apply.yml.
            &[
                "apply",
                "--forge",
                "github",
                "--server",
                "s",
                "--repo",
                "o/n",
                "--policy",
                "p",
                "--checked",
                "d",
                "--run-url",
                "u",
            ],
            &[
                "apply",
                "--forge",
                "forgejo",
                "--server",
                "s",
                "--repo",
                "o/n",
                "--policy",
                "p",
                "--checked",
                "d",
                "--run-url",
                "u",
                "--token",
                "t",
            ],
            // A status needs both its state and its commit, and a state
            // both forges have.
            &[
                "apply",
                "--forge",
                "forgejo",
                "--server",
                "s",
                "--repo",
                "o/n",
                "--policy",
                "p",
                "--checked",
                "d",
                "--run-url",
                "u",
                "--status",
                "success",
            ],
            &[
                "apply",
                "--forge",
                "forgejo",
                "--server",
                "s",
                "--repo",
                "o/n",
                "--policy",
                "p",
                "--checked",
                "d",
                "--run-url",
                "u",
                "--status",
                "warning",
                "--status-sha",
                "1111111111111111111111111111111111111111",
            ],
        ];
        for args in cases {
            let parsed = Cli::try_parse_from(std::iter::once(&"agentic-job").chain(*args));
            assert!(parsed.is_err(), "{args:?} parsed");
        }
    }
}

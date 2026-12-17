//! `agentic-job push`: where a run's commit goes on GitHub, which is the
//! safe-outputs library's ([`safe_outputs::apply::push`]), re-exported
//! here. `push resolve` is policy.yml's, with the policy job's read-only
//! token, and `push target` apply.yml's fork step, with apply's; this
//! reads the token from the environment and the handlers' files without
//! following a link, and prints the answer as step outputs.

use anyhow::Result;
pub use safe_outputs::apply::push::*;

use super::github::GH_TOKEN_ENV;
use crate::exit::Exit;
use crate::policy::{Bounds, Load};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// For policy: print the branch, head, current base and author of the pull request a run pushes to
    Resolve {
        #[command(flatten)]
        request: ResolveArgs,
        /// Trusted caller bounds; absent, only the addressed PR supplies its base
        #[arg(long, value_name = "FILE")]
        allow: Option<std::path::PathBuf>,
        /// The lowercase 40-hex commit SHA the pull request must still be at; empty for whatever head it has
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        expected_head: String,
    },
    /// For apply: print the repository a run's commit is pushed to, forking for a new pull request
    Target {
        #[command(flatten)]
        args: TargetArgs,
        /// The trusted policy packaged by check, for a stacked base.
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
    },
    /// For apply: set draft state after a verified continuation, respecting hold labels
    Finish(super::readiness::Args),
}

impl Command {
    pub fn run(&self) -> Result<Exit> {
        match self {
            Self::Resolve {
                request,
                allow,
                expected_head,
            } => {
                let expected = Some(expected_head.as_str()).filter(|head| !head.is_empty());
                if let Some(expected) = expected {
                    summarized(crate::review::expected_head(FIX, expected))?;
                }
                let github = super::github::from_env(GH_TOKEN_ENV)?;
                let upstream = allow
                    .as_deref()
                    .map(Bounds::load)
                    .transpose()?
                    .and_then(|bounds| bounds.github)
                    .is_some_and(|github| github.outputs.upstream_pull_request_base);
                let pull = resolve_with_head_check(&github, request, upstream, |head| {
                    expected.map_or(Ok(()), |expected| {
                        summarized(crate::review::still_at(FIX, expected, head))
                    })
                })?;
                println!("branch={}", pull.branch);
                println!("head={}", pull.head);
                println!("replacement-base={}", pull.base);
                println!("author={}", pull.author);
            }
            Self::Target { args, policy } => {
                let github =
                    super::github::from_role_env(super::roles::Role::ForkPush, GH_TOKEN_ENV)?;
                let policy = policy
                    .as_deref()
                    .map(crate::policy::Policy::load)
                    .transpose()?;
                let target = target(
                    &github,
                    args,
                    policy.as_ref().and_then(|p| p.stack_base.as_ref()),
                    &super::read_checked,
                )?;
                if let Some(repo) = target.repo {
                    println!("repo={repo}");
                }
                if let Some(base) = target.current_base {
                    println!("current-base={base}");
                }
            }
            Self::Finish(args) => return super::readiness::run(args),
        }
        Ok(Exit::Success)
    }
}

const FIX: &str = "Fix run";

/// RESULT, with a refusal also in the job summary, where a caller looks
/// first: it names only commit SHAs, checked before they get here.
fn summarized(result: Result<()>) -> Result<()> {
    if let Err(err) = &result
        && let Err(write_err) =
            super::applied::append("GITHUB_STEP_SUMMARY", &format!("**Refused:** {err}\n"))
    {
        eprintln!("Cannot write fix refusal summary: {write_err:#}");
    }
    result
}

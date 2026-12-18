//! The ACP session: one agent process, driven over the Agent Client
//! Protocol (<https://agentclientprotocol.com>), recorded, and held to its
//! limits. It came from the old tree's `harness/` (`bot-harness`) in
//! step 3 of docs/plan.md.
//!
//! It is a library whose one command, `session connect` ([`connect`]),
//! is a client of the bridge, not a session: `run` drives it with
//! [`run()`], which
//!
//! - starts the agent ([`agents`]) behind the caller's wrapper, with its
//!   standard streams on sockets, so that `run0` can take it into the
//!   sandbox user's login session ([`process`]);
//! - opens a session in the work directory and sends the task as a
//!   prompt, advertising no filesystem or terminal capability, so the
//!   agent uses its own tools inside the sandbox;
//! - where the run asks for it and the agent advertises a goal control,
//!   sets the task as its goal ([`goal`]);
//! - answers the agent's permission requests from a policy
//!   ([`permission`]);
//! - warns the agent as the run nears a limit, has it hand back near
//!   one, and stops it at one ([`budget`]);
//! - where the run asks for it, passes on what changes on the run's item
//!   while the agent works ([`steer`]);
//! - records every message in both directions to `acp.jsonl`
//!   ([`transcript`]) and prints a condensed line for each event
//!   ([`digest`]);
//! - kills what the agent left running, and writes `harness.json`.
//!
//! A session is the agent-facing half of an ACP proxy: the agent's
//! client, with a list of attached clients ([`clients`]) that the agent's
//! notifications are passed on to. The list is empty for a task run. With
//! `[session] listen`, [`bridge`] is the client-facing half, and the
//! session goes on after the task's turn to its client's prompts
//! (specs/session.md).
//!
//! The session stays in agentic-job. Extracting it to a crate of its own
//! (agentic-job#3129) needed new seams for configuration, credential
//! names, limits, exit states and sanitization, and measured no build-time
//! gain worth them: a fresh release build got about 2% slower (one
//! sample) and incremental builds gained at most about a second. The
//! measurements are in docs/layout.md's history. Revisit only with a
//! measured bottleneck.

pub mod agents;
pub mod bridge;
pub mod budget;
pub mod clients;
pub mod compaction;
pub mod connect;
pub mod digest;
mod driver;
pub mod goal;
pub mod permission;
pub mod process;
pub mod provider;
pub mod sampler;
pub mod steer;
pub mod transcript;
pub mod vibe;

pub use agents::AgentSpec;
pub use budget::Limits;
pub use clients::Clients;
pub use driver::{
    HttpMcp, Options, Outcome, OutputCheck, RESULT_FILE, RESULT_SCHEMA, Restate, RunResult,
    STALLED, run,
};
pub use permission::Policy;
pub use process::Launch;
pub use sampler::{RESOURCES_FILE, Samples};
pub use transcript::{ACP_LOG, Log, Record, STDERR_LOG};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Join a session run's conversation from a terminal or another agent: each line of standard input is a prompt
    Connect(connect::Args),
}

impl Command {
    pub fn run(&self) -> anyhow::Result<crate::exit::Exit> {
        match self {
            Self::Connect(args) => connect::run(args),
        }
    }
}

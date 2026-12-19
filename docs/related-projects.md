# Related projects

> This text is LLM generated.

agentic-job runs one coding agent in one sandboxed job on a forge and turns
what the agent asks for into checked [safe outputs](safe-outputs.md). It
does not schedule work, keep a task board or coordinate several agents; a
caller does that. This page helps you decide whether another project fits
your need better, or works alongside agentic-job.

The gh-aw comparison was checked against gh-aw v1.2.2 in November 2026;
the other descriptions are observations from September and October 2026,
not an audit of each current release.

| Project | What it is | Relation to agentic-job |
| --- | --- | --- |
| [GitHub Agentic Workflows (gh-aw)](#github-agentic-workflows-gh-aw) | Agent workflows compiled to GitHub Actions | Closest alternative; source of the safe-output format |
| [Paperclip](#paperclip) | Server and web UI for a "company" of agents | A scheduler and board; local adapters run unsandboxed |
| [fullsend](#fullsend) | Agent framework for GitHub, GitLab and Forgejo | Overlaps; separate dispatch, sandbox and apply scripts |
| [agentic-ci](#agentic-ci) | Python CLI running agents in CI | Overlaps closely; drives agent CLIs directly |
| [Agent Client Protocol](#agent-client-protocol) | Protocol between clients and agents | Used as-is by the harness |
| [OpenShell](#openshell) | Kernel-enforced agent sandbox | Candidate sandbox and egress layer; untried |
| [Hive](#hive) | Issue classifier and agent dispatcher | A scheduler; overlaps with agentic-job's callers |
| [devaipod](#devaipod) | Earlier podman and devcontainer agent tool | Archived predecessor |
| [Scion, Ambient Code](#others) | Multi-agent platforms | Larger scope; orchestration |

## GitHub Agentic Workflows (gh-aw)

See the [gh-aw comparison](background-ghaw.md) for the differences and the
parts agentic-job uses.

## Paperclip

[Paperclip](https://paperclip.ing/) is a Node.js server and web UI for
running a "company" of agents with an org chart, goals, budgets and an
issue board. Agents [wake](https://docs.paperclip.ing/start/core-concepts)
on a timer, an assignment or a mention, and run through adapters such as
Claude Code, Codex or a webhook.

Paperclip keeps its board in PostgreSQL. A scheduler built on agentic-job
can use the forge's issues and pull requests instead. Paperclip's
[runtime guide](https://github.com/paperclipai/paperclip/blob/master/docs/agents-runtime.md#9-security-and-risk-notes)
notes that local CLI adapters run unsandboxed on the host, with remote
sandboxes as optional plugins.

## fullsend

[fullsend](https://github.com/fullsend-ai/fullsend) is a framework for
autonomous agents on GitHub, GitLab and Forgejo, with its own dispatch,
sandbox, harness and privileged scripts that apply an agent's output.
A [proposal](https://github.com/fullsend-ai/fullsend/pull/6614) there
suggests adopting the safe-outputs model in place of privileged
post-scripts. agentic-job aims to be usable as an ordinary CI step, such
as a Forgejo Actions job or a Tekton step, not only a GitHub Actions
workflow. [Donating agentic-job to fullsend](fullsend.md) collects the
plan to move this repository into the fullsend-ai organization.

### Publishing fullsend's retro summary

In `RETRO_MODE=summary_only`, fullsend's retro post-script makes one write:
a summary comment on the originating item. A
[proposals-mode](workflow.md#proposals-from-a-non-agent-job) caller can
publish it instead. An export step in place of the post-script writes the
rendered comment as one `{"type":"add_comment","body":...}` line with no
destination fields, and the call sets `comment-target` to the item, with
bounds admitting one `add_comment` in that repository and routing it to
`agentic-job publish` with `native_handlers = ['add_comment']`. The
[fixture test](../crates/agentic-job/tests/fullsend_retro.rs) takes a
result shaped like fullsend's validated `agent-result.json` through
collect, check and publish against a loopback GitHub; its rendering is a
copy of fullsend's, not fullsend's own code.

The export cuts the body to GitHub's 65536 UTF-16 units less what apply's
marker and footer may add (`add_comment`'s `max` less its `footer` in
[handler-limits.json](../crates/safe-outputs/src/check/handler-limits.json)),
not to fullsend's 65000 characters. That reserve still applies to the pinned
gh-aw comment route. With native publication, `publish` instead fits the body
to GitHub's limit after adding the actual publisher text.

## agentic-ci

[agentic-ci](https://github.com/opendatahub-io/agentic-ci) is a Python CLI
that runs Claude Code, OpenCode or Codex non-interactively in CI, with
`local`, `podman` and `openshell` backends, OpenTelemetry token and cost
summaries, and gates before and after a run for sensitive files, commit
authorship and leaked secrets. It drives each agent's CLI directly where
agentic-job uses ACP; its gates overlap with the safe-output check.

## Agent Client Protocol

The [Agent Client Protocol](https://agentclientprotocol.com) and its
adapters are what the [harness](harness.md) is built on. They are used
unmodified, and problems are reported upstream.

## OpenShell

[OpenShell](https://github.com/NVIDIA/OpenShell) enforces filesystem,
system call and network policy for agents in the kernel and injects
credentials only for approved endpoints. It could provide the sandbox and
egress policy if it allows nested rootless Podman and `/dev/kvm`; that has
not been tried.

## Hive

[Hive](https://github.com/hivecommons/hive) is a Go program that
enumerates GitHub issues and pull requests, filters and classifies them
deterministically before any model sees them, and dispatches agents in
tmux sessions behind a token-scoping proxy. It is a scheduler, so it
overlaps with what calls agentic-job, not with agentic-job itself.
[Hive's pipeline](hive.md) compares its stages, pacing and token tiers
with a coordinator design.

## devaipod

[devaipod](https://github.com/cgwalters/devaipod), an earlier tool by the
same author, combined OpenCode, Podman, devcontainer specifications and a
fine-grained forge MCP server. It was archived in July 2026 in favor of
separate unprivileged users and OpenShell. Its
[related projects page](https://github.com/cgwalters/devaipod/blob/main/docs/src/related-projects.md)
covers OpenHands, SWE-agent, Goose and others.

## Others

[Scion](https://github.com/GoogleCloudPlatform/scion) is a multi-agent
orchestration platform with agent-agnostic containers, per-agent
credentials and messaging between agents.
[Ambient Code](https://github.com/ambient-code/platform) hosts teams of
agents on Kubernetes. Both work at a larger scope than agentic-job, which
runs one agent per job and leaves orchestration to its caller.

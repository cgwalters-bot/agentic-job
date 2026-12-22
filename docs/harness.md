# Agent harnesses

> This text is LLM generated.

The [Agent Client Protocol](https://agentclientprotocol.com) (ACP) is how
`agentic-job run` talks to an agent over standard input and output. The harness
starts the agent, sends it the task, enforces run limits and records the session.
The built-in adapters handle agent-specific launch, configuration and inference
setup. Speaking ACP alone isn't enough: `run` only supports the adapters listed
below, not arbitrary ACP servers.

To keep a finding out of public run artifacts, the agent can call
`agentic-job flag-security-finding` with no arguments. Once flagged, the run
cannot revert to plaintext publication. After the usual staging checks, the
harness bundles the artifacts (including hand-back files and optional resource
snapshots). The calling workflow passes the operator's public certificate in
the `run` action's `security-openpgp-cert` input. Encryption needs `/usr/bin/gpg`.
Look for `run.tar.gpg` in
the `protected-run` artifact (with the run's artifact prefix). The harness
withholds the bundle without a certificate or if the aggregate tar or ciphertext
exceeds its size limit, even when each artifact fits its own limit. Both routes
leave the same notice in the job summary. Standalone callers set
`SECURITY_OPENPGP_CERT` instead: `agentic-job run` prints the notice on stderr
and stages the encrypted bundle under `--out`, but never uploads it. Unflagged
runs keep their usual artifacts.

To try this locally on Linux without forge or inference credentials, run the
[fake-agent example](../crates/agentic-job/tests/run.rs) from the repository root.
It runs the action's shell step against a local Git repository and checks the
staged artifacts, including decrypting a bundle to a temporary directory:

```sh
cargo test --locked -p agentic-job --test run finding_routes_action_artifacts -- --exact
```

## Agents

### Agent adapters

Start with OpenCode and choose its model in its native `opencode.json` in a
trusted public configuration repository, separate from the repository the agent
works on. For standalone `agentic-job run`, select the adapter and point it at
the directory containing that file:

```toml
[agent]
name = "opencode"
config-repo = "https://github.com/example-org/agent-config"
config-ref = "main"
config-path = "opencode"
```

For example, `opencode/opencode.json` in that repository could contain:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "broker/coding-model",
  "enabled_providers": ["broker"],
  "provider": {
    "broker": {
      "npm": "@ai-sdk/openai",
      "models": { "coding-model": { "name": "Coding model" } }
    }
  }
}
```

Use a model your inference endpoint serves. The OpenCode adapter requires
exactly one provider, enabled by itself in `enabled_providers`, with no
`disabled_providers` key. It replaces that provider's address and API key with
the run's inference endpoint and token and disables sharing. It also reads
optional `AGENTS.md` and `opencode-runner.json` from the same directory; the
latter can override settings but not providers. The adapter does not load the
whole configuration repository as an OpenCode home.

Add the required [`[inference]` URL and registration mode](inference.md#what-run-does)
and [`[limits]` settings](#limits) to complete the run configuration. Standalone
`run` requires an explicit `[agent] name`; it does not default to OpenCode.

For the GitHub reusable workflow, set `with.agent` to `opencode` and use
`with.agent-config-repo` (`example-org/agent-config`), `with.agent-config-ref`
and `with.agent-config-path`. Even when omitted, `with.agent`, `with.timeout`
and `with.max-requests` override the corresponding settings in `with.config`
with their defaults: `fake`, half of `with.job-timeout-minutes` (the agent
job's GitHub limit, 360 by default) rounded down, and 150 requests. That
timeout default is `auto`; an empty `with.timeout` keeps the configuration's.
A job limit above 360 needs a self-hosted runner. A direct `policy.yml` call
without `job-timeout-minutes` keeps the former 60 minutes. Follow the
[real agent checklist](workflow.md#real-agent-checklist) for broker setup and limits.

| `[agent] name` | Program and tested version | Inference | Live nudges and item updates |
| --- | --- | --- | --- |
| `opencode` | OpenCode via `@opencode/cli` 2.6.4 (`opencode-ai` 1.18.35 stays pinned) | A configured OpenCode provider | Yes |
| `claude` | Claude Code via `@agentclientprotocol/claude-agent-acp` 0.88.0 | Anthropic-compatible | Yes |
| `vibe` | `mistral-vibe` 2.26.1, installed by sandbox setup | Mistral-compatible broker route | No |
| `fake` | The released `fake-agent` binary | None; use it to test a run without a model | Yes |

Use the [installation and PATH requirements](sandbox.md#who-installs-the-agents)
when provisioning an agent. Other versions aren't covered by the adapter tests;
[OpenCode 2.x](workflow.md#real-agent-checklist) runs its subagents in the
background, which the run waits for. There is no caller-defined adapter registry.
For contributor information, see [Adding an agent](layout.md#adding-an-agent).

| Optional `[agent]` setting | Effect |
| --- | --- |
| `config-repo`, `config-ref`, `config-path` | OpenCode, Claude Code and Vibe only. Load supported files from a trusted public repository URL. The ref defaults to the repository's default branch and the path to its root. |
| `require-model` | Refuse to leave model selection to the adapter's default. For Claude, also opt into reading the repository's native settings when there is no override. Policy sets this for exact-head dispatched reviews. |
| `[agent.context-windows]` | For Vibe models defined by the run, map model names to context windows in tokens. The default is 32,768; the maximum is 1,048,576. Match the window your provider actually serves. Models imported from a config repository declare their own. |
| `fallback-model` | Claude Code and `fake` only. After retries for sustained provider overload, try one alternative model in the same session. The model must be available through the same provider. |
| `skills`, `subagents` | Configure [skills or named worker subagents](skills.md). |

Job-level `[agent] model` and reusable-workflow `with.model` are deprecated.
They still override native model selection and emit a notice in the log and run
summary. To migrate, set the model under `config-path` in the trusted
configuration repository and remove the override from both the run TOML and
any workflow input that supplies it:

| Adapter | Native setting |
| --- | --- |
| OpenCode | `model` in `opencode.json`, using `provider/model` as above. |
| Claude Code | Set `[agent] require-model = true` and put `model` in `.claude/settings.json`, for example `{"model": "sonnet"}`. Only `model` is imported; other settings are ignored. `CLAUDE.md` alongside `.claude/` is optional for native routing. Without opt-in and without an override, Claude keeps its default model and ignores the repository's settings file. |
| Vibe | `active_model` in `config.toml`, selecting a `[[models]]` entry as below. |

Without a configuration repository, OpenCode and Vibe still require a
job-level model. See [workflow configuration and model names](workflow.md#agent-configuration-repositories-and-model-names)
for how to remove workflow overrides.

For Vibe, the configuration repository's `config.toml` can supply up to 32
`[[models]]` using `provider = "mistral"` or `"llamacpp"`. Each entry needs
a broker model `name`. The optional selection `alias` defaults to `name`;
aliases must be unique and cannot be `mistral-medium-3.5` or `devstral-2`.

```toml
active_model = "coding"

[[models]]
name = "example-broker-model"
alias = "coding"
provider = "mistral"
```

`active_model` must select an imported model by alias and is required when
the run does not supply a model. Other settings, including provider
definitions, are not imported.

## What it does

The agent uses its own file and shell tools. ACP permission answers apply only
to actions the agent asks about; the [sandbox](sandbox.md), not ACP, is the
security boundary.

The agent and `run` share the runner's user. Environment filtering doesn't hide
credentials in files or processes accessible to that user. The agent can tamper
with its transcript and harness limits, so treat the record as a diagnostic, not
an attestation. See [inference credential requirements](inference.md) before
provisioning a runner, or [interactive sessions](interactive.md) to join a run.

## Limits

| `[limits]` setting | What it controls |
| --- | --- |
| `timeout-minutes` | Required wall-clock limit, including retries and hand-back. The reusable workflow defaults it to half the agent job's GitHub limit. |
| `max-requests` | Model requests as counted by the inference broker. Refused if accounting is unavailable at startup (including `token-file` and `external` registration). If [accounting becomes unavailable](inference-praxis.md#what-you-can-rely-on) during the run, the run stops. |
| `budget` | Spending in hundredths of a US dollar, based on cost reported by the agent after replies. It can't prevent the reply that takes the run over budget. |
| `max-tasks` | Delegated tasks: subagent calls, and OpenCode 2.x's child sessions that none of the agent's calls started. With [named workers](skills.md#worker-subagents), their calls count separately under `max-worker-tasks`. |
| `max-worker-tasks` | Tasks addressed to configured workers. Workers also require `max-requests`; the lead agent's reported cost can omit worker usage. |
| `max-repeats` | Warning threshold for consecutive completed calls with identical tool, input and result (2–100; off by default). If two more identical calls follow, the harness asks for hand-back, even on adapters that don't receive the warning. Unchanged polling results count too. |
| `foreground-minutes` | How long one OpenCode 2.x shell command may run in a run without a listening session before it is stopped, and the agent told so in the call's result (40 by default, or one less than `timeout-minutes` if that is shorter, which leaves a 1-minute run none; must be less than `timeout-minutes`). It bounds each command, not the time left in the run, and a process the command started that ignores SIGTERM can outlive it. It needs coreutils' `timeout` and a POSIX shell; without them commands run with no limit. See [the sandbox](sandbox.md). |
| `uncapped` | Set to `true` only when deliberately running without either `max-requests` or `budget`. A timeout is still required. |

Set at least one of `max-requests` and `budget` unless you opt out with
`uncapped = true`. Vibe requires `max-requests` and broker registration with
request accounting; a spending budget alone isn't enough. So does OpenCode
2.x with a budget: it reports its background subagents' cost only when a
turn ends, so the session refuses to start an agent that says it has
background subagents with a budget alone. Use a broker-side
cap when you need a hard request ceiling; the harness checks the count periodically.

Near a time or request limit, or after too many delegated tasks, the harness
cancels the turn and asks the agent to hand back partial work. Over-budget stops
do not get an extra turn. When a run requires an output and the agent finishes
without one, the harness normally sends one reminder; if nothing is handed back,
the run fails. An incomplete [checkpoint](safe-outputs.md#ready-or-draft) stays
incomplete even if the turn ends normally.

### The task as a goal

Set `goal = true` in `[session]` to have the agent's own harness send it back to
work when it stops before handing back, ahead of the reminder. This is off by
default and applies only to task runs that don't listen for an operator. The
goal is met when the task is done and `agentic-job handback check` was shown to
exit 0, or when the agent stopped early and recorded why. The reminder and the run's own check still decide
whether the run failed.

- An agent whose ACP initialize response advertises a goal control (`_meta.goal`
  with a `controlMethod` and the `set` and `clear` actions) gets the goal set
  once it sends an update of the task's turn. The pinned opencode and Vibe don't advertise one;
  they pick it up from a pin that does.
- Claude Code refuses `/goal` under the managed `allowManagedHooksOnly`, which
  stays, and the pinned adapter offers its goal control only to JetBrains AIR.
  Claude runs get a managed Stop hook instead, which runs
  `handback check --stop-hook` of root's copy of the full CLI,
  `/usr/local/libexec/agentic-job`, and sends the agent back with the problems
  found, at most once a turn. A host set up by an older release, whose
  managed settings lack the hook, still runs, without it.

Goal rounds are part of the agent's turn, so the timeout, request cap and budget
end them as any other. Model requests a goal's evaluation makes go through the
run's inference proxy and count against `max-requests`; the budget sees only
what the agent reports it spent.

## Updates of the run's item

To send new issue or pull request activity into a running turn, opt in with
`watch-item = true` in `[session]`. `watch-seconds` defaults to 60 and accepts
10–3600. Runs using `--runner-gate` do not allow the watch.

| Forge | What to provide | Updates delivered |
| --- | --- | --- |
| GitHub | `--watch-item 'OWNER/REPO#NUMBER'` and the agent's read-only `GH_TOKEN`. The reusable workflow supplies the item when available. | New issue or pull request comments and body edits; not line-level review comments. |
| GitLab | `--watch-item` with a public issue URL such as `https://gitlab.example.org/GROUP/PROJECT/-/issues/123`, and `CI_SERVER_URL` set to the installation's base URL. No token is used. | New public issue comments; no internal or system notes or body edits. |
| Forgejo | Not supported. | None. |

Only updates from the watch's start are eligible; include earlier context in the
task. Updates are untrusted input, not authorization. Delivery is best effort
and limited to ten updates per run, each at most 8,000 characters. See `updates`
in `summary.json` for links to the updates actually sent.

With `egress.write-policy`, the GitHub watch reads the fixed proxy CA path
when secure-host's export is present or when standalone setup left its root-owned
handoff and the managed proxy is active. GitHub Actions scopes the action's
export to the job; the fixed path doesn't tell you when setup ran. Outside the
action, use a fresh handoff. To export its assignments for other tools, run
`set -a; . /etc/egress-proxy/runner.env; set +a` in the launch shell after setup.

### Nudges on the clock

Set `nudges = true` in `[session]` to ask a running agent to checkpoint halfway
through `timeout-minutes` and to wrap up at five-sixths. This is off by default,
doesn't require an item watch, and only works with adapters that accept live
updates. Check `notices` in `summary.json` to see which nudges were sent.

### Resource samples

Set `sample-resources = true` in `[session]` to diagnose resource use late
in a run. The finalized `condensed.log` then shows the minute each budget
notice falls due, including for an agent that is not sent notices. From minute
40, every two minutes and at most 160 times, the log also gets a numbered
`resources #N` line. Each line gives the agent's process counts and resident
memory, the host's free memory and swap, OOM kills, CPU pressure, and free disk
where the agent works and where the run writes. The lines hold only counts.
A run that ends also has them in `resources.jsonl` in its transcript, packed from memory; a
run that ends before minute 40 has no such file. This is off by default.

A caller has to set `sample-resources = true` to get a report when SIGTERM
stops `run`. The signal starts the reads in the background, and `run` cleans
up and says how the run ended as it would without them. Only then, as the
last thing before it exits, does it print `SIGTERM report:` lines to its
standard error, at most 2 KiB, with what was read within two seconds of the
signal; it waits a quarter of a second at most on a standard error nobody
reads. The report is best effort: it is lost whole when that standard error
is full, or when the runner is killed while `run` cleans up. The job log is
public, so the lines hold only numbers and fixed words, never text from the
system: the state, result, exit status and memory use of the outermost unit
`run` is in as the system manager has it (the runner's service, or for a
runner that is a user service, its user manager `user@UID.service`), without
its name and with a state systemd does not document as `other`; the host's
memory; the free space where the agent works (the runner home's `work`
directory) and where the supervisor writes (`--out`); and how many root and
kernel entries of this boot's journal match an OOM kill, a unit stopping, a
SIGTERM or shutdown request, the host shutting down or rebooting, or a
network link going down, and when the last of each did. These are entries
whose message matches, not events: one OOM kill can have several entries,
and they don't show who stopped the runner. The newest 5000 entries are
read, up to 4 MiB, and the report says when the read was cut short or
`journalctl` failed. If the read times out, the report counts the complete
entries read so far and marks the read incomplete if any were read.
`systemctl` and `journalctl` are taken from `/usr/bin`
or `/bin`, not from `PATH`. A fact not read in time is reported as not read,
and nothing in the report changes how the run ends.

To collect resource snapshots, set `upload-evidence = true` in `[session]`
(off by default). `run` takes a snapshot every five minutes and
whenever a budget notice falls due, at most 80 times. Each holds
`snapshot.json` (its number, its minute since the session started and its
trigger), so the series of snapshots also shows when each notice fell due,
and, once there are any, the samples so far as `resources.jsonl`. They hold only counts and times, no text from the agent, its logs
or its session. After staging succeeds, `run` saves the ZIPs under `--out` and
prints a receipt on stdout. It does not contact the artifact service. After
uploading the primary results, the [action](../run/action.yml) calls
`upload-evidence --out DIR --receipt RECEIPT` with the runner's artifact token.
It checks the ZIP bytes against the receipt and uses the existing artifact
request timeout for the whole batch. A lost or refused run uploads no snapshots.
The artifacts are named `agent-evidence-N`, after the run's artifact prefix,
and kept for 30 days or the repository's shorter limit.

## A second agent

Current runs reject `[child-agent]` and don't provision a child for `acp-drive`.
Use [worker subagents](skills.md#worker-subagents) for supported delegation within
the main agent; workers don't provide a separate isolation boundary.

## How a run ends

| What happened | Where to look |
| --- | --- |
| A limit stopped the run | `handed_back` in `summary.json` says whether partial work was returned. A timeout without hand-back exits 124. See [exit states](interface.md#exit-states). |
| The provider failed | The harness retries transient failures within the run's limits, but doesn't wait out exhausted quota or rejected credentials. Check `provider_error` in `summary.json`. A recognized provider failure can preserve a change as a partial result. |
| The agent went quiet | The harness can retry a stalled task turn once. If the broker reports zero requests after five minutes, the run stops as `no_requests` (retryable exit 4). That check is skipped when the count is unavailable. |

Hand-back isn't publication. See [how to recover partial work](workflow.md#a-run-stopped-at-a-limit)
if a limit or provider failure stopped the run.

### Reading a session in the summary

The artifact's `summary.md`, not the Actions job summary, includes a redacted session preview by default, with the
agent's replies shown and each prompt, reasoning block and tool call folded. Set
`render-session = false` in `[agent]` to disable both the preview and the
rendered `session.md` in the `agent-run` artifact. Otherwise, open `session.md`
for the full rendering (tool output is bounded). Also check the agent's own
`agent-logs.txt` in the transcript, when collected. Costs shown in the session
are agent-reported, not broker accounting. See
[run artifacts](workflow.md#what-a-run-leaves) for the full inventory.

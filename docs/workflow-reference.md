# Reusable workflow reference

Generated from [agentic-job.yml](../.github/workflows/agentic-job.yml) by `just workflow-reference`:
change the workflow's declarations, not this page.
[Stable interfaces](stable-interfaces.md#the-reusable-workflow) says
which names are stable, and [the guide](workflow.md) how they combine.

## Inputs

An input left out gets the default below. An optional input with none
is unset, which GitHub passes as `""`, `false` or `0` by its type.

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `role-bindings` | string | `""` | Caller-only JSON identities for status, review, fork_push and publication; empty preserves legacy credentials |
| `id` | string | required | The caller's name for this run (an issue, a board item); in summary.json as `item` |
| `task` | string | `""` | The task given to the agent. Public, like everything about a run. With `event`, the standing instruction the event's text follows, 64 KiB at most |
| `task-artifact` | string | `""` | Artifact from a caller job containing task.md, the task in place of `task`: a job output the runner's secret masker changes is dropped, task and all, and an artifact is not |
| `proposals-artifact` | string | `""` | Artifact from a caller job containing outputs.jsonl (and optional base.json and patch); skips the agent |
| `review` | boolean | `false` | Enforce an analysis-only pull request review with a pinned head and verdict comment |
| `advisory` | boolean | `false` | Trusted-base opt-in head-bound advisory comment instead of a verdict; requires an event review |
| `review-task` | string | `""` | Review task file in the trusted base checkout, never the review head |
| `review-shared-task` | string | `""` | Public GitHub OWNER/REPO@COMMIT providing workflow/review.md; review-task becomes optional caller-base additions |
| `review-notifier` | string | `""` | Notifier filename under .github/workflows for opt-in workflow_run code reviews |
| `review-item` | string | `""` | Positive pull request number for an operator-dispatched review (not an event run) |
| `review-head` | string | `""` | With `review-item`, the full commit SHA its pull request must still be at, not a draft; the review's task is then rendered by policy, and `agent` and `model` must be set |
| `push-item` | string | `""` | Positive pull request number in `repo` whose branch a branch run starts from and pushes one commit to (`push_to_pull_request_branch`, off unless the bounds allow it); replaces `base`. Apply pushes only where its user may, never to a default or protected branch, and to a branch of anything but its user's fork (`repo` itself or another's fork) only where that repository accepts it |
| `push-head` | string | `""` | With `push-item`, the lowercase 40-hex commit SHA its pull request must still be at when the policy job resolves it; empty for whatever head it has |
| `bind-continuation` | boolean | `false` | Bind a local push to this run attempt; raw and checked uploads must be this attempt's; no unchanged completion |
| `repo` | string | required | The repository the agent works on, OWNER/NAME on github.com; it must be public, or the calling repository where the bounds set `private = true` (docs/private-repositories.md) |
| `base` | string | `main` | The branch of it the agent starts from |
| `kind` | string | `branch` | `branch` for a run that may propose a change, `analysis` for one that may not |
| `outputs` | string | `create_pull_request,noop,missing_tool` | The output types the run may hand back, comma separated, or `all` for what the bounds allow |
| `max-outputs` | string | `3` | The most outputs the run may hand back in all, or `max` for the bounds' own ceiling |
| `allow` | string | required | The caller's bounds file, a path in the calling repository (`agentic-job policy --allow`) |
| `config` | string | `""` | A configuration file in the calling repository (TOML) for what the inputs below do not cover: the services to stop on the runner, the sockets it may keep, the egress rules, the commit's author. The inputs below go over it. A path under `.agentic-job-source/` is in this workflow's own source at the called commit, as for this repository's hosted.toml |
| `config-if-present` | string | `""` | Explicit caller TOML path to use instead of config if it exists in the trusted checkout |
| `agent` | string | `fake` | The agent: `claude`, `opencode`, `vibe`, or `fake`, a scripted one that needs no inference |
| `fake-profile` | string | `""` | Built-in scripted trial, implement, comment or review; only with agent fake and no setup |
| `model` | string | `""` | Deprecated model override; select the model in the agent's native configuration instead |
| `agent-require-model` | boolean | `false` | Require a model instead of an adapter default; opts Claude into native model import without an override |
| `context` | string | `[]` | Public reference repositories on an allowed host: JSON array of {"repo":"OWNER/REPO","ref":"optional branch, tag or SHA"}, at most 8 |
| `agent-config-repo` | string | `""` | A public repository, OWNER/NAME, holding the agent's configuration |
| `agent-config-ref` | string | `""` | The branch or tag of it (empty for its default branch) |
| `agent-config-path` | string | `""` | The directory of it the configuration is in (empty for its root) |
| `agent-skills` | boolean | `false` | Install the binary's skills and subagents for claude, opencode or vibe, for a task that names one (docs/skills.md) |
| `runner` | string | `"ubuntu-26.04"` | The runner of the policy, check and apply jobs, as JSON (a label or a list of labels). It needs rustup, apt and Node |
| `agent-runner` | string | `"ubuntu-26.04"` | The runner the agent runs on, as JSON. It is thrown away after the job, and needs systemd 257 and sudo for its user until `sandbox setup`, which takes it away |
| `build-binary` | boolean | `false` | Build the binary from this workflow's source on every run, also where a release fits its commit and would be fetched by its checksum. Without it, a pin with no prebuilt binaries fails |
| `inference-url` | string | `""` | The inference proxy, as `http://ADDRESS:PORT`, or with `api-key` the provider's API root; empty for an agent that needs none |
| `inference-register` | string | `github-oidc` | How the run announces itself to the proxy named by `inference-url`: `github-oidc`, `plain`, `token-file` or `api-key`, which the agent job refuses for now |
| `inference-provider` | string | `""` | For `api-key`, the API the key is for: `anthropic` (claude), `openai` (opencode), or `github` (either), GitHub's billing, which implies `api-key`. The agent job refuses both for now: it passes INFERENCE_API_KEY to no job (docs/inference.md#a-provider-api-key) |
| `inference-audience` | string | `""` | For `github-oidc`, the audience of the identity token |
| `inference-token-file` | string | `""` | For `token-file`, where on the agent's runner the token is |
| `timeout` | string | `auto` | Minutes the agent may run: `auto` for half of `job-timeout-minutes`, rounded down, or empty to keep the configuration's |
| `job-timeout-minutes` | number | `360` | The `timeout-minutes` of the agent's job, 21 to 7200; GitHub-hosted runners stop a job at 360. The agent's step gets 20 fewer, kept for uploading what the run left |
| `max-requests` | string | `150` | The most model requests, as the proxy counts them (0 for no such cap) |
| `max-tasks` | string | `4` | The most subagent tasks the agent may start (0 for no such cap) |
| `budget-usd` | string | `""` | The most the run may spend, in US dollars (0 for no such cap; rounded down to cents); overrides budget |
| `budget` | string | `500` | Deprecated for one release, used while budget-usd is empty; the most the run may spend in AIC (hundredths of a dollar) |
| `session` | boolean | `false` | After the task's turn, wait for the operator's prompts over the runner's private network (docs/interactive.md). Who may attach and from which page is the configuration's `[session]` table, not an input |
| `idle-minutes` | string | `""` | With `session`, how long the session waits for the client's next prompt (empty for 10, at most 60) |
| `packages` | string | `""` | Packages the task needs, installed by the runner's package manager; names with spaces between them |
| `npm` | string | `""` | The agent's programs, each NAME@VERSION with an exact version, installed with npm in place of the built-in agent's pinned tarballs |
| `setup` | string | `""` | A script in the calling repository that runs as the runner's user, in the agent's home, before the agent, for toolchains |
| `egress-write-policy` | boolean | `false` | Hold the agent job's every process after secure-host, the agent's included, to the egress proxy's write rules (egress.write-policy, docs/secure-host.md#the-egress-write-policy-for-an-agent-job): writes only where a rule allows and to the inference proxy. The agent keeps the runner's own Actions-service writes, so a private caller or target stays refused. False leaves it to the `config` file, where it is on unless the file sets it or turns egress.proxy off, since the agent is the runner's user (agentic-job#2989); on a standard GitHub-hosted agent runner the proxy is off, and writes go anywhere, unless the file, this input or `runner-gate` asks for it |
| `output-repo` | string | `""` | Where the outputs are applied, OWNER/NAME (empty for the calling repository). For a new pull request, the patch's base commit must already be in the output repository; comments need no checkout |
| `item-repo` | string | `""` | The repository `comment-target` and `issue` are numbers of, OWNER/NAME, when that is not the output repository (one with issues turned off): comments and the status comment go there, a pull request or a new issue still to the output repository. It must be public and within the bounds' `repos`. Empty for the output repository; not with `event`, `review-item` or `push-item` |
| `apply-environment` | string | `""` | An environment of the calling repository gating apply. Explicitly pass SAFE_OUTPUTS_PAT; an empty secret falls back to the job token. Empty skips environment gates; with no passed secret apply uses the calling repository's job token |
| `apply-partial` | boolean | `false` | Apply what a run stopped at a limit handed back, as a draft that says it is partial |
| `apply-staged` | boolean | `false` | Show what apply would do in its summary and applied.json (`staged` true) without writing anything |
| `require-safe-outputs-pat` | boolean | `false` | Refuse the run before the agent unless SAFE_OUTPUTS_PAT is nonempty, a user's with the repo scope that can read the output repository and does not own it; read in a job of its own in `apply-environment`, which then gates the run before the agent too |
| `expect-check-refusal` | boolean | `false` | Expect a policy-check refusal instead of applying outputs; unexpected acceptance or operational failure still fails |
| `comment-target` | string | `""` | The issue or pull request of the output repository (or `item-repo`) an `add_comment` goes to, or `*` for the one each comment names. Empty for the issue or pull request that started an event-triggered run, and `*` where no event did |
| `issue` | string | `""` | The issue or pull request of the output repository (or `item-repo`) the run was made for, by number: a pull request the run opens says `Refs` to it, and apply links it to what the run made when that is not a comment on it. Empty for none |
| `event` | boolean | `false` | Decide the run from the event that started the calling workflow (`agentic-job event`, docs/events.md): the `[github.trigger]` table of the bounds file says who may start one and from which events; the event's text joins `task` behind a fence; a pull request's base becomes the run's; comments go to the triggering item; and a refused event ends the run in the policy job, with its reason in the job summary and the other jobs skipped |
| `notify` | string | `none` | How a run with an item or numeric comment-target reports its state, by jobs that run nothing from the agent's machine: `comment` (an eyes reaction on what started it, and a comment edited when the run ends), `reaction` (eyes, then rocket, +1 for a blocked run, or confused), or `none`. These write with the call's own token, which then needs `issues: write` or `pull-requests: write` |
| `status-comment` | string | `""` | With `notify: comment`, the id of a comment the status goes in instead of the marked status comment: used only when it is the status credential's own, on the same item. Its opening hidden-comment lines are kept. Empty for the marked status comment |
| `status-comment-mode` | string | `edit` | Status placement: edit one item status (default), or add one status per run; numeric status-comment still takes precedence |
| `title-prefix` | string | `""` | Put before the title of a pull request or an issue the run opens |
| `branch-prefix` | string | `""` | Put before the name of the branch a pull request is pushed as (`agent-run-RUNID`) |
| `artifact-prefix` | string | `""` | Put before the name of every artifact, for a caller that calls this more than once in a run |
| `github-reads` | boolean | `true` | Give the agent job's own read-only GitHub token as GH_TOKEN, for gh and the API. False gives it none |
| `agent-user` | string | `runner` | Only `runner`, the runner's own user, which secure-host deprivileges. `sandbox` is refused: the second user went with agentic-job#2989. See docs/requirements.md#actors-and-trust |
| `runner-gate` | boolean | `false` | Refuse to start the agent while its host shows a credential within the runner uid's reach (`github-reads` among them) or egress not held to the write policy (docs/secure-host.md#the-runner-only-launch-gate). Off until a hosted runner passes it |
| `security-openpgp-cert` | string | `""` | An armored public OpenPGP certificate, not a secret, that the agent may encrypt a suspected security finding to: the agent gets it as a file in its home, whose path is in SECURITY_OPENPGP_CERT_FILE (docs/dispatch.md). Empty for neither |
| `secure-host-image-artifact-id` | string | `""` | For testing an unreleased secure-host image: the ID of an artifact of the calling run holding build.yml's secure-host.tar, which the agent job runs as root in place of the pinned, attested image, unverified. Empty for the pinned image |

## Secrets

Each is passed by name, never with `inherit`; an optional secret left out is empty.

| Secret | Required | Description |
| --- | --- | --- |
| `STATUS_TOKEN` | no | Status role token, passed only to policy notify and apply |
| `REVIEW_TOKEN` | no | Review and result comment role token, apply only |
| `PUSH_TOKEN` | no | Fork and git push role token, apply only |
| `PUBLICATION_TOKEN` | no | Upstream publication role token, apply only |
| `REVIEW_APP_KEY` | no | Private key of the review role's App, for a review binding with a client_id; apply's mint step only |
| `PUBLICATION_APP_KEY` | no | Private key of the publication role's App, for a publication binding with a client_id; apply's mint step only |
| `SAFE_OUTPUTS_PAT` | no | Optional credential for applying safe outputs; defaults to the job token when empty |
| `INFERENCE_API_KEY` | no | Not passed on; `inference-register` api-key is refused for now |
| `MCP_TOKEN` | no | Not passed on; an `[mcp.NAME]` server is refused for now |

## Outputs

Outputs resolve when the jobs they come from end. One is empty when
its job was skipped, for example by a refused event or a check
refusal, or did not set it.

| Output | From | Description |
| --- | --- | --- |
| `session-endpoint` | `agent` | With `session`, the `wss://` address of the runner where the operator attached; empty without it. Like every output it resolves when the agent job ends; while it runs, the address is in that job's log (docs/interactive.md) |
| `review-head` | `policy` | The exact review head resolved by the read-only policy job; empty outside a review |
| `exit` | `agent` | The exit state of `agentic-job run`: 0, 1 (failed), 3 (a limit, or a hand-back after an error), 4 (never started: `run`'s own, or the host check's before it, whose only failure was a host outside the runner it could not reach), 124 (the timeout) |
| `failure-class` | `agent`, `register` | What a run that did not end well ended on, as one of the run action's fixed failure kinds: `timeout`, `budget`, `stall`, `agent_exit`, `no_handback` (the agent, reminded once, still left none of the output the run requires: do not requeue), or a model provider's failure the session could not get past, `inference_rate_limited`, `inference_overloaded`, `inference_unreachable` (a wait may clear these three: a dispatcher may requeue the run), `inference_quota` or `inference_unauthorized` (it will not: do not), `inference_refused` (the provider refused the content; do not requeue on the same pool, but the caller may route the item to another pool), `registration_unreachable` or `registration_denied` (the gateway did not answer or did not accept registration), `clone_failed` (a repository clone failed), `startup_failed` (an unclassified startup failure), or `control_unreachable` (the host check before the run could not reach a host outside the runner after its retries, so the agent never started; a dispatcher may requeue the run a bounded number of times). Empty for a run that ended well |
| `applied-artifact-id` | `apply` | The artifact holding applied.json, which names what the apply job made |
| `check-refusal` | `check` | The policy-check refusal reason, empty when outputs were accepted |
| `pull-request` | `apply` | The number of the pull request the run opened, if it opened one |
| `result-url` | `apply` | The URL of what apply made, the pull request or else the first comment or issue; empty for none |
| `blocked` | `apply` | `true` when the run handed back only missing_data (and noop) and no change: blocked, not failed |
| `trigger` | `policy` | For an event-triggered run, what `agentic-job event` decided: `admitted` or `refused`; empty without `event` |
| `trigger-reason` | `policy` | Why, in the binary's words; empty without `event` |
| `base` | `policy` | The branch the run started from, as the policy job decided it (the input, or an event's pull request's base) |

## Shared bounds in `policy.yml`

When composing [the individual workflows](workflow.md#the-pieces-and-an-agent-job-of-your-own),
`policy.yml` accepts `shared-bounds: OWNER/REPO@COMMIT:PATH.toml` (empty by
default) for a public file at a pinned commit. With it, `allow` is an
optional tightening file in the trusted caller checkout, not standalone
bounds. Use `max-outputs: max` to take the effective ceiling for code
review events; advisory and dispatched reviews keep their existing
fixed counts. See the
[minimal review wrapper example](bounds-reference.md#use-shared-bounds-in-a-review-wrapper).

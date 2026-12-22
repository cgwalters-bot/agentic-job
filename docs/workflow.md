# Running it on GitHub

> This text is LLM generated.

Examples write the repository that publishes agentic-job as
`UPSTREAM/agentic-job`; at the time of writing that is
`cgwalters-forge/agentic-job`.

Pin the reusable workflow to a published `vMAJOR.MINOR.PATCH` tag, or to
the full commit that tag is at, to use that release's static Linux
binaries. Policy resolves the tag to its own
workflow commit, verifies that the release manifest is attested by
`release.yml` on main at that commit, and checks the manifest's commit, source
digest and SHA-256 checksums before handing the binaries to the other jobs by
artifact ID. A release editor who replaces assets and checksums cannot forge
that attestation. Missing assets or mismatches stop the run; they do not fall
back to a build. Use a new release for this path: older releases lack the
attested, commit-bound manifest and policy object. Release publishing uploads
all assets to a draft before publication locks an immutable release.

A full-commit pin finds its tag with one `git ls-remote --tags` of the
workflow's repository, which lists each tag with the commit an annotated tag
peels to; where several version tags are at the commit, they are tried from
the highest down, passing over one only when its release or manifest is absent.
The listing is tried once more if it fails, and it and those lookups share
one two-minute budget.
The commit comes from the workflow's own identity, never from the caller.
No caller ref selects a release, and neither does a tag other than a
`vX.Y.Z` one, such as `stable`.
Tagged downloads avoid the roughly 1.5-minute per-run compile described in
issue #606; actual savings depend on download and runner setup time, not measured
by the local tests.

Where nothing prebuilt matches (a branch, other tag or commit pin with no
release tag at its commit and no legacy release, below), the job stops rather
than building; so does a `vX.Y.Z` tag pin whose release lacks its manifest. Pin a
released version, set the repository variable `SOURCE_BUILD_ARTIFACTS=true`
for main's latest attested build ([below](#where-the-binary-comes-from)), or
set `build-binary: true` to build the pinned source, which takes a few minutes.
A workflow that calls `dispatch.yml` can pass it the same `build-binary`
input; a manual start of `dispatch.yml` has none, and a
[copy](dispatch.md) sets it on `jobs.run.with`.

Bootstrap requests use `gh` with the job's read-only token. Tag refs resolve
lightweight tags directly; annotated or unavailable refs use the commits API.
Rate-limited 403/429 responses retry within two minutes, respecting GitHub's
retry and reset headers; ordinary permission denials fail immediately.

[`.github/workflows/agentic-job.yml`](../.github/workflows/agentic-job.yml)
is one agent run as a workflow another repository calls. It is a thin
wrapper: the `agentic-job` binary decides what a run may ask for, runs
it and checks what comes back, and the workflow moves files between
separate jobs on separate machines. The apply job's additional checks are
[listed below](#what-the-apply-job-does-before-it-writes).

1. **policy**, on a small hosted machine. It checks that the target
   repository is public, fetches or builds the binary, and checks the run's request
   against the caller's bounds file (`agentic-job policy`). A request
   outside the bounds stops here, before a machine is spent on the agent.
   Discussion events are refused here until notification and output routing
   can address the discussion namespace safely.
   Item dispatchers exposing `kind`, `repo` and `item` inputs must target
   `OWNER/NAME#N`; generic callers' arbitrary item labels are unchanged.
   Set top-level `dedupe = true` in caller bounds to refuse overlapping
   dispatches of the same kind and item in the calling workflow, naming the
   other run's URL. This avoids wasted agent setup; it is off by default.
   Policy uses only `actions: read`, scans at most 1,000 runs per active
   status and refuses overflow or API failure. This snapshot is not a lock
   against simultaneous admissions. Run names must start `KIND OWNER/REPO#N`.
   Composed callers must grant the policy call `actions: read` alongside
   `contents: read`; reusable workflows cannot elevate caller permissions.
   **activate**, on another hosted machine, removes an admitted command
   label with the caller's write token. The agent and notification jobs
   depend on its success; removal failure starts neither. Runs not started
   by a command label pass through without writing.
2. **agent**, on the caller's runner. [The step that secures a host for
   any job](secure-host.md), `secure-host/`, removes general root access and probes
   the configured restrictions (`agentic-job sandbox setup` and
   `sandbox check`, in its image); `run --runner-home` clones the target,
   drives the agent as the runner's user, with no second user, and leaves
   what may be uploaded. The job holds nothing the agent may not read:
   read-only permissions, no `id-token`, no secret but the run token.
   `run` refuses what would need a second user there: `api-key`, an MCP
   server, a private target, fronting and a child agent. A session
   (`session: true`) is taken: the agent can attach to its own bridge
   ahead of the operator, which denies the operator the chat, and its
   writes still wait for check and apply
   ([session runs](../specs/session.md)).
   `agent-user: sandbox`, superseded by
   [#2989](https://github.com/cgwalters-forge/agentic-job/issues/2989),
   was removed in [#2991](https://github.com/cgwalters-forge/agentic-job/pull/2991)
   and is refused. See the
   [runner-mode refusals](interface.md#removed-keys-and-runner-mode-refusals).
3. **check**, on a machine the agent never touched. `agentic-job collect`
   validates and sanitizes the producer's requests, as gh-aw's collector
   would, then `agentic-job check` holds them and the patch to the policy.
4. **detect**, inside the check workflow on a separate read-only machine,
   optionally inspects accepted proposals before releasing their artifact ID.
5. **apply**, on a machine of its own, uses a write credential.
   It runs gh-aw's handlers on the checked outputs:
    a branch and a draft pull request, comments.

## Checkout preparation

`run` prepares fresh target, secondary and context directories before starting
the session. Target clone, replacement-base fetch and pinned-head fetch run
sequentially; review preparation unshallows the base and then fetches the
admitted head before adding its separate worktree. That worktree shares the
base's Git directory, but no agent session has started during these operations.
Other preparation clones use separate Git directories.

Git can start detached automatic maintenance after a fetch returns, introducing
a writer that can race the next fetch's shallow-boundary update. Preparation's
networked Git commands disable `maintenance.auto` and `gc.auto`; `git clone -c`
also persists those settings for later checkout commands, including handback.
This is not a lock against an external Git writer or an agent explicitly running
maintenance. It removes preparation-triggered automatic maintenance without
changing exact-head checks, trusted review-base isolation, credentials or caller
bounds. The [reported failure](https://github.com/cgwalters-forge/tracker/issues/1273)
does not establish which process changed the original shallow file. Regression
tests trace child starts under forced automatic-maintenance settings, with an
unsuppressed fetch as a positive control; they do not depend on race timing.

## Which tokens reach what

A read-only, short-lived forge token within reach of the agent or a
[session's listener](../specs/session.md#tokens-in-reach), both the runner's
user in the agent job, is expected and not a threat: prompt injection already
puts whatever the agent can read within its reach. So is the inference proxy's
token for the run. Write-scoped forge tokens, long-lived credentials and
anything that can publish to the forge must stay out of that reach; writes to
issues, pull requests and branches happen only in `apply`. The runner's
`ACTIONS_RUNTIME_TOKEN` can upload artifacts to the run itself, readable like
the transcript; nothing the agent hands back is applied before `check`
validates it. A caller that adds a step to the agent job keeps that
step's credentials within the same rule.
`github-reads: false` stops forwarding the job token to the agent, not the
runner's access to same-UID CI processes. Endpoint-only inference and a
fail-closed readiness gate remain open in
[#2999](https://github.com/cgwalters-forge/agentic-job/issues/2999) and
[#3000](https://github.com/cgwalters-forge/agentic-job/issues/3000).

| Where | What it holds |
| --- | --- |
| The agent | the agent job's own `GITHUB_TOKEN` as `GH_TOKEN`, with `contents`, `issues`, `pull-requests` and `actions` **read** only, expiring with the job, unless `github-reads: false` ([GitHub reads](#github-reads-from-the-agent)); the inference proxy's token for this one run. Not the identity-token request credential, not a model key, not an MCP server's credential, not `SAFE_OUTPUTS_PAT` |
| The runner's user in the agent job | the agent itself: so the reusable workflow's agent job passes on no model key or MCP credential, and `run --runner-home` refuses `api-key` and MCP servers ([the agent job](#running-it-on-github)); the same read-only job token; under `github-oidc`, the run token the register job before it got, in the `run` step only (the agent job has no `id-token`: [the run token](#the-run-token)); `ACTIONS_RUNTIME_TOKEN` in JavaScript actions, including the post-publication [`upload-evidence`](harness.md#resource-samples) step; whatever the caller's own steps add, such as a network join. Losing root does not separate a step from these ([what a later step can still do](../secure-host/docs/threat-model.md#one-trust-level-for-the-rest-of-the-job)) |
| `policy`, `check` | the job token with `contents` and `actions` read; no secret. With `require-safe-outputs-pat`, the policy call's `apply-token` job reads with `SAFE_OUTPUTS_PAT` in one step, in the apply environment |
| `apply` | `SAFE_OUTPUTS_PAT` when the call passes a nonempty one, else the job token with what the call granted ([the apply job and its token](#the-apply-job-and-its-token)) |
| `activate`, `notify`, `conclude` | the job token with what the call granted, for labels, reactions and status comments; notify and conclude prefer `SAFE_OUTPUTS_PAT` for status comments whenever supplied, including same-repository items |

`SAFE_OUTPUTS_PAT` is gh-aw's `safe-outputs.github-token` for
[cross-repository safe outputs](https://github.github.com/gh-aw/reference/cross-repository/#cross-repository-safe-outputs).
A pull request needs it: apply opens one from a fork of the account
the token belongs to.

## Optional threat detection

Set the caller repository variable `AGENTIC_JOB_DETECT_MODEL` to a model served
by the configured inference proxy to enable detection. A run with a provider's
API key (`inference-register: api-key`) has no proxy the detector could
register with, and its key never reaches the detector's host: enabled detection
fails closed and blocks apply. To use API-key inference without detection,
the caller must explicitly unset this variable. An empty or absent
variable disables it (the default); dispatch inputs cannot change this setting.
The concrete threats are prompt-injected output instructions, secret leaks and
malicious patches that pass structural checks. Detection supplements, never
replaces, deterministic validation, and is not proof that a proposal is safe.

The separate detect job has `contents: read` and `id-token: write`, no write
credential or agent tools. It registers its own run through the same inference
proxy using the policy's configuration (`github-oidc` or `plain`, not
`token-file` or `api-key`, which fail). That proxy must be reachable from the hosted detector runner.
With `github-oidc`, the detector registers as `check.yml`, not `agentic-job.yml`.
A `called_workflows` entry for the main register job does not cover it. With
that policy, also admit `UPSTREAM/agentic-job/.github/workflows/check.yml`
at the exact pinned commit for the calling repository's numeric ID.
The detector sends the task, checked outputs and patches as untrusted evidence to one
OpenAI-compatible chat-completions request, capped at 2 MiB of evidence, 256
output tokens and 120 seconds. That request has no retries or tool continuations;
registering and ending the run are retried through a proxy restart, as `run` does.
Any threat, malformed/truncated verdict, unavailable model, or registration or
cleanup error left after those retries blocks release of the checked artifact and therefore apply.
Expected deterministic refusals do not run detection. The ordinary apply
conclusion/status path is unchanged. Composed callers must use check.yml's
returned artifact ID, not discover the internal pre-detection upload by name.
Composed callers must grant the check workflow `id-token: write` in addition
to `contents: read`; the deterministic check job itself retains only read access.

`activate`, `notify` and `conclude` also inherit the caller's permissions
and can remove labels, post reactions and create or edit status comments.
None of these write-capable jobs executes code produced by the agent.
Notifications are off by default (`notify: none`). With `notify: comment`,
event items and numeric `comment-target` values (including dispatch, schedule
and proposals-only runs) have one bot status comment, found by a hidden marker
and edited at start and finish across runs. It links the Actions run and the
result, or names the failed jobs/check refusal. For a run that hands back only
`missing_data`, `missing_tool` or `noop`, it includes the agent's reason, using
the same sanitizer as other agent text. Reasons up to 1000 UTF-16 units stay
inline and quoted; longer reports are collapsed as escaped literal text, with
the run link in the same comment. The rendered report has a 48,000-byte budget;
overflow is explicitly disclosed with a link to the retained checked-outputs
artifact, not silently discarded. Noops remain no-write requests: only this
existing, opted-in status path publishes their reason on the fixed policy item.
The same reason remains in the run summary. Routine progress, no-change reports,
generic missing data/tools and retryable infrastructure failures add no notice.
The shipped dispatch caller opts in except for reviews, which remain silent.
Status comments prefer the explicitly supplied `SAFE_OUTPUTS_PAT`, including
same-repository items, in notify and conclude only. Without it, same-repository
comments use the caller's job token; cross-repository comments are skipped and
the job summary explains why. No new
permission is granted. Status API failures do not fail apply. Composed callers
must pass that secret to both policy and apply for start and finish updates.
The supplied token must identify a user through `GET /user`; an unsupported
identity fails the status step rather than editing another author's comment.
A caller that already posted a comment for the run can name it with
`status-comment` (an id; dispatch takes it too), so the item gets one comment
rather than two. With `notify: comment`, notify and conclude edit that comment
only when the status credential's user wrote it on the run's item; otherwise,
or when it cannot be read, they use the marked status comment as above and the
job summary says why. Any such comment qualifies, an earlier run's answer by
the same identity included, so a wrong id replaces that text. Opening lines
that are each one whole hidden comment, such as a caller's
`<!-- tag: {...} -->` state, are kept on every status edit, except tool-owned
markers (`agentic-job-` and `agent-board-maintain-plan`). Nested HTML comment
openers are not caller markers: a caller prefix must not conceal a tool-owned
marker and carry it through a privileged edit. The rest becomes
the status. A later run without the id edits the first marked comment, which
is an earlier status comment where the item has one. A newer run's status is
still never replaced by an older run's in the comment edited.
Notify does not enter the apply environment: an environment-only credential
is not available there unless the caller supplies it explicitly.
Status writes with a supplied credential are not gated by apply's environment
approval; the credential remains confined to the pinned deterministic helper.

The maintain marker exception pins a provenance contract with
[agent-board#411](https://github.com/cgwalters-forge/agent-board/pull/411):
its controller reader requires a bot-authored, bot-last-edited record. A run's
safe-output comment may contain arbitrary controller-looking text, but a status
edit must not retain its leading maintain marker and give it that provenance.
The old writer discarded fenced heads but kept the marker; status now drops
both. Apply retries and completion leave run-written comments alone; an
interrupted close finishes changing only the item's state, not its comment.
Tests exercise the status writer with the fake forge and apply.yml's actual
retry/completion scripts. This is a contract for that marker, not a claim that
arbitrary preserved caller state is trusted controller data.
The nested-opener regression also checks that no embedded maintain marker
survives named or marker-based lookup, completion or retry, while ordinary
caller tags still survive. This closes a marker-retention gap, not a demonstrated
controller-record forgery: the controller's leading-marker check and the status
writer's removal of fenced heads already prevent that nested form from being
an accepted maintain record.

The lookup accepts only the job token's `github-actions[bot]` marker, or the
supplied token's authenticated user and marker, so another user's
copied marker cannot redirect an edit. It stops after 20 pages of 100 comments,
failing rather than creating a possible duplicate. Notify and conclude serialize
their lookup/write on the repository/item to avoid simultaneous creates.
A stored Actions run ID prevents a slower older run from overwriting newer status.
GitHub may replace a pending job in that concurrency group; notifications are
best-effort, not a run gate. Existing unmarked comments are not deleted or migrated.
Only the workflow's pinned source is checked out in these write-capable jobs,
with persisted credentials disabled; no agent-produced code is executed.

### Quiet status and actionable notices

Repeated routine comments bury questions and results that need a person (#3057).
`status-comment-mode: edit` (the default) keeps the item-scoped status upsert for
started, finished, no-change, blocked and partial outcomes. It creates status only
when absent. `add` explicitly requests one status per Actions run, still edited
at completion and on retries. This separate validated enum does not change the
numeric `status-comment` input: an owned, same-item ID takes precedence in both
modes. Reusable, composed policy/apply and dispatch callers carry the same mode.
Notifications remain off by default (`notify: none`).

In `add` mode, marker lookup matches the run ID only in the final run/status
trailer. Quoting another run's status earlier in the body cannot redirect an
update to that comment or suppress creation of the current run's status. The
existing ownership checks, lookup bound and explicit comment-ID precedence
still apply; this is routing, not authentication of arbitrary comment text.

With `notify: comment`, conclude **also updates status** before adding at most one
actionable notice per run and item. Classification is deterministic:

- An accepted `missing_data` request with `data_type: "operator-question"` and
  a nonblank `reason` is an explicit question to the operator. Its reason is the
  question; context and alternatives retain their usual meaning. Other data types,
  `missing_tool` and `noop` do not page anyone, regardless of their prose.
- A check-generated report with `ok: false` and a nonempty `errors` array requires
  a decision about correcting the proposal or changing caller policy. Check exports
  a separate `decision-required` boolean; a nonempty string-error array from the
  trusted collector is also a refusal, including count/type denials before check.
  Diagnostic wording is not classification.
  Expected-refusal trials do not notify. A crash, network failure, timeout or failed
  handler without that verdict is not a decision-requiring refusal.
- An actually published pull request, branch push, issue or discussion is a result
  to review (including a partial result). Apply's receipts, including already-applied
  receipts on retry, supply the signal. A comment alone is a routine report, not a
  second notice. A staged trial adds no actionable notice.

The existing checked `data_type` field carries only question intent, not a comment
ID, repository or target. Collector limits and check still apply. The result reader
is token-free; only fixed enum outputs reach the pinned status binary. Arbitrary
report prose cannot choose a classification or redirect a write. Existing
missing-data status exceptions for `none`/`reaction` remain status-only.

To prevent retries from paging twice, notices end with an owned
`agentic-job-notice: RUN_ID` marker distinct from the status marker. The lookup
uses the same fixed item, identity and 20-page/100-comment bound as status; it
fails closed on exhaustion. Copied markers from another author cannot suppress a
notice. Status and notice writes share the item concurrency group; a superseded
run adds no notice. Body budgets, caller-marker provenance exclusions, pinned
policy-binary validation and status-token isolation remain unchanged. No code from
the agent runs with notification credentials.

For [agent-board#691](https://github.com/cgwalters-forge/agent-board/issues/691) and
[#693](https://github.com/cgwalters-forge/agent-board/issues/693), the existing owned
comment-ID interface is the integration point: the controller can pass a dedicated
combined status comment's ID. **Do not pass a controller round-claim comment as
`status-comment`: its visible claim text would be overwritten.** Ownership checks
are not a claim-record detector. Controller caller integration is separate; this
change does not alter agent-board or infer IDs from its markers.

`policy` and `check` have `contents` and `actions` read; `agent` has `contents`,
`issues`, `pull-requests` and `actions` read, not repository write
permissions and no `id-token`, and hands its token to the agent for
[GitHub reads](#github-reads-from-the-agent). `register` has
`id-token: write` alone ([the run token](#the-run-token)).

## The run token

Under `inference-register: github-oidc` the run registers at the
inference broker with the job's identity token. With `id-token: write`
any step of a job, and anything that becomes the runner's user, can
mint identity tokens for any audience, not only the broker's: a cloud
whose trust policy admits this repository would take them
([one trust level for the rest of the job](../secure-host/docs/threat-model.md#one-trust-level-for-the-rest-of-the-job)).
So `agentic-job.yml` registers in a job of its own, `register`, before
the agent's. It has `id-token: write` and no other permission, checks
out nothing, and runs only the policy job's binary
(`agentic-job register`), on the agent's runner, which is on the
broker's network as the agent must be. What leaves it is the broker's
run token: narrow (inference for this run), capped by the broker,
expiring, and ended by `run` when the agent is done. The agent's job,
[`agent.yml`](../.github/workflows/agent.yml), has no `id-token`; `run`
takes the run over after `GET /v1/runs/self` says it is active. Other
modes, and no proxy at all, write no token, and `run` registers as
before.

The token passes as a job output. GitHub has no narrower channel: it
drops a job output that is masked, so the register job cannot mask it,
and an artifact or a cache entry could be read by more than this run's
jobs (an artifact by anyone who can read the repository). The output is
kept with the run and is read in one place: `agentic-job.yml` gives it
to `agent.yml` as the secret `INFERENCE_RUN_TOKEN`. That is why the
agent job is a called workflow: a called workflow's secrets are masked
in every log of its jobs, and a value from another job becomes one only
through a call's `secrets:`. A step that took it from `needs` directly
would print it in its log, with its other inputs. With step debug
logging, as on a re-run with debug logging, the runner logs each output
it sets, value included, in the register job's log, so
`agentic-job register` then refuses before it registers. Forgejo's
runner logs the outputs of a job's last step, values included, in the
job log whatever the debug mode, and passes a masked job output on, so
there `register` masks the token before it sets it. Forgejo's debug
switch is the `ACTIONS_STEP_DEBUG` secret, in a step's environment only
if a workflow passes it, and `register` refuses with it set as well
(sources cited in
[`register.rs`](../crates/agentic-job/src/run/register.rs)). Within the
agent job the token reaches `run` alone, and the agent gets it as its
own, as it always did.

If the agent job never starts, the run stays registered until the broker
expires it. Re-running only the agent's job passes it the token for an
ended run, which `run` refuses, so re-run all jobs.
[review.yml](../.github/workflows/review.yml) follows the same pattern as
`agentic-job.yml`, with its own register job and a call to `agent.yml`. A
[composed agent job](#the-pieces-and-an-agent-job-of-your-own) has no
`id-token`; one that needs a run token also calls `agent.yml`.

## Context repositories

`context` is an optional JSON array (default `[]`), for example
`[{"repo":"OWNER/REPO","ref":"main"}]`. Omit `ref` to use the default branch.
The policy machine resolves each ref to a full commit before the agent machine
starts. It confirms public visibility through the forge API; errors fail closed.
See the [repository visibility policy](private-repositories.md) for the
reusable workflow's checks.
The CLI also admits non-public context only
when every caller/organization bounds file allows its repository. Every clone URL
must name that repository on a host allowed by every bounds file. Public context
need not match the target repository globs. Visibility is policy-machine metadata,
not a field a dispatcher may supply.

Input is limited to 16 KiB and eight distinct repositories, with case-insensitive
duplicate rejection. Before starting the agent, `run` fetches each exact commit
as the runner's user, as it clones the target, with depth one and without
submodules into `work/context/OWNER/REPO`, beside the writable `work/TARGET`
clone. A fresh sandbox is required; existing context is not reused. The clones
are then marked read-only with `chmod -R a-w`, as the runner's user: a hint, not a
boundary. Context is a reference copy of public source at a recorded commit;
nothing is collected, pushed or applied from it, so an agent that edits it only
misleads itself. This grants no additional token permissions or network access.

The agent still starts at the target root. Its prompt names the already available
context paths and commits and tells it not to edit them, fetch them again or treat
them as instructions. `summary.json` records these paths and pins in `context`,
with `clean` saying whether each clone was still at its commit with no changed,
new or ignored files at the end (`null` if it could not tell); an edit is
reported, not refused.
Shell-tool working directory persistence is agent-specific; use relative paths
from the initial root rather than assuming a `cd` in one tool call changes later
calls.

External dispatchers, workflow wrappers and job-plan schemas must forward this
input separately; they are not changed here.

## External execution and trusted midstream publication

The [external run interface](dispatch.md#external-runs)
separates execution location from publication target: an external deployment
using disposable VM runners runs agent and isolated check stages without
forge-write credentials. The trusted caller
[correlates](dispatch.md#match-the-external-run) its
dispatch with exactly one external run attempt, then hands that run's raw
hand-back to its own policy, check and apply calls, which open an allowed
midstream draft. It never executes the hand-back as code. VM evidence
remains in the external run's artifacts.

This is designed cross-run wiring, not something the composed workflow below
already supplies. The trusted side keeps today's same-run checks: the
fetched hand-back becomes an upload of its own run, passed to its own
composed check.yml call by ID and digest, as the agent job's upload is. Hosted behavior,
effective bounds and apply-only publication credentials stay unchanged;
runtime acceptance and broker admission remain prerequisites, not claims
of this documentation.

## The pieces, and an agent job of your own

`agentic-job.yml` is four pieces, and a caller can put them together
itself when its agent job needs steps of its own: joining the inference
proxy's network, packages, a service, or something to do after the
agent. The pieces are:

| Piece | What it is | Its credential |
| --- | --- | --- |
| [`policy.yml`](../.github/workflows/policy.yml) | the `policy`, `activate` and `notify` jobs: the request against the bounds, the binary, the configuration and the task | `contents: read`, `actions: read` to list runs for `dedupe`; activate and notify write with what the call was granted, `id-token` included |
| the agent job | the caller's: a checkout, [`prepare`](../prepare/action.yml), the caller's privileged steps, [`secure-host`](../secure-host/action.yml), the configuration's setup script, [`run`](../run/action.yml) with `runner-home`, the caller's later steps; or [`agent.yml`](../.github/workflows/agent.yml), called as `review.yml` calls it | the caller's to keep read only: `contents`, `issues`, `pull-requests` and `actions` read, and no `id-token`, since the agent is the runner's user; the optional GitHub read token; under `github-oidc`, the run token of a register job before it, which only `agent.yml`'s call can take as a secret |
| [`check.yml`](../.github/workflows/check.yml) | the outputs held to the policy, then optional threat detection | `contents: read`, `actions: read` for the proposals' digest, `id-token: write` for detect only, no secrets |
| [`apply.yml`](../.github/workflows/apply.yml) | the `apply` and `conclude` jobs | `SAFE_OUTPUTS_PAT` or the call's job token, which also needs `actions: read`; both jobs keep the call's grant, `id-token` included |

Most settings are inputs of `policy.yml` (the same shared inputs as
`agentic-job.yml`, without `agent-runner`, `github-reads`, `agent-user`
and `runner-gate`, which are the agent job's, and
`secure-host-image-artifact-id`, which selects its test image), and check and apply take the policy call's
outputs as they are, with `toJSON(needs.policy.outputs)`: what is
checked and applied is what that call decided. The agent job passes
`prepare` only the policy call's two upload IDs, and check and apply
take nothing from it but its proposals' upload ID and digest, its
result and its exit state. Its actions come from the commit of the policy call, by
the call's `source-repository` and `source-sha` outputs, so that one
pin covers the binary, the actions and the three workflows: name all
three by the same commit. Check and apply refuse, as their first step,
a policy call whose `source-repository` and `source-sha` are not their
own workflow's. `prepare` and `run` refuse, before they use the policy
upload, one whose commit is not their own: their ref when it is pinned
by a full commit, otherwise the HEAD of the checkout they run from.

For a fix run that calls `policy.yml` directly, set `review-history` to the same pull request
number as `push-item`. Empty (the default) leaves it off. Policy ignores it
with a warning unless the push target matches and the binary matches the policy
workflow's source. An alternate main build may not support fix history.
`prepare` uses the agent job's read-only GitHub token to collect the same sanitized,
bounded [review history](review.md#review-history) as a review run. Collection
failure warns and the fix proceeds without it. If you compose the `prepare`
and `run` actions yourself, pass `prepare`'s `review-history-file` output as
the `run` input of the same name. The run tells the agent where its copy of
`review-history.json` is. The current verdict and failing checks still bound
the fix.

The jobs of a caller, with a privileged step before the agent and a step
after it, inside a workflow declaring string inputs `item`, `task` and
`repo`. Here `item` is an existing issue number in `repo`, which is also
the calling repository. The bounds must allow `analysis` and
`add_comment,noop`, as the shipped bounds do; the [Quickstart](quickstart.md#github)'s minimal
pull-request-only bounds do not. `example-org/network-join` stands in for whichever action
of yours needs root, pinned by commit. The agent is the runner's user,
so this job holds no `id-token`, and it runs the scripted agent, which
registers nothing. A real agent behind a broker gets its run token from a
register job before it, as a secret, which GitHub makes of a value only
through a reusable workflow's call: such a caller calls
[`agent.yml`](../.github/workflows/agent.yml), with `network: true` for a
`.github/agentic-job/network` step of its own, as
[`review.yml`](../.github/workflows/review.yml) does.

```yaml
jobs:
  policy:
    uses: UPSTREAM/agentic-job/.github/workflows/policy.yml@COMMIT
    permissions:
      contents: read
      actions: read
    with:
      id: ${{ inputs.item }}
      task: ${{ inputs.task }}
      repo: ${{ inputs.repo }}
      kind: analysis
      outputs: add_comment,noop
      max-outputs: "1"
      comment-target: ${{ inputs.item }}
      allow: .github/agentic-job/allow.toml
      # Hosted ubuntu-26.04 settings at COMMIT, with no repository toolchain.
      config: .agentic-job-source/.github/agentic-job/hosted.toml
      agent: fake
      fake-profile: comment
      max-requests: "0"

  agent:
    needs: policy
    if: ${{ needs.policy.outputs.admitted == 'true' }}
    runs-on: ubuntu-26.04
    # Pass it as the policy call's `job-timeout-minutes` for the run to get
    # half of it; without, the run gets 60 minutes unless `timeout` sets it.
    timeout-minutes: 360
    permissions:
      contents: read
      issues: read
      pull-requests: read
      actions: read
    outputs:
      exit: ${{ steps.run.outputs.exit }}
      failure-class: ${{ steps.run.outputs.failure-class }}
      over-budget: ${{ steps.run.outputs.over-budget }}
      stopped-early: ${{ steps.run.outputs.stopped-early }}
      cost: ${{ steps.run.outputs.cost }}
      secret-at: ${{ steps.run.outputs.secret-at }}
      safe-outputs-artifact-id: ${{ steps.run.outputs.safe-outputs-artifact-id }}
      safe-outputs-artifact-digest: ${{ steps.run.outputs.safe-outputs-artifact-digest }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ needs.policy.outputs.ref }}
          persist-credentials: false
      - name: The policy call's source repository and commit
        env:
          SOURCE_REPOSITORY: ${{ needs.policy.outputs.source-repository }}
          SOURCE_SHA: ${{ needs.policy.outputs.source-sha }}
        run: |
          echo "$SOURCE_REPOSITORY at $SOURCE_SHA"
          [[ "$SOURCE_REPOSITORY" == */* && "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          repository: ${{ needs.policy.outputs.source-repository }}
          ref: ${{ needs.policy.outputs.source-sha }}
          path: .agentic-job-source
          persist-credentials: false
      - uses: ./.agentic-job-source/prepare
        with:
          binary-artifact-id: ${{ needs.policy.outputs.binary-artifact-id }}
          policy-artifact-id: ${{ needs.policy.outputs.policy-artifact-id }}
      # Your privileged steps: they have root.
      - uses: example-org/network-join@0123456789abcdef0123456789abcdef01234567
        with:
          audience: ${{ vars.NETWORK_AUDIENCE }}
      # What the runner's user cannot hold for the agent, refused.
      - env:
          CALLER_PRIVATE: ${{ toJSON(github.event.repository.private) }}
          AGENT_USER: runner
        run: python3 .agentic-job-source/workflow/runner-setup.py admit
      - run: agentic-job secure-host inference .agentic-job/config.toml
      # The host's configuration but for the setup script, run below,
      # and, as root, the agents and helper the secure-host image lacks.
      - run: agentic-job config --host --prepared --from .agentic-job/config.toml > "$RUNNER_TEMP/agentic-job-host.toml"
      - run: sudo /usr/local/bin/agentic-job sandbox prepare --config "$RUNNER_TEMP/agentic-job-host.toml"
      - uses: ./.agentic-job-source/secure-host
        with:
          config: ${{ runner.temp }}/agentic-job-host.toml
      - env:
          AGENT_HOME: ${{ runner.temp }}/agent-home
        run: python3 .agentic-job-source/workflow/runner-setup.py setup
      # 20 minutes short of the job's, for `run` to upload after a stop.
      - id: run
        timeout-minutes: 340
        uses: ./.agentic-job-source/run
        with:
          runner-home: ${{ runner.temp }}/agent-home
          github-token: ${{ github.token }}
      # Your later steps: the runner's user, without root.
      # Use /usr/local/libexec/agentic-job if you need the full CLI;
      # the image's /usr/local/bin/agentic-job is the host-only CLI.
      - env:
          EXIT: ${{ steps.run.outputs.exit }}
        run: echo "the agent's exit state was $EXIT"

  check:
    needs: [policy, agent]
    if: ${{ !cancelled() && needs.policy.result == 'success' && needs.agent.outputs.safe-outputs-artifact-id != '' }}
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: UPSTREAM/agentic-job/.github/workflows/check.yml@COMMIT
    with:
      policy: ${{ toJSON(needs.policy.outputs) }}
      safe-outputs-artifact-id: ${{ needs.agent.outputs.safe-outputs-artifact-id }}
      safe-outputs-artifact-digest: ${{ needs.agent.outputs.safe-outputs-artifact-digest }}
      agent-exit: ${{ needs.agent.outputs.exit }}

  apply:
    needs: [policy, agent, check]
    if: ${{ always() && needs.policy.result == 'success' }}
    uses: UPSTREAM/agentic-job/.github/workflows/apply.yml@COMMIT
    permissions:
      contents: read
      issues: write
      pull-requests: write
      actions: read
    secrets:
      SAFE_OUTPUTS_PAT: ${{ secrets.SAFE_OUTPUTS_PAT }}
    with:
      policy: ${{ toJSON(needs.policy.outputs) }}
      agent: ${{ toJSON(needs.agent) }}
      check: ${{ toJSON(needs.check) }}
```

Keep the `if:` lines as they are. The agent job runs only for an
admitted request, and only after the whole policy call succeeded,
activate included. Notify does not gate it: when any of its steps
fails the run goes on, and `conclude` posts the status in a new comment
on the item if there is no comment to edit. Check also runs after a failed agent run
that handed something back. Apply always runs once policy succeeded,
and decides from check's result and the agent's exit state whether
anything is applied and how the run is reported. For a
[proposals-only caller](#proposals-from-a-non-agent-job) there is no
agent job: check runs on `needs.policy.result == 'success'`, and apply
takes no `agent`.

**Your agent job's permissions** are yours to keep read only: grant
it `contents`, `issues`, `pull-requests` and `actions` read, as above,
and nothing more. No `id-token`: the agent is the runner's user, and
could mint identity tokens for any audience with it; a run that needs
one registers in a job before it ([the run token](#the-run-token)). This is your
obligation: declare that `permissions` block on the job. `run` gives
the agent the token you pass, your job's included, and cannot see
what a job token was granted; a job that can write gives the agent a
token that can write, and no check catches it
([RC-017](../specs/run-contract-spec.md#34-the-callers-own-agent-job)).
Give the `apply` call `actions: read` too: apply looks up the checked
outputs' upload ID it is given, and takes it only if it is check's
`checked-outputs` of this run with the digest check's upload gave,
whatever the `needs` it was wired from.

**The hand-back** crosses to the trusted jobs by upload ID and digest.
`run` uploads the patch and the safe outputs as one artifact, and the
agent job's outputs `safe-outputs-artifact-id` and
`safe-outputs-artifact-digest` are what `actions/upload-artifact`
reported for it. Check refuses, before it downloads or reads anything
of it, a missing or malformed digest, and an upload of that ID whose
digest on the server is another or that is not of this run; the download
then fails on bytes that do not hash to it. Only then does it validate
the hand-back, as data. Check hands apply its own upload's ID and
digest, `artifact-id` and `artifact-digest`, which apply holds to the
same way. Check and apply need `actions: read` for these lookups.

The threat from a stale continuation or earlier-attempt checked artifact is
separate from transfer integrity. Optional `bind-continuation: true` (default
`false`) on `policy.yml` or the complete reusable workflow binds a local admitted
`push-item` to admitted caller run/attempt context. Before download, check
requires the raw proposals to have been uploaded after this attempt started, by
GitHub's own timestamps, and apply takes only an attempt-specific checked
upload. Legacy callers retain their run-only binding. This is
[identity groundwork](safe-outputs.md#unchanged-completion-remains-unavailable),
not unchanged-completion acceptance; no caller is activated here.

**Your privileged steps** go between `prepare` and `secure-host`. They
run as the runner's user with sudo. They come before anything of the
agent's is on the machine, and before `secure-host` takes root away.
Leave alone what `prepare` wrote: `.agentic-job`, `.agentic-job-source`
and `/usr/local/bin/agentic-job`. Leave no credential on the machine:
the agent is the runner's user and can read whatever that user can. A step that has to undo
itself at the end of the job can do so only without sudo
([what a job has to know](../secure-host/docs/setup.md#what-a-job-has-to-know)).

**Caller-owned runtime step.** For a model-backed version of this example,
set `setup.prefer-path = true` and the [runtime's PATH](sandbox.md#use-a-caller-installed-runtime)
in the trusted TOML passed to the policy job, and leave the policy's `npm`
input empty. Install the runtime in the agent job before `sandbox prepare`,
or use an image that already provides it. An install step in another job
cannot provision this job's PATH.

**Your later steps** go after `run`. They run as the runner's user, the
agent's, without sudo, after the agent's outputs were uploaded. They can
read what the agent left on the machine, and anything it left running
can reach them. Treat it as hostile: don't execute it, and hand nothing
of it to a step that holds a credential. Check and apply never read anything these
steps make. [specs/run-contract-spec.md](../specs/run-contract-spec.md#34-the-callers-own-agent-job)
is the contract and names the tests that hold it.

[example-compose.yml](../.github/workflows/example-compose.yml) is this
form, with the two places marked; CI's `e2e-compose` runs it with an
example step in each. The shipped [dispatch.yml](../.github/workflows/dispatch.yml)
still calls `agentic-job.yml`, so that its agent job stays a called
workflow's for the broker.

The reusable workflow does not join a network for you. For runners that
need a network join, see [broker configuration](#broker-configuration-for-custom-callers)
and the [optional deployment recipe](../secure-host/docs/egress.md#optional-direct-inference-egress).

### Migrating an agent job of your own off secure-host's agent steps

secure-host no longer checks the inference proxy or has a
`session-endpoint` output. An agent job that composes the pieces adds
`agentic-job secure-host inference .agentic-job/config.toml` as a step
after its network join and before secure-host, as
[above](#the-pieces-and-an-agent-job-of-your-own), and reads
`session-endpoint` from the run action's step instead.

Its secure-host step names `./.agentic-job-source/secure-host`, which
refuses `binary`; the old action with a second user is gone. Give it
the policy job's configuration through `agentic-job config --host
--prepared`, after `sudo /usr/local/bin/agentic-job sandbox prepare` on
that file (the pinned image, from v0.6.17, installs no agents), run the
configuration's setup script after it with `workflow/runner-setup.py
setup`, and give `run` a `runner-home`, which it requires, and drop
`id-token` from the job, as
[above](#the-pieces-and-an-agent-job-of-your-own)
([secure-host.md](secure-host.md#inputs-and-outputs)).

### Migrating a direct call of check.yml

`check.yml`'s separate inputs are gone: it takes `policy`, the
`toJSON(needs.policy.outputs)` of a `policy.yml` call of the same
commit, `safe-outputs-artifact-id` and `safe-outputs-artifact-digest`,
the run action's outputs of those names; the call needs `actions: read`. A caller that called it
directly calls `policy.yml` first, as [above](#the-pieces-and-an-agent-job-of-your-own),
and `apply.yml` after it.

### Migrating to pull requests from a fork

The `refused-pull-request` input of `agentic-job.yml` and `policy.yml` is
gone: apply no longer pushes a branch to the output repository, so there
is no pushed branch for `branch` to end with. A call that still passes
it, `fail` or `branch`, is refused when the workflow starts, as for any
unknown input; drop it when bumping the pin. A caller that asks for
`create_pull_request` also needs `apply-environment` with a
`SAFE_OUTPUTS_PAT` of an account that does not own the output
repository ([pull requests come from a fork](#pull-requests-come-from-a-fork)),
unless that repository [accepts its owner's branches](#a-repository-the-applying-account-owns),
and no longer needs `contents: write`, which only pushed the branch.

`push_to_pull_request_branch` went the same way: only to a pull request
apply opened from its fork
([#430](https://github.com/cgwalters-forge/agentic-job/issues/430)); it
now goes to any open pull request's branch apply may push to
([#553](https://github.com/cgwalters-forge/agentic-job/issues/553)). Its
bounds lose `repos`, which a bounds file that still names it is refused
for: drop it. A call that pushes needs `apply-environment`, and no call
needs `contents: write` for it any more.

## Where a run is refused

A run that is going to be refused should be refused before it spends a
runner on checkouts and `secure-host`: about two minutes of setup at the
median in one week's audit (#1842). This table says, for each refusal
of the reusable workflow and of `run`, which job makes it, what it
depends on, and whether the policy job could have made it from what it
already had: the call's inputs, the bounds, the `config.toml`,
`policy.json`, `run.json` and `task.md` it writes. Functions are named,
not lines, which move. The `secure-host`
action's own refusals are its documentation's.

| Job / step | Depends on | Where | Refuses | At policy time? |
| --- | --- | --- | --- | --- |
| a caller's dispatch job, before the call | the inputs, the item from the API | `.github/workflows/dispatch.yml` `target` | an unknown profile or agent, a non-numeric item, an issue where a pull request is needed, a task over the size limit | before it |
| policy / Check the proposals mode | `proposals-artifact`, `event`, `review`, `apply-partial`, `task`, `task-artifact` | `policy.yml` | proposals with an event or review; a non-event, non-review run with an empty task; `task` and `task-artifact` both, or a `task-artifact` without a regular, non-blank `task.md` (an artifact still not listed in this run after three download attempts with 60 seconds of backoff fails before it) | yes |
| policy / Check that the repositories are public | `repo`, `agent-config-repo`, `item-repo`, their visibility | `policy.yml` | a target, configuration or item repository that is not public (a private target only as the private calling repository) | yes |
| policy / Decide whether the event may start a run | the bounds' `[github.trigger]`, the event, the actor's role | `src/event/` (`event::run`, `decide`, `check_actor`, `guards::check`) | an event, actor, label, command, fork or base the trigger does not admit; a deadline passed (a soft refusal: `admitted=false`) | yes |
| policy / Refuse unsupported routing, Resolve a dispatched review, Resolve the pull request a run pushes to | the event, `review`, `base`, `push-item`, `push-head`, the pull request from the API | `src/review/mod.rs` (`admit_event`, `admit`, `Dispatch`), `crates/safe-outputs/src/apply/push.rs` (`resolve_with_head_check`), `src/apply/push.rs` | a discussion; a review off the configured base or without an exact head; a push whose pull request is not open or whose base is not a commit; a malformed or stale `push-head` with `push-item` (also reported in the job summary) | yes |
| policy / Check the request against the caller's bounds | `issue`, `item-repo`, `event`, `review*`, `push-item`, `push-head`, `context`, the bounds, the in-flight runs (with `dedupe`) | `policy.yml`; `src/policy.rs` `Compile::compile`; `crates/safe-outputs` `bounds::intersect`, `contract::check_context`; `src/policy/dispatch.rs` `admission` | a non-numeric `issue`; an item repository with an event, review or push; `push-head` without `push-item` (in the step log, not the job summary); a repository, base, kind, branch, output, output repository, push or `max-outputs` outside the bounds; a `secondary_pull_request` on the run's own or output repository; a context repository outside the bounds; an overlapping dispatch | yes |
| policy / Write the configuration | the configuration file and the inputs | `src/config/compose.rs` `compose`, `src/config/checked.rs` `check` | an agent without inference; a `max-requests` nothing counts; Vibe or a child agent without one; `inference.front` and egress conflicts; a provider the agent cannot use; an MCP server the configuration cannot carry | yes |
| policy / Write the task and the run's settings | `fake-profile`, `agent`, `setup`, the event's task | `policy.yml` | `fake-profile` without `agent: fake` or with a setup; an unknown profile; an event run with no task | yes |
| apply-token / Check SAFE_OUTPUTS_PAT | `require-safe-outputs-pat`, the secret, `output-repo` | `workflow/apply-token.cjs` | a missing or unusable PAT, before the agent runs | yes |
| register / The policy call is this workflow's commit, Register the run | the policy outputs, step debug logging | `agentic-job.yml`; `src/run/register.rs` | a call whose pieces are not one commit; a run with step debug logging on, which would print the token | the commit yes; the logging no |
| agent / prepare | the policy outputs, `run.json`, `task.md` | `prepare/action.yml` (Require trusted upload IDs, The policy call is this action's commit, Write what the run is called) | non-numeric upload IDs; a version skew; an empty task | yes, except the skew |
| agent / Admit the runner-user configuration | the calling repository's visibility, `policy.json`'s `private`, `config.toml`, `agent-user` | `workflow/runner-setup.py` `admit` | a private or unknown caller or target; `inference.register = "api-key"` or `[mcp.NAME]`, whose credentials the workflow does not pass; with `agent-user: runner`, `host.check.before-agent` or `setup.tools`, which need a second user | the configuration yes; `agent-user` is not a policy input |
| agent / Check inference proxy reachability | `config.toml`'s proxy URL, the runner's network | `src/secure_host/inference.rs` `check` | a malformed URL; a proxy the runner cannot reach by TCP | the URL yes; the reach no |
| agent / The host's configuration | `config.toml` | `src/config/checked.rs` `check_host` | the host checks the policy job already made (a repeat) | yes |
| agent / secure-host | the host configuration | `secure-host/action.yml` | the removed inputs; a backslash or multi-line string in the host configuration | yes |
| agent / Capability preflight | `config.toml`'s `[preflight]`, the host's devices, programs and resources | `src/sandbox/preflight.rs` `check` | a root user; too few CPUs, memory or disk; a missing, non-device or unopenable `/dev/kvm`; no vmx or svm; a KVM guest that does not boot and stop in time; a `qemu:///session` that does not answer, create, run and destroy its guest | the table yes; the host no |
| run / The session's endpoint, Prove the host is secured | `/etc/agentic-job`, `agent-user`, `runner-home`, the host's state | `run/action.yml` | a malformed session endpoint; an inconsistent user and home; `host.lock-runner` off; a failed probe | `lock-runner` yes; the rest no |
| run / The policy call is this action's commit, Read the run's settings | `run.json` | `run/action.yml` | a version skew; a setting with a line break in it | the line break yes |
| run / Install the built-in scripted session | `fake-profile`, `agent-user` | `run/action.yml` | an unknown profile (a repeat); a profile with the sandbox user | the profile yes |
| run / Refuse a GitHub token that can write | the token given to the agent | `run/action.yml` | a token GitHub rejects or a classic token with a write scope | no |
| run / Run the agent | `config.toml`, `policy.json`, `task.md`, `meta.json`, `run.json`, `--runner-home`, the tokens, the installed egress policy, the output directory | `src/run/mod.rs` `Plan::load` (`config.check` again), `run_id`, `watch_item`, the task's size (`MAX_TASK_BYTES`) and emptiness, `check_private`, `refuse_without_second_user`, `separate_tokens`; `src/run/clone.rs` `check`, `check_review_head`; `src/run/upload.rs` `refuse_earlier_results`; `src/policy.rs` `Policy::load` | the configuration and policy checks again; a bad run id; an item or API URL that is not one; an oversized or blank task; a private run without proxy, policy or token; with `--runner-home`, `id-token`, `api-key`, `inference.front`, `[mcp]`, a private target, `before-agent`, `setup.tools` or `[child-agent]`; a key equal to the agent's GitHub token; a bad checkout name, ref or clone URL; a review head on a non-analysis run; earlier results in the output directory | the configuration, policy, task and review head yes; `agent-user`, the tokens, the host and the directory no |
| run / Check again that the repositories are public | the repositories' visibility after the agent worked | `run/action.yml` | a repository that became private | no, by design |
| run / upload | what the agent produced | `src/run/upload.rs` | an upload with a secret or private key in it | no |
| check, apply | the agent's outputs, the forge | `check.yml`, `apply.yml`, `src/check/`, `crates/safe-outputs/src/check/` | outputs outside the policy; `create_check_run` for another repository; a push to another repository; a partial run with nothing to mark partial | `create_check_run` and the push repository yes; the rest no |

What refuses after `secure-host` on inputs the policy job had: the
configuration-only rules of `runner-setup.py admit` (`api-key`, `[mcp]`;
a private target), `lock-runner` off, a line break in a `run.json`
setting, a task over 256 KiB or blank (the policy job checks only that
it is not empty), the repeated configuration and policy checks in `run`,
the item of `watch-item`, an unknown `fake-profile`, and in apply
`create_check_run` for another repository and a push to one. The
configuration half of `refuse_without_second_user` is decidable too;
`agent-user`, which decides the other half, is an input of the agent job
alone. Moving those into the policy job, as one admission function `run`
calls too, is open work (#1842).

## What has run, and what has not

Read this before relying on it.

**Deployment examples, not adopter setup:** the named caller repositories and
runner fleets below are historical evidence for particular configurations.
No caller-specific repository, account or network is required by agentic-job.

- The branch pipeline runs in this repository's CI on same-repository pull requests, twice,
  with the scripted agent (`fake`): once to the end, and once stopped at
  a limit. The egress proxy, the network rules and every probe of
  `sandbox check` are real in those runs. The apply job posts the
  comments with the job's own token; neither run asks for a pull
  request, which takes a PAT ([below](#pull-requests-come-from-a-fork)).
- Claude Code and opencode have run real tasks on RHEL 10 runners.
  The reusable workflow has been called from
  `cgwalters-bot/agentic-job-trial`: runs
  [37587896350](https://github.com/cgwalters-bot/agentic-job-trial/actions/runs/37587896350)
  and [37588497422](https://github.com/cgwalters-bot/agentic-job-trial/actions/runs/37588497422)
  opened pull requests [#1](https://github.com/cgwalters-bot/agentic-job-trial/pull/1)
  and [#2](https://github.com/cgwalters-bot/agentic-job-trial/pull/2) there.
  [Issue #59](https://github.com/cgwalters-forge/agentic-job/issues/59)
  records these deployments. The operator's runner repository,
  `bootc-dev/cgwalters-devspace-sandbox`, calls the reusable workflow
  through `cgwalters-forge/actions`' `cgwalters-agentic-job.yml` wrapper,
  choosing the agent job's runner among bootc-dev's RHEL 10 runners with a
  `cores` input (4, 16 or 64). Claude Code ran in both runs below, with all 105 sandbox checks
  passing; each run registered with the inference proxy and ended its
  registration with a request count. Research run
  [39465607338](https://github.com/bootc-dev/cgwalters-devspace-sandbox/actions/runs/39465607338)
  (16 cores) posted its result as a
  [comment](https://github.com/bootc-dev/cgwalters-devspace-sandbox/issues/22#issuecomment-6297801550).
  Implement run
  [39456746786](https://github.com/bootc-dev/cgwalters-devspace-sandbox/actions/runs/39456746786)
  (4 cores) succeeded but handed back only a `missing_tool`: its task
  asked for a pull request against `bootc-dev/bootc`, and with no fork
  configured the run could open no pull request, nor comment. Neither run
  used the chat session, whose job was skipped. Handing such a run back
  to a midstream fork through a trusted apply job is
  [specified, not built](dispatch.md#external-runs).
   A caller-owned network join has run OpenCode on hosted `ubuntu-26.04`
   in this repository's composed [`review.yml`](review.md#configuration)
   ([run 38666714558](https://github.com/cgwalters-forge/agentic-job/actions/runs/38666714558)).
- This repository's CI opens no pull request: apply opens one only from
  a fork, which takes a PAT that CI does not hold. `apply.test.cjs` runs
  the fork step, the handlers' configuration and the guard against a
  stand-in for the forge. Those local tests do not prove live fork
  creation or Actions disabling; a live run opened a pull request from the
  fork (apply refuses to push unless Actions read back as off there), as recorded in
  [#426](https://github.com/cgwalters-forge/agentic-job/issues/426).
  That [run, 38068331946](https://github.com/cgwalters-forge/tracker/actions/runs/38068331946),
  called from `cgwalters-forge/tracker`, used an `output-repo` other than the
  caller: it opened [board-test#45](https://github.com/cgwalters-forge-stage/board-test/pull/45).
- The example caller has been dispatched on this repository's main
  branch: once to the end, with the scripted agent's built-in session,
  and once naming a private repository, which stopped in the policy
  job. homegit's `bot-runs list`, `show`, `log` and `reconcile` read
  the first of those runs.
- The event path (`event: true`) runs in CI on same-repository pull requests and
  push of this repository (`e2e-event`, [below](#event-triggered-callers)):
  admitted on a pull request, with the comments on the pull request;
  refused on a push. With a merge queue, PRs skip these callers and merge
  groups exercise refusal only: event admission, the review verdict and
  dispatch's review profile are not covered there. Restoring that coverage is
  follow-up to [#464](https://github.com/cgwalters-forge/agentic-job/issues/464). The slash-command, label and schedule examples are
  live here with the scripted agent.
- Pull requests, of forks and of this repository's branches alike, never run
  CI's write-capable end-to-end jobs; the merge queue runs them before
  landing. Without a queue on the base, as for a pull request stacked on
  another's branch, a non-documentation pull request fails the gate until it
  is retargeted to a queued base. No PAT is forwarded to them.
- Not yet verified: `apply-environment` (the live caller passes a variable,
  but its resolved value is not confirmed by the cited evidence).
- This repository has a merge queue: successful `merge_group` run
  [41239144677](https://github.com/cgwalters-forge/agentic-job/actions/runs/41239144677)
  ran the write-capable E2E jobs and passed `required-checks` and `ci`.
  It skipped `e2e-review`, ran dispatch's research profile only, and stopped
  `e2e-event` at policy refusal; it does not prove the remaining
  admission paths ([#464](https://github.com/cgwalters-forge/agentic-job/issues/464)).
- Not tried at all: a network join in a composed caller other than
  `review.yml`, and applying a `create_issue`:
  that type is checked through `collect` and `check` in CI (the
  collector's fixtures, and gh-aw's collector in the `corpus` job), and
  its handler has not run from this workflow.

## CI runner use

Runner labels are kept current by Renovate, through
[`.github/renovate.json`](../.github/renovate.json):
it proposes moving a literal GitHub-hosted Ubuntu label in `runs-on` to the
newest one, and the models.dev commit of the [price extract](#run-cost),
and nothing else; Dependabot keeps the action pins, and nothing
updates the digest-pinned forgejo image. It does nothing until an
organization owner installs the Renovate app for this repository, and review
does not admit `renovate[bot]`, so a person reviews its pull requests.
Renovate does not read labels from expressions, so these are changed by hand:
the `AGENT_RUNNER` variable and its fallback in `review.yml`, the `runner` and
`agent-runner` input defaults of `agentic-job.yml` and `policy.yml`, the
labels in these docs, and the `ordinary_ubuntu_runners_use_current_image`
test, which holds every plain Ubuntu label to the current one. A Renovate
pull request for the next move is a starting point those edits complete.

Workflow and action edits are also vetted by the independent base-defined
[workflow ingress check](workflow-ingress.md), including fork pull requests.
It gates a merge only once an administrator requires it in a ruleset, without
a merge queue. The queue rollout below gives up that enforcement; it is a
trust-boundary change, not just a capacity change.

The run action reports setup seconds from GitHub's job start to the first ACP
`session/prompt` dispatch, including checkout, hardening, clone and registration
(or the takeover of the run the register job registered).
If the agent never receives a task it reports that timing is unavailable.
CI asserts that the hosted `e2e-full / agent / agent` job completes within 900 seconds;
this generous regression bound is not the under-one-minute setup goal.
Job start and completion use read-only Actions metadata; the first task timestamp
comes from the harness's outgoing transcript, not an agent-provided timestamp.
Timing-report failures cannot prevent artifact upload. On a failed-jobs rerun the
bound checks the latest full agent execution, including one from a prior attempt.

CI keeps one required sentinel named `ci`, depending on the `always()`
`required-checks` aggregation job. The aggregate fails on failed, cancelled or
unexpectedly skipped dependencies; the sentinel only succeeds after it succeeds.
There are no workflow-level path exclusions. Following
[bootc's CI](https://github.com/bootc-dev/bootc/blob/main/.github/workflows/ci.yml),
the read-only `changes` job queries the base branch's effective rules. With a
`merge_queue` rule, pull requests run the non-writing checks only, and
`merge_group` runs the end-to-end callers with this repository's job tokens.
No pull request runs those callers, a same-repository one included: agent runs
push their pull requests' branches here, and that code must not get write
tokens or OIDC before review. Without a queue, a non-documentation pull
request fails the gate instead. A rules
API failure fails the gate rather than guessing that testing can be deferred.
With a queue, pull requests also leave the privileged host jobs (sandbox
probes, secure-host, world-write, confined) to the merge
group, so a pull request learns of their failures only when queued.
A push to main whose commit already has a successful `merge_group` run of
this workflow, built on the commit main was at before, runs only `changes`,
`secure-host-published` and the gate: the queue fast-forwards main to the
tested commit, and repeating its jobs only held runner slots under the
account's limit on concurrent jobs. Any other push runs the whole suite; a
failed look-up fails the gate. The cost: a flaky test that passed in the
queue is not run again on main, and main saves no fresh Rust caches, so after
a dependency change jobs restore an older cache by prefix while one is kept. The
[ingress workflow](workflow-ingress.md#merge-queue) also runs for merge groups;
the ruleset requires its `vet` context besides `ci`, whose aggregate does not
include it. A merge group runs the queued pull request's
own workflow files and code with this repository's job token, including the
write and OIDC permissions of the end-to-end callers, before it lands. Entering
the queue is what grants them, so whatever admits a pull request to the queue
is the gate on its workflow changes. Even a group that fails and is ejected may
already have written to the forge or spent inference budget. The queue must
require an approving human review of the current head before enqueueing,
including its workflows, actions and code executed outside the sandbox. Do not
enable the queue until that approval gate is enforced: configure at least one
required approval, require approval of the most recent push, and dismiss stale
approvals on push. Use no bypass actors, or require each bypass actor to run and
verify the full E2E suite. Future caller-bounded auto-merge must not bypass human
approval of the current head for any apply-opened PR. Workflow and action edits
(`.github/**`, `action.yml`/`action.yaml`) are examples, not the whole boundary:
the queued tree's binary and host scripts also run outside the sandbox with
write or OIDC authority. This restriction is not implemented here: part 3
remains follow-up work. The event caller reports a successful policy refusal
on merge groups, rather than trying to find a triggering pull request. The
review caller's would be another refusal, so `e2e-review` runs on pull requests
only (that `workflow/review.toml` refuses merge groups and pushes is left to
the crate's `review_caller_bounds_gate_roles` test), and dispatch omits its
PR-only review profile. Their verifiers handle these events explicitly.

The rules API's acceptance of percent-encoded slashes in base branch names has
not been verified live; an API rejection fails `changes` and the `ci` gate closed.

Queue detection is a snapshot at the PR run, not a merge-time guarantee. Before
removing the queue rule or changing it to evaluate-only, block direct merges and
rerun CI on every open PR head that passed while the queue was active. Those
green statuses did not include E2E. Actors able to bypass the queue must also
run and verify the full E2E suite before direct merging; a green PR `ci` is
insufficient. Changing the rules does not invalidate old green statuses.

Broker acceptance of pre-landing OIDC is **unknown**, not demonstrated here.
Merge-group jobs request it from
`refs/heads/gh-readonly-queue/main/pr-N-<sha>`; `secure-host/hosted.toml` configures
the host, not broker trust. The broker operator must verify the actual claims
and workflow/ref allowlist described in [inference admission](inference.md)
before enabling the queue. Acceptance authorizes spend from unmerged code;
refusal stalls the queue's E2E jobs. Do not broaden the allowlist merely to make
CI green without reviewing that pre-landing authority.

The path check uses the complete
Git diff (PR merge base to head, merge-group base to head, or push before to after), without an API's
changed-file pagination limit. Only `README.md` and Markdown under `docs/`
skip the `e2e-*` callers and their write-capable verifier.
Renames check both names; empty diffs, missing history and unknown events run
the suite. Other checks, including sandbox probes, still run where the queue does not defer them. In particular,
`workflow/review.md` is executable reviewer input, not documentation for this
filter. Workflow, sandbox, policy, fixtures and checks changes run every caller.
The aggregate accepts only those named skips when `changes` explicitly reports
`false`; detection failures, unexpected skips and cancelled jobs remain red.

CI already cancels superseded PR runs with its workflow/ref concurrency group;
main pushes are not cancelled. The dedicated review caller cancels an older
review when an automatic PR event arrives, using a per-PR group on its agent
job, which only admitted runs reach: a comment cannot cancel a review, and
only an admitted `/review` can replace a pending one. Cancellation is
best-effort: an
already-posted verdict still names its old SHA, and cancelling CI can leave
scratch branches/comments if its cleanup does not finish. No cancellation is
merge authorization or rollback.

The people E2E creates a scratch PR on `e2e-scratch/<run-id>-<attempt>`.
Both assignment and review request target that PR, and verification and cleanup
use its returned number, checking its head repository and branch before acting.
The fixture job alone creates branches/PRs; the scripted agent still has only a
read token. That job and the verifier hold write tokens, so their fixture code is
inline in `ci.yml` and they check out nothing from the proposed tree. The login comes from the repository's people bounds, not caller input.
Cleanup never sweeps other scratch PRs. Shared issue comments are filtered by
run URL; the analysis body assertion checks only the invariant text because
concurrent analyses may replace the same island. The shared eyes reaction is
not deleted: GitHub coalesces it across runs, so deleting it would race another
run's assertion. Live concurrent merge-group execution remains a forge CI check.

For a recent successful same-repository PR run,
[37870929248](https://github.com/cgwalters-forge/agentic-job/actions/runs/37870929248),
the sum of each caller's non-skipped job durations was:

| Caller | Runner-minutes | Jobs that ran | Distinct coverage |
| --- | ---: | ---: | --- |
| `e2e-full` | 7.27 | 5 | Patch/quoted handler inputs, branch and comment application |
| `e2e-limit` | 5.63 | 5 | Task limit, partial hand-back, forced source build |
| `e2e-event` | 6.20 | 7 | Event admission, base selection, notifications and conclusion |
| `e2e-review` | 4.33 | 5 | Base-owned review task, analysis verdict and reviewed SHA |
| `e2e-verify` | 0.33 | 1 | Forge assertions and cleanup |

These are elapsed runner-minutes, excluding queue waits, not billing-rounded
minutes or six minutes multiplied by every job. On main run
[37871861845](https://github.com/cgwalters-forge/agentic-job/actions/runs/37871861845),
event and review each ran only policy to prove refusal (2.22 and 2.08 minutes).
`e2e-analysis` and `e2e-analysis-refused` are not present in those samples, so
their costs remain unmeasured: the former exercises fixed-destination topic
analysis, the latter proves hostile destination refusal before apply.

All callers repeat binary acquisition and sandbox setup, but they prove
different contracts. Keep policy, agent, check and apply on separate machines:
sharing the agent's machine with a checker or writer would erase the boundary
the suite tests. Serial calls still create separate reusable-workflow jobs and
do not save runner-minutes. Combining the analysis pair or full/limit into a
new multi-scenario workflow would add machinery and reduce isolation; no callers
are combined here. The docs-only gate saves the whole caller group instead.

Landing uses required checks, GitHub auto-merge and a merge queue, not a land
job. An administrator enables the queue rule only after the approval, status
transition and broker prerequisites above are verified;
this change does not alter repository settings. It is **not** single-build batching for free:
[GitHub's queue documentation](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
explicitly says merge limits do not combine `merge_group` builds. The queue can
avoid repeated manual rebases and limit build concurrency, but still tests
cumulative groups. Required review statuses and caller-bounded auto-merge for
pull requests opened by apply are separate follow-up work; neither is added here.

Queue detection uses the existing pinned GitHub script action with contents-read
access; event fields are API parameters, never interpolated shell code. Checkout
pins and non-persisted credentials are unchanged. The queue's ref belongs to this
repository, allowing the existing write-capable E2E calls without a deployment
PAT. Their permission blocks, apply-only token placement and cleanup remain
unchanged. Analysis callers use the merge-group ref to read the queued tree.
The aggregate additionally covers both analysis callers. The sentinel has no
permissions and executes no repository code. No sandbox or output guard changes.

## Proposals from a non-agent job

A caller job can upload an artifact containing `outputs.jsonl` in the
[safe-output format](safe-outputs.md), then call this workflow with
`proposals-artifact` naming it. The producer needs no write credential.
Policy still reads the caller's bounds; check still collects and validates
the requests on a separate read-only machine; apply and opted-in
status jobs receive the write token. No agent, sandbox setup or inference runs.
Event admission, review and partial application are not available in this mode. Use a trusted caller ref
for the bounds, just as for agent runs.

```yaml
jobs:
  proposals:
    runs-on: ubuntu-26.04
    permissions: {}
    steps:
      - run: mkdir proposals && printf '%s\n' '{"type":"noop","message":"No proposals today."}' > proposals/outputs.jsonl
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1
        with:
          name: board-proposals
          path: proposals/outputs.jsonl
          if-no-files-found: error
  apply:
    needs: proposals # uploads outputs.jsonl as board-proposals
    uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@COMMIT
    permissions:
      contents: read
      issues: write # apply may post the allowed comments
      pull-requests: read # the agent job's GitHub reads
      actions: read # the agent job's GitHub reads, and apply's look-up of check's upload
      id-token: write # GitHub validates the skipped register job's permission too
    with:
      id: board
      repo: OWNER/REPO
      allow: .github/agentic-job/allow.toml
      outputs: add_comment,noop
      max-outputs: '2'
      proposals-artifact: board-proposals
```

Copy the [shipped bounds file](../.github/agentic-job/allow.toml) to the path
above, set its `repos` and the call's `repo` to your repository, and
replace `COMMIT` with a reviewed commit. Put these jobs in a workflow with
your chosen trigger. The producer above sends a noop; replace it with your
job's requests. For comments, set `comment-target` to an existing issue number.
`add_comment,noop` is within the shipped bounds; `create_issue` requires your
own explicit bounds entry. Set `max-outputs` no higher than your bounds file's
`max_outputs` (the workflow default is 3).

Keep the permissions above, or configure `apply-environment` as below and
grant `issues: read`. Even proposals-only callers need the register
job's `id-token: write` and the agent job's reads: GitHub validates the reusable workflow's
permission requests before deciding which jobs to skip. No OIDC token is requested in proposals mode.
CI's `e2e-proposals` runs this noop producer and call without a sandbox or model.
For a producer that proposes a change, see [without an agent](safe-outputs.md#without-an-agent).
The artifact name selects untrusted data only; it does not select the policy,
binary or handler code. Upload just the hand-back files, not a checkout.
For patch proposals the existing branch, base and patch guards still apply.
`exit` is empty because no agent ran. Issue closure and label additions use the
[bounded issue actions](safe-outputs.md#closing-issues-and-changing-labels);
issue and pull request edits, the [listed fields](safe-outputs.md#updating-issues-and-pull-requests).
Pull request closure and sub-issue links use the
[same scope](safe-outputs.md#closing-pull-requests-and-linking-sub-issues).
Project updates use [named project and field bounds](safe-outputs.md#updating-project-fields)
and the apply environment token described below, not the job token.

## A caller

For a first run, use the [Quickstart](quickstart.md#github). For other
triggers see [event-triggered callers](#event-triggered-callers).

The following call shows what changes for a broker-backed Claude run on a
disposable self-hosted runner. Inputs are declared in the
[reusable workflow](../.github/workflows/agentic-job.yml).

```yaml
jobs:
  run:
    uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@COMMIT
    permissions:
      contents: read
      issues: read
      pull-requests: read
      actions: read
      id-token: write
    secrets:
      SAFE_OUTPUTS_PAT: ${{ secrets.SAFE_OUTPUTS_PAT }}
    with:
      id: ${{ inputs.item }}
      task: ${{ inputs.task }}
      repo: ${{ inputs.repo }}
      allow: .github/agentic-job/allow.toml
      # Yours, for the runner below: a copy of hosted.toml, adjusted.
      config: .github/agentic-job/runner.toml
      agent: claude
      agent-runner: '["self-hosted", "my-label"]'
      inference-url: ${{ vars.INFERENCE_URL }}
      inference-audience: ${{ vars.INFERENCE_AUDIENCE }}
      apply-environment: agent-apply
      apply-partial: true
```

`runner.toml` here is a file of the calling repository, selected by `config`.
The [generic hosted config](examples/hosted.toml) is
for GitHub's hosted `ubuntu-26.04`, and another runner image listens on
other sockets, each of which `agentic-job sandbox check` names.
Name the workflow by a commit you have read, not by a branch. The binary
is built from that same commit, so the pin covers both. Never pass
`secrets: inherit`: pass only the declared apply credential alias you use.

<!-- markdownlint-disable-next-line MD033 -->
<a id="real-agent-checklist"></a>

### Broker configuration for custom callers

For now a real agent in this workflow needs a broker: the agent job
refuses a provider's API key (`inference-register: api-key`) and GitHub's
billing (`inference-provider: github`, which sets `api-key`), as
[above](#running-it-on-github). Those retained legacy modes are not a supported
second-user workaround ([inference.md](inference.md#a-provider-api-key)).
Opencode also needs
its `model`, which has no default.

The broker must implement the
[registration and lifecycle API](inference.md#what-a-broker-provides).

- **A network route:** the register and agent runners both need to reach
  the inference endpoint. If you need a network join, use a
  [composed caller](#the-pieces-and-an-agent-job-of-your-own) and join in
  both jobs, before `secure-host` in the agent job. The agent job must join
  without an identity token or long-lived secret. The agent also needs
  [egress after lockdown](secure-host.md#the-egress-write-policy-for-an-agent-job).
  If enabled, the [optional detector](#optional-threat-detection) registers
  its own run and needs the same network reach from its hosted runner.
- **Broker admission:** the broker operator must enable a `called_workflows`
  policy entry for `UPSTREAM/agentic-job/.github/workflows/agentic-job.yml`,
  the exact commit pinned by the caller (`job_workflow_sha`), and the calling
  repository's numeric id (not just its name). If detection is enabled,
  `check.yml` needs its own entry at the same SHA and caller repository ID.
  Update the applicable entries whenever the workflow pin changes.
  An agent job of your own is your workflow's, not
  a called one: its separate register job needs broker admission for the
  workflow it runs in. See [inference admission](inference.md#which-workflows-a-broker-admits).
- **Agent programs and limits:** `agent: claude` defaults to
  `@agentclientprotocol/claude-agent-acp@0.88.0` (the ACP adapter, which brings
  the Claude Agent SDK); `agent: opencode` defaults to `@opencode/cli@2.6.4`,
  or to `opencode-ai@1.18.35` for a run without a request cap
  (`max-requests` `"0"`, or empty with none in the configuration file).
  Both come from tarballs pinned in the binary, every dependency included,
  installed without npm or install scripts (`setup.agents`, see
  [the sandbox](sandbox.md#what-setup-does-for-an-agent)), and are for x86-64
  Linux with glibc: setup refuses another OS or CPU before it changes
  anything, but does not detect musl. Set `npm` to exact
  `NAME@VERSION` pins to install with npm instead; those do not pin
  their transitive dependencies. Installing the agents is to become the
  caller's, with these pins deprecated in stages that change nothing
  for a caller yet ([who installs the agents](sandbox.md#who-installs-the-agents)).
  A brokered agent with a budget accepts `max-requests: "0"`, but then
  the run has no request cap; OpenCode 2.x does not (below), so that
  default stays 1.x.

    `opencode-ai@1.18.35` stays pinned for a caller that names it in
    `setup.agents`. OpenCode 2.x keeps its credentials in its database
    (`opencode.db`, and its write-ahead log) and its background service's
    password in `service.json`: gate admission refuses a home holding any of
    them. Its subagents always run in the background. Each `subagent` call
    of the agent's, a follow-up to a running subagent included, counts
    against `max-tasks`, and so does each child session that no such call
    started, such as one a subagent or a Code Mode script started; the
    agent's own calls to configured workers count against
    `max-worker-tasks` (a worker that a subagent or script starts counts
    only against `max-tasks`). A task's turn, or the reminder's, that ends
    with a subagent still running is not the end of the run: the run waits
    for it and sends the agent a turn for its result. A session that ends
    with a subagent still running, at a limit or in a listening session,
    hands back nothing, since that subagent's work is unfinished. Since
    2.x reports what its subagents spent only as a turn ends, a run of it
    with a budget also needs `max-requests`: the session refuses to start
    one that says it has background subagents without it, however it was
    installed. It refuses a prompt during a
    turn, so the run's notices and the item's updates reach it by
    `_session/steering`, which it says it takes. It reads skills from
    `~/.agents/skills` whatever its switches say, so the launcher points
    the home it reads them from at an empty directory.

    `agent: vibe` installs `mistral-vibe==2.26.1` into a root-owned Python
    virtual environment before hardening; it does not use the `npm` input.
    Set `model` to the broker's bare Mistral model name (for example
    `devstral-small-latest`; optional with a configuration repository, below) and `inference-url` to the broker root, **not**
    its `/mistral/v1` route. Keep `inference-register: github-oidc` and set
    `inference-audience` as for the other real agents. No Mistral key is
    passed to the job. Vibe is opt-in and
    requires `max-requests`: an arbitrary broker model has no authoritative
    price in Vibe, so its local `budget` cannot be the only cap. The existing
    timeout, request-count and subagent limits still apply.

The policy job validates the effective configuration, including overrides
of the caller's `config`, before starting the agent machine. After the
caller's own steps, the agent job's `Check inference proxy reachability`
step makes a TCP connection to the effective proxy URL as the runner user,
before secure-host. This control sends no credentials
and proves only reachability, not broker admission or model availability.
A failure names the missing network route rather than blaming sandbox rules.

<!-- markdownlint-disable-next-line MD033 -->
<a id="first-run-walkthrough-8-november-2026"></a>

The first-run walkthrough has moved to the [GitHub Quickstart](quickstart.md#github).

### Agent configuration repositories and model names

`agent-config-repo` selects a public configuration repository;
`agent-config-ref` selects its ref and `agent-config-path` its directory
(the root by default). This is agent configuration, not the runner TOML
passed as `config`. opencode reads `opencode.json`, optional `AGENTS.md`
and optional `opencode-runner.json`. Its configuration must define exactly
one provider and enable only it with `enabled_providers`, without
`disabled_providers`. The runner profile may not override providers.
The provider's address and key are replaced by the inference proxy URL
and run token, and sharing is disabled. Set `model` in `opencode.json` to
the configured provider/model name, such as `broker/MODEL`. With an explicit
override or in an exact-head dispatched review, the run checks that OpenCode
reports the requested model. Use a provider/model name without a variant in
these cases: OpenCode omits the variant when reporting the model.

For Claude Code set `agent-require-model: true` and put `model` in
`.claude/settings.json`; only the model is imported. `CLAUDE.md` in the
selected directory supplies instructions and is optional for native routing
or a skills-only repository. Without the opt-in or with an explicit model
override, Claude does not read the repository's settings file. For Vibe
set `active_model` in `config.toml`; it must select an
imported `[[models]]` entry. See [the harness](harness.md#agents) for examples.

`with.model` and `[agent] model` in the runner TOML are deprecated. They
still win over native model selection and produce a notice in the log and
run summary. After configuring the native file, omit `with.model` and remove
`model` from `[agent]` in the runner TOML: an empty workflow input does not
clear an existing TOML value. Without a configuration repository, OpenCode
and Vibe still need an override; for OpenCode, use a bare model name or
`inference/MODEL` for its built-in provider.

The shipped dispatch and review workflows use the default branch of
`AGENT_CONFIG_REPO`. They forward that repository and `AGENT_CONFIG_PATH` as
before for OpenCode and Vibe. For Claude, dispatch forwards them only when
`AGENT_MODEL` is empty and opts into native routing. The review workflow
does not forward those settings for Claude. Dispatched reviews use the
explicit model from the [pinned pool file](review.md#dispatched-reviews).

`agent-skills: true` installs the built-in [skills](skills.md) for
`claude`, `opencode` or `vibe`; dispatch turns it on for `implement`.

### What a caller provides

**A bounds file** in its repository (`allow`): which repositories and
base branches a run may target, which output types and how many, how
large a patch.
[`.github/agentic-job/allow.toml`](../.github/agentic-job/allow.toml)
is this repository's. The inputs `repo`, `base`, `kind`, `outputs` and
`max-outputs` are one run's request, and the policy job refuses a
request the file does not cover. So a workflow that takes those from
whoever dispatches it is still bounded by a file that changes only by a
commit.

**A configuration file** (`config`) for what depends on the runner
image and not on the run: the services `sandbox setup` stops, the local
sockets `sandbox check` accepts, the egress rules, who the hand-back's
commit is by.
For GitHub's `ubuntu-26.04`, start from the
[quickstart config](examples/hosted.toml). Dispatch and review fall back to
the [pinned hosted config](../.github/agentic-job/hosted.toml), which also
leaves repository toolchains to the caller.
For another image, start from an
empty `[host]` and read what `sandbox check` fails on: it names each
listener that is left. The inputs for the agent, the proxy, the limits
and the packages are written over this file by `agentic-job config`,
which takes each as the value of one key and never reads it as TOML.
It also adds the file's `[setup.repo-packages]` list for the target
repository ([a target's toolchain](dispatch.md#giving-runs-a-toolchain)).
There is no separate workflow input for proxy write rules. Set `[egress]`
`policy` in the runner configuration to [use a custom policy file](secure-host.md#the-egress-write-policy-for-an-agent-job).
On a standard GitHub-hosted `agent-runner` the egress proxy is off by default;
set `egress.proxy = true` in this file, or the `egress-write-policy` or
`runner-gate` input, to keep it. Every other runner is unchanged
([the egress write policy](secure-host.md#the-egress-write-policy-for-an-agent-job)).

**Runners.** `agent-runner` is the machine the agent works on: thrown
away after the job, with passwordless sudo for the runner's user,
systemd 257 or later (for `run0`), and `apt-get` or `dnf`. `sandbox
setup` refuses a machine it has set up before, and ends by taking root
away from the runner's user: every step after it, this workflow's and
the actions' cleanup steps, runs without it
([the lock](../secure-host/docs/setup.md#the-lock)),
which is one more reason the machine must not be one that runs another
job afterwards. `runner` is for the other
three jobs and defaults to `ubuntu-26.04`; with `build-binary: true`,
the policy job builds the binary there with rustup,
and apt for the musl compiler. Labels resolve
in the calling repository.

**Permissions.** The call needs `contents`, `issues`, `pull-requests`
and `actions` read, and `id-token: write`: the agent job asks for the
reads [for the agent](#github-reads-from-the-agent), and the register
job for the identity token, for the proxy, whether or not the run uses
one ([the run token](#the-run-token)).
GitHub refuses the whole call when any of them is missing, even with
`github-reads: false`. The policy, register, agent and check jobs take
no more than that. Of these, only register and check's detector take the
identity token. Activate, notify, conclude and apply name no
permissions and so keep whatever the call was granted, the identity
token included: each can mint OIDC tokens for any audience, alongside
the call's writes. They run only pinned code, never agent-produced code, and naming
their permissions would not help, as GitHub refuses a call whose job asks
for a write the caller did not grant and callers choose these writes.
So federate nothing to the call's identity, such as a cloud role trusting
this workflow, that you would not trust those four jobs with.
With `apply-environment` grant
nothing more, and without it add `issues: write` (comments, issues and
issue updates, assignees and `link_sub_issue`) and `pull-requests: write`
(pull request updates, mark-ready, reviewers and `close_pull_request`) for
the job's own token. `create_check_run`
needs `checks: write` for the job token in either case: a user's token
cannot [create check runs](safe-outputs.md#posting-a-check-run).
`create_discussion` needs `discussions: write` for the job token when it
applies. `hide_comment`, which moderates other people's comments on the
run's item, needs `issues: write` or `pull-requests: write`, as that item is
an issue or a pull request. `create_pull_request_review_comment`,
`reply_to_pull_request_review_comment` and
`resolve_pull_request_review_thread` need `pull-requests: write`.
Nothing needs
`contents: write`: a new pull request's branch, and a push to it, go to a
fork with the environment's token ([below](#pull-requests-come-from-a-fork)).

**Limits that fit the agent.** The workflow's defaults are for a real
agent behind a proxy. A cap on model requests that nothing counts is
refused by the policy job's `agentic-job config`, before an agent machine
starts; the message names the input `max-requests`, which sets
`limits.max-requests`, and its default of 150. A run without an
inference proxy, the scripted agent's for one, passes `max-requests:
"0"` and keeps `budget`.

**Inference**, for a real agent: `inference-url`, a broker's address
(such as `http://ADDRESS:PORT`) or, with `api-key`, the provider's API
root (such as `https://api.anthropic.com`), and how the run announces
itself there (`inference-register`). The workflow passes `github-oidc` unless told
otherwise: the job proves to the proxy that it is a CI job with its
identity token, for the audience `inference-audience`, which the agent's
user cannot obtain. `plain` sends the run's name and no proof, and
`token-file` reads a token from `inference-token-file` on the runner;
both have to be chosen by name. `api-key` doesn't need an external proxy:
`inference-url` is the provider's API root, `inference-provider` the API
it speaks, and its key. This workflow refuses `api-key` for now and
passes the secret `INFERENCE_API_KEY` to no job
([inference.md](inference.md#a-provider-api-key)).
`inference-provider: github` alone sets `api-key` and GitHub's API root,
whatever `inference-register` and `inference-url` say, unless
`inference-register` is `api-key` ([GitHub billing](inference.md#a-provider-api-key)). The proxy speaks
[praxis-credential-broker](https://github.com/cgwalters-bot/praxis-credential-broker)'s run API.
See [broker configuration](#broker-configuration-for-custom-callers) for
runner reachability and admission.

### Event-triggered callers

The dedicated [review caller](review.md) sets `review: true` and
`review-task: workflow/review.md` to take a fixed task from the base checkout,
review an admitted head SHA, from a fork too, with an analysis-only policy,
post one validated verdict comment or noop, and report the verdict as the
commit status `review`. It requires notifications and partial application
off, and supports fake, opencode, Claude and Vibe agents. Real reviewers start in
the trusted base checkout with the exact head beside it; see the
[review guide](review.md). The
[dispatch caller](dispatch.md) also supports operator-selected reviews of open
same-repository or fork PRs on the configured base, pinned to their exact head SHA.

Trusted callers can opt into a [pinned shared code review task](review.md#shared-code-review-task)
with `review-shared-task`. The policy job composes it with optional caller-base
additions and publishes the final task for both the agent and the detector.

With `event: true` the run is decided from the event that started the
calling workflow, by `agentic-job event` in the policy job
([how it decides](events.md)). The caller adds a `[github.trigger]` table to
its bounds file (which events, which roles, which bots, whether forks,
which commands), keys its `concurrency` on the triggering issue or pull
request, and writes `task` as the standing instruction: the event's text
follows it in the task file, fenced. Three callers in this repository,
with their copy lists below, and a dedicated review caller:

- [`example-command.yml`](../.github/workflows/example-command.yml):
  `/agent REQUEST` as a comment on an issue or pull request. Every
  comment starts the workflow; its `if` skips the ones that do not start
  with the command, and the policy job refuses the rest that may not
  start a run, in seconds, before the agent's machine is started.
- [`example-pull-request.yml`](../.github/workflows/example-pull-request.yml):
  a pull request labeled `agent-review`, on `pull_request_target` so that
  the bounds and the configuration are read from the base branch. The
  command label is removed after admission, before the agent starts, so
  applying it again can request another run. The run starts from the
  pull request's base and is told its head.
- [`example-schedule.yml`](../.github/workflows/example-schedule.yml): a
  weekly run with no item, so `comment-target` names where a comment
  goes.

Copy each selected caller and its companion files to the **same paths** in
your repository:

- **Slash command:** [`.github/workflows/example-command.yml`](../.github/workflows/example-command.yml),
  [`.github/agentic-job/allow.toml`](../.github/agentic-job/allow.toml),
  [`.github/agentic-job/hosted.toml`](../.github/agentic-job/hosted.toml) and
  [`.github/agentic-job/e2e/event.sh`](../.github/agentic-job/e2e/event.sh).
- **Label:** [`.github/workflows/example-pull-request.yml`](../.github/workflows/example-pull-request.yml),
  [`workflow/label-review.toml`](../workflow/label-review.toml),
  [`.github/agentic-job/hosted.toml`](../.github/agentic-job/hosted.toml) and
  [`.github/agentic-job/e2e/event.sh`](../.github/agentic-job/e2e/event.sh).
  Create the `agent-review` label before using it. For issues as well as
  pull requests, use the [label caller in events.md](events.md#label-caller-and-activation-step).
- **Schedule:** [`.github/workflows/example-schedule.yml`](../.github/workflows/example-schedule.yml),
  [`.github/agentic-job/allow.toml`](../.github/agentic-job/allow.toml) and
  [`.github/agentic-job/hosted.toml`](../.github/agentic-job/hosted.toml).
  Set `comment-target` to an existing issue in your repository. This caller
  uses the scripted agent's built-in file-changing session, not a setup script.
- **Dedicated review:** [`.github/workflows/review.yml`](../.github/workflows/review.yml),
  [`workflow/review.toml`](../workflow/review.toml),
  [`workflow/review-command.toml`](../workflow/review-command.toml) and
  [`workflow/review.md`](../workflow/review.md).
  This runs on pull request events or `/review`, not a label, with a real
  agent. Unlike the others, `review.yml` composes `policy.yml`, `check.yml`
  and `apply.yml` itself and is meant to be called, not copied: copy only
  the bounds and the task, and call it as in
  [another repository](review.md#another-repository).

In each other caller, replace `uses: ./.github/workflows/agentic-job.yml` with
`uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@COMMIT`,
using a reviewed commit. In its bounds file, set `repos` to your exact
repository and `bases` to the base branches you allow. Keep the caller's
permissions and commit all its companion files to your default branch.
The setup scripts are read from the trusted caller checkout; do not take
them from an untrusted pull request head. With `fake`, they select a fixed
session for testing the wiring, not a response to the task's text.

Comment-only callers use `kind: analysis` with `outputs: add_comment,noop`,
so no patch is handed back and policy refuses pull request outputs. They
keep `contents: read` and the item write permissions for label activation,
status and output comments. The command and schedule callers also allow pull requests, which
apply opens from a fork with its environment's token, so they too keep
`contents: read`.

What changes with `event: true`. `base` gives way to the pull request's
base branch where the event names one, and the bounds have to cover it.
`comment-target` defaults to the triggering item. The `notify` and
`conclude` jobs put an eyes reaction on what started the run and a
status comment on the item when opted in, edited when the run ends (`notify: reaction`
for reactions only, `none` for neither); they write with the call's own
token, so the call grants `issues: write` or `pull-requests: write` for
them; naming no permissions, they hold the whole of what the call was
granted, as the apply job does, and the agent's machine never holds a
token that can comment. A
refused event ends the run in the policy job: a success with the other
jobs skipped, the reason in the job summary, and the workflow's outputs
`trigger` and `trigger-reason` saying what was decided. A pull request
from a fork is refused unless the bounds say `forks = true`, for a
comment on one too: the policy job fetches the pull request to apply the
rule. `workflow_dispatch` with `event: true` admits only a dispatcher
with a listed role, which the plain `example.yml` does not check.

CI's `e2e-event` job calls the workflow with `event: true` on same-repository pull
request of this repository, where the event is admitted and the
scripted agent's comment lands on the pull request under the status
comment, and on merge groups and untested pushes to main, where those
events are not among the bounds' events and the run ends in the policy job.

### GitHub reads from the agent

The agent gets a GitHub token as `GH_TOKEN`, so `gh` and the API can read
issues, pull requests (including review comments), workflow runs and their
logs, with a higher rate limit than anonymous reads. It is the agent job's
own token, which asks
for `contents`, `issues`, `pull-requests` and `actions` read only, and
expires when the job ends. The agent can leak it, and that is accepted:
whoever gets it can read what the agent could, until the job ends, and
write nothing. The workflow passes no credential that can write to the
agent job; `SAFE_OUTPUTS_PAT`
is passed only to deterministic apply and status jobs.

There is no secret override for agent reads: a leaked credential must not
outlive the job or carry broader permissions than the job grants.
When upgrading callers that forwarded a read-token secret, remove that
secret from the call; the reusable workflow no longer declares it. The job
token cannot read private repositories outside its own repository.
Set `github-reads: false` to give the agent no token at all.

The runner writes the token to a file in the agent's home that
only its user can read, and the agent launcher sets it as `GH_TOKEN` and
drops any other GitHub token variable. A run without one removes the
file. The token's value is redacted from the transcript, the logs, the
summary and the proposals, like the run's other tokens. Clone over
`https://`; public repositories need no credential, and SSH is not
allowed through the proxy.

The egress proxy still refuses writes to GitHub, with one exception:
`gh` reads issues and pull requests with GraphQL queries, which are
`POST api.github.com/graphql`, so that request passes, mutations
included. GitHub refuses a mutation only because the token cannot write;
the proxy does not look inside the query. REST writes and pushes are
refused at the proxy whatever the token. CI's `e2e-full` proves both:
its scripted agent reads its repository with `gh api` and asks for its
comment only after GitHub refused it a GraphQL comment.

### Caller-configured role credentials

`agentic-job.yml`, `policy.yml` and `apply.yml` accept `role-bindings` (empty by
default). It is caller configuration, not a policy/report/request field. For
example, with operator-provisioned identities (IDs below are placeholders):

```yaml
with:
  role-bindings: >-
    {"status":{"actor_id":101,"app_id":201},
     "review":{"actor_id":102,"app_id":202},
     "fork_push":{"actor_id":103},
     "publication":{"actor_id":104,"app_id":204}}
secrets:
  STATUS_TOKEN: ${{ secrets.STATUS_TOKEN }}
  REVIEW_TOKEN: ${{ secrets.REVIEW_TOKEN }}
  PUSH_TOKEN: ${{ secrets.PUSH_TOKEN }}
  PUBLICATION_TOKEN: ${{ secrets.PUBLICATION_TOKEN }}
```

These are existing, caller-minted tokens, not private keys, unless apply
mints them ([App installation tokens](#app-installation-tokens)). Explicitly forward
the secrets even when an apply environment provides their same-name values.
Status notify/conclude receive the status token; review, push and publication
tokens go only to apply. No role token is forwarded to agent or check. Policy's
read-only job does not receive the status token either. Checkout uses the push
credential, while upstream API steps use publication. Fork Actions remain off.
This stops missing comment secrets borrowing a code-writing token; sharing
secrets deliberately removes that benefit. The mapping is limited to four
roles and 4096 bytes, with bounded API reads and no refresh sidecar.

Route all writing types through `native_handlers` in the caller bounds; legacy
handlers and replacement-series pushes are refused in role mode before a fork
is created. `require-safe-outputs-pat` remains a legacy-only early check; role
credentials are instead checked at apply's boundary and status's own boundary.
With an empty mapping all existing PAT/job-token behavior, including status's
PAT fallback, remains unchanged. See the [fixed table and provenance limits](safe-outputs.md#caller-bound-publisher-roles).
Off GitHub, a caller's own apply job sets `APPLY_ROLE_BINDINGS` and the four
tokens for `agentic-job apply --forge`, with the same JSON minus `app_id`,
which refuses there ([Forgejo and GitLab roles](safe-outputs.md#forgejo-and-gitlab-roles)).
Live App proof is not established here.

#### App installation tokens

Off by default, apply can mint the `review` and `publication` tokens from
GitHub Apps itself instead of taking them as secrets. Add the App's
`client_id` to the role's binding, beside its bot's `actor_id` and the
`app_id` its token is checked against, and pass the App's private key as
`REVIEW_APP_KEY` or `PUBLICATION_APP_KEY` in place of the role's token:

```yaml
with:
  role-bindings: >-
    {"status":{"actor_id":101},
     "review":{"actor_id":102,"app_id":202,"client_id":"Iv23liExample0"},
     "fork_push":{"actor_id":103},
     "publication":{"actor_id":104}}
secrets:
  STATUS_TOKEN: ${{ secrets.STATUS_TOKEN }}
  REVIEW_APP_KEY: ${{ secrets.REVIEW_APP_KEY }}
  PUSH_TOKEN: ${{ secrets.PUSH_TOKEN }}
  PUBLICATION_TOKEN: ${{ secrets.PUBLICATION_TOKEN }}
```

A caller cannot mint in a job of its own and pass the token on, as GitHub
drops masked job outputs. Apply mints with gh-aw's pinned
`actions/create-github-app-token` step after the agent ended and before
its first step that uses the role tokens. The token lasts an hour, longer
than apply's 15-minute timeout. Nothing re-mints it, and the action
revokes it when the job ends. Only the mint steps get the keys, and no
other job does. `agentic-job app-token-scope` names each token's owner,
repositories and permissions, from the checked outputs and a table taken
from gh-aw's handler permissions. Review gets the item's repository.
Publication gets the output repository, a stacked run's base repository
when it opens a pull request, and the run's `repo` when it labels or
closes items there. Every token asks for `metadata: read` and what its
role's outputs need, never `*` or all of an installation. A run whose
repositories have more than one owner is refused, as are types without an
entry (such as `document`, whose gist needs a user). Before any write,
`check-apply-token` checks the identities as for any role. It also
requires `GET /installation/repositories` to list exactly the minted
repositories, and refuses a publication App with a secondary pull
request, which is opened from the publication user's fork.

`fork_push` stays a user token. It pushes to a fork of the user that
`GET /user` names, and an installation has no such user. A pull request's
head is in that fork, which the publication App's token can't see; with a
private output repository the fork is private, so opening the pull
request may fail after the push. `status` stays a caller token too, as
policy's notify job and conclude write it without a mint. A `client_id`
on either is refused. No caller in this repository sets one.

### The apply job and its token

Check and apply serve any job that proposes writes, including the
[non-agent proposals route](#proposals-from-a-non-agent-job). The producer
receives no apply credential.

`SAFE_OUTPUTS_PAT` serves the same role as gh-aw's `safe-outputs.github-token`
for [cross-repository safe outputs](https://github.github.com/gh-aw/reference/cross-repository/#cross-repository-safe-outputs):
the applying job's credential when the built-in `GITHUB_TOKEN` is not enough.
That job token cannot [write to another repository](https://docs.github.com/en/actions/concepts/security/github_token#about-the-github_token)
or [write organization Projects](https://docs.github.com/en/issues/planning-and-tracking-with-projects/automating-your-project/automating-projects-using-actions).
It also cannot open pull requests whose CI runs **without approval**:
[GitHub now creates approval-required runs](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs).
Use an appropriately scoped PAT or GitHub App token for those operations.

gh-aw's `github-token` maps to our optional apply credential;
its `target-repo` is fixed by the caller: pull requests, comments and new issues
go to `output-repo` (or the calling repository when omitted), while issue actions
and project updates use the run's `repo`. A hidden comment is one on the run's
item, in the repository its comments go to; an event-triggered run may hide
one only when `output-repo` is the calling repository. So are review
comments, replies and resolved threads: on the run's pull request.
Unlike gh-aw's `allowed-repos`, which permits the agent to select write destinations,
`repos` in our bounds file validates only the run's target `repo`, not `output-repo`.
Output destinations are caller-fixed, are not bounded by that list, and cannot be
dynamically selected by the agent. gh-aw's wildcard `target-repo: "*"` has no
equivalent here.
For environment-based storage, our secret lives in a caller environment restricted
to the protected default branch, entered only by apply (and, with
`require-safe-outputs-pat`, by the check [below](#checking-the-token-before-the-agent)).

With no nonempty apply secret, apply uses the job's own token (even with an environment),
which can write only to the calling repository: `repo` then has to be
the calling repository, and `output-repo` is left out. The job token
cannot open a pull request either ([below](#pull-requests-come-from-a-fork)).

### Checking the token before the agent

Apply finds a wrong `SAFE_OUTPUTS_PAT` only after the agent has run.
With `require-safe-outputs-pat: true` (off by default), the policy call
refuses the run before the agent instead when the secret is missing or
empty, names no user (`GET /user`), is a classic PAT without the `repo`
or `public_repo` scope, cannot read the output repository, or belongs to
the output repository's owner. The refusal names the secret and the fix.
It saves an agent session and is not a security control: apply checks
the token again, and a fine-grained token's permissions are not asked.

The check is the `apply-token` job of policy.yml, which enters
`apply-environment`, as an environment's secret reaches only a job that
names it. An environment with required reviewers then asks before the
agent as well as before apply. The token is in one step running the
policy job's binary, `agentic-job check-apply-token`, which only reads;
it does not reach the agent's machine. A caller whose repository
[accepts owner branches](#a-repository-the-applying-account-owns) leaves
the setting off.

### Pull requests come from a fork

Apply never pushes a new pull request's branch to the output
repository, but for [one its applying account owns](#a-repository-the-applying-account-owns)
or one the caller's bounds opt in with
[`in-repo-pull-requests`](safe-outputs.md#pushing-to-a-pull-requests-branch);
only a fix may go to a branch of it otherwise, where the output
repository accepts that
([pushing to a pull request's branch](safe-outputs.md#pushing-to-a-pull-requests-branch)).
Before the handlers run, it forks the output repository
into the account that `GET /user` names for `SAFE_OUTPUTS_PAT` (the
forge answers with the existing fork when there is one), waits until
git reaches the fork, and gives gh-aw's `create_pull_request` handler
that fork as its `head-repo`. The handler pushes the branch there, on
top of the checked base it sits on, so the fork's own branches are
never synced, and opens the pull request in the output repository with
`head: FORK_OWNER:BRANCH`. The output repository's CI then runs the
agent's commit as a fork's pull request: with a read-only token, no
secrets and no OIDC token, and with whatever approval the repository
requires for outside contributors. A workflow there on
`pull_request_target` or `workflow_run` still runs with privileges and
must not check out or run the pull request's code.

A `push_to_pull_request_branch` goes to the branch of its pull request
wherever that is: to this fork the same way, and otherwise to another
fork of it the account may push to, or to a branch of the output
repository, only where that head repository accepts it, and with `.github`
exempted only where it also accepts workflow pushes (never in the calling
repository); never to a default or protected branch
([pushing to a pull request's branch](safe-outputs.md#pushing-to-a-pull-requests-branch)).
Apply checks this before it fetches or pushes anything, and gives the push
handler that repository as its `head-repo`, which refuses any other.

A push with a PAT, unlike one with the job token, starts the fork's
workflows on `push`, with the fork's secrets and a token that writes to
the fork. So apply turns Actions off on the fork
(`PUT /repos/FORK/actions/permissions`) and reads the setting back
before it pushes anything, and stops if it cannot or they stay on. Keep
Actions off and no secrets on the bot account's forks all the same.

So `create_pull_request` needs a user's token, of an account that does
not own the output repository (but see [below](#a-repository-the-applying-account-owns)), that can fork it, push to the fork, turn
off the fork's Actions and open pull requests on it: a classic PAT of a
bot account with `repo` scope, which the Actions setting needs even
for a public repository. Give it the `workflow` scope too: the fork is
never synced, so a push to it brings in whatever workflow-file commits
the output repository gained since, which was tried live only with that
scope ([#426](https://github.com/cgwalters-forge/agentic-job/issues/426)).
That is wider than the fine-grained PAT
restricted to the exact target repositories this page used to
recommend: a classic PAT writes to every repository its account can
reach, and every handler of apply holds it. Use a dedicated bot account
with access to nothing but its own forks (no organization membership, no
collaborator invitations, no repositories of its own beyond the forks),
so that what the token can push to is what apply means it to. A fix to a
pull request from elsewhere needs write access to its head repository,
and the token can then push to any unprotected branch there: grant it
only where that is acceptable. That does
not bound everything: like any GitHub account, it can still comment, open
issues and pull requests, and fork on every public repository, and create
repositories and gists of its own, and every handler of apply holds the
token that does so. A private output repository is not supported: such
an account cannot read it, and so cannot fork it. A
fine-grained PAT of such an account, for "All repositories" with
Contents, Pull requests and Administration write, would narrow it to
the account's own repositories; which permissions GitHub asks of each
step has not been tried here ([#426](https://github.com/cgwalters-forge/agentic-job/issues/426)). Policy refuses `create_pull_request` and
`push_to_pull_request_branch` to a call without `apply-environment`, as
it refuses `update_project`: the job token names
nobody and has no account to fork into. Apply fails before it pushes
anything when `GET /user` names nobody (an App's token), or when that
user owns the output repository and so has no fork of it (but see below), or when what
the forge answers is not that user's own fork (the user's repository in
the network can be its root, or the caller's repository).

### A secondary pull request

A caller whose runs are to propose one pull request to a second, fixed
repository as well (a shared tool the change needs, say) adds a
`[github.secondary_pull_request]` table to its bounds file
([syntax](safe-outputs.md#a-secondary-pull-request)); there is no input
for it. It is for a `branch` run that opens its own pull request, on
GitHub. The agent gets a clone of that repository beside its checkout,
and the change there goes on as a pull request of its own only when a
`create_pull_request` names that repository as its `repo`.

Apply opens it after the handlers have applied everything else, with
`SAFE_OUTPUTS_PAT` alone (the job token cannot fork), and in the same
way as the run's own: from the token user's fork of the secondary
repository, with that fork's Actions turned off first. So the token
needs to fork that repository, push to its fork and open a pull
request there, and to turn the fork's Actions off: for the classic PAT
[above](#pull-requests-come-from-a-fork) that is the same `repo` scope,
and the bot account must not own the secondary repository. Nothing
else is asked of the secondary repository: the token needs no write
access to it, and its CI runs the change as a fork's pull request.

### A repository the applying account owns

An account has no fork of its own repository, so apply refuses an output
repository owned by the user `GET /user` names, unless the repository
accepts its owner's branches through either the caller's `own-branch-repos`
bounds or its default-branch `.github/agentic-job/accept-owner-branches`
file. A fix push uses the same two sources, and with `.github` exempted a
patch that touches it also needs
`.github/agentic-job/accept-workflow-pushes`; see the
[acceptance policy and CI trade-off](safe-outputs.md#pushing-to-a-pull-requests-branch).

Then a new pull request's branch is pushed to that repository itself and
the pull request opened from it; another account's token still forks.
Apply refuses the pull request where the bounds exempt `.github` for it
(`unprotected_files` with `dot_folders`), as a workflow file the agent
wrote would then run on its own branch. Its pull requests are not a
fork's: event and review callers there take them as the owner's
same-repository pull requests, whatever their bounds say about `forks`. A
fix pushed to one of them goes to the repository's branch under the same
acceptance policy.

Every agent's pull request but one in an
[owned repository](#a-repository-the-applying-account-owns) is then a
fork's, and so is treated as one everywhere. With this repository's merge queue,
CI skips write/OIDC-capable E2E jobs on pull requests, forks included, and runs
them on the merge group before landing (except documentation-only changes).
In [ci.yml](../.github/workflows/ci.yml), `changes` detects the base's effective
queue rule; `required-checks` permits only the corresponding gated skips and
the required `ci` sentinel demands its success. Without a queue, any
non-documentation pull request, of a fork or of a branch here, fails that
gate. No PAT is forwarded to fork PRs. Queued execution is
not proof of [event/review admission coverage](https://github.com/cgwalters-forge/agentic-job/issues/464), nor a
substitute for [human approval before enqueueing](#ci-runner-use).
The event callers and the review caller refuse a
fork's pull request unless their bounds say `forks = true`
([events](events.md)), so an agent's pull request is reviewed by a
person or by a caller that admits forks.

A re-run looks for the pull request by the fork's owner and branch and
leaves it out when an earlier attempt opened it, so it is neither pushed
nor opened again; one whose branch was pushed and that was not opened is
not completed by a re-run ([below](#running-apply-again)). A run that
asked for a pull request and has none, or one of whose outputs a handler
failed, fails the job. No issue is opened in
the pull request's place: gh-aw's handler would leave one whatever its
`fallback_as_issue` says, so no handler may open an issue for a run
whose outputs have none.

The single optional declared secret is `SAFE_OUTPUTS_PAT`. When nonempty,
it replaces the built-in job token. Checkout and the API handlers use the same
selection. This replaces the previous credential name, with no legacy alias.
A passed secret
also works without an environment; then GitHub's environment protection rules
do not gate its use.

With `apply-environment: NAME`, only apply enters that environment of the
calling repository. An empty credential uses the job token; the environment
still gates apply. GitHub's current
[reusable-workflow documentation](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#using-inputs-and-secrets-in-a-reusable-workflow)
says the caller **must explicitly pass the secret even if it exists only in
the environment**. The environment's same-name secret takes precedence over
a repository/organization secret. Our earlier instruction to pass nothing
was incorrect. GitHub's [secrets documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#using-secrets-in-a-workflow)
confirms that referencing an unset secret returns an empty string: explicitly
passing it is harmless with our optional declaration and job-token fallback.
Shipped callers already pass this name, so storing the secret is enough.
To set it up:

1. Create the environment in the calling repository, limited to its
   default branch, and protect that branch.
2. Store the token as `SAFE_OUTPUTS_PAT`.
3. Explicitly pass that same name and set `apply-environment: NAME` and,
   for another repository, `output-repo`:

    ```yaml
    jobs:
      apply:
        uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@COMMIT
        permissions:
          contents: read
          issues: read
          pull-requests: read
          actions: read
          id-token: write
        secrets:
          SAFE_OUTPUTS_PAT: ${{ secrets.SAFE_OUTPUTS_PAT }}
        with:
          id: proposals
          repo: OWNER/REPO
          allow: .github/agentic-job/allow.toml
          proposals-artifact: board-proposals
          outputs: add_comment,noop
          comment-target: '123'
          apply-environment: writes
    ```

For a repository/organization secret, the **stored name is caller-chosen**:
map `SAFE_OUTPUTS_PAT: ${{ secrets.YOUR_BOT_PAT }}`.
For an environment-only secret, use `SAFE_OUTPUTS_PAT` both in
storage and in the explicit mapping. Although expressions support
`secrets[inputs.name]`, that does not bypass `workflow_call`'s declared-secret
interface or the explicit-passing requirement. This workflow does not expose
an arbitrary environment-secret-name input or use `secrets: inherit`.

CI and example callers explicitly pass the optional name; CI can exercise
job-token fallback without storing a PAT or changing permissions. Local
regression tests cover empty/unset selection, shared credentials, explicit
forwarding, scripted dispatch suppression and apply-only consumption. GitHub's
documentation verifies environment delivery and precedence, not a live run here.
Still to try on GitHub: an environment-only PAT with explicit passing;
environment precedence over a same-name repository secret; unset-secret fallback;
and required-reviewer/branch protection gates. These require a trusted caller
and real environment setup, not credentials in the proposal producer.

`SAFE_OUTPUTS_PAT` cannot be an App. Apply mints narrowed installation
tokens only for the review and publication roles
([App installation tokens](#app-installation-tokens)), and role mode has no
`update_project`, which would need an organization permission. Do not
substitute an unrestricted installation token for the PAT.

For `update_project`, use that same environment secret, not an additional token:
the selected apply credential must have organization **Projects: Read and write**
for a fine-grained PAT or GitHub App, and repository **Issues: Read** (plus
Metadata read) on the issue repository. A classic PAT needs **project** scope
and repository access (`repo` for private repositories). Organization approval
or SSO authorization may also be required. Other output types need their own
repository write permissions only if allowed. The handler uses the apply step's
authenticated client; no project credential is given to policy, check or the
producer. The job token cannot substitute for organization Projects access:
policy refuses `update_project` to a call without `apply-environment`, naming
the token it needs, and `outputs: all` leaves it out. It cannot see whether a
secret is passed, so a PAT passed without an environment is refused it too.

For `push_to_pull_request_branch`, the caller passes the pull request's
number as `push-item` on a `branch` run; it is off unless the bounds list it
(see [pushing to a pull request's branch](safe-outputs.md#pushing-to-a-pull-requests-branch)).
It goes only where the user `SAFE_OUTPUTS_PAT` names may push, so it needs
`apply-environment` and that token, as a new pull request does;
the job token is refused it. The policy job reads the pull request's branch
and head with its read-only token (`pull-requests: read`, which the call
already grants), and the run starts from that head. The pull request is in
the run's own repository, so `output-repo` is left out or names it; policy
refuses any other before the agent runs, and apply checks again. Apply checks
the pull request's head repository and branch
([above](#pull-requests-come-from-a-fork)) before it fetches or pushes
anything for it, and the push goes there with the environment's token. A
branch of the repository itself, or of someone else's fork, runs that
repository's workflows on the agent's commit with its secrets, which is why
that repository has to accept it. No other job's permissions change, and no token reaches the agent, check
or policy beyond the read-only ones they hold already.

The project workflow changes leave permissions, action pins and token placement
unchanged. Handler configuration fixes the issue repository to the checked run's
`repo`, not `output-repo`. The apply-only GraphQL guard prevents gh-aw's implicit
schema creation and normalized-name writes to unlisted fields. A refused project
write fails the final outcome.

Three things about that environment are easy to get wrong. Its branch
rule is evaluated against the ref the caller's run is on, not against
the commit named after `uses:`, which is one more reason to pin by
commit. Whoever may start the caller's workflow on that branch can have
the token used, through checked outputs only. And everything the token
can do is within reach of that one job, so give it no more than forking
the output repository, pushing to its own fork, and opening pull requests
and comments in the output repository. It needs no push access to the
output repository for a pull request; a fix to a pull request not from its
fork needs push access to that pull request's head repository.

For a patch, when `output-repo` is not the target, it is taken to be a fork of
it: its base branch must already contain the patch's base commit, or apply
stops with an error asking the operator to sync it independently. Apply
fetches the target's base but never pushes it to the output repository;
that would start its push workflows on unreviewed target code. The pull
request's own branch still goes to the
applying account's fork of `output-repo`, so that account must not own
`output-repo` unless that repository accepts it ([above](#a-repository-the-applying-account-owns)).

Without a patch, apply does not check out a repository, configure git or
fetch/advance a base branch. An analysis can therefore inspect a topic branch
and comment in an unrelated tracker repository via `output-repo`, even when
that repository has no such branch. `comment-target` fixes the issue/PR number;
the read-only check job refuses an explicit repository or item that differs,
including PR-number aliases, existing-comment IDs and discussion replies.
Omitting a destination in the request uses the caller's fixed destination.
All supplied item aliases must agree with that destination, even when another
field already names the correct item; an existing-comment or reply selector is
not authorized by a matching issue number. The shared check unit tests cover
malformed selectors, and `cargo test --locked -p agentic-job --test private_digest
check_takes_one_comment_on_the_digest_issue` exercises alias conflicts and
existing-comment selectors through the CLI with the reference digest policy.
This verifies output routing, not private runner admission or live publication.
Where the item is an issue of another repository than `output-repo` (for
a target with issues turned off), `item-repo` names it: `comment-target`
and `issue` are then its numbers, comments and the status comment go
there, and a pull request or new issue still to `output-repo`. Policy
refuses an `item-repo` that is not public or not within the bounds'
`repos`, since its issue text reaches the agent and the status comment
is posted with the apply credential, and refuses it with `event`, `review`,
`review-item` or `push-item`, whose items are the target's or the caller's.
Bounds may also admit an item repository by `item_sources`, exact names or
organization rules as in `repos` and empty by default, for an issue staged
outside the target, such as a tracker for a fork with issues off. That
admits it as the issue source alone: never as the checkout or a pull
request's target, and only for a run that applies to its checkout and asks
for nothing but `create_pull_request`, `noop`, `missing_tool` and
`missing_data`, so the status comment is all that goes there.
Cross-repository writes still require an apply token with access to that
repository; no permissions or action pins are broadened.

CI's misdirected-analysis caller sets `expect-check-refusal: true`. Only a
policy-check exit of 1 with a nonempty refusal report counts as success;
collector, setup and other operational failures still fail, as does unexpected
acceptance. The caller exposes `check-refusal`, which CI asserts names the
fixed-item violation. Expected-refusal runs upload no checked outputs and never
start apply, even if the check unexpectedly accepts them. This changes only
result reporting and job/step conditions: permissions, token placement, action
pins and the validation rules are unchanged.

### A run stopped at a limit

A run that reaches its timeout or a request, task or spending limit is
interrupted to hand back what it has, and `run` ends with exit state 124
or 3. So does, with 3, one whose agent handed back after a turn that
ended on an error, such as a model request the provider kept refusing
([harness.md](harness.md#limits)). By default the agent job then fails and nothing is applied.

Collection does not depend on the final hand-back turn completing. The
collector can still take a valid patch or replacement series after that
turn is cancelled, and records `stopped_early` if the report did not.
The Run step's `HANDED_BACK=true` means a safe-outputs artifact was
uploaded, not that the session completed its hand-back turn or that check
accepted the outputs. The step's `PARTIAL` combines upload with the caller's
`apply-partial` setting; `false` does not mean there was no recoverable work.

With `apply-partial: true`, a stopped run that handed back is checked like
any other. An eligible pull request opens as a draft whose title starts with `[partial:
stopped at the timeout]` or `[partial: stopped at a limit]` and whose
first line says the same; a comment it posts starts with that line
too (gh-aw puts a note of its own before it when a pull request was
refused just before).
The agent job passes with a warning, and `summary.json` still says
`stopped_early`. Those words are the workflow's own, chosen by the exit
state, not text from the agent's machine. The exit state does not say
which of the request, task and spending limits or the error it was, so
the marking does not either. `summary.json` does, and so does the body of the request made up
where the agent gave no reason of its own for stopping; the
`failure-class` output ([below](#why-a-run-failed)) says the kind. A stopped run that handed
back nothing that can carry that marking is not applied. Apply also refuses
partial `push_to_pull_request_branch` requests, including replacement series,
even with the opt-in. A fix run can therefore have exit 124, an accepted
checkpoint and checked outputs, and still correctly publish nothing.
Check is given the same exit state as `agent-exit`, so a stopped run's
replacement series is checked without the last commit's checkpoint that
a published one needs; a caller that leaves `agent-exit` out gets the
stricter check.

For an authorized continuation, read `outcome.json` in the `agent-run`
artifact for the checkpoint and what remains. Inspect the checked patch or
[replacement series](safe-outputs.md#pushing-to-a-pull-requests-branch)
against its recorded base and the current pull request head. Use it as input
to a new scoped fix on the current head, keeping the work incomplete until
the required checks and independent review finish. Do not rerun apply to
bypass the timeout or push the retained series directly: the next handback
still has to pass the normal head, check, review and publication gates.

### Why a run failed

A run that failed for an infrastructure reason used to show, in the
workflow's UI, only `agentic-job run ended with exit state 1`: the cause
was in `summary.json` and `condensed.log` in the `agent-run` artifact,
and a run that died of a rate limit looked like one whose agent had
crashed (#1842). Now the run action's result step reads `summary.json`
and names, in its error or warning annotation, the kind of the failure
the run ended on and how often the task was sent again after a model
provider's failure. Find the failure messages and `summary.md` in the
`agent-run` artifact, not in the job log or job summary.

The kind is also the run action's `failure-class` output, which
`agent.yml` and `agentic-job.yml` pass on, and which the status comment
names (`failed (...; failure class: inference_rate_limited)`). It is one
of `summary.json`'s failure kinds, the binary's fixed words (`FAILURE_KINDS`
in `run/summary.rs`): `timeout`, `budget`, `stall`, `agent_exit` or
`no_handback` (the agent, reminded once, still left none of the output the
run requires), or,
for a model provider's failure the session could not get past
([harness.md](harness.md#limits)), `inference_rate_limited`,
`inference_overloaded`, `inference_unreachable`, `inference_quota`,
`inference_unauthorized` or `inference_refused`. Before the agent starts,
`registration_unreachable` means the inference gateway gave no HTTP
reply to registration; `registration_denied` means it answered with a status
that did not accept registration, such as a policy denial. Both stop the run
without starting the agent. The `registration-failure-<attempt>` artifact
contains a `summary.json` with the fixed failure kind and message, including
when the separate `register` job failed. In `agentic-job.yml`, a separate
`register` job's class is a workflow output; the status comment reports the
failure without the class. The review workflow's status comment and the
ordinary workflow's status comment for failures within `run` include the
class. A local `run` puts this report under
`--out` at `work/staging/run/summary.json` without publishing completed results,
so the same output directory can be retried. The report includes no gateway
URL, headers or raw error text. The job log gives a fixed transport reason
(such as connection refused, DNS lookup failed, TLS failed or timeout), or
the HTTP status and any built-in hint. It does not print the gateway endpoint
or response body for these failures. Workflows using a retained binary only
request this reporting when its `register` or `run` command supports it.

The action has startup kinds that are never in
`summary.json`: `control_unreachable`, with `exit` 4, when the host check
before `run` ([sandbox-check.md](sandbox-check.md#the-egress-policy-and-containers))
failed only to reach a host outside the runner after its retries, so the
probes behind that control proved nothing and the agent never started
(#3225); `clone_failed`, when a repository clone fails (including a timeout);
and `startup_failed`, when startup does not complete and the binary does not
provide a more specific class. With exit 4, `stall` means the agent sent no
model request before the startup deadline. The action requests startup exit
codes only from binaries that support them and maps them back to exit 4.
The action checks the summary's word against the summary's
list, and no other word, before it becomes an output, and `apply.yml`'s
`conclude` checks it again, with the action's own words beside the list,
before it goes into the comment, as it does `secret-at` and `over-budget`:
where and what kind, never the agent's words, which stay in the summary
and the log. A test (`tests/failure_class.rs`) holds the lists to the
binary's. Empty for a run that ended well.

A `budget` failure caused by losing the model request count has a
`request_count_loss` field. It describes the last failed poll at the stop:
`no-broker`, `transport` (the reply could not be read), `http-5xx`,
`http-other` (another unexpected HTTP status), `bad-record` (unreadable or
unrecognized usage record), or `no-count` (no usable count in the record).
`last_request_count_at`, when known, is the UTC RFC 3339 time of the last
successful count read, including the initial read at registration. These
fields contain no raw broker diagnostics and are absent when a request budget
is exhausted. Token refusals classified as `inference_unreachable` keep that
classification and do not carry these fields.

Each exit 4 failure emits an error annotation beginning
`agentic-job run ended with exit state 4 (<class>):`, followed by a fixed
one-line reason. Git's detailed diagnostic stays in the log.
This preserves the scheduler's existing not-started contract when the outer
`Run ./.agentic-job-source/run` composite step fails. Source checked:
[agent-board starts.rs at ca122be554c61d374da91260b29daab5bf8a65e8](https://github.com/cgwalters-forge/agent-board/blob/ca122be554c61d374da91260b29daab5bf8a65e8/crates/board-forge/src/pass/starts.rs).
`before_agent` accepts a failed run step when any failure annotation matches
`not_started`; its `ended_with` predicate accepts the exit-state-4 prefix
followed by a non-digit. `tests/workflows.rs` checks the exact annotation.
Its ignored `agent_board_classifies_the_failed_host_composite` test feeds
the emitted message to that pinned agent-board's real `before_agent` path
through its replay harness, with a failed outer composite step. It checks
the rerun write for the canonical annotation and no rerun for the old host
message, absent message, exit-state-40 near miss, quoted message or warning
annotation. CI's `corpus` job supplies the pinned checkout; locally set
`AGENTIC_JOB_TEST_AGENT_BOARD` to that checkout and run
`cargo test --locked --test workflows agent_board_classifies_the_failed_host_composite -- --ignored --exact`.
This is a mocked forge replay, not a live scheduler retry.

Deployment needs a caller pin containing this action change and a host
`agentic-job sandbox check` binary containing the control-only exit-4
classification (#3227/#3281). The host step uses the installed binary on
`PATH`, not the policy job's binary used later by `run`. Image adoption
remains under #2070/#2656; this change publishes no image or release and
changes no caller settings or retry policy. Fresh-host CI and a deployed
scheduler run remain necessary to verify the end-to-end behavior. Mixed
control and hardening failures remain exit 1, with no not-started annotation;
no failed check writes a passing record or permits an agent start. Probe
retry bounds, TLS verification, proxy behavior and job/token separation are
unchanged.

What a caller does with it is the caller's. The reusable workflow cannot
retry a whole run: the run token is single-use, and re-running the
agent's job alone is refused ([the run token](#the-run-token)). A
dispatcher that reads `failure-class` can requeue a run that ended on
`inference_rate_limited`, `inference_overloaded` or `inference_unreachable`,
which a wait clears, and should not requeue one that ended on
`inference_quota` or `inference_unauthorized`, which it will not, nor
one that ended on `no_handback`, whose agent gave up on its own. On
`inference_refused`, the provider refused the request's content. Do not
requeue on the same pool; the caller may route the item to another pool. The
`resends` and `resend_wait_s` fields of `summary.json` say how much the
session already waited. It may requeue one that ended on
`control_unreachable` a bounded number of times: an outage of the host
the control reads passes, but a runner whose own way out is broken fails
the same way on every try. A run whose agent handed back after the failure
is filed `budget` or `timeout`, with the class in `summary.json`'s
`provider_error`: a partial result, not a failure to repeat. The class
is a fixed word, but it is read from words the agent controls (the error
it answers with, what it says, its standard error): an agent, or
content it was shown, can make a run end `inference_rate_limited`. A
requeue spends another runner and more inference, so bound the number
of times a dispatcher requeues one item, as it would any retry.

A stopped run cannot clean up after its own commands, so the hand-back
of any run leaves untracked binary files (a `__pycache__`, say) out of
the patch. `outcome.json` and `summary.json` name them in
`omitted_untracked_binary_files`, and a summary the agent wrote gains a
line saying how many. A changed binary file that git tracks, or one the
agent staged, stays in the patch, and `check` refuses it.

### Trying a caller without writes

With `apply-staged: true` (off by default) a run goes through policy,
agent and check as any other, and the apply job writes nothing: it does
not fork, push, post or look for what an earlier attempt posted, and no
step of it holds `SAFE_OUTPUTS_PAT`. Its summary shows the outputs check
accepted, escaped so that nothing in them renders, and the files of the
patch; `applied.json` has `staged: true` and an empty `made`, and its
`handlers` leave out a pull request's or push's, which need the fork. Like
gh-aw's `staged:`, it is for trying a new caller or bounds before they
may write. The patch is not tried on the target's base, which needs
apply's checkout; check's own checks still ran. `notify` is left as it
is: with `comment` the status comment is still posted and edited, and
says the run was staged. Use `notify: none` for a run that writes
nothing at all.

## What a run leaves

Jobs of a called workflow are named `CALLER JOB / JOB`: for the example,
`run / policy`, `run / agent`, `run / check` and `run / apply`. The
condensed transcript and `summary.md` are in the `agent-run` artifact, not
streamed to the job log or printed in the job summary.

Artifacts, each name after `artifact-prefix`: `agent-run` (`summary.json`,
`summary.md`, `condensed.log`, `outcome.json`; 90 days),
`agent-transcript` (30 days) and `safe-outputs` (30 days) in the old
tree's names and schemas; `agentic-job-policy` (`policy.json`),
`checked-outputs` (what the apply job applied, with `check`'s report)
and `applied` (`applied.json`, 90 days); and `agentic-job-binary` for a
day. `applied.json` names what the apply job made:

```json
{"schema": "agentic-job-applied/v1", "repo": "OWNER/NAME", "staged": false, "partial": false, "blocked": false,
 "made": [{"type": "create_pull_request", "number": 12, "url": "..."}],
 "refused": false, "already_applied": [],
 "pull_request": {"number": 12, "url": "..."}, "handlers": {}}
```

`made` is gh-aw's own list, plus a replacement series the guard pushed
itself (`type` and the pull request's `url`). `pull_request` is null when none was opened,
and `refused` then says whether the forge refused it to Actions after
the branch was pushed; nothing in `made` stands for it then.
`already_applied` lists what an earlier attempt of the job had posted
(`type`, `name`, `url`), which this one left out; see
[running apply again](#running-apply-again).
For a push it holds `type` and the pull request's `url`, without a body marker:
the fork branch's one-parent commit and checked tree are the evidence.
`handlers` is the configuration the handlers ran with.

The [workflow reference](workflow-reference.md#outputs) lists every output
of the workflow with the job each comes from; `failure-class` is explained [above](#why-a-run-failed)
and `blocked` below. `result-url` is the URL of the pull
request, or else of the first comment or issue apply made or found made, also
in the run summary. With `issue` set to a number of the output repository, a
new pull request gets `Closes #N` unless that line is already present,
or a line of the body starts with `Part of #N` or `Refs #N`: the agent's
word that its change does only part of the issue, which merging must not close;
an item in another repository gets `Refs OWNER/NAME#N` instead. Existing batch
references are preserved, and fix runs leave the PR body alone. Without
`issue` a pull request links nothing, and apply warns that it does: a
caller that composes `policy.yml` itself, as a wrapper of `dispatch.yml`
might, has to pass its item as `issue`, not only as `comment-target`. When notifications are
enabled, conclude puts the result link in the item's single status comment.
A link that cannot be posted fails no run.
A run whose checked outputs are only `noop`, `missing_tool` or
`missing_data` creates no separate result: its run summary says "No
result" with the agent's reason, sanitized as gh-aw's handlers sanitize
it (mentions, HTML comments and URLs off its allowlist neutralized).
Reasons up to 1000 UTF-16 units are quoted line by line. Longer reports,
including ordinary 15–22 KB inventories, are HTML-escaped inside a collapsed
literal report so agent text cannot close the container or introduce live
HTML/controller markers. Policy's binary,
`agentic-job result`, writes these outputs and the summary from
`applied.json` and the checked outputs, in a step given no token. With
`notify: comment` on a notified numeric item, the status comment includes the
reason, with the run link, using the same lookup, retry and newer-run protection.
The rendered report is at most 48,000 UTF-8 bytes, counting escaping, its
container, artifact link and reserved overflow notice. The complete status body
is bounded to 60,000 UTF-8 bytes (below GitHub's 65,536-character limit), counting
quoting, Unicode, cost/run/status markers and preserved caller markers. Oversized
trusted status metadata or caller markers refuse the status write rather than
exceed this total. Report overflow keeps a whole-character/entity prefix and
explicitly links the full retained report in this run's checked-outputs artifact
(`agent_output.json`), subject to Actions artifact retention. The summary has the
same bounded rendering. Refused outputs are never read back into this path.
When these outputs are `missing_data` with at most `noop` beside it, and the
hand-back has no patch or memory, the run is blocked: it could not proceed
because a prerequisite is not merged, a decision is needed or the work belongs
in another repository. `check` reports `blocked: true`; apply succeeds with a
notice and records `blocked` in `applied.json` (check's word, written before
the handlers' outcome is known) and in its `blocked` output (only when the
apply job also succeeded); and the status line says the run is blocked and
starts with the hidden marker `<!-- agentic-job-outcome: blocked -->`, so a
scheduler can tell it from a failure by a line that starts with that marker.
A reaction status uses +1. When the outputs include `missing_data`
beside anything else, such as `missing_tool`, apply fails: the task is
incomplete, and a job has no neutral conclusion. Conclude posts or updates the item's
bounded status comment with the reason and run link even with `notify: none`
or `notify: reaction`. Without a fixed numeric item, only the summary is available;
cross-repository status still requires the caller's `SAFE_OUTPUTS_PAT`.
Ordinary noops and missing-tool declines stay green and respect notification settings.
A run that handed back no result, or nothing at all (check and apply are
then skipped), is not green when it was stopped at a limit or when its
agent's outcome set `stopped_early`, which the run action passes on as
its `stopped-early` output: the status line says it stopped before the
task was done (#3017). That output is the agent's word, not quoted, and
decides only this line and its reaction; it adds no marker for a
scheduler, check, apply and the job results are as before, and a blocked
run stays blocked.

### Running apply again

Re-running the apply job applies the accepted outputs again, and gh-aw's
handlers would post each comment, issue and pull request again: once a
merged pull request's branch is deleted, even the pull request. So
before the handlers run, apply names each comment, issue and pull
request `agentic-job-applied: RUNID/POSITION/DIGEST`, by the run, its
place among the outputs and the first 16 hex digits of the SHA-256 of
the `artifact-prefix`, a NUL and the request as JavaScript's
`JSON.stringify` writes it (for a pull request, and a NUL and the patch
`check` accepted), so that names written before this moved into policy's
binary still match. Policy's binary does it (`agentic-job applied`),
with apply's token in `GH_TOKEN`, as for the fork step. Before writing
anything it refuses a `close_issue` naming a pull request or an issue
transferred to another repository, a reply to a review comment off the
run's pull request, and a pull request without a fork to open it from.
The calls of one run share its ID, and two of them can
hand back the same request, so the prefix, which tells them apart, is
part of the name. Apply puts the name last in the body, so its first line
is still the verdict or the partial run's note; the handlers' client
turns that line into an HTML comment as it is sent. An attempt then
leaves out each request whose name it finds last in a body already
posted:

- a comment, among the comments on its target, every page of them as
  the forge's `link` header names them;
- a closing comment on an issue or pull request, which is then closed if
  it is still open (the handler comments before it closes), unless
  someone reopened the issue;
- a pull request, on an open or merged pull request from the run's
  branch (the job's `pull-request` output is then that one's);
- an issue, through the forge's search, as gh-aw finds its own issues.
  The search lags seconds behind, so an issue opened just before is not
  found.

A push to a pull request's branch uses the same guard, summary and
`already_applied` list, but needs no new marker. If the fetched fork branch
already holds exactly one commit on the policy's pinned head with the tree
the patch trial checked, the guard leaves out that push and succeeds without
pushing. A replacement series the guard pushes with a lease counts as
applied only if the branch is already at the rebuilt head; one it pushes
over another head, such as an earlier run's, is listed in `made`.
Other outputs keep their original positions for their hidden markers.
The final step fetches and verifies that branch again, including a skipped
push; unrelated branch advances and merge commits do not count as applied.

CI's credentialless `workflow/fix-handler.test.cjs` runs the pinned gh-aw
push handler on a scripted patch with a different caller repository and the
target checkout at the workspace root. Forge reads are mocked, transport is
redirected to home-directory scratch, and both remotes are local bare git
repositories. It verifies the fork's parent and tree, an unchanged target,
the mapping's negative control and the re-run guard with real git. This is
not a live dispatch or sandbox test: those still need a prepared runner and
a user's write token to create/manage the applying identity's fork.

The rest are applied, so a re-run completes an attempt that stopped
part-way, and the job summary lists what was left out. A pull request
whose branch was pushed and that was not opened is the exception: the
handler stops at the branch that is already there. Only what the
job's token posted counts: `github-actions[bot]`'s for the job token,
the user's `GET /user` names for a PAT; a name in anyone else's comment,
another app's bot included, is ignored. A token in `SAFE_OUTPUTS_PAT`
that `GET /user` does not name, such as an app's, has no one whose
posts count: nothing is left out, and a re-run posts again. `check`
refuses any request holding the name, so the agent cannot make one
request look applied by posting another. Adding
labels and setting a project field are left to be done again: done
twice they leave the forge as once, unless someone undid them in
between. A re-run of apply runs `conclude` again too; it edits the same
item-scoped `agentic-job-status` comment as notify, rather than posting another.
"Re-run all jobs" keeps the run's ID, but runs
the agent again: what it hands back the same is left out, and what
differs is applied as new. A pull request with a different
patch is new even with the same title, body and branch; its handler
then stops at the run's branch, which is already there, and apply
fails rather than report the earlier pull request.

### Auditing downloaded artifacts

See the [troubleshooting guide](troubleshooting.md#auditing-downloaded-artifacts)
for download and audit commands.

### Run cost

Cost is in dollars at API list prices, whether the pool is
metered or a subscription: the inference proxy's token counts by the
model upstream named, each at its base-tier rates in a vendored extract of
[models.dev](https://models.dev)'s Anthropic and OpenAI providers
(`crates/agentic-job/src/run/models-dev/`, with its MIT notice), never
fetched at run time. `cost.prices` is the date of the models.dev commit
the extract names. `just models-dev` writes the extract again from that
commit's files in models.dev's Git repository, not from the live site.
Renovate proposes a newer commit at most weekly; CI's `rust` job runs
`just models-dev-check` when a change touches the extract or its generator,
and fails on that pull request until someone runs
`just models-dev` and pushes the result, so each price change is a
reviewed diff. A model the extract lacks is unpriced, not free: it, or a
response without usage, makes the cost "at least" that figure. With no
model priced it is Claude Code's own list-price figure, marked
agent-reported and unverified, or unknown;
opencode's own figure is not used, since it has no prices for the
proxy's provider. The budget still caps the agent's own figure, in AIC.
Unknown cost is not zero. `summary.md`,
which the workflow appends to the step summary, includes the cost line.
An opted-in item status comment also includes
`<!-- agentic-job-cost: RUN_ID usd=1.23 partial=false -->`, from
`summary.json`'s `cost.usd` and `cost.partial`. Unknown or missing cost
omits the marker, not a zero-cost claim. A partial figure is a lower bound.
The existing status author and newer-run checks still apply; no token
permissions change. Like the summary, this is accounting from the agent
machine, not a security attestation. A composed agent job must forward the
run action's `cost` output alongside `exit` for conclude to receive it.

The `agentic-job.yml` and `policy.yml` workflow `budget-usd` input takes
US dollars (zero disables this cap). Decimal amounts round
down to whole cents; positive amounts below $0.01 are refused rather than
disabling the cap. The configuration's `[limits] budget` and the broker
protocol remain in AIC (cents). For one transition release, the deprecated
`budget` input keeps its AIC meaning and its default of 500 and is used
while `budget-usd` is empty, so an unchanged caller keeps its cap, including
`budget: ""` inheriting the configuration file's. A nonempty `budget-usd`
overrides it. To migrate, replace `budget` with `budget-usd` and divide its
value by 100.

OTLP export is deferred: no collector endpoint or telemetry credentials
are configured, and audit does not send artifact data anywhere.

## What the apply job does before it writes

`check` reads a patch's text on a machine without the repository. Three
things only the job that applies it can settle
([#17](https://github.com/cgwalters-forge/agentic-job/issues/17)):

- **The base.** The commit a patch says it starts from is the
  hand-back's own claim. The job fetches the target's base branch
  itself and requires that commit to be one of its ancestors. The
  checkout is whole, since at depth one gh-aw's handler would apply the
  patch on the branch's tip instead.
- **The files.** The job first applies the patch on that commit with a
  plain `git am`, which takes a patch only where it applies exactly, and
  compares the files that changed with the ones `check` saw the patch
  name. Only then do the handlers apply and push it.
- **Renames.** `merge.renames` is off in the checkout, so that the
  handler's `git am --3way` stops with a conflict where it would
  otherwise look for a file by content and change another path than the
  patch names.

The branch is the fourth thing. Its name is in the hand-back, and the
handlers push the name they are given, so the job requires it to be
`agent-run-RUNID` of this very run before the handlers push anything;
a branch that exists is never overwritten. So a job that is run again
in the same run, after its first attempt pushed, stops at the branch
that is already there, unless its pull request was opened, which it then
leaves out ([running apply again](#running-apply-again)).

Both the trial and the handler keep a carriage return at the end of a
line (`am.keepcr`), for patches to files with CRLF line ends.
`node --test workflow/apply.test.cjs` exercises the workflow's actual
shell steps locally, including CRLF preservation, Unicode paths, file-list
mismatches, unrelated bases and a rename into a protected path. File-list
extraction failures stop the trial; Git's path quoting is disabled for
the comparison, since `check` rejects control characters in paths.

The separately dispatched `safe-outputs-probe.yml` predates these guards
and does not yet exercise them. Its fixture-only handler path still needs
the same checker report, fetched-base ancestry check and trial comparison
before it can serve as evidence for these protections.

To stop an agent declaring another identity, bounds can set `commit_author`:
`run` uses that configured identity and `check` refuses a patch whose `From:`
differs from the pin ([patch.rs](../crates/safe-outputs/src/check/patch.rs),
[bounds and replacement-series exception](safe-outputs.md#the-bounds-and-the-policy)).
Without a pin, the agent's commit configuration supplies the declared author.
`run` passes a pin or `[commit] author` to the agent through Git's author
environment variables, overriding `[host.env]` for those variables. Without
either setting, Git also resolves the agent's author as usual. Git always
resolves the committer in each checkout, which can determine the default
signing key. The runner still needs a Git committer identity for the agent to
make commits. `run` does not write Git configuration or pass the neutral
hand-back default (`agent <agent@localhost>`) to agent commands.
Neither configuration nor pinning is cryptographic proof of authorship: a
machine that can upload a hand-back can write the pinned name and address too.
Who opened the pull request is the token's owner, not proof of who wrote it.

The exit state that decides between a whole and a partial run comes from
the agent's machine. A machine that lied about it could have a partial
run applied without its marking, or a whole one with it; it could not
get anything past `check`.

## Organization bounds in a custom policy job

The reusable workflow has no organization-bounds input. For a custom
trusted policy job, `agentic-job policy --org-allow FILE` checks the
request independently against the caller's bounds and a second trusted
bounds file. It takes the lower output and patch caps, the common output
types, and the union of protected file names. Neither file can widen the
other. Explicit requests outside either file are refused; `all`/`max`
takes the intersection. This intersects output policies, not `[github.trigger]`
tables: organization trigger admission must be checked separately with
`event`. Fetch organization bounds from a trusted pinned ref before
policy evaluation. Merely wrapping `policy.yml` and fetching a file does
not make it consume that file; reusable-workflow wiring remains part of
[#118](https://github.com/cgwalters-forge/agentic-job/issues/118).

## Things a caller should know

**Callers started by a pull request.** A workflow that runs on
`pull_request` reads its bounds file, its configuration and its setup
script from the pull request's merge commit, so whoever opens the pull
request writes them. Take the task and those files from a trusted ref
instead (`workflow_dispatch`, or `pull_request_target`, which this
workflow reads like `pull_request` and which checks nothing out from the
head), as for any workflow that holds a token; `example-pull-request.yml`
does. With `event: true` the bounds also refuse a pull request from a
fork unless they say otherwise, and a pull request whose actor (whoever
opened, pushed to or labeled it) lacks a listed role.

**What the pinned actions bring.** The workflow names every action by
commit: `actions/checkout`, `actions/upload-artifact`,
`actions/download-artifact`, `actions/github-script`, gh-aw's
`actions/setup`. They run only what is in the pinned commit. An action
of the caller's own agent job is the caller's to pin and to read. The
build fetches crates as `Cargo.lock` pins them,
and `sandbox setup` installs the caller's packages with the image's
package manager.

**The egress proxy's pins.** `sandbox setup` runs as root and takes two
things from the network before the rules load, each pinned in this
repository (the first only with `[egress] rust-proxy = false`). mitmproxy and
all it depends on are installed with `pip --require-hashes
--only-binary :all:` from `crates/secure-host/egress/requirements.txt`, which names each
at one version with the hashes of its files: pip installs no file that is not one of those, and builds nothing. That
file is generated from `crates/secure-host/egress/requirements.in`, whose first lines give
the command. The threat feed is fetched at one commit of its repository
and must have the SHA-256 written beside it (`DENYLIST_COMMIT` and
`DENYLIST_SHA256` in `crates/secure-host/src/egress.rs`): a
file that is not that one stops the setup, and a fetch that fails
leaves the proxy without a feed, with a warning, as before. To move the
feed, take the newest commit of the file and the checksum of the file
there, and put the two in a pull request:

```sh
commit=$(gh api 'repos/hagezi/dns-blocklists/commits?path=wildcard/tif.medium-onlydomains.txt&per_page=1' --jq '.[0].sha')
curl -fsSL "https://raw.githubusercontent.com/hagezi/dns-blocklists/$commit/wildcard/tif.medium-onlydomains.txt" | sha256sum
```

The feed changes more than once a day upstream, so a run blocks what
was known when the pin was last moved. Should the pinned commit stop being served, every run would go
without a feed and only warn: CI's `sandbox` jobs require the feed to
load, so the next pull request here would show it.

The fetch retries transient curl failures up to three times, with a
60-second retry window, a 20-second timeout per attempt and a 5-second
connect timeout. Transfers averaging below 1,024 bytes/second for
5 seconds time out too. The [observed stall](https://github.com/cgwalters-forge/agentic-job/actions/runs/41888399363/job/126779024830)
exhausted the old retry window in one attempt. The last attempt can
finish after the retry window, giving up to 80 seconds of transfer and
backoff time, plus process scheduling. A successful download still
has to pass the pinned checksum check. Local loopback tests cover retry
and installation; the hosted sandbox job must print `Threat feed:` to
prove that privileged setup loaded the live feed.

Stale pins miss newly listed malware and phishing hosts. To propose updates
every eight hours, enable the repository variable `THREAT_FEED_REFRESH=true`
and provide `THREAT_FEED_PAT`, a dedicated token restricted to this repository
with contents and pull-request write permissions. This is off by default:
the organization's job token may not be allowed to open pull requests.
The `threat-feed pin` workflow runs only trusted default-branch code, with a
read-only job token; only its publishing step receives the dedicated token.
Earlier steps of the same job build the updater from the locked Rust
dependencies, so that step trusts them as the `apply` job does.
Do not grant it workflow or administration access. No untrusted feed text is
executed or included in a commit message. The job proposes a draft, never
merges it, and leaves an existing feed proposal untouched. Normal PR checks
and human review remain required. It refuses to publish when the first 100
open PRs do not establish that no proposal exists.
If pushing succeeds but creating the PR fails, an operator must open the
draft from the existing maintenance branch or delete that orphan before
retrying the same pin. The job never force-pushes to recover from a failure.

`just refresh-feed` performs the same update locally without credentials or
forge writes; `just test-feed-refresh` checks its validation. The updater
reads the upstream repository and file from the runtime constants, resolves
one commit and hashes the exact bytes fetched at it. Fetches have 60-second
timeouts, no redirects and size caps (256 KiB metadata, 16 MiB feed); malformed
commits, empty feeds and unexpected domain-list formats fail without changing
the source. A fresh proposal is not a freshness guarantee: pins remain stale
until reviewed and merged, and the feed is supplementary hardening, not an
exfiltration boundary.

The retry and requirements-file regression tests already address part of
[#108](https://github.com/cgwalters-forge/agentic-job/issues/108). That issue
still tracks a CI embedded-source scan that handles `concat!` and multiline macros. The
world-write walk it also tracked is gone, replaced by the access-time
policy ([world-write](../secure-host/docs/world-write.md#access-time-world-write-policy)).
Source-attested prebuilt releases now replace manual release pins;
their trust model is described below.

**Steps that run after the agent.** In the agent job, as the runner's
user: the second check that the repositories are public, the uploads,
the step that turns the run's exit state into the job's result, and the
post-steps of `actions/checkout` (it removes the credential
settings of a checkout that kept none), then the caller's own later
steps and their post-steps, [above](#the-pieces-and-an-agent-job-of-your-own).
None of them reads the agent's home; the uploads take only what `run`
put under its own directory after the gate. The agent was the same user,
so they treat everything else on the machine as its.

## Where the binary comes from

For branch pins, pins at a tag other than `vX.Y.Z` and full-commit pins with
no release tag at the commit,
[`secure-host/binary.sh`](../secure-host/binary.sh) hashes the content,
modes and names of `Cargo.lock`, `Cargo.toml`, `crates`, `egress`, the
skills it installs (`skills`, `workflow/review.md`) and itself (it decides what a release holds) at the caller's pinned commit.
It looks for `build-FULL_DIGEST`, not the latest release. The release
contains a manifest with that source digest and the SHA-256 checksums of
the binaries and the world-write policy object, plus a GitHub
build-provenance bundle.
Before trusting the manifest, `gh attestation verify` checks that it was
signed by this repository's `pin.yml` workflow on `refs/heads/main`, on a
GitHub-hosted runner. Then the script checks the manifest's source,
repository, target and release name, and checks each file's checksum.
Replacing release assets, signing from a PR or using another workflow
cannot substitute a binary. The trust anchor is GitHub's attestation
service and this repository's main-branch publishing workflow, not a
mutable release tag or the caller repository's cache.

The concrete threat is a substituted Actions artifact replacing the binary
that evaluates policy and checks outputs. The opt-in main-artifact reader
therefore verifies the bundled `pin.yml` attestation against the selected run's
head SHA, main ref and GitHub-hosted identity. The verified certificate's run
invocation URI must match the selected run and attempt, so an artifact replay
from another attempt at the same SHA is refused. The bootstrap then checks
repository, commit, target, source-digest shape, release name and every payload
against the signed manifest's SHA-256 map before installing any executable. No
second unsigned checksum list is required.

Set the calling repository's Actions variable `SOURCE_BUILD_ARTIFACTS=true`
to opt in (default off). Policy and dispatch map this to `BUILD_ARTIFACTS=true`;
the publisher repository always comes from the trusted workflow's own identity,
never event data. This deliberately runs a newer binary than the pinned workflow
checkout: it selects the latest successful **push** run of `pin.yml` on main,
resolves it once and downloads `agentic-job-verified` by immutable artifact ID.
It logs the run ID, artifact ID, head SHA and source digest after verification.
`SOURCE_BUILD_COMMIT=FULL_SHA`
(bootstrap `BUILD_COMMIT`) restricts selection to a successful main push at
that commit for hand rollback; unset it to resume latest-main selection.
The pin must still have a retained artifact. No per-commit pin PR is needed.
Policy takes the first of these that applies: an explicit
`build-binary: true`; the release of a workflow pinned at its `vX.Y.Z` tag;
with the opt-in, this artifact, `SOURCE_BUILD_COMMIT`'s included; the release
tagged at a full-commit pin; then a legacy `build-DIGEST` release, even if
the commit's tag listing failed. If nothing matches, it stops and reports any
tag listing failure. A release that fails verification stops the lookup.
Policy still refuses a pin at any other tag when the artifact
opt-in is set; without the opt-in that pin takes the same path as a branch.
With the opt-in, policy doesn't look up releases for a commit pin. Dispatch's
target job uses only the artifact for any opted-in pin, unless explicitly asked
to build. A failed artifact lookup stops the job rather than overriding a rollback.
A review call (`review: true`, or dispatch kind `review`) ignores both
variables, so a caller's pinned review source always runs its own binary.

The artifact has exactly six files: `release.json`, `provenance.jsonl`, the three
`*-x86_64-unknown-linux-musl` binaries and `world_write.bpf.o`. The ZIP is limited
to 256 MiB, and decompression is bounded to 120 seconds and 256 MiB per file.
Before sorting, the ZIP filename inventory is capped at the expected six-name
listing's byte length plus one overflow-detection byte, with a 120-second timeout
and forced termination after five more seconds. This prevents an unverified
central directory from exhausting disk or time before attestation verification.
Only those fixed names are streamed into regular files; paths and duplicates
are refused. The reader uses the job's read-only forge token for the Actions
API, not package credentials. Cross-repository consumers must prove artifact
read access with their existing read-only token before enabling the setting;
do not give policy or agent a write token to repair an access failure.
Missing/expired artifacts, authentication, transport and verification failures
all stop the opted-in job. There is no silent fallback to a different commit.
Use `build-binary: true` explicitly to build the pinned source instead.

Otherwise, workflow pins at a `vX.Y.Z` tag, or at the commit of one, select
the version's release and `release.yml` attestation, as described at the
[start of this page](#running-it-on-github).

Where none of these matches, the job stops with an error that names the
ways out; it never builds unasked. A download or verification failure
stops the job too, without trying another source. A caller can always
request a source build with `build-binary: true`. This repository's own
workflows run unreleased commits: CI passes `build-binary: true`, and
review, dispatch's `run` call and the examples pass it only when they run in
`cgwalters-forge/agentic-job`, so a copy or a pin elsewhere does not
inherit it. Dispatch's `target` job builds wherever the file runs in its
own repository: there, as in a [copy](dispatch.md), its identity names no
release. Where `SOURCE_BUILD_ARTIFACTS` is true, these automatic builds give
way to main's artifact, except in a review, which ignores the opt-in; an
explicit `build-binary: true` still builds. The Bash bootstrap uses `sha256sum`,
jq, coreutils' `timeout`, `unzip`, git and `gh` with attestation support; GitHub-hosted
runners provide them. The bundle
is downloaded with the release, so verification needs no forge token.

A build cache was not used, though the plan had one. The reason this
page gave before was wrong: the agent is the sandbox user and has no
token to write a cache with. The reason that holds is that a cache is
the calling repository's, where any workflow on the default branch or
on the run's own ref can leave an entry under the key of a commit
nobody has built yet, and the
first run at that commit would take it for its binary, the `check` of
that run included. A cache is also one per calling repository, where a
release is fetched by every caller.

When main's source changes, the `prebuilt` workflow (`pin.yml`) makes an
uncached build and uploads its attested workflow artifact, retained for 90 days
(subject to repository retention limits). No GitHub build release or OCI file
artifact is published. The manifest's `build-DIGEST` field remains an internal
source identifier, not a release tag to create. The build job has only
contents-read access. The isolated publisher executes no built binaries and
has contents-read, OIDC and attestations-write, but no contents-write or
packages-write permission. It verifies its offline bundle before upload.

### Preflight and staged rollout

In an already authorized hosted job, check out the publisher's reviewed
bootstrap at an immutable SHA. Use the same trusted workflow repository
identity as the policy job for `WORKFLOW_REPOSITORY`, not the caller repository
or an input from the event. Set `GH_TOKEN` from that job's own `${{ github.token }}`
in the preflight step; do not use a PAT, add permissions or export the token
from the job. Run this from the bootstrap checkout with `ROLLBACK_SHA` set to a
**different**, known successful main push's full SHA:

```bash
set -euo pipefail
: "${GH_TOKEN:?use the read-only job token}" "${WORKFLOW_REPOSITORY:?use trusted workflow identity}"
[[ ${ROLLBACK_SHA:-} =~ ^[0-9a-f]{40}$ ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
unset WORKFLOW_IDENTITY BUILD_COMMIT GITHUB_OUTPUT
export BUILD_ARTIFACTS=true
bash secure-host/binary.sh get --out "$dir/latest" | tee "$dir/latest.log"
BUILD_COMMIT="$ROLLBACK_SHA" bash secure-host/binary.sh get --out "$dir/rollback" | tee "$dir/rollback.log"
grep -q "^verified main artifact: .* head_sha=$ROLLBACK_SHA " "$dir/rollback.log"
grep -E '^verified main artifact: ' "$dir/latest.log" | grep -Fv " head_sha=$ROLLBACK_SHA " > /dev/null
```

This exercises the untagged consumer route, downloads and verifies both sets
of files and executes neither. Keep both `verified main artifact:` lines and
the caller job URL with the receipt. Run the replay below before the scratch
directory is removed, or re-download both by their recorded full SHAs and
require the new receipts to match. A publisher-side or integration-token
download is useful diagnostics, not cross-repository authorization evidence.
On failure, send the exact API endpoint/status or bootstrap error and job URL
to the caller controller; leave the variable off and do not change credentials.

Before opting a caller in, use the two verified binaries with the actual
immutable policy/check/apply workflow pins. Replay a representative positive
and refusal hand-back for that caller with no forge writes: verify the policy
output and forwarded fields, consume them in check, then exercise the pinned
apply guard and staged or mock publication against that check report. Test the
exact CLI invocations (not just `--help`) and record which paths and SHAs the
replay covered. An offline replay does not replace the caller-token receipt or
prove live publication. Repeat the gate when changing either side of the pin.

Review the immutable external wrapper pin update through the existing caller
rollout rather than opening a parallel pin change. First land an artifact-aware
wrapper with no setting change, then preflight and replay for one authorized
caller, then let its controller opt in that caller alone with the verified
full SHA in `SOURCE_BUILD_COMMIT`. Observe its first run at that SHA before
switching to latest or expanding. Leave unverified callers on their existing
settings.
Operators can pin the verified retained `SOURCE_BUILD_COMMIT` for immediate
rollback, or unset `SOURCE_BUILD_ARTIFACTS` and `SOURCE_BUILD_COMMIT` to restore
the legacy path. If needed, explicitly build the pinned source. Do not change
or remove any existing `build-*` releases or version tags as part of rollout.

### Build-release retention dry run

`cargo run --quiet --locked -p agentic-job --bin build-release-report < snapshot.json`
prints a deterministic per-build retention ledger. It is a manual, offline
report, not an org crawler or a cleanup job, and has no deletion operation.
Collect all pages of the publisher's Releases API into `releases`; for example,
`gh api --paginate --slurp repos/OWNER/REPO/releases | jq 'add'` gives that array.
If the inventory contains older `build-*` tags that are not `build-` followed
by a full source digest, retain them separately. The report refuses to
interpret them as digests. Record each such tag in `unresolved` rather than
silently dropping it or shortening it to a digest.
The other required fields are `pins` and `unresolved`:

```json
{
  "releases": [],
  "pins": [{
    "caller": "example-org/caller",
    "reference": "refs/heads/main",
    "wrapper": "example-org/actions/.github/workflows/job.yml",
    "wrapper_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "source": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }],
  "unresolved": ["Non-default refs, retained versions and queued runs not yet inspected"]
}
```

With a full inventory assembled as above, the following projects only the
ledger's input, without changing any release or tag:

```bash
jq 'def legacy: .tag_name | startswith("build-") and (test("^build-[0-9a-f]{64}$") | not);
    .unresolved += [.releases[] | select(legacy) | "Keep historical tag \(.tag_name): source digest unresolved"]
    | .releases |= map(select(legacy | not))' snapshot.json |
  cargo run --quiet --locked -p agentic-job --bin build-release-report
```

Start with the controller's admitted caller inventory at a recorded revision
and timestamp. Ask each controller which refs it supports. Resolve the refs to
commits and follow reusable workflows, composite actions, local actions at the
correct checkout, and explicit checkout pins transitively. Record the literal
ref and resolved SHA at each hop, then run `bash secure-host/binary.sh digest`
from a clean checkout of the ultimate pinned source, using that revision's own
script. Note whether each route selects a version release, a legacy source
release or an explicit source build; a SHA that happens to correspond to a
version tag is not necessarily a version-release route.

Include supported non-default refs, retained version pins and queued/in-flight
runs. For a run, capture its ID, attempt, head SHA, workflow path and resolved
`referenced_workflows` from the Actions API. Inspect referenced actions at their
actual pins as well; do not use today's branch heads in place of run evidence.
Record visibility, mutable or dynamic pin resolution, missing run data and all
other inventory gaps in `unresolved`. Missing fields are an error, not an empty
reference set. The report distinguishes `referenced` from
`no-observed-pin-reference`, but **keeps every release**, even with an empty
unresolved list. A snapshot is evidence supplied by its collector, not proof
of org-wide completeness. No release is proven safe to delete by this tool.
Actual cleanup requires separate authorization and fresh positive per-release
evidence: controller confirmation that every affected supported path and active
run has migrated or is retired, no remaining unresolved coverage, and a
verified replacement or rollback plan. A digest with no observed pin is not
that evidence. Leave all historical releases and Git tags intact.

## Versions to pin

A version is released by hand: raise the
workspace's version in `Cargo.toml` and its packages in `Cargo.lock`,
and with it the member crate that keeps its own literal version
rather than inheriting the workspace's — `secure-host`
([crates/secure-host/Cargo.toml](../crates/secure-host/Cargo.toml)),
whose manifest and `Cargo.lock` entries must reach the same version;
the release workflow's read-only parity check refuses a tag it misses.
The standalone-exported `safe-outputs`
([crates/safe-outputs/Cargo.toml](../crates/safe-outputs/Cargo.toml))
is independently versioned instead: the release train does not bump
it, so the check job only requires the standalone binary to run and
print a version, and a manual bump of its manifest is needed when its
content changes.
Merge, and run the `release`
workflow on main with that version (`0.1.0`, no `v`). It refuses a run
off main, a version that is not `MAJOR.MINOR.PATCH`, not the workspace's
or not newer than every `v` tag (`just release-check`), and a run whose
`v` tags changed while it built. It then tags main's commit `vVERSION`
and publishes the binaries with notes listing the pull requests merged
since the previous version, using `gh release create --generate-notes`
and an explicit `--notes-start-tag` for that version.
[.github/release.yml](../.github/release.yml) puts PRs labelled `breaking-change`
first, under **Breaking changes and required caller edits**, followed by
**Other changes**. A PR that requires a caller edit carries the `breaking-change`
label and states the edit in its description. The notes exclude PRs labelled
`dependencies`, not authors, and need no changelog entries or fragments.
[CHANGELOG.md](../CHANGELOG.md) is only a pointer to releases and the history
through v0.6.14; nothing updates it on a bump.
The agent-board release train likewise bumps only the Cargo files and
dispatches this workflow; it does not compose a separate release body.
It must bump `secure-host`'s literal manifest with the workspace's, or
the release's parity check fails on the crate left behind. It does not
bump `safe-outputs`'s, which is why that export's version is only
smoke-checked, never compared with the tag.

The concrete skew failure is an older image's `agentic-job` on the agent's
PATH refusing configuration written by the newer policy. The optional
`release.yml` job detects this after publishing and attesting the image.
Set its dispatch input `check-forwarder-image` to `true` to enable it
(default is false). It checks the image the default branch's
[`secure-host/Containerfile.pin`](../secure-host/Containerfile.pin) names
against the newest numeric `vMAJOR.MINOR.PATCH` tag, not the unreleased
workspace version, and fails naming both tags. Locally, with all tags
fetched, run
`git tag --list 'v*' | cargo run --quiet --locked -p agentic-job --bin release-check -- --forwarder-image`.
The image defaults to `ghcr.io/OWNER/secure-host`, where OWNER owns the
repository that [`secure-host/signer.json`](../secure-host/signer.json)
names; append the image name the `image` job pushed when it differs, as
the job does. The check has read-only
permissions, reads only those two files, and runs no image. It does not change
publication order or repair the pin: Dependabot's docker update, or a
follow-up commit, must select the newly built image.
The released tag still trails by one; a failure does not undo publication.

On main, a version-tagged workflow selects that version's attested
release assets, as described at the [start of this page](#running-it-on-github),
not its `build-DIGEST` release. Full-commit and branch pins retain the
source-addressed path. Every tag from `v0.4.0` has the tagged selection
path; older tags use the bootstrap code at their own commit.

A caller can pin a version's tag in place of a commit, for the reusable
workflows and the actions alike. This historical syntax example is not a
recommendation to deploy v0.6.4 with current runner-only instructions. Older
releases also predate the [prepare/image split](secure-host.md#the-agent-job);
do not pass `--prepared` to an older image without that split.

```yaml
    uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@v0.6.4
```

and has Dependabot propose newer versions, daily:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: daily
    cooldown: # a hijacked release is usually pulled within its first week
      default-days: 7
    groups: # every piece on one version, in one pull request
      agentic-job:
        patterns: ["UPSTREAM/agentic-job*"]
```

A tag can be moved or deleted by anyone who can push tags unless the
repository turns on immutable releases
(a repository setting, which the workflow cannot set). With them on, a
published release's tag and files cannot change, and a caller pinning
the tag gets what was released. Without them, a commit is the only pin
that cannot move. The run's own check that it is on main is against
mistakes: anyone who can push a branch can dispatch a copy without it,
and its job token can create a `v` tag. A tag ruleset would not stop
that while this workflow tags with the job token, since the ruleset
would have to let GitHub Actions through.

Should publishing fail after the tag is made, delete the tag (and any
draft release on it) before running the workflow again. Callers keep
every piece of the workflow on one version, as on one commit, which is
what the `groups` entry above is for.

**Inputs a caller forwards.** The bounds file holds `repo`, `base`,
`kind`, `outputs` and `max-outputs`, and nothing holds any other input.
A caller that passes one on from whoever dispatches it gives that
person the choice: of the bounds file itself (`allow`), of the limits,
of the machine that holds the apply token (`runner`), of the repository
that token is aimed at (`output-repo`). Forward the task, the target
and the request, and write the rest in the caller's file.

**Issues a run opens.** Issue-label bounds tighten the existing
`create_issue` output; they do not add new output types or complete
[#113](https://github.com/cgwalters-forge/agentic-job/issues/113).
Additional output types, target-specific bounds, computed apply
permissions and fake-agent CI coverage remain separate work for that
issue. Where the bounds list `create_issue`, the issue's
labels can be bounded with `allowed` and `blocked` lists:

```toml
[github.outputs.create_issue]
max = 1
allowed = ["agent-triage", "documentation"]
blocked = ["release"]
```

`check` refuses the entire hand-back if any label is outside `allowed`
or appears in `blocked`; blocked wins if a label appears in both lists.
Label matching ignores ASCII case. An empty `allowed` permits no labels;
omitting it preserves the existing unrestricted behavior except for
`blocked`. `add_labels` also uses these limits, but requires `allowed` explicitly.
`create_pull_request` takes an `allowed` list alone, so that an agent
cannot name a label that starts other automation (a merge or CI label):
`check` refuses a pull request naming another, and agentic-job's own
publisher adds a pull request's labels only from that list, refusing the
run before any write without it.
Assignees remain the agent's, sanitized by gh-aw's collector, as gh-aw
allows by default; a bounds rule for them is not written yet
([#113](https://github.com/cgwalters-forge/agentic-job/issues/113)). A
request that names other issues (`parent`, `blocked_by`) is refused by
`check`, since nothing bounds which; gh-aw's handler still makes the new
issue a sub-issue of the issue an event-triggered run was started from,
when it was. The apply job lets no handler open more issues than that
count, none for a run without the type.

**Comments gh-aw adds.** When the caller's run was started by an issue
or a pull request, gh-aw's handlers also comment there, in the calling
repository, to say what they made.

**One run at a time.** The workflow sets no `concurrency`: the caller
does, as `example.yml` does for each `id` and the event-triggered
examples do for each issue or pull request, on the job that calls the
workflow rather than on the workflow: a workflow-level group is joined
before a job's `if` is evaluated, so a comment that is no command would
cancel a command waiting its turn. GitHub keeps one waiting run per
group either way. `event.json` carries the
same key (`issue-N`, `pull-N`, `schedule`, `dispatch`) for whoever
reads a run, but a group is decided before any job runs, so it is the
caller's expression that sets it.

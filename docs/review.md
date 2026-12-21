# Pull request review

> This text is LLM generated.

The [`review.yml`](../.github/workflows/review.yml) reusable workflow has an
agent review each pull request and post one verdict, APPROVE or CHANGES. The
agent reads the head as data inside the [sandbox](sandbox.md), and nothing
outside it checks out or runs the head, so pull requests from forks are safe
to review.

| Forge | Pull request review |
| --- | --- |
| GitHub | `review.yml`, described here |
| GitLab | Not available yet |
| Forgejo | Not available yet |

## When a review runs

| Trigger | Who | Notes |
| --- | --- | --- |
| Pull request opened, synchronized, reopened or marked ready | Authors whose `author_association` is `OWNER`, `MEMBER` or `COLLABORATOR` | Drafts wait. The forge sets the association, not the author. |
| A bot's pull request | Bots whose numeric user id is in `REVIEW_BOT_IDS` and whose login is in the bounds' `bots` | Off by default. For Dependabot on github.com, `[49699333]`. |
| `/review` comment | Anyone with admin, maintain or write permission | Reviews anyone's pull request. |
| `workflow_dispatch` | Holders of `actions: write` | See [dispatched reviews](#dispatched-reviews). |

Nothing caps reviews per author, so automatic reviews are limited to trusted
authors: otherwise anyone could drain the broker's cap shared with every
other run. One review asks for at most 150 requests, 5 US dollars and 75
minutes, but under a `plain` broker registration only the shared cap holds
([inference](inference.md)). A push cancels the review it supersedes. A
bot's pull request text, such as release notes, can steer the verdict, so
weigh that before listing a bot. When policy refuses an event, the bot's
status comment says `Review refused by policy: REASON`.

## What you can rely on

- The workflow, its bounds ([`review.toml`](../workflow/review.toml),
  [`review-command.toml`](../workflow/review-command.toml)) and the
  [standing task](../workflow/review.md) come from the trusted caller, never
  the head.
- The head is fetched without credentials. The agent still holds a broker run
  token and a read-only forge token
  ([tokens](workflow.md#which-tokens-reach-what)).
- Check refuses any output but one verdict comment or a noop, and the
  optional inline findings and escalation label below, all for the reviewed
  pull request.

Model review is not a trust boundary: the author controls what the agent
reads and can sway its verdict. Required human or code-owner approvals belong
in the forge's branch rules, and neither `/review` nor an agent approval
replaces them.

## The verdict

The reviewer first tries the change as a user would, building the head and
running new or changed commands from the docs and `--help`, and reports that
under "Tried". It then reads the diff and surrounding code. It does not rerun
test suites, linters or CI; those are separate required checks.

The first line is `VERDICT: APPROVE` or `VERDICT: CHANGES`. Findings are
tagged blocker, important or nit. Only a blocker earns CHANGES: the diff makes
behavior materially worse than the base or does nothing toward its main stated
purpose. Security holes, data loss and confirmed dependency-integrity failures
that the diff introduces or makes reachable always block. An approval lists
the rest under "Follow-ups". The reviewer also
asks whether the change should exist as written, or extend an existing
mechanism instead. Beside the verdict, it may anchor up to ten findings to
lines ([review comments](safe-outputs.md#review-comments-on-the-pull-request)).

The commit status `review` on the head is `success` for a checked APPROVE
that posted, carried ones included, `failure` for CHANGES, a noop or a
review that failed to post, and `pending` for a
[record-only event](#record-only-pushes). No status is set
when the run was cancelled, or when another open pull request shares the
head, until a maintainer closes the duplicate and comments `/review`. `review` is
a compatibility status, not the merge gate. Remove it from required checks
before enabling a merge queue: merge groups aren't reviewed, so queued pull
requests would wait until they time out.

### Bounded security escalation

The reviewer can ask for a human, by adding one label, only for a concrete
security risk it cannot bound. To stop an agent from labelling other pull
requests or driving label-triggered automation, the bounds allow exactly
one label:

```toml
[github.outputs.add_labels]
max = 1
allowed = ["security-triage"]
```

The stock `review.yml` always asks for `add_labels`, so its bounds must keep
this entry: removing it refuses every review. The shipped
[`review.toml`](../workflow/review.toml) and
[`review-command.toml`](../workflow/review-command.toml) allow `needs-human`;
name your own label in both and create it before the first review. A custom
caller of `policy.yml` leaves escalation off unless it adds `add_labels` to
its bounds and asks for exactly `add_comment,noop,add_labels` with
`max-outputs: '2'`, or
`add_comment,noop,create_pull_request_review_comment,add_labels` with
`'12'`. Any other label request refuses the whole review. The label
signals; it doesn't block merging.

## Merge policy

The owner states whether the review job's approval is enough to merge in
`.github/agentic-job/merge.toml` on the default branch:

```toml
# an approving review by the review job merges by default
merge = "agent"
```

or `merge = "person"`, the default. The file holds only that line and
comments, at most 4 KiB, or policy fails. The reviewer is told the policy; branch
rules still decide what an approval merges. To keep paths for a person, list
them in CODEOWNERS, naming a person rather than the automation account, and
turn on **Require review from Code Owners**:

```text
# Paths that need the repository owner's review whatever the merge policy
# (docs/review.md#merge-policy). Nothing parses this comment.
/.github/agentic-job/merge.toml @OWNER
/.github/CODEOWNERS @OWNER
```

Check refuses an agent's patch to either file.

## Optional features

Each is a repository variable, off by default.

| Variable | Effect |
| --- | --- |
| `AGENT_REAL_REVIEWS=true` | [Post the verdict as a review](#real-reviews-and-the-poll-contract), not a comment. |
| `REVIEW_CARRY_APPROVAL=true` | [Carry an approval](#carried-approvals) across a rebase or rustfmt-only push. |
| `REVIEW_HISTORY=true` | [Give the reviewer earlier reviews](#review-history). |
| `REVIEW_RECORD_ONLY` | [Record, don't review](#record-only-pushes), pushes by the listed user ids. |
| `REVIEW_REPORT_CANCELLATIONS=true` | [Report cancelled review attempts](#cancelled-reviews) in a separate Actions run. |

### Cancelled reviews

For the standalone `review.yml` workflow, enable the repository variable
`REVIEW_REPORT_CANCELLATIONS=true` with
[`review-cancellation.yml`](../.github/workflows/review-cancellation.yml) on
the default branch. The reporter's Actions summary links to the cancelled
attempt and records an infrastructure stop. It runs after completion, even
if the review never reached the agent or produced a verdict. It builds the
reporter from the default branch and reads Actions jobs and check annotations,
not logs or artifacts.

The reporter calls a stop supersession only when GitHub records that a
higher-priority request was waiting in the PR review concurrency group.
Otherwise it reports the cause as unknown; a runner shutdown signal or a
newer run on its own doesn't identify who cancelled the attempt. Ordinary
failures stay on the existing review path. The reporter does not post a
verdict, change the head's `review` status, or rerun the review.

### Real reviews and the poll contract

The `submit` job posts an `APPROVED` or `CHANGES_REQUESTED` review bound to
the head, with inline findings as its comments; when nothing can be
submitted, the verdict is a comment as before
([`submit.rs`](../crates/agentic-job/src/review/submit.rs)). An APPROVE is
submitted whatever files the pull request changes, workflows and review
instructions included; only branch rules, code owners and required checks
stand between it and a merge. Enable
**Settings → Actions → General → Allow GitHub Actions to create and approve
pull requests**. The reviewer is `github-actions[bot]`, so its own pull
requests can't use this path.

Pollers should read reviews, not comments or the status: the latest
non-pending, non-comment review by `github-actions[bot]` approves only if it
is `APPROVED` with `commit_id` equal to the current head. Move pollers before
turning this on.

With `merge = "agent"`, one required approval lets the bot's approval count
on paths that don't require a human code owner. With `merge = "person"`, the
setting informs the reviewer but does not enforce a human approval: the bot
can still satisfy a one-approval rule. To require a human for every change,
cover every path with human CODEOWNERS and require their review. In either
mode, dismiss stale approvals, keep `ci` and the
[workflow-ingress check](workflow-ingress.md) required, and give the
automation no bypass.

### Carried approvals

A push whose head is exactly the approved changes replayed onto the base, or
differs only by `rustfmt` output, keeps the approval without running the
agent ([`carry.rs`](../crates/agentic-job/src/review/carry.rs)). This trusts
that the change still holds on the moved base, and the previous head's
`review` status, which someone with write access could set; `ci` still runs. `/review`
always runs a full review.

For pushes that can carry a real review, `review.yml` opts in to the separate
policy upload (`policy.yml`'s `review-carry-policy`, off by default). The carried
approval reads its footer from that upload. If it is unavailable, the head
takes the usual fresh-review route with the original policy artifact (or waits
for a dispatch in record-only mode). An attempted submission is not retried as
a fresh review, since the forge may have posted it even if the request returned
an error.

### Review history

The reviewer gets earlier verdicts and comments from people with write
access, as untrusted data, and first says whether each earlier finding is
resolved ([`history.rs`](../crates/agentic-job/src/review/history.rs)).
Scoping a re-review to the latest changes also needs `AGENT_REAL_REVIEWS`.
To dispute a finding, cite its ID in a "Disputed" section near the top of
the description before the next review; the reviewer changes a finding only
if the code confirms the evidence.

Fix-run report comments aren't imported as disputes. History reads the PR's
reviews, comments and commits, which cannot prove that apply created a
particular, unedited comment after successfully pushing the head under review
to that PR. Even a matching tip can't rule out an intervening ref update.
An apply marker, comment author or SHA in the report doesn't establish that
provenance. Until it can be verified, history omits fix-run disputes.

## Shared code review task

A trusted caller of `policy.yml` or `agentic-job.yml` can set
`review-shared-task: OWNER/REPO@COMMIT` to use a public repository's
`workflow/review.md` at a full commit SHA. Set it in the calling workflow,
never from event data, on `pull_request_target`, `issue_comment`, a resolved
[`workflow_run`](#reviews-from-a-notifier), or a dispatch from the default
branch. `review-task` may name a committed file of
local additions. A missing or blank file fails policy, and a task over
262,144 bytes is refused rather than cut.
Follow the [task-writing rule](dispatch.md) in both
the shared task and local additions.

## Reviews from a notifier

A public repository can use a `pull_request` notifier with `permissions: {}`
and a separate default-branch workflow subscribed to that notifier's
`workflow_run: completed` deliveries. The notifier needs no checkout, cache,
or secrets. Use `opened`, `synchronize`, `reopened` and
`ready_for_review`; keep `/review` for pull requests whose notifier cannot run.
The bundled `review.yml` still uses its existing triggers.

To opt in to fork claims, use these steps in the notifier. The artifact is a
single raw file (not a zip), containing decimal digits with no newline:

```yaml
steps:
  - env:
      PR: ${{ github.event.pull_request.number }}
    run: printf '%s' "$PR" > "$RUNNER_TEMP/review-pr-$GITHUB_RUN_ATTEMPT"
  - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
    with:
      path: ${{ runner.temp }}/review-pr-${{ github.run_attempt }}
      archive: false
      if-no-files-found: error
```

In the consumer's call to `policy.yml` (or `agentic-job.yml`), set
`event: true`, `review: true`, `review-notifier: review-signal.yml` (the exact
filename under `.github/workflows`), and `base` to the branch to review. Grant
the consumer `actions: read` for the resolver and keep the normal review inputs,
including `review-task` or `review-shared-task`. The
trusted bounds must list `workflow_run` in `[github.trigger].events`; the
usual actor, fork, base and output bounds still apply. Retain `issue_comment`
in the command bounds for `/review`. Do not pass a PR number, a head SHA or
a task artifact to policy for this event, or override the comment destination.
Policy uses the default-branch
consumer commit for its bounds, local task and setup, not the notifier SHA.

Policy reads the successful notifier attempt from GitHub. A recorded association
must name exactly one open, non-draft PR matching the configured base and the
run's head repository ID, branch and SHA. Only an empty association permits a
claim. Its number must identify an open, non-draft PR against that base, with
the run's exact head repository and SHA and no other open PR at that SHA. The
run's actor must also match the claimed PR's author as reported by GitHub. A
collaborator acting on someone else's fork PR uses `/review` instead. Without
a verifiable claim policy skips the review; use `/review` instead. This includes
a full page of open PRs: changes between pages could hide a second match.

See the [threat model](https://github.com/cgwalters-forge/agentic-job/blob/212b4c567675f14f43dcbed17b5c40d50e63ac8b/THREAT_MODEL.md)
for the accepted risk of notifier claims.

The complete workflow posts the checked comment fallback.
For real reviews and commit statuses, compose `policy.yml`, check and apply,
and route submit and status using policy's outputs: `comment-target`,
`review-head` and `base` supply `PULL`, `HEAD_SHA` and `BASE` for submit and
status. Run those commands in the consumer's event context so they recheck
the live head before writing. Real reviews bind the exact commit; comment
fallbacks name it, and the `review` status is written only when the same PR
is the sole open one at that commit. GitHub does not make the live check and
publication atomic. See the [threat model](../THREAT_MODEL.md#notifier-review-attribution)
for the remaining attribution risk.

## Dispatched reviews

A scheduler can start reviews itself, to pace them with its other runs, by
dispatching `review.yml` on the default branch with `pr`, `head` (the full
SHA) and `pool`. The workflow uses `agent-board pools resolve` to select the
agent and explicit model from tracker’s `.github/agentic-job/pools.json`, the
same file used for implement, fix and research dispatches. It reads that file
at the tracker commit pinned in `review.yml`, never from the pull request.
An empty or unknown pool fails before inference; there is no fallback to
`AGENT` or `AGENT_MODEL`. A pool may specify `config`, a runner TOML path in
the trusted caller checkout. If the pinned entry has no `config`, the workflow
still reads that pool's `config` from the caller's existing `REVIEW_POOLS`.
The selected path must exist and takes precedence over `AGENT_CONFIG` and
`hosted-config`. `REVIEW_POOLS` cannot supply the agent or model here. The pool
does not override the review budget. The pull request must be open, not a
draft, and still at
`head`. The run is named `review OWNER/REPO#PR HEAD (POOL)`. Event reviews
(`pull_request_target` and `/review`) do not use the pool file.

Before upgrading a caller's workflow pin:

1. Switch repo-local pool names to keys in the pinned map, or add the needed
   keys in tracker. Set an explicit model for each review pool, including any
   pools that used to rely on native agent model selection.
2. If a pool uses the same runner path across callers, set `config` on its
   tracker entry. Keep the TOML in the caller repository; the tracker map
   stores only its path. If callers use different paths for the same pool,
   leave `config` unset in tracker and keep their existing per-pool paths in
   `REVIEW_POOLS`, under the new key if it changed.
   Update `TRACKER_REV` in `review.yml` when the tracker mapping changes, and
   roll out the new workflow pin before dispatching against that mapping.
3. Keep `REVIEW_POOLS` until the separate tracker and actions wrapper routes
   have migrated and `review.yml` no longer needs it for caller-specific paths.

### Record-only pushes

With `REVIEW_RECORD_ONLY`, a JSON array of user ids, an admitted event on a
fork pull request by one of those authors (opened, synchronized, reopened or
marked ready) sets `review` to `pending` for the scheduler to dispatch. On
`synchronize`, the wrapper tries to carry an approval first. Recording skips
heads with an existing status, so an already reviewed head normally leaves no
fresh `pending` marker. GitHub cannot make the read and write atomic: a
status posted between those steps can still be overwritten. `/review` and pull
requests from the repository's own branches still review as usual. Enable it
together with the scheduler, or heads get two reviews or none.

## Draft classifier reviews

A scheduler can sort drafts by a checked classification: an approval holding
one `agent-board-draft-review` fence of schema `agent-board/draft-review/v1`.
To stop agent prose or an ordinary review being passed off as one, this is
off unless the trusted caller sets the `policy.yml` input
`review-draft-classifier: true` on an exact-head dispatch with
`outputs: add_comment,noop`, `max-outputs: '1'`, `notify: none`,
`apply-partial: false`, and `review-item` and `comment-target` both the pull
request number, as well as the settings of any exact-head review
(`review: true`, `event: false`, `kind: analysis`, a real agent with a model
override or native configuration repository).
Set `review-task` to a nonempty task file path relative to the trusted base
checkout. A shared review task does not replace this input.
Policy refuses a dispatch without the required settings
([`mod.rs`](../crates/agentic-job/src/review/mod.rs),
[`classifier.rs`](../crates/agentic-job/src/review/classifier.rs)), so
`review.yml` itself can't run one; it needs its own caller of `policy.yml`.

### Checked handoff to a wrapper

Pin `policy.yml`, `check.yml` and the binary together, and pass
`policy: ${{ toJSON(needs.policy.outputs) }}` to check. Submit only after the
agent exits 0, check succeeds with a nonempty artifact ID, and the verdict is
a checked APPROVE or CHANGES. Download that artifact from the same run, keeping
its `policy.json` beside `agent_output.json`: submission takes the provenance
footer from it. Wrappers that previously downloaded only `agent_output.json`
must keep both files, even without a configured footer. Policy and check use
the same trailer budget for the prompt and verdict; the submitted review,
including its footer and markers, must fit in 8,192 bytes. Use the accepted
output, never a carried approval, and run
`agentic-job review submit --accepted agent_output.json --output "$GITHUB_OUTPUT"`
with the environment of `review.yml`'s
[`submit` job](../.github/workflows/review.yml): `REAL_REVIEWS: 'true'`,
`CHECK_RESULT`, `AGENT_EXIT` and `VERDICT` from those jobs, or it posts
nothing. Take `PULL`, `HEAD_SHA` and `BASE` from policy's `comment-target`,
`review-head` and `base`, and `REVIEW_DRAFT_CLASSIFIER` from policy's
`review-draft-classifier` output, never from dispatch input. Name that job
`agent-board-review-result-v1`, only in this mode. The consumer should check
the live pull request again before using the result.

## Configuration

| Variable | |
| --- | --- |
| `AGENT` | `claude`, `opencode` or `vibe`; required for event reviews |
| `AGENT_MODEL` | deprecated model override for event reviews; omit to use native selection with OpenCode or Vibe. This workflow does not forward Claude configuration repositories for event reviews. |
| `INFERENCE_URL`, `INFERENCE_AUDIENCE` | the proxy, and its identity token audience |
| `INFERENCE_REGISTER`, `INFERENCE_PROVIDER` | optional; `api-key` is refused |
| `AGENT_RUNNER` | optional runner label as JSON; default `ubuntu-26.04` |
| `AGENT_CONFIG` | optional caller TOML path; otherwise use the [caller's hosted choice or the pinned fallback](dispatch.md#giving-runs-a-toolchain) |
| `AGENT_CONFIG_REPO`, `AGENT_CONFIG_PATH` | [native agent configuration](workflow.md#agent-configuration-repositories-and-model-names) |
| `REVIEW_BOT_IDS` | optional, [bots reviewed automatically](#when-a-review-runs) |

[Optional features](#optional-features) add their own variables. The secret
`SAFE_OUTPUTS_PAT` optionally lets apply post as a user. The broker must
[admit `review.yml`](inference.md#which-workflows-a-broker-admits).

If the runner can't reach the proxy, add a
[composite action](https://docs.github.com/en/actions/sharing-automations/creating-actions/creating-a-composite-action)
at `.github/agentic-job/network/action.yml`, such as a VPN join. It runs from
the trusted base, with no repository secret, before registration and before
the sandbox is set up. A `secret` it outputs goes to the agent job's join;
make it single-use, as anything still valid afterwards is the agent's.

## Another repository

Call the workflow at a full commit SHA you have reviewed (`UPSTREAM` as in
[Running it on GitHub](workflow.md)), one that a `vX.Y.Z` release is tagged
at: a review ignores `SOURCE_BUILD_ARTIFACTS` and takes no `build-binary`
input, so at any other commit it stops for want of a prebuilt binary:

```yaml
name: review
on:
  pull_request_target:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created]
permissions: {}
jobs:
  review:
    if: >-
      github.event_name == 'pull_request_target' ||
      (github.event.issue.pull_request && startsWith(github.event.comment.body, '/review'))
    uses: UPSTREAM/agentic-job/.github/workflows/review.yml@COMMIT
    permissions:
      contents: read
      issues: read
      pull-requests: write
      actions: read
      id-token: write
      statuses: write
    secrets:
      SAFE_OUTPUTS_PAT: ${{ secrets.SAFE_OUTPUTS_PAT }}
```

Copy [`workflow/review.toml`](../workflow/review.toml),
[`workflow/review-command.toml`](../workflow/review-command.toml) and
[`workflow/review.md`](../workflow/review.md) to the same paths. In **both**
bounds files, name your repository and your
[escalation label](#bounded-security-escalation), and create that label:

```toml
repos = ["OWNER/REPO"]
bases = ["main"]
# ...

[github.outputs]
# ...
add_labels = { max = 1, allowed = ["LABEL"] }
```

With a file that doesn't name your repository, every review it governs,
automatic or `/review`, fails in the policy job, with nothing posted on the
pull request. If the reviewer asks for a missing label, apply fails. In
comment mode that means `review` is `failure`. With
`AGENT_REAL_REVIEWS=true`, a real approval can post before apply runs; it
still counts as `success` even if apply fails. Don't rely on label failure
to hold a merge.
The stock wrapper reviews pull requests on `main` only: changing
`bases` does not let it review another branch. Set the
[variables](#configuration), and register `review.yml` at that commit with
the broker in its `called_workflows` form.

For [dispatched reviews](#dispatched-reviews), also add `workflow_dispatch`
with string inputs `pr`, `head` and `pool`, let it through the `if:`, pass
the inputs in `with:`, and name the runs:

```yaml
run-name: ${{ github.event_name == 'workflow_dispatch' && format('review {0}#{1} {2} ({3})', github.repository, inputs.pr, inputs.head, inputs.pool) || '' }}
```

Don't call `review.yml` from a dispatch meant for anything else: without a
known `pool`, it fails.

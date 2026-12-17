# Private repositories

> This text is LLM generated.

By default agentic-job runs public repositories only. On GitHub, the
reusable workflows refuse a private caller and any target, agent
configuration, context or item repository they cannot confirm to be
public. A private repository can opt in to runs that **do not prevent
exfiltration**: the agent is the runner's user, as on public runs,
nothing limits where it connects, and whatever it reads can leave through
the channels [below](#what-stays-open).
On GitLab and Forgejo, the caller's own pipeline or workflow is the only
visibility check, so keep one.

gh-aw runs in private repositories, with explicit authentication for
cross-repository access
([using gh-aw at scale](https://github.com/github/gh-aw/blob/v1.2.2/docs/src/content/docs/guides/using-at-scale.mdx#L42-L48)).
agentic-job does not by default, because a run publishes what the agent saw
and the agent shares its user with the job that runs it
([limitations](limitations.md)).

## What is checked

Each check below refuses a private run unless the policy says, in both
`private` and `accept_exfiltration`, that every bounds file opted in. Only
`agentic-job policy --private` writes those two fields, so the checks
cannot disagree.

| Forge | Check | What happens |
| --- | --- | --- |
| GitHub | `policy.yml`, before the agent starts | The agent configuration, context and item repositories must be reported public. The target must be too, or be the calling repository reported private, which passes `--private` to the binary. Internal, unknown visibility and API errors refuse the run. |
| GitHub | The agent job's admission step | Refuses a private or unknown caller, unless the policy is private with the risk accepted; refuses such a policy for a public caller. |
| GitHub | `run`'s action, before upload | Checks the target and agent configuration again. Whether the run is private, and for which repository, is the policy job's `private-repo` output, which the workflow passes to the action's `private-repo` input; `run` refuses to start the agent when `policy.json` does not match it, and a `policy.json` marked private without it uploads nothing. A private run's target must still be private and the calling repository, so evidence is not uploaded where the repository turned public by accident; everything else must be public. This is no boundary against the agent, which runs as the same user and could tamper with the check ([what stays open](#what-stays-open)). A rate-limited check waits and retries a bounded number of times, then refuses; any other failure refuses. |
| GitLab | The project's own pipeline | The [GitLab example](gitlab.md) checks the project's `visibility == "public"` before `policy`, which covers caller and target because they are the same project there. Keep that check if you adapt it. |
| Forgejo | The caller's workflow | Nothing checks visibility for you. Name only public repositories, as in the [Forgejo quickstart](quickstart.md#forgejo). |

`agentic-job run` also refuses, on any forge, a policy marked private
without the accepted risk (`refuse_without_second_user`). The standalone
CLI does not query a target's visibility itself.

The check before upload guards against a repository that turned public
by accident during a run. It is no boundary against the agent: the agent
runs as the same user as the check's step, in the same job, and could
tamper with it, for example through the runner's environment files or
its downloaded actions
([threat model](../secure-host/docs/threat-model.md#one-trust-level-for-the-rest-of-the-job)).
Reading the policy job's output rather than `policy.json` only keeps a
rewritten file from changing the check's answer.

The check before upload cannot recall what was already sent to inference,
printed to a job log or written to the job summary if a repository changes
visibility while the agent works. That check and the summary's notice of a
private run are GitHub's; on GitLab and Forgejo the caller's pipeline or
workflow has to provide them.

## Why runs are public by default

Everything a run leaves is readable by whoever can read the caller's CI:
the job log with the condensed transcript, the summary, artifacts with the
fuller transcript, tool output and egress evidence, and the published
outputs ([what a run leaves](workflow.md#what-a-run-leaves)). On a public
caller that is anyone. Shorter retention does not retract a log, a
download or a published comment.

### What stays open

A private caller's access controls keep run evidence with the
repository's readers, but nothing closes these channels. Text the agent
reads, such as an issue or a file, could make it send what it knows out
through them:

| Channel | Why it can disclose source |
| --- | --- |
| Run evidence | Every reader of the private repository can read the whole transcript. [Redaction](workflow.md#github-reads-from-the-agent) removes known credential values; it does not recognize source. |
| The check before upload | The agent runs as the same user as the check and could tamper with it, so evidence could then reach a repository that has become public. |
| Network | Nothing limits where a private run's agent connects: `run` requires no egress proxy, write policy or allowlist of it. Where the deployment turns the proxy on, it works as configured, but a GET's path or query can still carry bytes to any host it allows. |
| DNS | Lookups go to the configured resolvers ([secure host](secure-host.md)), and a name can carry bytes. |
| CI service writes | The agent runs as the runner's user, which can write to the CI service, for example another repository's artifacts, with a token of its own. |
| Runner logs | Some runner providers publish provisioning and diagnostic logs outside the forge. |
| Inference | The model service receives the context, under its own access and retention policy. |

Closing them needs strict egress filtering, which agentic-job does not
have yet. Opt in only where you accept that. Stronger runner egress
filtering for private repositories comes later
([agentic-job#5669](https://github.com/cgwalters-forge/agentic-job/issues/5669)).

## Opting in

Two bounds keys, both off by default, in the caller's bounds file and the
organization's if there is one:

```toml
private = true
accept_exfiltration = true
```

`private = true` alone is refused, as it was before the second key. The
job summary of a private run says that it is private and that exfiltration
is not prevented. Sessions are included. With both keys,
`agentic-job policy --private` still requires or refuses:

| `policy --private` requires or refuses | Why |
| --- | --- |
| Every bounds file sets both keys | Neither the caller nor the organization alone can opt the other in. |
| The target is the calling repository | Its evidence stays with that repository's audience. |
| Outputs and the item are in the target | Comments do not land in another, possibly public, repository. |
| No `create_pull_request` or `push_to_pull_request_branch` on GitHub | Apply pushes through a fork it checks without a credential. GitLab and Forgejo admit `create_pull_request`, asked for by name, when every bounds file names the same `push_repo`; apply then pushes only to that fork, and only if it is private ([GitLab](safe-outputs.md#publishing-to-gitlab), [Forgejo](safe-outputs.md#publishing-to-forgejo)). |
| No `update_project` | A project's audience is not the repository's. |
| No `document` | A gist, secret or public, can be read outside the repository. |

`--outputs all` leaves out what is refused here. Every other type writes
only to the target, or nowhere.

Before it clones, `run` also requires of a private policy the job's read
token, which is the only credential the target's clone gets, and nothing
of the egress proxy or the host's isolation. It requires `--private-repo`,
the policy job's `private-repo` output, to name the policy's repository,
and refuses it with a public policy: a composed caller that does not pass
it to the run action fails before the agent starts. It refuses
`[session] upload-evidence`, whose uploads would come
before the visibility check that precedes the upload. `policy.yml`
refuses a private review (`review`, `review-item`, `review-head` or
`review-draft-classifier`), and `run` a private `--review-head`: the
fetches of a review's history and head carry no read token yet.

## Running one

With the managed workflow, from the private repository itself:

```yaml
jobs:
  digest:
    uses: UPSTREAM/agentic-job/.github/workflows/agentic-job.yml@COMMIT
    permissions:
      contents: read
      issues: write
      pull-requests: read
      actions: read
      id-token: write
    with:
      id: ${{ github.repository }}#digest
      task: Write a digest of this week's activity as one comment.
      repo: ${{ github.repository }}
      kind: analysis
      outputs: add_comment
      max-outputs: "1"
      comment-target: "42"
      issue: "42"
      allow: .github/agentic-job/private/allow.toml
      config: .github/agentic-job/private/config.toml
      # The job's read token is the private clone's only credential,
      # which is also why `runner-gate` stays off.
      github-reads: true
      agent: claude
      inference-url: ${{ vars.INFERENCE_URL }}
      inference-audience: ${{ vars.INFERENCE_AUDIENCE }}
```

Copy the reference caller's `allow.toml` into `.github/agentic-job/private/`,
with the repository's name in `repos`. `config.toml` is the deployment's
usual one: a private run works with the egress proxy off, and where it is
on, as configured.

Without the workflow, `policy` needs `--private` and `--output-repo`,
even where that is the target:

```sh
agentic-job policy --allow allow.toml --private \
  --repo OWNER/NAME --output-repo OWNER/NAME \
  --clone-url https://github.com/OWNER/NAME --base main \
  --kind analysis --outputs add_comment --max-outputs 1 --job-token > policy.json
```

`run` then needs a host that `secure-host` set up, as for any run, the
read token as `GH_TOKEN`, and `--private-repo OWNER/NAME`, the target the
caller's trusted step admitted as private.

## A reference caller

[`.github/agentic-job/private-digest/`](../.github/agentic-job/private-digest/workflow.yml)
composes the conditions above for one digest comment on one issue of a
private repository. It is kept as a test fixture, not as supported setup:
its agent job holds `id-token: write`, which `run` refuses beside the
runner's user, so its agent step fails. Its files say what each setting is
for, including the placeholders to replace and the gates an adopter
confirms by hand, and `crates/agentic-job/tests/private_digest.rs` holds it
to the rules on this page.

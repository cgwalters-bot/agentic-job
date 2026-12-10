# Quickstart

> This text is LLM generated.

Run a coding agent on an issue in your repository and review the draft pull
request it proposes. Start with [GitHub](#github) for a model-backed run.
[GitLab](#gitlab) and [Forgejo](#forgejo) have deterministic trials only.

## GitHub

### Add the workflow

For the register and agent jobs, provision a dedicated pool of fresh,
single-job Ubuntu 26.04 x86-64 runners that can reach the inference endpoint.
Match the GitHub-hosted image's tools, including `jq`, `gh`, Python 3 and
noninteractive `sudo`; the shipped config targets that image's services and sockets. If
your image differs, use a trusted host config adapted to it and keep the
[host checks](secure-host.md#the-agent-job) enabled. Keep the pool unavailable
to fork pull requests and discard each machine after its job. The other jobs
can use the workflow's GitHub-hosted defaults.

GitHub gives a reusable workflow the caller's
[self-hosted runners](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#self-hosted-runners)
only when the called workflow's repository belongs to the caller's user,
organization or enterprise. Unless the agentic-job source you call already
does, keep a reviewed mirror of it under your own account or organization
and call that as `SOURCE_OWNER/SOURCE_REPO`; otherwise the register job
cannot get a runner from your pool. In your repository, create
`.github/workflows/agent.yml` with that mirror and a
[full reviewed commit pin](workflow.md#versions-to-pin) of it containing the
[runner config](examples/hosted.toml). Replace the runner labels with those
of your isolated pool:

```yaml
name: agent
on:
  workflow_dispatch:
    inputs:
      issue: { type: string, required: true }
      task: { type: string, required: true }
permissions: {}
concurrency:
  group: agent-${{ github.workflow }}
jobs:
  run:
    uses: SOURCE_OWNER/SOURCE_REPO/.github/workflows/agentic-job.yml@COMMIT
    permissions:
      contents: read
      issues: read
      pull-requests: read
      actions: read
      id-token: write
    secrets:
      SAFE_OUTPUTS_PAT: ${{ secrets.SAFE_OUTPUTS_PAT }}
    with:
      id: ${{ github.run_id }}
      issue: ${{ inputs.issue }}
      task: ${{ inputs.task }}
      repo: ${{ github.repository }}
      outputs: create_pull_request,noop
      allow: .github/agentic-job/allow.toml
      config: .agentic-job-source/docs/examples/hosted.toml
      agent-runner: '["self-hosted", "agent-isolated"]'
      apply-environment: agent-apply
      agent: claude
      inference-url: ${{ vars.INFERENCE_URL }}
      inference-audience: ${{ vars.INFERENCE_AUDIENCE }}
      max-requests: "150"
```

Create `.github/agentic-job/allow.toml` with your repository in `repos`. If
your default branch isn't `main`, change `bases` and add
`base: YOUR_DEFAULT_BRANCH` under `with:` above.
The shipped GitHub policy refuses [private repositories](private-repositories.md).

```toml
hosts = ["github.com"]
repos = ["OWNER/REPO"]
bases = ["main"]
max_outputs = 3
max_patch_bytes = 1048576
max_patch_files = 50

[github.outputs]
create_pull_request = { max = 1 }
noop = { max = 1 }
```

### Connect inference and publication

Set `INFERENCE_URL` to the trusted broker's root URL and `INFERENCE_AUDIENCE`
to its OIDC audience. Both jobs use `agent-runner`; the agent must still be
able to reach the endpoint after lockdown. Set up [broker egress](secure-host.md#the-egress-write-policy-for-an-agent-job)
before dispatching. For a public broker, point the runner config to an egress
policy file that allows the agent's requests to that broker.

Have the [broker](inference.md#what-a-broker-provides) operator
[admit](inference.md#which-workflows-a-broker-admits)
your mirror's called workflow path
(`SOURCE_OWNER/SOURCE_REPO/.github/workflows/agentic-job.yml`), the pinned
commit and your repository's numeric ID. Confirm the broker serves Claude
and that the workflow's [limits](workflow.md#broker-configuration-for-custom-callers) suit the run.
Keep GitHub OIDC registration and leave the provider key with the broker.

Create an `agent-apply` environment limited to your default branch. Store
`SAFE_OUTPUTS_PAT` there: a classic `repo` and `workflow` PAT from a dedicated
bot that has write access only to its own forks. Apply publishes from the
[bot's fork](workflow.md#pull-requests-come-from-a-fork), not the agent job.
Pass only the named secret, not `secrets: inherit`.

### Dispatch on an issue

Land both files on your default branch, then run this from your checkout with
an open issue number and a small task:

```sh
gh workflow run agent.yml -f issue=123 -f task='Fix the README typo described in issue #123 and propose a draft pull request.'
```

Open the run under **Actions → agent**. If `agent-apply` requires approval,
approve the waiting job. Find the draft pull request in `applied.json` in the
run's `applied` artifact and review the diff. See [what a run leaves](workflow.md#what-a-run-leaves).

**Optional dry run without model or publisher credentials:** set `agent: fake` and
`max-requests: "0"`, remove `inference-url`, `inference-audience` and
`agent-runner` to use the GitHub-hosted default, and set `apply-staged: true`
under `with:` to [check without publishing](workflow.md#trying-a-caller-without-writes).
Omit the `secrets:` mapping and set `apply-environment: agent-dry-run`, a
separate environment with no secrets. Keep a named environment so policy
admits `create_pull_request`; staged apply won't publish it. The scripted
agent doesn't interpret the task. In the `applied` artifact, expect
`applied.json` to contain `"staged": true` and `"made": []` instead of a
draft pull request.

## GitLab

On the protected default branch, install the [bounds](gitlab.md#bounds) and
[pipeline](gitlab.md#minimal-deterministic-pipeline) with a
[verified release pin](gitlab.md#pinned-release-binaries) and an open issue's IID.
The example [checks project visibility](private-repositories.md#what-is-checked).
Set up the [isolated runners](gitlab.md#minimal-deterministic-pipeline) and
the apply-only [bot token](gitlab.md#publisher-secrets-and-lifecycle). Limit
pipeline-variable overrides to trusted operators so dispatch cannot change
the pin or redirect apply.

Select **Run pipeline** on the protected default branch. The example should
leave `checked/report.json` and post one fixed issue note, not a merge request.
It is checked locally, not verified on a live runner. The separate
[publication fixture](gitlab.md#publication-fixture) exercises draft merge requests.

## Forgejo

In a dedicated Actions dispatch repository, copy the reviewed
[trial workflow](../workflow/forgejo/dispatch.yml)
to `.forgejo/workflows/dispatch.yml` on the protected default branch. Follow
the [trial settings](dispatch.md#forgejo-actions-caller) for the isolated
runner, runner-owned bounds and separate target and bot fork. Forgejo callers
must [enforce repository visibility themselves](private-repositories.md#what-is-checked).

In Actions, dispatch `dispatch` on the default branch with `kind=implement`,
the target `repo` and `base`, and `task`, `item` and `pool` (for example,
`say hello`, `1` and `trial`). Check should admit one scripted patch and
draft request. With the separate [publisher](dispatch.md#forgejo-trial-publisher)
on Forgejo 17 or later, its job log links the draft pull request. Without it,
read the check log; it doesn't open a pull request or upload an artifact. The trial has
run in a disposable loopback fixture, not on a live HTTPS Actions runner.

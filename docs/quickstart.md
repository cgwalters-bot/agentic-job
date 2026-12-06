# Quickstart

> This text is LLM generated.

Run a coding agent on an issue in your repository and review the draft pull
request it proposes. Start with [GitHub](#github) for a model-backed run.
[GitLab](#gitlab) and [Forgejo](#forgejo) have deterministic trials only.

## GitHub

### Add the workflow

Use a public repository you own with Actions enabled. For the register and
agent jobs, provision a dedicated pool of fresh, single-job Ubuntu 26.04
x86-64 runners already on the inference broker's tailnet. Match the
GitHub-hosted image's tools, including `jq`, `gh`, Python 3 and noninteractive
`sudo`; the shipped config targets that image's services and sockets. If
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
      agent-runner: '["self-hosted", "agent-tailnet"]'
      apply-environment: agent-apply
      agent: claude
      inference-url: ${{ vars.INFERENCE_URL }}
      inference-audience: ${{ vars.INFERENCE_AUDIENCE }}
      max-requests: "150"
```

Create `.github/agentic-job/allow.toml` with your repository in `repos`. If
your default branch isn't `main`, change `bases` and add
`base: YOUR_DEFAULT_BRANCH` under `with:` above.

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

Set `INFERENCE_URL` to the trusted broker's HTTP origin on the encrypted
tailnet, using its literal tailnet IPv4 address and port (for example,
`http://100.64.0.1:18080`), and set `INFERENCE_AUDIENCE` to its OIDC audience.
Both the register and agent jobs use `agent-runner`, so every runner in that
pool must already be able to reach that origin. Use only a trusted tailnet
and restrict the runners' tailnet access to the broker. Do not leave a join
credential on the runner or use a tailnet DNS resolver for host setup.

Configuration automatically [adds that exact address and port to `egress.direct`](workflow.md#broker-configuration-for-custom-callers).
Registration, model requests and run cleanup all reach the same broker;
after lockdown the direct route keeps its traffic out of the HTTPS proxy
without turning off the write policy for other destinations. This recipe
does not cover a public broker.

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

Land both files on your default branch. From your repository's checkout,
with `gh` authenticated, replace `123` with an open issue number and give the
agent a small task. The issue number links the result; `task` supplies the
instructions.

```sh
gh workflow run agent.yml -f issue=123 -f task='Fix the README typo described in issue #123 and propose a draft pull request.'
```

Open the returned run URL. If `gh` doesn't print one, find your dispatch
under the **agent** workflow in Actions by your account and dispatch time.
If `agent-apply` requires approval, approve the waiting job. When check
admits the agent's proposal, find the draft pull request in `applied.json` in
the run's `applied` artifact and review the diff. See [what a run leaves](workflow.md#what-a-run-leaves)
and [deployment evidence](workflow.md#what-has-run-and-what-has-not).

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

GitLab has no supported inference registration, so this pipeline runs no
agent. Use a public `GROUP/PROJECT` and an open issue. On the protected
default branch, install the [bounds](gitlab.md#bounds) and
[pipeline](gitlab.md#minimal-deterministic-pipeline) with a
[verified release pin](gitlab.md#pinned-release-binaries) and your issue IID.
Set up the [isolated runners](gitlab.md#minimal-deterministic-pipeline) and
the apply-only [bot token](gitlab.md#publisher-secrets-and-lifecycle). Limit
pipeline-variable overrides to trusted operators so dispatch cannot change
the pin or redirect apply.

Select **Run pipeline** on the protected default branch. The example should
leave `checked/report.json` and post one fixed issue note, not a merge request.
It is checked locally, not verified on a live runner. The separate
[publication fixture](gitlab.md#publication-fixture) exercises draft merge requests.

## Forgejo

Forgejo has no supported model-backed runner path. In a dedicated Actions
dispatch repository, copy the reviewed [trial workflow](../workflow/forgejo/dispatch.yml)
to `.forgejo/workflows/dispatch.yml` on the protected default branch. Follow
the [trial settings](dispatch.md#forgejo-actions-caller) for the isolated
runner, runner-owned bounds and separate public target and bot fork. Choose
Linux x86-64 for the stock download, or use an image with a compatible
`agentic-job` on `PATH`. The job images need [coreutils and the other trial
tools](dispatch.md#forgejo-trial-job-image). Do not give the dispatch repository
or its runners a publishing token.

In Actions, dispatch `dispatch` on the default branch with `kind=implement`,
the target `repo` and `base`, and `task`, `item` and `pool` (for example,
`say hello`, `1` and `trial`). Check should admit one scripted patch and
draft request. With the separate [publisher](dispatch.md#forgejo-trial-publisher)
on Forgejo 17 or later, its job log links the draft pull request. Without it,
read the check log; it doesn't open a pull request or upload an artifact. The trial has
run in a disposable loopback fixture, not on a live HTTPS Actions runner.

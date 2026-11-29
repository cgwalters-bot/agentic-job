# Dispatch an operator task

> This text is LLM generated.

Dispatch a task against an existing issue or code change. The caller's
[bounds](safe-outputs.md#the-bounds-and-the-policy), not task text, authorize outputs.
When writing a task or standing prompt, don't restate the bounds (including
allowed output types or counts): that text can drift. Instead, tell the agent
to list its safe-output tools with `agentic-job handback guide`; the harness
filters the list to what the bounds allow.

| Forge | How to start | What to expect |
| --- | --- | --- |
| GitHub | [Run the dispatch workflow](#run-the-dispatch-workflow) from Actions or `gh`. | Scripted by default; supports real agents and publication. |
| GitLab | [Run the deterministic pipeline](quickstart.md#gitlab) on the protected default branch. | Posts a fixed issue note without an agent. |
| Forgejo | [Run the Actions trial](#forgejo-actions-caller) on the default branch. | Checks a scripted patch; no agent or publication. |

## Run the dispatch workflow

On GitHub, use **Actions → dispatch → Run workflow** on the default
branch (other refs are refused), or run this from the caller checkout:

```sh
gh workflow run dispatch.yml -f repo=OWNER/REPO -f item=1 \
  -f kind=triage -f task='Summarize the next step on this issue'
```

If not installed, copy [dispatch.yml](../.github/workflows/dispatch.yml) and
[dispatch.toml](../.github/agentic-job/dispatch.toml) to the same paths in
your caller repository. In the workflow, set `jobs.run.uses` to
`SOURCE_OWNER/agentic-job/.github/workflows/agentic-job.yml@COMMIT` and set
the `target` checkout's `repository` and `ref` to `SOURCE_OWNER/agentic-job`
and that same full, reviewed commit SHA. In the bounds, set `repos` to your
exact public target repository, with `main` as the base. Commit the files
to the protected default branch and allow the pinned workflows and actions.

For the trial, leave variables unset and choose an issue in the caller
repository. The script ignores `task` and posts a canned comment, with no
inference or additional secret.

### Inputs

| Input | Value |
| --- | --- |
| `repo`, `item`, `task` | Public `OWNER/REPO`, positive item number, public task text. |
| `kind` | Profile below. |
| `item-repo` | Allowlisted `OWNER/TRACKER` for implement, triage or research. Comments follow the item; changes target `repo`. |
| `base` | Implement only: [stack on `pr:N`](#stack-an-implement-run); otherwise `main`. |
| `status-comment` | Reuse the status account's comment on this item by ID. |
| `status-comment-mode` | `edit` (default) reuses one status; `add` posts one per run. |
| `session`, `idle-minutes`, `runner` | [Session and runner selection](#start-a-session-on-a-chosen-runner). |

### Choose a profile

| `kind` | Item | Checked result, subject to bounds |
| --- | --- | --- |
| `triage` | Issue | One comment; real runs may also close up to 30 target issues with reasons. |
| `research` | Issue or pull request | One comment; no patch, verdict or pull request head checkout. |
| `implement` | Issue | One draft pull request, or one comment for a comment-only task. The scripted change adds `DISPATCH-TRIAL.md`. |
| `review` | Open pull request against the configured base | [Verdict](review.md#the-verdict) on the pinned head (including forks) or no publication; may add one bounded label. Not merge approval. |
| `fix` | Open pull request | Pushes to the authorized head branch; redispatch if it moves. Off by default; enable `push_to_pull_request_branch` with branch globs in the [bounds](safe-outputs.md#pushing-to-a-pull-requests-branch). |

For implement, fix or a cross-repository dispatch, set `APPLY_ENVIRONMENT`
to an environment restricted to the protected default branch and store
[`SAFE_OUTPUTS_PAT`](workflow.md#the-apply-job-and-its-token) there for a
dedicated publishing account. This includes manual runs using `fake`, not
CI's `scripted: true`, which supplies neither the environment nor the token.
Reusable callers forward the secret by name, never with `secrets: inherit`.
Implement normally uses the account's fork; branches in a target it owns
need [explicit acceptance](workflow.md#a-repository-the-applying-account-owns).

### Find the result

The run summary shows the result link (`result-url`) or no-write reason.
`missing_data` with no change and at most a `noop` sets `blocked: true`
without failing; other combinations fail. Ordinary status comments are for
same-repository non-review runs; blocked reasons can also be posted elsewhere
with the publication token.

A draft adds `Closes #N` for an issue in the receiving repository or
`Refs OWNER/REPO#N` for an issue elsewhere. For partial work in the same
repository, start a PR body line with `Part of #N` or `Refs #N` instead.
To batch issues, put the primary issue in `item` and name the rest in `task`.

For matching `kind`, `repo`, `item-repo` and `item`, a new dispatch replaces
the waiting run, not the active one.

### Stack an implement run

Set `base=pr:N` for an open pull request into the target's default branch.
Set `AGENTIC_JOB_STACK_AUTHOR` to the bot login to exclude other authors.
Allow the head branch in `bases`; for the bot's public fork, also include
`create_pull_request` in `native_handlers`. The draft targets the head in
its repository (the bot's fork or the target), leaving the lower PR alone.

## Switch to a real agent

Set these GitHub repository variables on the caller, not in the dispatch:

| Variable | Value |
| --- | --- |
| `AGENT`, `AGENT_MODEL` | `opencode`, `claude` or `vibe`, and a model supported by the agent and broker. |
| `AGENT_RUNNER`, `AGENT_CONFIG` | Disposable runner labels as JSON and an optional runner TOML path (defaults to pinned hosted config). |
| `AGENT_CONFIG_REPO`, `AGENT_CONFIG_PATH` | Optional public repository and directory for opencode or Vibe configuration, not runner TOML. |
| `INFERENCE_URL`, `INFERENCE_AUDIENCE` | Reachable broker URL and its configured GitHub OIDC audience. No provider API key on the runner. |
| `RUNNER_GATE` | `true` (in any case) to start the agent only through the [launch gate](secure-host.md#the-runner-only-launch-gate), without the job's read token. No hosted runner passes it yet. |

Confirm [broker admission](inference.md#which-workflows-a-broker-admits),
budgets and reachability from registration and agent jobs. For private
network access, you may need to [compose your own job](workflow.md#the-pieces-and-an-agent-job-of-your-own).

## Start a session on a chosen runner

Set `session=true` to [keep the agent available](interactive.md) after its
first turn. `idle-minutes` defaults to 10, maximum 60. No scripted runs or
reviews. Check and apply wait for the session to end.

Set `runner` to a name in the caller's `AGENT_RUNNERS` JSON map, for example
`{"isolated":{"runs-on":["self-hosted","isolated"],"config":".github/agentic-job/session.toml"}}`.
Names prevent tasks from choosing labels or paths outside that map. Omit
`runner` for the defaults. For sessions, use a runner already on the tailnet
and a `[session]` configuration that admits the operator.

## Giving runs a toolchain

In the runner TOML (`AGENT_CONFIG` or the named runner's `config`), set
`[setup]` `packages` for all targets. `[setup.repo-packages]` adds packages
by `OWNER/REPO`, with an optional `default` fallback. Only trusted caller
configuration can choose what is installed as root. To replace removed
`[setup.tools]`, use distribution packages or adapt the caller to pass the
reusable workflow's unprivileged `setup` input.

### Capability preflight

On a disposable runner, opt in with `[preflight]` to require `vcpus`,
`memory-gib`, `disk-gib`, `kvm` or `libvirt = "session"`. Missing capabilities
fail the agent job before the task starts. KVM requires a working hardware
guest; there is no software fallback. See the [CLI reference](interface.md).

## External runs

The shipped dispatcher does not orchestrate separate runs. These opt-in
interfaces are for custom callers.

### Match the external run

Keep the dispatch record on the trusted caller. Match exactly one producer
attempt before fetching its raw hand-back. A digest verifies the downloaded
bytes, not who produced them or whether tests ran. Re-check the raw files
under caller bounds; never execute them as code.

### Binary correlation interface

| Forge | Available interfaces |
| --- | --- |
| GitHub | `external-fetch` verifies a caller-owned record and writes a receipt for one draft implement result. |
| GitLab | `external-fetch --forge gitlab` and receipt checking are available; `external-release` and apply take GitLab receipts only with the caller's `detect --result` file. See the [caller spec](../specs/gitlab-caller.md#detection-result). |

On GitHub, compose the same-pinned policy, check and apply workflows:

1. Pass the receipt JSON to policy as `external-receipt`, with `output-repo`
   equal to `repo` and `issue` equal to the recorded item number.
2. Upload only the extracted raw files in the trusted caller run. Pass
   policy's outputs and the new upload's `safe-outputs-artifact-id` and
   `safe-outputs-artifact-digest` to check.
3. Set `AGENTIC_JOB_DETECT_MODEL`: apply requires successful detection in
   the caller. Give apply `policy: ${{ toJSON(needs.policy.outputs) }}` and
   `check: ${{ toJSON(needs.check) }}` (including the job result). Keep
   publishing credentials off producer runners.

See the [external run module](../crates/agentic-job/src/external.rs)
for the record and receipt formats.

### Resources, lifetime and cleanup

Set a deadline and destroy each disposable host and its guests on success,
failure and cancellation. Fetch and check do not manage their lifecycle.

### Repeated-test evidence and acceptance

Opt in to [repeated-test evidence](safe-outputs.md#repeated-test-evidence)
to bind accepted attempts and logs to the patch. Include failures and skips.
Validation is not proof a test ran, and missing evidence does not block a draft.

## Forgejo Actions caller

Use the [scripted Forgejo trial](quickstart.md#forgejo) with a dispatch repository
distinct from both the public target and publisher's fork. Do not put a
publishing token on any runner available to the dispatch repository: the
automatic job token already has write access to that repository.

### Scripted Forgejo trial

| Repository variable | Value |
| --- | --- |
| `TRIAL_SCRIPTED` | `true`; accepts only `implement` on the default branch. |
| `TRIAL_RUNNER` | JSON labels for a trusted, isolated runner with the [trial job image prerequisites](#forgejo-trial-job-image). |
| `TRIAL_FORGEJO_URL` | Forgejo instance URL. |
| `AGENT_BOUNDS` | Absolute path to the [runner-owned bounds file](#forgejo-trial-bounds), not writable by jobs. The runner may also [pin its digest](#bounds-the-runner-pins). |

Example bounds for a public HTTPS target (replace the host, repository,
base and fork with your own):

```toml
hosts = ["forge.example.org"]
repos = ["example-org/target"]
bases = ["main"]
max_outputs = 1
max_patch_bytes = 65536
max_patch_files = 1

[forgejo]
push_repo = "example-bot/target"

[forgejo.outputs]
create_pull_request = { max = 1 }
```

Success means the one-file patch and draft request passed check, not that
a pull request was opened.

#### Forgejo trial bounds

Replace the host, repository, base and fork with your own values. Keep the
one-file and one-output limits for this trial. This example sets an explicit
byte limit. Omitting `max_patch_bytes` leaves it to the organization bounds
and artifact ceilings, as described in [configuration files](stable-interfaces.md#configuration-files).

```toml
hosts = ["forge.example"]
repos = ["example/target"]
bases = ["main"]
max_outputs = 1
max_patch_bytes = 65536
max_patch_files = 1

[forgejo]
push_repo = "bot/target"

[forgejo.outputs]
create_pull_request = { max = 1 }
```

#### Forgejo trial job image

Put a pinned `agentic-job` binary compatible with your runner-owned bounds
file on the job's `PATH` when preparing the image. The workflow uses that
binary without downloading a replacement. The image also needs Bash, Git
and `jq`; install `jq` from the image's package repository if it is missing.

#### Retained Forgejo evidence

Runner files disappear when the job ends, and an upload action would run
with Forgejo's automatic token, which can write to the dispatch repository.
The trial therefore keeps evidence only where the runner operator says:
set `AGENT_RETAIN_DIR` under `runner.envs` to an absolute directory the job
can write to and that outlives it, such as a host directory mounted into
job containers with `container.options` (an `emptyDir` does not outlive
the pod). Unset, nothing is retained. Only after a successful check, the
job creates `run-RUNID` there holding only `report.json` and the staged
`aw-agent-run-RUNID.patch`, byte for byte; the patch's SHA-256 matches
the one the check step logged. It refuses an existing `run-RUNID`, so a
re-run of the same run fails that step and keeps the first run's evidence.

Every job on the runner can read and change the directory, so retained
files are only as trustworthy as those jobs: use a runner dedicated to the
trial, keep the directory from other users on the host, and compare a
retained patch's SHA-256 with the check log before relying on it.

This configuration is untested; the runner may also need the host path
in `container.valid_volumes`:

```yaml
runner:
  envs:
    AGENT_RETAIN_DIR: /retained
container:
  options: "-v /srv/agentic-job/retained:/retained"
```

## Bounds the runner pins

The bounds limit what a run may ask for, so a job must not be able to
choose them. A persistent runner keeps the file on its host, owned by
another user and read-only to jobs, and passes its absolute path.

An ephemeral job container, such as a one-job Kubernetes pod, mounts nothing
from the runner, and admission policy may allow only an `emptyDir` volume.
There, bake the bounds into the job image at an absolute path and pass that
path. `policy` given `--allow-sha256 HEX` beside `--allow FILE` refuses any
file whose SHA-256 (as `sha256sum` prints it) differs, so neither a job nor
a repository variable naming another path can substitute other bounds.
Set the digest in the runner's own configuration, never in a
repository variable or secret that a job's token or a repository admin can
change: on GitHub, an environment variable of the self-hosted runner
service; on GitLab, the runner's `environment` setting in `config.toml`; on
Forgejo, `runner.envs` in the runner's configuration file, which Forgejo
Runner copies into each job's environment (a variable set only on the
runner process or pod is not). For the [Forgejo trial](#scripted-forgejo-trial)
with an image that holds the bounds at `/etc/agentic-job/bounds.toml`, set
`AGENT_BOUNDS` to that path, `TRIAL_RUNNER` to `["agentic-job"]`, and
configure the runner with the image pinned by digest, since it also
supplies the `agentic-job` that checks the pin:

```yaml
runner:
  labels:
    - "agentic-job:docker://registry.example/agentic-job-trial@sha256:<image digest>"
  envs:
    AGENT_BOUNDS_SHA256: <sha256sum of /etc/agentic-job/bounds.toml>
```

The caller's workflow, on the protected default branch, passes that
variable as `--allow-sha256`; the [Forgejo trial](../workflow/forgejo/dispatch.yml)
does when it is set, and other callers of `policy` need the same flag.
A runner without the variable runs unpinned, so set it on every runner the
workflow's labels can select. A changed bounds file then needs a new digest
from the runner's operator, not just a push.

The trial does not fetch bounds: `AGENT_BOUNDS` is always a path, since
a repository-chosen URL would make the runner send requests on its
network whatever the digest says. `--allow-sha256` is off unless given
and checks only `--allow`; `--org-allow` can only narrow what `--allow`
admits.

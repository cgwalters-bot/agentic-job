# GitLab CI caller: record, artifact identity and execution hosts

> This text is LLM generated.

**Status: fetch and release built; only fetch and check run live.** Part of
[#3406](https://github.com/cgwalters-forge/agentic-job/issues/3406).
`external-fetch --forge gitlab` ([gitlab.rs](../crates/agentic-job/src/external/gitlab.rs))
implements the record, the re-derivation, the archive identity and the
receipt, and policy and check take its receipt; offline API fixtures cover
the [Acceptance](#acceptance) refusals. `external-release` and apply take
a GitLab receipt only with the caller's [detection result](#detection-result),
which no live detect job can produce yet, since GitLab has no broker
registration for `detect`. The [guide](../docs/gitlab.md#cross-pipeline-producer-metadata)
has the producer write `CI_PIPELINE_ID` as its `run`'s `--meta`
`run_id`, which names the branch; `run` itself does not check it,
the caller's release gate does. The Testing Farm launcher
([testing_farm.rs](../crates/agentic-job/src/testing_farm.rs)) is tested
against offline fixtures only. Only fetch and check run against a live
GitLab, the disposable one in CI's `gitlab` job ([Acceptance](#acceptance));
detection, release, apply and Testing Farm have not. GitLab facts are from GitLab's
[jobs](https://docs.gitlab.com/api/jobs/),
[pipelines](https://docs.gitlab.com/api/pipelines/) and
[job artifacts](https://docs.gitlab.com/api/job_artifacts/) API pages and
Testing Farm's [request page](https://docs.testing-farm.io/Testing%20Farm/0.1/test-request.html),
as read on 13 November 2026. Beyond what fetch and check use, they are
not verified against a live instance.

## The gap

The [external-fetch contract](../docs/dispatch.md#binary-correlation-interface)
stops an unrelated run, a second attempt or a substituted hand-back from
becoming publication authority. Its GitHub form knows the caller and the
producer only through GitHub Actions. The functions named here are in
[external.rs](../crates/agentic-job/src/external.rs); the GitLab forms of
the first three are `caller_env`, `pipeline` and `jobs` in
[gitlab.rs](../crates/agentic-job/src/external/gitlab.rs):

- `Record::caller_env` and `caller_policy` compare the record with
  `GITHUB_REPOSITORY`, `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`. Policy
  (through `admit`), check, `external-release` and apply call them.
- `identity` reads a workflow run's `path`, `head_sha`, `triggering_actor`,
  `run_attempt` and `referenced_workflows`.
- `artifacts` reads the jobs of attempt 1 and named artifacts carrying an
  API `digest`.
- The release check, `authorize`, which `release` calls for both forges,
  requires the branch `agent-run-RUN_ID`.

The [GitLab guide](../docs/gitlab.md) supports a same-pipeline,
deterministic producer whose artifacts reach check through `needs:`. That
path stays unchanged. This document adds the cross-pipeline case: a trusted
GitLab pipeline starts a producer pipeline, possibly in another project,
and publishes only what it re-checks itself.

## Roles

- The **caller pipeline** runs only trusted configuration from its
  project's protected default branch, on fresh runners tagged
  `agentic-job-trusted`, as the guide's jobs do
  ([prerequisites](../docs/gitlab.md#prerequisites-and-unsupported-cases)).
  Its dispatch, fetch, check, detect and apply jobs are separate jobs.
  Pipeline-variable overrides must be limited to trusted operators, as the
  [guide's pipeline](../docs/gitlab.md#minimal-deterministic-pipeline)
  requires. Pipeline variables override YAML variables, so whoever can set
  them chooses the binary that runs beside the publisher token.
- The **producer pipeline** runs the producer on a producer runner, or later
  on a Testing Farm guest ([below](#testing-farm-as-a-later-layer)). It holds
  no publisher, read-API or provisioning credential that the producer can
  reach. Until the agent can run on GitLab at all ([out of scope](#out-of-scope)),
  only a deterministic producer can use this path.
- The **guest** is the machine the agent's code runs on. Nothing it writes
  is authority. Only bytes fetched by job ID and re-checked are used.

## The caller-owned record

A dispatch job in the caller pipeline creates the producer pipeline with
`POST /projects/:id/pipeline` and immediately writes the record. The record
is uploaded only as that job's artifact, for later caller jobs, and never
goes to the producer. GitLab's create call returns the pipeline's `id`, so
the record always names it. GitHub's `dispatch_id`, run-name matching and
ten-minute appearance window (`matched` in [external.rs](../crates/agentic-job/src/external.rs))
have no counterpart. They exist only because a `workflow_dispatch` might not
return its run.

The record has exactly these fields, with the same strict JSON, 64 KiB
limit and `deny_unknown_fields` as `Record`
([external.rs](../crates/agentic-job/src/external.rs)); the GitLab form is
`Record` in [gitlab.rs](../crates/agentic-job/src/external/gitlab.rs):

- `forge`: exactly `gitlab`; `server`: the instance's HTTPS URL, equal to
  the caller's `CI_SERVER_URL`. Caller and producer use the same instance.
- `caller_project`, positive `caller_project_id`, `caller_pipeline_id`
  and `caller_job_id`: the caller pipeline and the job that wrote the record.
- `profile_commit`, `kind` (exactly `implement`), `target_repository`,
  `target_branch`, `base_commit` and positive `item`: unchanged from the
  GitHub record. `target_repository` is a GitLab path, nested groups
  included.
- `project`, positive `project_id`: the producer project. It must be a separate
  project from the caller's unless the publisher credential is kept outside
  project variables
  ([mapping from the GitHub contract](#mapping-from-the-github-contract)).
- `reference` and `commit`: the producer pipeline's branch and full SHA.
- `ci_config_path`: the producer project's CI configuration path as
  reviewed. An empty string means GitLab's default `.gitlab-ci.yml`, which
  the API may report as `null` or `""`. Otherwise it must be a file in the
  producer repository: a path with `@`, which GitLab reads from another
  project's ref, or a URL is refused.
- `pipeline_id`: the ID the create call returned.
- `user_id`: the numeric GitLab user of the dispatch credential.
- `variables`: the exact pipeline variables passed at creation, as
  `{key: value}`. Among them, `AGENTIC_JOB_RELEASE` and
  `AGENTIC_JOB_SHA256` name the producer's agentic-job binary.
- `agentic_job`: the full commit the release tag resolved to when its
  attestation was verified
  ([pinned release binaries](../docs/gitlab.md#pinned-release-binaries)).
  GitLab has no counterpart to `referenced_workflows`, so nothing checks
  this field against the run. It is the caller's evidence, named in the
  draft.
- `agent_job`, `check_job` and `detect_job`: distinct, exact job names in
  the producer's configuration at `commit`.
- `dispatched_at` and `deadline`: RFC3339. The lifetime is at most 330
  minutes, as `MAX_LIFETIME_SECONDS` already bounds
  ([external.rs](../crates/agentic-job/src/external.rs)). It must also
  fit the fetch job's own `timeout`.

```json
{
  "forge": "gitlab",
  "server": "https://gitlab.example.com",
  "caller_project": "group/caller",
  "caller_project_id": 11,
  "caller_pipeline_id": 5001,
  "caller_job_id": 90001,
  "profile_commit": "1111111111111111111111111111111111111111",
  "kind": "implement",
  "target_repository": "group/project",
  "target_branch": "main",
  "base_commit": "2222222222222222222222222222222222222222",
  "item": 7,
  "project": "group/producer",
  "project_id": 12,
  "reference": "main",
  "commit": "3333333333333333333333333333333333333333",
  "ci_config_path": "",
  "pipeline_id": 5002,
  "user_id": 42,
  "variables": {
    "AGENTIC_JOB_RELEASE": "v0.6.13",
    "AGENTIC_JOB_SHA256": "4444444444444444444444444444444444444444444444444444444444444444",
    "AGENT_ISSUE_IID": "7"
  },
  "agentic_job": "5555555555555555555555555555555555555555",
  "agent_job": "agent",
  "check_job": "check",
  "detect_job": "detect",
  "dispatched_at": "2026-11-13T10:00:00Z",
  "deadline": "2026-11-13T15:30:00Z"
}
```

Its `dispatched_at` and `deadline` are illustrative, and fetch refuses a
deadline that has passed: a real record sets `dispatched_at` from the time
the dispatch job dispatches the producer, and `deadline` to a future time
within the 330-minute lifetime and the fetch job's `timeout`. Capture
`dispatched_at` immediately before the create-pipeline request: a time
taken after a slow response can fall more than the 2-minute margin after
the pipeline's `created_at`, and fetch then refuses the pipeline.

### Re-deriving the record from the API

The fetch job holds only a read token for the producer project. It takes
nothing from the producer's artifacts or logs except the agent job's
archive. Before downloading, it checks the record's caller and producer
fields against GitLab. The target fields (`profile_commit`, `target_*`,
`base_commit`, `item`) are the caller's own, which policy and
`external-release` apply as on GitHub.

1. **Caller.** `CI_SERVER_URL`, `CI_PROJECT_ID` and `CI_PIPELINE_ID` equal
   the record's. This replaces the `GITHUB_*` comparison. GitLab has no
   pipeline attempt: retrying a job keeps the pipeline ID, and a new
   pipeline gets a new one. So later caller jobs in the same pipeline may
   reuse the record, as apply-only retries do on GitHub, and another
   pipeline cannot. The caller pipeline's job list, `include_retried`, must
   hold `caller_job_id` as the only job of its name. Threat: a retried
   dispatch job creates a second producer pipeline with a fresh record, and
   GitLab apply has no re-run guard to stop a second draft. GitHub's
   `caller_attempt` stops the same thing.
2. **Project.** `GET /projects/:id` returns `project_id` with
   `path_with_namespace` equal to `project`, and `ci_config_path` equal to
   the record's, null or empty for the default. GitLab omits the key for a
   reader without `read_code`, and an omitted key is refused. Threat: a Maintainer points the project's CI configuration
   at a file in another project or on a moving ref, so `commit` no longer
   pins the jobs that ran. A record naming such a path is refused before
   any request, since writers to that ref could change the jobs without
   changing the setting. This reads the setting at fetch time, and GitLab
   does not report which configuration a pipeline was created from. The
   jobs are pinned by `commit` only when the reviewed configuration
   includes nothing but local files and full-SHA project refs. The producer
   project's Maintainers are trusted not to change the setting between
   dispatch and fetch, and to keep project, group and instance CI/CD
   variables in order. Neither shows in this API.
3. **Pipeline.** `GET /projects/:id/pipelines/:pipeline_id` has
   `project_id`, `sha` equal to `commit`, `ref` equal to `reference` with
   `tag` false, since a same-named tag can run other CI rules, `source` `api`, `user.id` equal to `user_id`, and `created_at` no
   earlier than 2 minutes before `dispatched_at`. That is the same
   clock-skew margin `identity` allows
   ([external.rs](../crates/agentic-job/src/external.rs)). Its
   `yaml_errors` are empty, and it is `success` before the deadline.
4. **Variables.** `GET /projects/:id/pipelines/:pipeline_id/variables`
   equals `variables` exactly: the same keys, values and `env_var` type, and
   nothing more. GitLab sets these only at creation, so the check confirms
   that the pipeline is the one the dispatch job described. Threat: the
   dispatch step, or a GitLab feature that adds pipeline variables, ran the
   pipeline with a binary pin or task other than the reviewed one. The
   reviewed configuration at `commit` downloads `AGENTIC_JOB_RELEASE` and
   checks it against `AGENTIC_JOB_SHA256`, as the guide does. `spec:inputs`
   are not in this list, so the producer configuration must take none.
5. **Jobs and attempts.** List
   `GET /projects/:id/pipelines/:pipeline_id/jobs?include_retried=true`,
   with the existing page bounds
   (`pages` in [external.rs](../crates/agentic-job/src/external.rs)). There
   must be exactly one job named `agent_job`, one named `check_job` and one
   named `detect_job`. Each must be `success`, with `pipeline.id`,
   `pipeline.sha` and `pipeline.ref` equal to the record's, `user.id` equal
   to `user_id`, and `erased_at` null. GitLab has no attempt number. A
   retried job is a second job of the same name, so "exactly one, including
   retried" is the GitLab form of `run_attempt == 1`. The per-job user
   check stops a manual job that another user played, possibly with job
   variables the pipeline list does not show.

The fetch repeats steps 2–5 after the download, as `fetch` re-lists before
release ([external.rs](../crates/agentic-job/src/external.rs)).
Any HTTP failure, pagination overflow or mismatch refuses, and no receipt is
written.

## Artifact identity

GitLab has no artifact ID and publishes no artifact digest. A job's archive
is addressed by its job ID (`GET /projects/:id/jobs/:job_id/artifacts`).
The job listing gives only `artifacts_file.filename` and `size`. So:

- The raw hand-back is the archive of the one `agent_job` job, by its ID.
  The `check_job` and `detect_job` successes are early filters only, as on
  GitHub ([external run module](../crates/agentic-job/src/external.rs)).
  Their archives are never downloaded.
- The fetch downloads the archive under the existing bounds: at most
  128 MiB, the central-directory and flat-file checks, no restored modes
  (`MAX_ARCHIVE` and `members` in
  [external.rs](../crates/agentic-job/src/external.rs)). Its
  length must equal the listed `size`. It hashes the bytes itself, and
  never sends the read token to a redirect target (`Api::download` there).
- The receipt holds the record, `agent_job_id`, `check_job_id`,
  `detect_job_id` and `raw` as `{size, digest}`, where `digest` is
  `sha256:HEX` of the downloaded bytes, and the GitHub receipt's `files`
  manifest of the extracted files, which check binds the outputs to.

The digest does not prove provenance. On GitHub, the digest comes from the
same API that serves the bytes, so it protects only the transfer
([matching the external run](../docs/dispatch.md#match-the-external-run)).
On GitLab, the fetcher computes it, so it only records what the
fetcher received. It lets later caller jobs and the draft name exactly those
bytes. In both cases the archive was uploaded by the runner that ran the
agent job, so the agent could have written any content there. Provenance
rests on the job being the only one with its name in a pipeline whose
project, configuration, commit, user and variables the record fixed. Even
then, the content is untrusted data that the caller's own check reads.

## Where re-check and apply run

Only caller jobs, on caller runners, under the caller's bounds:

1. **Fetch** writes the receipt and the extracted raw files as its own
   artifact. Like `external-fetch` today, it writes no policy or command.
2. **Policy**: each later job that needs it compiles the caller's bounds
   with fetch's receipt through `--external-receipt`, outside its artifact
   workspace, as the [guide's jobs](../docs/gitlab.md#minimal-deterministic-pipeline)
   do; no artifact supplies the policy. `TARGET` is the receipt's target
   project, and `--output-repo` must name it. The receipt narrows only as
   it does on GitHub: `implement` only, the exact target and base, no direct
   push or secondary target, and drafts only
   ([policy.rs](../crates/agentic-job/src/policy.rs), after
   `external::admit`; `target` in
   [external.rs](../crates/agentic-job/src/external.rs)).
3. **Check** collects and checks the fetched files with the ordinary
   patch, protected-path and size checks, and stages the patch it verified.
4. **Detect** runs the caller's own threat detection and keeps
   `detection.json` as its artifact ([detection result](#detection-result)).
   Its `--checked` directory is check's artifact: `report.json`, any staged
   patch, and the collected requests as `agent_output.json`, so check
   collects into `checked/`.
5. **Apply** takes check's and detect's artifacts through `needs:`
   and runs `external-release` before any write (`release` in
   [external.rs](../crates/agentic-job/src/external.rs)). That
   gate holds the checked patch to `base_commit` and its branch to
   `agent-run-PIPELINE_ID`, the producer pipeline's ID. The producer gives
   `run` that ID as `--meta`'s `run_id`, written from `CI_PIPELINE_ID`;
   a retried job keeps the ID, but fetch refuses a retried `agent_job`.
   Then `apply` opens the merge request, with `FORK` matching the caller's
   `[gitlab] push_repo` in bounds. Apply checks the detection result again
   and refuses the policy in another caller pipeline before reading any
   credential. It also refuses a staged patch whose bytes differ from the
   receipt's digest. A draft merge request is a `Draft:` title
   ([publishing to GitLab](../docs/safe-outputs.md#publishing-to-gitlab)).
   The publisher token is scoped to apply's environment
   ([secrets](../docs/gitlab.md#publisher-secrets-and-lifecycle)).

The guide's pipeline is comment-only, and its
[bounds](../docs/gitlab.md#bounds) admit no draft. The policy command
below, with its receipt and output-repository flags kept but the guide's
bounds and its `--outputs` and `--max-outputs` values substituted, refuses
them as not `one draft-only GitLab implement target`. This one-draft merge
request example needs its own caller-owned bounds instead, granting only one
`create_pull_request` with the patch budgets and the fork, saved as
`$AJ/bounds.toml`:

```toml
hosts = ["gitlab.example.com"]
repos = ["group/project"]
bases = ["main"]
max_outputs = 1
max_patch_bytes = 1048576
max_patch_files = 50

[gitlab]
push_repo = "agentic-bot/project"

[gitlab.outputs]
create_pull_request = { max = 1 }
```

`$AJ` also holds a verified binary that supports `check --stage`; the
guide's literal pin predates it, so choose a newer release and verify it
as there (the paragraph after the
[guide's pipeline](../docs/gitlab.md#minimal-deterministic-pipeline);
[pinned release binaries](../docs/gitlab.md#pinned-release-binaries)).
v0.6.19 is known to work for the policy, collect and staged check steps
below: its manifest and binary were verified that way, and those commands ran
with it. It is not necessarily the earliest such release, and that run
did not publish a merge request.

The commands, one group per job, with every required flag. They are not a
pipeline: the jobs' `needs:`, artifacts, tags and environments follow the
[guide's pipeline](../docs/gitlab.md#minimal-deterministic-pipeline).
`record.json` is the dispatch job's artifact, and fetch's `raw/` and
`receipt.json` reach
check and apply through `needs:`. `TARGET`, `BASE` and `FORK` are the
record's `target_repository`, its `target_branch` and the bounds'
`push_repo`; `detect.toml`, `task.md` and `MODEL` are the caller's detector
settings. The detect command cannot run yet: GitLab has no broker
registration for it
([prerequisites](../docs/gitlab.md#prerequisites-and-unsupported-cases)).

```sh
# fetch; GITLAB_READ_TOKEN in the environment. Archive, directory and
# receipt must not exist yet.
"$AJ/agentic-job" external-fetch --forge gitlab --record record.json \
  --archive raw.zip --outputs raw --receipt receipt.json
# policy: first in both check and apply
"$AJ/agentic-job" policy --allow "$AJ/bounds.toml" \
  --repo "$TARGET" --clone-url "$CI_SERVER_URL/$TARGET.git" --base "$BASE" \
  --kind branch --outputs create_pull_request --max-outputs 1 \
  --external-receipt receipt.json --output-repo "$TARGET" > "$AJ/policy.json"
# check: --stage takes an existing private directory
mkdir -m 700 checked
"$AJ/agentic-job" collect --policy "$AJ/policy.json" --outputs raw \
  --collected checked/agent_output.json
"$AJ/agentic-job" check --policy "$AJ/policy.json" --outputs raw \
  --collected checked/agent_output.json --report checked/report.json \
  --stage checked
# detect
"$AJ/agentic-job" detect --config detect.toml --task task.md \
  --checked checked --model "$MODEL" --result detection.json
# apply
"$AJ/agentic-job" external-release --policy "$AJ/policy.json" \
  --report checked/report.json --detection-file detection.json
"$AJ/agentic-job" apply --forge gitlab --server "$CI_SERVER_URL" \
  --repo "$TARGET" --push-repo "$FORK" --policy "$AJ/policy.json" \
  --checked checked --detection-file detection.json --run-url "$CI_PIPELINE_URL"
```

None of these jobs runs on the producer runner or a guest, and none runs
producer code. The producer's configuration may compose its own policy and
check. The caller never reads that output.

## Testing Farm as a later layer

This layer can follow only after the agent can run on a guest at all,
which is [out of scope](#out-of-scope). Then the producer's `agent_job`
launches the guest and runs no agent code itself:

- **Provisioning.** The launcher holds a Testing Farm API token. Its job
  environment scope keeps that token off other jobs. The launcher submits
  one request with the plan's repository and a full-SHA ref, a compose, and
  `settings.pipeline.timeout` within the job's minutes. The token never
  enters the request's environment or secrets, so it never reaches the
  guest, where a wrapper command line has exposed secrets before
  ([inference.md](../docs/inference.md#on-a-multi-user-guest)). Machine
  reservation is refused. Threat: a reserved guest keeps the agent's
  workspace reachable over SSH after the job.
- **Cancellation and destruction.** When the job is cancelled or times out,
  the launcher's `after_script` sends `DELETE /v0.1/requests/ID`. The
  request's pipeline timeout is the backstop. Testing Farm's request page
  does not document guest destruction, so it is an unverified prerequisite,
  as the job host's teardown is in
  [resources, lifetime and cleanup](../docs/dispatch.md#resources-lifetime-and-cleanup).
- **Result transport.** The launcher downloads only its request's
  hand-back from Testing Farm's artifact storage, under the archive bounds
  above, and uploads it as its job archive. It parses only the archive
  structure those bounds need, and never runs the content. A failed,
  cancelled or oversized result uploads nothing.

The layer changes only where the agent ran. The record, the
[re-derivation](#re-deriving-the-record-from-the-api) and the caller's jobs
stay the same. The Testing Farm request ID that the launcher reports is
evidence for the draft, not authority. Binding it would require the fetcher
to read the request from Testing Farm's API against a pinned plan ref. That
is a separate decision.

## Mapping from the GitHub contract

| GitHub (`external.rs`, `dispatch.md`) | GitLab |
| --- | --- |
| `repository`, `repository_id`, `reference`, `commit` | `project`, `project_id`, `reference`, `commit`: one-to-one |
| `triggering_actor_id` on the run | `user_id` on the pipeline **and on each job**, since another user can play a manual job |
| `check_job`, `detect_job` succeed | same, by job name; `agent_job` added because artifacts belong to jobs |
| page, archive, ZIP, timeout and redirect bounds | one-to-one |
| `--external-receipt` narrowing, `external-release` gate | one-to-one |
| `detection-result` job output, bound to the checked upload's digest | **new:** a `detect --result` file through `needs:`, bound to the caller pipeline and the checked `report.json`'s digest |
| lifetime at most 330 minutes | one-to-one; must also fit the fetch job's `timeout` |
| `GITHUB_REPOSITORY`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT` | `CI_SERVER_URL`, `CI_PROJECT_ID`, `CI_PIPELINE_ID`; **new:** the dispatch job `caller_job_id` not retried |
| `dispatch_id`, run-name match, `returned_run_id` optional | dropped: `pipeline_id` is always returned and recorded |
| `run_attempt == 1` | **new:** exactly one job per name with `include_retried` |
| `workflow` path and `referenced_workflows` pins | **new:** `ci_config_path` equal to the record's; `commit` pins the jobs only with local or full-SHA includes |
| profile `inputs` fixed by the map | **new:** exact pipeline `variables`, which carry the binary pin |
| artifact by name with API ID and digest | **new:** archive by job ID; fetcher-computed digest checked against API `size` |
| `agent-run-RUN_ID` | `agent-run-PIPELINE_ID` |
| `agentic-job-applied` names keyed to the caller run | **gap:** GitLab apply has no re-run guard. A retry may post again ([no deduplication markers](../docs/safe-outputs.md#neutral-inline-comments), [run summary](../docs/safe-outputs.md#publishing-to-gitlab)); for `implement`, the existing branch refuses a second push |

One mechanism carries this: `external-fetch --forge gitlab` takes the
record above, and the receipt carries `forge` so policy and release check
the caller with the matching variables. The GitLab path is opt-in, used
only when a caller passes `--forge gitlab`, and the GitHub path stays
unchanged. Fetch reads the read token from `GITLAB_READ_TOKEN`; it must
read both the caller's and the producer's pipelines and jobs. Its user's
role in the producer project must also grant the `read_code` permission,
without which GitLab withholds `ci_config_path`, and
`read_pipeline_variable`, which GitLab grants separately from reading
pipelines. These are role permissions, not token scopes: GitLab grants
`read_pipeline_variable` only to a Maintainer, or to the pipeline's
triggerer if they may also update it, so the token's user is a Reporter
on the caller project and a Maintainer on the producer project. A
Maintainer's `read_api` token can also read the producer project's CI/CD
variables, so that project holds none the caller's fetch job may not see.
Caller and producer must therefore be separate projects unless the
publisher credential is kept outside project variables, for example in an
external secret manager: in one project the read token's user would be a
Maintainer on the caller too, able to read the publisher token from its
variables. When the
instance's certificate is not publicly trusted, the caller's fetch job sets
`AGENTIC_JOB_GITLAB_CA_FILE` to a regular PEM file of its authorities; fetch then trusts
those alone, for the API and any storage redirect, and refuses a file
without one. Whoever sets the fetch job's variables already chooses its
server and token, so this adds no one who can redirect it. In the
checked policy, `external.gitlab` holds `server` and `caller_project_id`,
and `caller_repository`, `caller_run_id` and `caller_attempt` hold the
caller project path, its pipeline ID and 1.

### Detection result

GitLab has no job outputs, so the caller's detect job hands its result to
apply as a file. `detect --result FILE` writes, only after the detector
accepts the upload, `{"outcome": "success", "caller_pipeline_id": ID,
"report": "sha256:HEX"}`: `CI_PIPELINE_ID` and the digest of the checked
`report.json` it was given. `external-release --detection-file FILE` and
`apply --detection-file FILE` refuse a GitLab caller's policy without that
file, with any other outcome, for another caller pipeline, or for a report
other than the one they read. A failed or skipped detect writes no file,
so an optional `needs:` or `allow_failure` does not release either, as
long as the detect job keeps the default `artifacts: when: on_success`
and runs nothing after `detect` that could fail. The pipeline binding
stops a result from another pipeline whose report has the same bytes, a
`noop` for example. Apply checks the staged patch bytes against the
external receipt's digest, but the detection result binds only the
report, not the full upload as on GitHub. It does not prove that detect
saw the same patch bytes that apply will publish. Detect must take the
trusted check artifact through `needs:`, and apply must take that same
check artifact together with its matching detect artifact through `needs:`.
Do not let a retried check supply a different artifact after detect runs.
GitHub's `publish` and the standalone `safe-outputs` CLI take no result and
refuse every GitLab caller's policy, so leaving the gate out of the caller's
pipeline does not publish either.

## Out of scope

- **Inference credentials for guests.** `run --runner-home` refuses
  `inference.register = "api-key"` because the agent could read the key
  (`refuse_without_second_user` in
  [run/mod.rs](../crates/agentic-job/src/run/mod.rs),
  [inference.md](../docs/inference.md#a-provider-api-key)). GitLab has no
  supported broker registration
  ([gitlab.md](../docs/gitlab.md#prerequisites-and-unsupported-cases)).
  Changing that is the operator's threat-model decision, and nothing here
  depends on it or changes it.
- `fix`, secondary targets, a different output repository, and a producer
  on another GitLab instance.
- Record creation, the dispatch credential and its role, and Testing Farm
  admission. These belong to the caller, as on GitHub.

## Acceptance

Each refusal needs an offline API fixture, as
[tests/external.rs](../crates/agentic-job/tests/external.rs) has for
GitHub, and its positive control: one recorded pipeline whose jobs match
is released. Refuse a caller variable mismatch, a retried dispatch job,
another pipeline, a wrong
project ID or path, a changed `ci_config_path`, a wrong `sha`, `ref`,
`source` or user, a pipeline variable added, removed or changed, a retried,
erased, missing or failed `agent_job`, `check_job` or `detect_job`, an
expired archive, a size or digest mismatch, a result after the deadline, a hand-back on another
base or branch, and a detection result that is missing, failed, skipped,
another pipeline's or another report's. The fixtures are in
[gitlab/tests.rs](../crates/agentic-job/src/external/gitlab/tests.rs) and
[tests/external.rs](../crates/agentic-job/tests/external.rs). A digest
mismatch has no API to be caught against, since the fetcher computes the
digest; the listed `size` is the cross-check.

The live part runs against the disposable GitLab in CI's `gitlab` job
([tests/gitlab.rs](../crates/agentic-job/tests/gitlab.rs)). A shell runner
registered on that instance alone runs a deterministic producer whose
`agent` job archives the [guide's](../docs/gitlab.md#cross-pipeline-producer-metadata)
hand-back. The test writes the record for a real caller pipeline, fetches
with a non-admin reader's `read_api` token through a loopback HTTPS front, and checks the
fetched files under the receipt's policy. Once the agent job's archive is
deleted, fetch refuses. Live detection, release, apply and a Testing Farm
producer are not proven.

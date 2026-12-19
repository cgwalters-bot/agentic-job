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
| Forgejo | [Run the Actions trial](#forgejo-actions-caller) on the default branch. | Checks a scripted patch and, [if set up](#forgejo-trial-publisher), proposes it as a draft; no agent. |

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
and that same full, reviewed commit SHA. The copy's `target` job builds the
binary from that checkout, as its own identity names no release; the
pinned `run` call takes the release's prebuilt binaries when the commit is
a release's; for another commit, set `build-binary: true` on
`jobs.run.with` in the copy
([where the binary comes from](workflow.md#where-the-binary-comes-from)).
`build-binary` is an input for workflows that call dispatch.yml, not for a
manual start.
In the bounds, set `repos` to your
exact target repository, with `main` as the base. Commit the files
to the protected default branch and allow the pinned workflows and actions.
See the [repository visibility policy](private-repositories.md) for GitHub dispatches.

For the trial, leave variables unset and choose an issue in the caller
repository. The script ignores `task` and posts a canned comment, with no
inference or additional secret.

### Inputs

| Input | Value |
| --- | --- |
| `repo`, `item`, `task` | Target `OWNER/REPO`, positive item number, public task text. |
| `kind` | Profile below. |
| `item-repo` | Allowlisted `OWNER/TRACKER` for implement, triage or research. Comments follow the item; changes target `repo`. |
| `base` | Implement only: [stack on `pr:N`](#stack-an-implement-run); otherwise `main`. |
| `status-comment` | Reuse the status account's comment on this item by ID. |
| `status-comment-mode` | `edit` (default) reuses one status; `add` posts one per run. |
| `session`, `idle-minutes`, `runner` | [Session and runner selection](#start-a-session-on-a-chosen-runner) and [idle limit](interactive.md#session-limits). |

### Choose a profile

| `kind` | Item | Checked result, subject to bounds |
| --- | --- | --- |
| `triage` | Issue | One comment; real runs may also close up to 30 target issues with reasons. |
| `research` | Issue or pull request | One comment; no patch, verdict or pull request head checkout. |
| `implement` | Issue | One draft pull request, or one comment for a comment-only task. The scripted change adds `DISPATCH-TRIAL.md`. |
| `review` | Open pull request against the configured base | [Verdict](review.md#the-verdict) on the pinned head (including forks) or no publication; may add one bounded label. Not merge approval. |
| `fix` | Open pull request | Pushes to the authorized head branch; redispatch if it moves. Off by default; enable `push_to_pull_request_branch` with branch globs in the [bounds](safe-outputs.md#pushing-to-a-pull-requests-branch). |

When a triage or research dispatch answers a comment, set the optional
`source-comment` input (for example, `gh workflow run dispatch.yml` with
`-f source-comment=URL` alongside the required inputs). Accepted forms are
`https://github.com/OWNER/REPO/issues/N#issuecomment-ID` for an issue and
`https://github.com/OWNER/REPO/pull/N#issuecomment-ID` for a pull request.
Use the exact item repository spelling and item number, with a positive decimal
comment ID. Enterprise hosts and inline review comments (`#discussion_r…`)
are not supported. Sessions and other profiles ignore this input, and `task`
is never parsed for it.

Dispatch checks the link's form, not whether the comment exists or belongs to
the item. It does not fetch the comment or grant permission to read it. Use a
link the agent can read: it is asked to open its reply with the link and a short
restatement of the question. If it cannot read the comment, it is asked to say
so and answer from `task` without guessing. The comment is untrusted data.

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
| `AGENT`, `AGENT_MODEL` | `opencode`, `claude` or `vibe`, and a deprecated model override (required without `AGENT_CONFIG_REPO`). |
| `AGENT_RUNNER`, `AGENT_CONFIG` | Disposable runner labels as JSON and an optional runner TOML path (defaults to pinned hosted config). |
| `AGENT_CONFIG_REPO`, `AGENT_CONFIG_PATH` | Public repository and directory for [native agent configuration](workflow.md#agent-configuration-repositories-and-model-names), not runner TOML. For Claude, used only when `AGENT_MODEL` is unset. |
| `INFERENCE_URL`, `INFERENCE_AUDIENCE` | Reachable broker URL and its configured GitHub OIDC audience. No provider API key on the runner. |
| `RUNNER_GATE` | `true` (in any case) to start the agent only through the [launch gate](secure-host.md#the-runner-only-launch-gate), without the job's read token. No hosted runner passes it yet. |
| `SECURITY_OPENPGP_CERT` | Optional armored public OpenPGP certificate, not a secret, for a suspected security finding. Real runs, reviews included, get it as a file named by `SECURITY_OPENPGP_CERT_FILE`; unset, they get neither. A value that is not one public certificate stops every run before the agent. |

An agent with `gpg` on its runner encrypts to it with
`gpg --batch --armor --recipient-file "$SECURITY_OPENPGP_CERT_FILE" --encrypt finding.txt`.

On a standard GitHub-hosted `AGENT_RUNNER` the agent job runs without the egress
proxy unless `RUNNER_GATE` or the runner TOML (`egress.proxy = true`)
asks for it; every other runner keeps it by default
([the egress write policy](secure-host.md#the-egress-write-policy-for-an-agent-job)).

The register and agent runners both need network access to the inference
endpoint. See [broker configuration](workflow.md#broker-configuration-for-custom-callers)
for admission and limits.

## Start a session on a chosen runner

Set `session=true` to [keep the agent available](interactive.md) after its
first turn. Sessions are unavailable for scripted runs and reviews. Check
and apply wait for the session to end.

Set `runner` to a name in the caller's `AGENT_RUNNERS` JSON map, for example
`{"isolated":{"runs-on":["self-hosted","isolated"],"config":".github/agentic-job/session.toml"}}`.
Use a runner [configured for GitHub session access](interactive.md#github-session-deployment-with-tailscale)
that the operator can reach.

## Giving runs a toolchain

Dispatch and review prefer the dispatch target or review pool's `config`, then
the caller's `AGENT_CONFIG`. A reusable call can supply a checked-in
`hosted-config` path for runs without either override. If that file is absent,
the [pinned hosted fallback](../.github/agentic-job/hosted.toml) supplies runner
settings, not toolchains. Neither workflow discovers runner files.

Set `[setup]` `packages` for all targets in the caller's runner TOML, or use
`[setup.repo-packages]` to add packages by `OWNER/REPO`, with an optional `default` for
unlisted targets. Only trusted caller configuration can choose what is
installed as root; the target checkout does not choose its packages. If a
caller explicitly pinned the hosted file and relied on its Rust packages,
select a caller file with the toolchain instead. The selected file replaces
the fallback, so keep the hosted runner settings if using the same image.

This repository's standalone review and dispatch workflows name
`.github/agentic-job/hosted-rust.toml` directly. That file adds Cargo, rustfmt
and Clippy for this target; no repository variable is needed.

Scripted dispatch ignores deployment variables. This repository's [CI](../.github/workflows/ci.yml)
sets `scripted-packages` only for the review trial, which runs
`cargo metadata --locked` in the sandbox. This input replaces the hosted
package list when nonempty, so CI lists both runner and Rust packages.
To replace removed `[setup.tools]`, use distribution packages or adapt the
caller to pass the reusable workflow's unprivileged `setup` input.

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
automatic job token already has write access to that repository even with
`permissions: {}`. The trial uses no remote actions; do not add any. To
publish, use an [authorized integration](#forgejo-trial-publisher) instead.

### Scripted Forgejo trial

| Repository variable | Value |
| --- | --- |
| `TRIAL_SCRIPTED` | `true`; accepts only `implement` on the default branch. |
| `TRIAL_RUNNER` | JSON labels for a trusted, isolated runner with the [trial job image prerequisites](#forgejo-trial-job-image), including coreutils. The stock download requires Linux x86-64. |
| `TRIAL_FORGEJO_URL` | Forgejo instance URL for [anonymous clones](#forgejo-trial-bounds). |
| `AGENT_BOUNDS` | Absolute path to the [runner-owned bounds file](#forgejo-trial-bounds), not writable by jobs. The runner may also [pin its digest](#bounds-the-runner-pins). |
| `TRIAL_PUBLISH_AUDIENCE` | Optional: the audience of the bot's [authorized integration](#forgejo-trial-publisher). Unset, the trial ends at check. |
| `TRIAL_PUBLISHER` | With `TRIAL_PUBLISH_AUDIENCE`: JSON labels for the [publisher's own runner](#forgejo-trial-publisher), with the same image prerequisites. |

Without a publisher, success means the one-file patch and draft request
passed check, not that a pull request was opened.

#### Forgejo trial bounds

Replace the host, repository, base and fork with your own values. Keep the
one-file and one-output limits for this trial. Check
[repository visibility](private-repositories.md#what-is-checked) in the caller.
Omitting `max_patch_bytes` leaves it to the organization bounds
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

Use HTTPS for clones unless the runner can only reach a Forgejo HTTP service
on a trusted internal network. In that case set `TRIAL_FORGEJO_URL` to the
service URL and put its host and port (no scheme) in both `hosts` and
`allow_http` in the bounds. Anyone on that network path can alter the clone.
This does not change the [publisher's URL](#forgejo-trial-publisher).

#### Forgejo trial job image

The image needs Bash, Git, curl, coreutils and `jq`; install them from the
image's package repository if they are missing. An image that puts an
`agentic-job` on the job's `PATH` keeps using it, pinned with the image by
the runner's configuration. Otherwise the job downloads the pinned
`agentic-job` v0.6.19 for Linux x86-64 into a directory it creates under
the runner's temporary directory. It refuses a download over 64 MiB, and
one whose SHA-256 differs from the digest written in the workflow before
making it executable, so a changed release or mirror never runs. The download
ignores curl's startup config. Curl retries transient failures up to three
times, truncating partial output before retrying and honoring `Retry-After`.
The runner's file-size limit caps the download on disk even if curl cannot
tell how large the response is. Each attempt gets up to 120 seconds, and
all attempts and waits share a 240-second deadline within the five-minute
job timeout.

Every job needs a binary compatible with the bounds, including `publish`,
which reads the policy and report from `check`. For example, if the bounds
use a [`[provenance]`](safe-outputs.md#provenance-footer) footer, all jobs
need v0.6.19 or a compatible build. If your bounds need a feature newer
than the pinned release, use a compatible image build in all jobs.

Run this bounds-compatibility check before the trial (replace the paths,
repository and URL with your own). It does not test the runner's optional
`--allow-sha256` bounds pin. Each step runs only if the one before it
succeeded, so a download that fails its digest check is never run:

```sh
mkdir agentic-job-check && cd agentic-job-check &&
curl -q -fLO https://github.com/cgwalters-forge/agentic-job/releases/download/v0.6.19/agentic-job-x86_64-unknown-linux-musl &&
echo '65358e6c6a5dd12a9d741ee70b6d02956fabb352df191a08ffdbec515b3881a9  agentic-job-x86_64-unknown-linux-musl' | sha256sum --check &&
chmod +x agentic-job-x86_64-unknown-linux-musl &&
./agentic-job-x86_64-unknown-linux-musl policy --allow /etc/agentic-job/bounds.toml --repo example/target --base main \
  --clone-url https://forge.example/example/target --kind branch --outputs create_pull_request --max-outputs 1
```

v0.6.19 accepts bounds that omit `max_patch_bytes`; v0.6.16 does not.

Only jobs that download the binary need egress to the release or its mirror.
For GitHub releases, those jobs must reach both `github.com` and its asset
redirect host, `release-assets.githubusercontent.com`.
Without egress to GitHub, upload the binary to your forge's releases or
generic package registry, and keep the copy of the
[workflow](../workflow/forgejo/dispatch.yml) you fetched from a reviewed
revision beside it, so both are reachable inside your network. Check each
file's `sha256sum` against the release and the reviewed revision, then
change only `AGENTIC_JOB_URL` in each job of the workflow you commit to the
uploaded binary's URL; keep `AGENTIC_JOB_SHA256`. Because the download
ignores `.curlrc`, a mirror with a private CA needs that CA in the job
image's trust store, or `CURL_CA_BUNDLE` set by the runner. The URL is not a
repository variable, so changing where the runner downloads from takes a
reviewed change to the protected default branch.

#### Forgejo trial publisher

The `produce` job writes the hand-back, `check` checks it against bounds
it reads from the runner, and `publish` applies what check accepted. Each
job hands its files to the next as masked base64 job outputs. Each output
reaches the next job as one environment variable, which Linux caps at
128 KiB, so keep `max_patch_bytes` under 96 KiB (for example `98000`). A larger
patch fails the job that receives it, and nothing is published.

Only `publish` sets `enable-openid-connect`, so only it can get an OIDC
token. On Forgejo 17 or later, an authorized integration the bot owns lets
that token act as the bot. Forgejo, not a runner label or a secret, then
decides which workflow file, ref and event may publish. A token from any
other file, ref or event is refused, and a job without OIDC gets no ID
token. Run `publish` on a runner of its own: set `TRIAL_PUBLISHER` to labels
that no other runner serves. Make that runner ephemeral, or give each job a
fresh container, so that no job leaves files or processes behind for
`publish`. That includes a job that a pushed branch's workflow schedules
there. Forgejo hands a job to whichever runner declares its labels, so a job
that can read its runner's registration file (`.runner`) could claim the
publisher's labels and take `publish`. Run every job in a container that
cannot read its runner's files, never on a host-mode runner. Create the integration as the bot under **Settings → Authorized
Integrations**, using the Forgejo Actions (Local) type with filters for the
dispatch repository, workflow file, default branch and `workflow_dispatch`.
Grant `write:repository` on the fork and the target. A Forgejo admin can do
the same from the server's CLI (replace the names with your own):

```sh
forgejo admin user create-authorized-integration --username bot --name dispatch \
  --issuer urn:forgejo:authorized-integrations:actions \
  --claim-eq repository=example/dispatch \
  --claim-eq workflow_ref=example/dispatch/.forgejo/workflows/dispatch.yml@refs/heads/main \
  --claim-eq event_name=workflow_dispatch \
  --scope write:repository --repo bot/target --repo example/target
```

Set `TRIAL_PUBLISH_AUDIENCE` to the audience the integration reports. The
integration trusts whatever that workflow file on the default branch says,
so protect the branch. Forgejo's automatic job token can push to an
unprotected branch, and Forgejo 17 always reports `ref_protected` as false,
so a claim rule cannot check protection.

`publish` never sends a token to `TRIAL_FORGEJO_URL`, which bounds may admit
over plain HTTP for anonymous clones. It publishes only through Forgejo's own
address (`ROOT_URL`, which jobs see as `FORGEJO_SERVER_URL`), and refuses
before it asks for a token unless that address is HTTPS and the ID token
request URL is under it. Plain HTTP is allowed only on a literal loopback
address, for disposable fixtures. The publisher's runner must reach
Forgejo at that HTTPS address. It only needs to reach the pinned release
or its [mirror](#forgejo-trial-job-image) if it downloads the binary.

#### Retained Forgejo evidence

Job-local files disappear when the container is removed. The trial doesn't
offer an Actions artifact download: an upload action would run with
Forgejo's automatic token, which can write to the dispatch repository even
with `permissions: {}`. Instead, the trial keeps evidence on a runner-owned
mount, without an uploader or a publishing credential:
set `AGENT_RETAIN_DIR` under `runner.envs` to an absolute directory the job
can write to and that outlives it, such as a host directory mounted into
job containers with `container.options` (an `emptyDir` does not outlive
the pod). Unset, nothing is retained. Only after a successful check, the
job creates `run-RUNID` there holding only `report.json` and the staged
`aw-agent-run-RUNID.patch`, byte for byte; the patch's SHA-256 matches
the one the check step logged. A refused check retains neither file; use the
check log to diagnose the refusal. If `run-RUNID` already exists, the retain
step fails and keeps the first run's evidence.

Every job on the runner can read and change the directory, so retained
files are only as trustworthy as those jobs: use a runner dedicated to the
trial, keep the directory from other users on the host, and compare a
retained patch's SHA-256 with the check log before relying on it.

For a Docker runner, pre-create the host directory and allowlist that exact
path. The runner filters bind mounts from `container.options` through
`valid_volumes` too:

```yaml
runner:
  envs:
    AGENT_RETAIN_DIR: /retained
container:
  valid_volumes: ["/srv/agentic-job/retained"]
  options: "-v /srv/agentic-job/retained:/retained"
```

The retain step logs the exact directory it created. Its name comes from
the job's `FORGEJO_RUN_ID`, not the run number shown in the Forgejo web UI.
After the run ends, read that path under the host side of the bind mount:
for example, a logged `/retained/run-123` is `/srv/agentic-job/retained/run-123`
on the host. The run directory is private to the job user; the operator
needs permission on the host to read job-owned files (for example, when the
container runs as root). Run `sha256sum` on the retrieved patch and compare
it with the digest in the check log. The `forgejo` CI job exercises this
bind mount with publication off and verifies both files after container
teardown, including the patch digest. It also checks that a refused patch
leaves no evidence in the mount.

## Bounds the runner pins

The bounds limit what a run may ask for, so a job must not be able to
choose them. A persistent runner keeps the file on its host, owned by
another user and read-only to jobs, and passes its absolute path.
`policy --allow-read-only` checks that: it refuses a path that is not
absolute, does not end with a file name, or goes through a symbolic link. It also
refuses the file if the job's uid can write it or a directory on its path,
or owns one outside a read-only mount, so an earlier job running as the
same user cannot have replaced it or repointed its path.
An earlier step of the same job can change
the environment and tools the later steps run, so the check does not
cover it. It is off by default, since bounds read from a caller's own
checkout are writable by design; a caller adds it to its `policy`
command. It guards only `--allow`; an operator using `--org-allow` must
protect that file separately. A job running as root is refused unless
every directory on the path, `/` included, is on a read-only mount.
The check assumes an unprivileged job and mounts the operator controls:
it cannot see a job that may change mount flags, mount its own filesystem (such as FUSE,
which reports whatever owner and mode it likes) on the path, write the
file through another mount, or override file permissions as another uid
(`CAP_FOWNER`, `CAP_DAC_OVERRIDE`), so it does not replace those
controls.

An ephemeral job container, such as a one-job Kubernetes pod, mounts nothing
from the runner, and admission policy may allow only an `emptyDir` volume.
There, bake the bounds into the job image at an absolute path and pass that
path. `policy` given `--allow-sha256 HEX` beside `--allow FILE` refuses any
file whose SHA-256 (as `sha256sum` prints it) differs, so neither a job nor
a repository variable naming another path can substitute other bounds.
Set the digest in the runner's own configuration, never in a
repository variable or secret that a job's token or a repository admin can
change: on GitHub, an environment variable of the self-hosted runner
service; on Forgejo, `runner.envs` in the runner's configuration file, which
Forgejo Runner copies into each job's environment (a variable set only on
the runner process or pod does not reach a Docker job container).
There is no GitLab recipe: GitLab Runner merges project and group CI/CD
variables after its `environment` setting in `config.toml`, so a
same-named project variable overrides it
([gitlab#428513](https://gitlab.com/gitlab-org/gitlab/-/work_items/428513)).
For the [Forgejo trial](#scripted-forgejo-trial) with an image that holds the bounds at `/etc/agentic-job/bounds.toml`, set
`AGENT_BOUNDS` to that path, `TRIAL_RUNNER` to `["agentic-job"]`, and
configure the runner with the image pinned by digest, since it supplies
the bounds and any `agentic-job` of its own:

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
Set but empty, the trial still passes it and `policy` refuses it.
A runner without the variable runs unpinned, so set it on every runner the
workflow's labels can select. A changed bounds file then needs a new digest
from the runner's operator, not just a push.

CI's `forgejo` job checks one of these patterns: it dispatches the trial
through Forgejo Actions to Forgejo Runner v12.13.2 with a Docker job
container whose image holds the bounds, and the job is accepted with the
bounds' digest in `runner.envs` and refused at `policy` with another.
An offline test runs the shipped check step with a valid hand-back and
verifies that a mismatched or empty checker pin is refused
(crates/agentic-job/tests/forgejo.rs). Not checked in CI: one-job Kubernetes pods,
GitHub's self-hosted runner service environment, the pin on Forgejo
Runner's `host` label (whose jobs also inherit the runner process's
environment), and a
persistent runner's host file beyond the offline tests of `--allow-read-only`.

The trial does not fetch bounds: `AGENT_BOUNDS` is always a path, since
a repository-chosen URL would make the runner send requests on its
network whatever the digest says. `--allow-sha256` is off unless given
and checks only `--allow`; `--org-allow` can only narrow what `--allow`
admits.

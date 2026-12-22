# Safe outputs

> This text is LLM generated.

<!-- Preserve deep links to sections now in tables. -->
<!-- markdownlint-disable MD033 -->

A safe output requests a forge action, such as a comment or draft pull request.
A separate job checks it against caller-owned bounds before publishing. The format comes from
[GitHub Agentic Workflows (gh-aw)](https://github.github.com/gh-aw/reference/safe-outputs/);
the configuration and supported operations differ.

## The bounds and the policy

Start with one destination and one operation. For example, a GitHub caller
can allow one comment:

```toml
hosts = ["github.com"]
repos = ["OWNER/REPO"]
bases = ["main"]
max_outputs = 1

[github.outputs]
add_comment = { max = 1 }
```

For a manual GitHub run, copy the [example caller](../.github/workflows/example.yml)
and keep its `id`, `task`, agent and permission settings. As in the
[Quickstart](quickstart.md), call the workflow at a pinned commit and set
`config: .agentic-job-source/docs/examples/hosted.toml`. A comment needs no
`apply-environment` or `SAFE_OUTPUTS_PAT`; drop both. Point `allow`
at this file and set `repo: OWNER/REPO`, `kind: analysis`, `outputs: add_comment`,
`max-outputs: '1'` and `comment-target: '7'` (your issue number). With the
example's `agent: fake`, also set `fake-profile: comment`, which posts one fixed
comment; a real agent needs a task asking for that comment. Use the calling repository for this example;
`repos` checks the checkout, not GitHub's `output-repo`. Apply needs
[`issues: write`](workflow.md#the-apply-job-and-its-token), which the example grants.

On GitLab or Forgejo, use its host and `[gitlab.outputs]` or `[forgejo.outputs]`.
Unlisted types are disabled. Set patch byte and file limits for code changes.
Organization bounds can only narrow caller bounds. See the
[bounds and request reference](bounds-reference.md) for keys, defaults, fields
and limits.

## What the agent does

1. Leave ordinary changes uncommitted and unpushed; the runner makes one patch.
2. Write one JSON object per line to `~/out/safe-outputs.jsonl`.
   `agentic-job handback guide` lists enabled types and fields.
3. Record checks and unfinished work in `~/out/outcome.json`. Run
   `agentic-job handback check` and fix refusals before ending the session.

For a fixed comment target:

```json
{"type":"add_comment","body":"The documentation builds locally."}
```

Over 1 MiB or 1,000 nonblank request lines refuses the whole hand-back, patch
included. `[commit] format = true` opts into Rust formatting without adding paths.
Set `[commit] refuse-build-caches = true` to refuse working-tree handbacks
that add files under a subdirectory containing `CACHEDIR.TAG` or a Cargo `target/`
directory next to `Cargo.toml`, unless the base already tracks files there.
`handback check` names the refused paths so you can ignore the cache directory
and unstage any staged files from it. This setting is off by default and does
not inspect prebuilt patch artifacts or explicit replacement series.

`[commit] drop-trailers`, empty by default, names a few trailer keys such as
`Generated-by`. Matching trailers and their folded lines are dropped from the
last paragraph of a push's own `message` if Git confirms it is a trailer block.
Mixed paragraphs and paragraphs that need mail quoting are left intact. The
caller's `trailers` are added as usual, and a replacement series keeps its
commit messages as they are. The setting requires `trailers`:

```toml
[commit]
trailers = ["Generated-by: https://example.org/attribution"]
drop-trailers = ["Generated-by", "Assisted-by"]
```

## Without an agent

Pass `proposals-artifact` to skip the agent but keep check and apply. Supply
`outputs.jsonl`; for a change add `base.json` and `aw-agent-run-RUNID.patch`,
a single-commit mail patch with `X-GH-AW-Base-Commit: SHA`. Use this run's
`agent-run-RUNID` branch. See the [producer and caller example](../.github/workflows/example-deterministic.yml#L66-L121).

## Who applies

Keep write credentials out of the producer and check jobs. Apply treats artifacts
as data, not code. Mentions and URLs may be filtered. Never include credentials:
known run secrets and private keys normally refuse; other credential shapes may
only warn. Apply is not atomic: inspect the destination before retrying.

<a id="the-check-in-two-halves"></a><a id="off-github"></a>

The check job runs `agentic-job collect --policy FILE --outputs DIR --collected FILE`,
which sanitizes each request as gh-aw's collector would and exits 1 if it refused
a line, then `check` with the same `--collected` file against the policy and patch.
Neither needs a forge: a GitLab or Forgejo caller runs both on its checking
machine, as in the [GitLab pipeline](gitlab.md).

### Retain checked evidence

Retain the check report and any accepted patch together, not a copy of the
producer's patch. Use `--report` and `--stage` to write into a fresh directory
owned by the check job. The report and patch are bounded by check, and the
staged patch is written from the bytes check verified.

| Forge | Where to find checked evidence |
| --- | --- |
| GitHub | The reusable check workflow's artifact, named `checked-outputs` by default. |
| GitLab | The check job's `artifacts: paths` includes `checked/` in the [GitLab example](gitlab.md#minimal-deterministic-pipeline). |
| Forgejo | The [scripted trial](quickstart.md#forgejo) uploads no artifact; a runner operator can [retain](dispatch.md#retained-forgejo-evidence) the checked files on the runner. |

Where artifacts are unavailable, use the check log. Its summary identifies
accepted patches by name, size and SHA-256 of the checked bytes; it does not
print the full report or patch. The digest identifies bytes, not a publication
or successful application of the patch.

## Neutral profile

The [request reference](bounds-reference.md#request-fields) marks the types
common to all workflow publishers as **All** or **Report**. The collector
parses more than each publisher accepts. **PR** includes GitLab merge requests.

### Publishing to GitHub

Apply uses pinned gh-aw handlers or opt-in native handlers.

<a id="closing-issues-and-changing-labels"></a>

Pre-create labels and set `allowed` (optionally `blocked`). Names are 1–64 ASCII
letters, digits, spaces or `- _ . / :`, without surrounding whitespace or a
leading `-`. Label and close requests name the exact `repo` and a positive item
number; include the closing reason in `body`.

<a id="updating-issues-and-pull-requests"></a>
<a id="closing-pull-requests-and-linking-sub-issues"></a>
<a id="updating-project-fields"></a>
<a id="posting-a-check-run"></a>
<a id="durable-findings-documents"></a>

See the [per-type bounds](bounds-reference.md#per-type-options) for GitHub
operations. `link_sub_issue`, like `close_pull_request`, is restricted to the
admitted repository. Use an apply-environment credential with project access for
`update_project`, a GitHub App credential with checks write access for
`create_check_run`, and a gist-write user credential for `document`.

<a id="agentic-jobs-own-handlers"></a>
<a id="proposing-follow-up-issues"></a>

Select [native handlers](../crates/safe-outputs/src/apply/github.rs) with
`native_handlers`. With native issue creation, `comment_on_duplicate = true`
can post on any same-title open issue in the output repository, even outside the
fixed comment target. Retrying can post again.

### Publishing to GitLab

Set a fixed item **and kind** for notes. Target labels by `issue_number` or
`pull_request_number`, never `item_number`. See
[GitLab credentials and status](gitlab.md#publisher-secrets-and-lifecycle)
and [run summaries](gitlab.md#diagnostics-and-summary-publication).

For merge requests from a fork, set `push_repo` outside the target's top-level
group: subgroups inherit that group's CI variables. For `group/team/project`,
policy refuses `group/bot/project`; `bot/project` can be eligible.

### Publishing to Forgejo

Issues and PRs share numbers. Give [apply](interface.md#commands) `FORGEJO_TOKEN`.
For PRs, set `push_repo` in bounds and pass the same fork as `--push-repo`.

### Provenance footer

Apply ends every body it publishes with a line linking the run. A caller whose
attribution policy needs other text sets the top-level bounds key below;
`{run_url}` becomes the run's link:

```toml
[provenance]
footer = "> Written by an LLM operated by Example Org on [this run]({run_url}); not yet reviewed."
```

On GitLab and Forgejo the footer replaces that line, before a trailing trailer
block as the default line is. On GitHub it replaces gh-aw's line under what
native handlers publish, without the triggering item and history link; it
follows the body, trailers included, and gh-aw's hidden markers follow it.
It also ends each inline review comment, a `document`'s summary comment and the
review job's verdict, including an approval carried to a new head and a draft
classifier review. `check` refuses a request
with a non-empty `body`,
`summary`, `text` or `draft_body` that gh-aw's handlers would publish without the footer, so
route every type that carries a body through `native_handlers`; an
`update_issue` or `update_pull_request` may change only other fields, and
`create_check_run` is refused. The footer must be at most 500 characters,
without control characters other than newlines, a line starting with `/` or
apply's applied marker. Two bounds files naming different footers are refused.

### Fitting native GitHub bodies

The native `publish` command fits comment, issue, pull request and inline
review-comment bodies around the text it adds. A fitting body is
not shortened. On overflow, the publisher cuts at a line boundary and points
to the full text in the run artifact. A fallback review keeps its parsed verdict
and, when present, its reviewed SHA. The caller's generated issue link stays;
references in the agent's body beyond the cut are not copied. If the rendered
closing comment would exceed GitHub's limit, the publisher skips it. An issue
stays open without its reason, but a pull request can still close. Hand-back
keeps its existing length reserve for pinned gh-aw comments and its link
reserve: fitting is about body length, not link counts.

To try it locally, build the CLI from the checkout root on Linux:

```sh
cargo build --locked -p agentic-job --bin agentic-job
```

Save the example below as `native-fitting.py` and run
`PATH="$PWD/target/debug:$PATH" python3 native-fitting.py`. It compiles complete
bounds for one `add_comment`, collects and checks a fallback review for pull
request 7, and publishes it to a loopback HTTP server. The long explanation
fits through check, but the deliberately long provenance footer makes the
rendered comment overflow. The script prints the retained verdict, truncation
notice and reviewed SHA; it removes its temporary files and stops the server
on exit. It uses no real credentials or forge. `GITHUB_SERVER_URL` supplies the
display links; `GITHUB_API_URL` is where the HTTP requests go.

The example starts from check's accepted items. Apply normally takes the
checked verdict from the check job and passes it as `FALLBACK_REVIEW_VERDICT`.
For a `workflow_run` review, apply takes the `Reviewed SHA:` line that check
folded in from the admitted head and moves it into `publish_suffix` before the
retry guard. Both are trusted context, not fields to accept from the producer.
The example prepares those inputs locally and skips workflow artifact transfer,
stale-head validation and retry handling against the fake forge.

```python
import json
import os
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

repo = "example-" * 4 + "org/" + "example-" * 12 + "repo"
target = "7"
head = "a" * 40  # Stand-in for the head admitted by the caller.
server_url = "https://github.com"
item_path = f"/repos/{repo}/issues/{target}"
posted = []


class Forge(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    def do_GET(self):
        if self.path != item_path:
            return self.send_error(404)
        self.reply(200, {"user": {"login": "example-author"}})

    def do_POST(self):
        if self.path != f"{item_path}/comments":
            return self.send_error(404)
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        posted.append(payload["body"])
        self.reply(201, {"id": 1, "html_url": f"{server_url}/{repo}/pull/{target}#issuecomment-1"})


with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Forge) as forge:
    work = Path(tmp)
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_SERVER_URL": server_url,
        "GITHUB_API_URL": f"http://127.0.0.1:{forge.server_port}",
        "GITHUB_REPOSITORY": repo,
        "GITHUB_REPOSITORY_ID": "77",
        "GITHUB_RUN_ID": "4242",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_EVENT_NAME": "workflow_run",
        "GITHUB_JOB": "apply",
        "GH_AW_JOB_CHECK_RUN_ID": "9001",
        "GH_AW_WORKFLOW_ID": "agentic-job",
        "GH_AW_WORKFLOW_NAME": "Local native fitting",
        "GH_AW_SAFE_OUTPUTS_URLS": "allowed-or-code-region",
        "GH_AW_ALLOWED_DOMAINS": "github.com",
        "REVIEW_HEAD": head,
        "GH_TOKEN": "not-a-token",
    }

    def run(*args, capture=False):
        return subprocess.run(
            ["agentic-job", *args], cwd=work, env=env, check=True,
            text=True, stdout=subprocess.PIPE if capture else None,
        ).stdout

    footer = " ".join(["{run_url}"] * 40)
    (work / "bounds.toml").write_text(f'''\
hosts = ["github.com"]
repos = ["{repo}"]
bases = ["main"]
max_outputs = 1
native_handlers = ["add_comment"]

[github.outputs]
add_comment = {{ max = 1 }}

[provenance]
footer = "> {footer}"
''')
    (work / "policy.json").write_text(run(
        "policy", "--allow", "bounds.toml", "--repo", repo,
        "--clone-url", f"{server_url}/{repo}", "--base", "main",
        "--kind", "analysis", "--outputs", "add_comment", "--max-outputs", "1",
        capture=True,
    ))

    (work / "handback").mkdir()
    (work / "handback/outputs.jsonl").write_text(json.dumps({
        "type": "add_comment", "item_number": int(target),
        "body": "VERDICT: CHANGES: " + "Check the arithmetic. " * 2700 + "End of explanation.",
    }) + "\n")
    checked = work / "checked"
    checked.mkdir()
    run("collect", "--policy", "policy.json", "--outputs", "handback", "--collected", "collected.json")
    env["FALLBACK_REVIEW_VERDICT"] = run(
        "review", "verdict", "--collected", "collected.json", "--target", target,
        "--report", "verdict-refusal.json", capture=True,
    ).strip()
    run("check", "--policy", "policy.json", "--outputs", "handback", "--collected", "collected.json",
        "--comment-repo", repo, "--comment-target", target, "--report", "checked/report.json")
    report = json.loads((checked / "report.json").read_text())
    (work / "accepted.json").write_text(json.dumps({"items": report["items"], "errors": []}))

    folded = json.loads(run("review", "fold", "accepted.json", "--head", head, capture=True))
    [comment] = folded["items"]
    suffix = f"\n\nReviewed SHA: {head}"
    assert comment["body"].endswith(suffix)
    comment["body"] = comment["body"][:-len(suffix)]
    comment["publish_suffix"] = suffix
    (work / "agent_output.json").write_text(json.dumps(folded))
    (work / "handlers.json").write_text(json.dumps({
        "add_comment": {"max": 1, "target-repo": repo, "target": target},
    }))

    thread = Thread(target=forge.serve_forever)
    thread.start()
    try:
        run("publish", "--policy", "policy.json", "--outputs", "agent_output.json",
            "--handlers", "handlers.json", "--checked", "checked", "--server", server_url,
            "--remainder", "remainder.json", "--made", "made.jsonl", "--errors", "errors.json")
    finally:
        forge.shutdown()
        thread.join()

    [body] = posted
    assert body.startswith("VERDICT: CHANGES\n")
    assert "truncated; full text in the run artifact" in body
    assert body.count(suffix) == 1
    assert "End of explanation." not in body
    print(body.split("\n\n> ", 1)[0])
```

### Caller-bound publisher roles

To prevent an operation borrowing a stronger credential, opt in with
`role-bindings` on GitHub or `APPLY_ROLE_BINDINGS` on GitLab and Forgejo. Bind
all four roles to numeric actor IDs. Missing or mismatched tokens refuse without
fallback. GitHub requires supported native handlers; only GitHub supports App bindings.

<a id="forgejo-and-gitlab-roles"></a>

| Role | Credential | Used for |
| --- | --- | --- |
| `status` | `STATUS_TOKEN` | Caller status |
| `review` | `REVIEW_TOKEN` | Comments and inline findings |
| `fork_push` | `PUSH_TOKEN` | Fork and git writes |
| `publication` | `PUBLICATION_TOKEN` | PR, issue and metadata publication |

### Review comments on the pull request

<a id="neutral-inline-comments"></a>

GitLab and Forgejo require an admitted PR and a trusted review head for inline
findings. Use `path`, `line`, `body` and optional `side` (`RIGHT` by default).
A stale head or an unresolved diff position refuses publication. Retrying may
post again.

#### Head-bound advisory publication

To prevent stale or redirected comments, GitHub `advisory: true` binds prose
to an admitted PR head. Use `event: true`, `review: true`, `kind: analysis`,
`outputs: add_comment,noop`, `max-outputs: '1'` and `notify: none`, and point
`review-task` at a task file in the trusted base; plain `task` does not replace
it. Leave `comment-target`, `review-item`, `proposals-artifact`, `output-repo`
and `apply-environment` empty and `apply-partial` false. Ask for prose, not verdicts or inline findings. See
[caller validation](../.github/workflows/policy.yml#L553-L567) and the
[review request check](../crates/agentic-job/src/review/mod.rs#L452-L465).

## Publishing changes

### Pushing to a pull request's branch

Allow `push_to_pull_request_branch` with branch globs. Own branches may run CI
with privileges; review them before enabling `own-branch-repos` (GitHub, GitLab)
or GitHub's `in-repo-pull-requests`. Write access alone is not acceptance.
Agent-written `.github` files need bounds whose `[unprotected_files]` names the
repository in `repos` with `dot_folders = [".github"]`. Even then, a fix push of them is always refused in
the calling repository. Outside apply's own fork, the head repository must
accept the push as above (`own-branch-repos` or its default branch's
`.github/agentic-job/accept-owner-branches`), and for a patch that touches
`.github` (a replacement series always counts) its default branch must also have
`.github/agentic-job/accept-workflow-pushes` naming that repository
(`owner/repo`) on a line of its own; caller bounds cannot replace that file.
Such a workflow runs with the head repository's secrets before review, so check
first that no organization secret it can read also reaches the calling
repository. See [apply safeguards](workflow.md#what-the-apply-job-does-before-it-writes).

To open new pull requests from branches of the repository itself, so later
runs can stack on them, name the repository in `own-branch-repos` and opt in:

```toml
[github.outputs]
own-branch-repos = ["example-org/example"]
in-repo-pull-requests = true
```

The applying account needs write access there. The
caller's `branch-prefix` must start with `dispatch/`, as the dispatch workflow's
does, so the branches are `dispatch/.../agent-run-N`. No ruleset may match them,
and since apply cannot match classic protection patterns against a branch that
does not exist yet, the repository must have no classic protection rules at all.
A request that fails these checks stops before anything is pushed.

Where the bounds exempt `.github`, a new pull request still goes to the fork
unless the repository's default branch has
`.github/agentic-job/accept-in-repo-pull-requests` naming it (`owner/repo`) on a
line of its own. Its `push` and same-repository `pull_request` workflows then
run the agent's code with their secrets before review, as they do for any
in-repo pull request; bounds that exempt `.github` used to keep it on the fork,
so the repository has to accept this itself. Add the file only where those
workflows keep such code away from secrets, write permissions and OIDC. Even
then a patch that touches `.github`, or a replacement series, goes to the fork,
and a stacked pull request with such a patch on a base in the repository is
refused. An account that owns the repository is refused for any new pull request
with `.github` exempted.

#### Replacing the complete series

To rewrite GitHub PR history, opt in with `replacement_max_commits` under the
push bound. Run `agentic-job handback replace --base BASE_SHA [RANGE]`. Every
commit is checked, not just the final tree, and the push is leased to the old
head to avoid overwriting another writer's changes.

#### Pull request title and body

A fix run never changes its pull request's title or body. GitHub's pull
request update takes no precondition on the current text, so a write after
apply's last read would overwrite a newer edit by a person, and a rewritten
body could drop the hidden markers at its end that a rerun of the apply
that opened it looks for. When only the text no longer matches the change,
a caller's task can have the run describe the correction in its `noop`
reason, which the status comment shows where the caller's `notify` posts
one (see [what a run leaves](workflow.md#what-a-run-leaves)); a person then
edits the text, keeping those markers.

### Ready or draft

<a id="unchanged-completion-remains-unavailable"></a>

GitHub's `ready_when_complete` keeps checkpoints draft and marks completed work
ready. A continuation still needs a verified push; `noop` cannot make it ready.
A [replacement series](#replacing-the-complete-series) takes its checkpoint from
the last commit's message, which a poller reads on the new head: if the push
request has a checkpoint (including one copied from the outcome), check refuses
the series unless that commit has a valid one too. Amend the last commit before
running `agentic-job handback replace`. A run stopped at a limit has no turn
left to amend it: by the exit state the caller gives check, its series is
checked for recovery without one, and apply publishes no stopped run's push.

### A secondary pull request

`[github.secondary_pull_request]` admits one additional draft to a fixed `repo`,
`base` and `branch_prefix` (ending in `/`, such as `agentic-job/`), with `max = 1`, `max_patch_bytes` and `max_patch_files`.
It counts toward `max_outputs`. See [caller setup](workflow.md#a-secondary-pull-request).

### Repeated test evidence

Opt in with `[github.test_evidence]`. Include `test-evidence.json` and
`test-evidence-N.log` for the exact tested tree. See the
[acceptance contract](dispatch.md#repeated-test-evidence-and-acceptance).

## Standalone CLI

For a separate CI pipeline, build with `cargo build --locked -p safe-outputs --bin safe-outputs`.
Use trusted context in both jobs:

```sh
target/debug/safe-outputs check --context context.json --input outputs.jsonl --checked checked.json
target/debug/safe-outputs apply --context context.json --input outputs.jsonl --checked checked.json
```

The release workflow publishes this CLI beside the workspace's other
binaries, as `safe-outputs-x86_64-unknown-linux-musl` with its SHA-256
in the attested `release.json` manifest and as a release asset with its
`.sha256` — but outside the bootstrap's required set: `binary.sh get`
neither requires, fetches nor builds it, and the prebuilt workflow
artifact holds none of it, so opted-in readers verify the same six-file
inventory as before.

A standalone caller takes it from a version tag's release. Fetch the
tag's three assets — for example with `secure-host/binary.sh fetch
--url … --out FILE` from a pinned bootstrap checkout — at their exact
`releases/download/$tag/…` URLs, so nothing about the selection is
inferred:

```sh
tag=vX.Y.Z
base="https://github.com/OWNER/agentic-job/releases/download/$tag"
secure-host/binary.sh fetch --url "$base/release.json" --out release.json
secure-host/binary.sh fetch --url "$base/provenance.jsonl" --out provenance.jsonl
secure-host/binary.sh fetch --url "$base/safe-outputs-x86_64-unknown-linux-musl" \
  --out safe-outputs-x86_64-unknown-linux-musl
```

The published `.sha256` sidecar is unsigned and
plays no part in this decision: the executable must be bound to the
digest in the attested manifest. Resolve the tag's commit, verify the
manifest's attestation against that exact commit, require a valid
64-hex digest under the manifest's `safe-outputs` key, and only then
check the downloaded binary's own digest against that value — with
`sha256sum --check --strict`, so a mismatch or a malformed line fails
rather than passing — before installing it:

```sh
set -euo pipefail
# Resolve the tag's commit now; refuse to continue if the lookup fails.
commit=$(gh api repos/OWNER/agentic-job/commits/refs/tags/vX.Y.Z --jq .sha)
gh attestation verify release.json --bundle provenance.jsonl \
  --repo OWNER/agentic-job \
  --cert-identity "https://github.com/OWNER/agentic-job/.github/workflows/release.yml@refs/heads/main" \
  --source-ref refs/heads/main --source-digest "$commit" \
  --deny-self-hosted-runners
# A missing, null or non-hex value refuses rather than checking nothing.
expected=$(jq -r '.sha256["safe-outputs"]' release.json)
printf '%s\n' "$expected" | grep -Exq '[0-9a-f]{64}'
printf '%s  safe-outputs-x86_64-unknown-linux-musl\n' "$expected" \
  | sha256sum --check --strict
install -m 0755 safe-outputs-x86_64-unknown-linux-musl /usr/local/bin/safe-outputs
```

The commit is the tag's, resolved through the API rather than taken
from a moving branch or the release's editable metadata; an
independently pinned commit serves the same role for a caller that
pins one. A failed tag lookup or attestation verification aborts the
install: the `set -e` above stops before the digest is even read. This
publishes this workspace's copy of the CLI; it does not satisfy
[#2398](https://github.com/cgwalters-forge/agentic-job/issues/2398)'s
adoption requirement, which is to take an operator-provided external
revision of the extracted crate rather than this copy.

Transfer the exact input and fresh receipt through the trusted check job's artifact
channel. A receipt binds bytes, not provenance. Give only apply `SAFE_OUTPUTS_TOKEN`
through CI secrets. Context and receipts are experimental.

This repository's [proof workflow](../.github/workflows/safe-outputs-cli.yml)
does this on main, posting one fixed comment on its own issue 64. A copy runs
it only after setting the repository variable `SAFE_OUTPUTS_CLI_PROOF` to
`true`, and only where its issue 64 is meant for that comment.

| Forge | Apply support and context |
| --- | --- |
| GitHub (default) | New comments and reports only. Set `repo`, `item`, `max_outputs`, `outputs` and optionally `api_url`, as in this [caller context](../.github/agentic-job/e2e/safe-outputs-context.json). |
| GitLab | Pass `--forge gitlab` to both commands. All neutral types; for patches transfer `base.json` and `aw-BRANCH.patch` too. |
| Forgejo | Pass `--forge forgejo` to both commands. New comments and reports only. |

<a id="standalone-gitlab-ci"></a><a id="standalone-forgejo-comments"></a>

GitLab and Forgejo contexts hold the effective `policy`, not the TOML bounds.
Compile it in a trusted job from bounds whose host and `[gitlab.outputs]` or
`[forgejo.outputs]` select the forge:

```sh
agentic-job policy --allow bounds.toml --repo OWNER/REPO --clone-url https://forge.example/OWNER/REPO \
  --base main --kind analysis --outputs add_comment --max-outputs 1 > policy.json
jq -n --slurpfile policy policy.json '{policy: $policy[0], server: "https://forge.example",
  item: 7, item_kind: "issue", run_url: "https://ci.example/runs/123"}' > context.json
```

`item_kind` is `issue` or `pull-request`. Inline GitLab findings also need
`review_head`. Never take a credential destination from producer output.

## Check gh-aw release drift

The [gh-aw safe-outputs drift workflow](../.github/workflows/safe-outputs-drift.yml)
compares the latest stable gh-aw release with the corpus, validation and
publication pins. The job summary lists changed paths, not behavior changes;
it doesn't replace the pinned parity checks or update the pins.

Dispatch it on the default branch, or set the repository Actions variable
`GH_AW_DRIFT_REPORT` to `true` for weekly runs. For a local read-only run, use
`cargo run --locked -p agentic-job --bin safe-outputs-drift` from the checkout root.

## Further reference

| Topic | Reference |
| --- | --- |
| <a id="public-base-secret-evidence"></a>Public-base secret evidence | `[commit] allow-base-secret-lines` is off by default. It permits exact already-public base content, never known run secrets or new keys. [Configuration](stable-interfaces.md). |
| <a id="endpoint-redacted-patch-replay"></a>Endpoint-redacted replay | `[commit] replay-redacted-endpoints` is off by default. Only native primary GitHub PR creation can recover authenticated old-side endpoint text. [Replay](../crates/safe-outputs/src/replay.rs). |
| <a id="stacked-proposals-library-groundwork-only"></a>Stacked proposals | [Library only](../crates/safe-outputs/src/check/stack.rs); no workflow publication support. |
| <a id="library-boundary"></a>Library boundary | [`safe-outputs`](../crates/safe-outputs/src/lib.rs) handles validation and publication; callers own run admission, artifacts and credentials. [Export inventory](../crates/safe-outputs/export.paths). |
| <a id="what-is-gh-aws-and-why"></a>gh-aw compatibility | The collector runs on every forge. See [the pinned adapter](../.github/workflows/apply.yml) and [parity background](background-ghaw.md). |
| <a id="the-publication-corpus"></a><a id="upstream-javascript-disposition"></a>Upstream parity | [Corpus and pinned drivers](../crates/agentic-job/tests/corpus), [validation generator](../safe-outputs/validation.mjs), and [contributor checks](contributing.md#build-and-checks). |

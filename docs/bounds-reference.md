# Bounds and safe-output request reference

> This text is LLM generated.

This reference describes agentic-job **0.6.25** and gh-aw at commit
[`462ed682857c4ab64d40f2c85e3738fa27834839`](https://github.com/github/gh-aw/commit/462ed682857c4ab64d40f2c85e3738fa27834839).
For setup and publication, see the [safe-outputs guide](safe-outputs.md).

## Top-level bounds keys

Bounds are caller-owned TOML. [`Bounds`](../crates/safe-outputs/src/bounds.rs)
rejects unknown keys. Choose exactly one forge table and list at least one
output type in it. A type left out of the bounds is disabled.

| Key | Default | Meaning |
| --- | --- | --- |
| `hosts` | Required | Nonempty list of exact clone URL authorities, compared without regard to case, including any port. |
| `allow_http` | `[]` | Subset of `hosts` that may use plain HTTP. Cannot name `github.com` or its subdomains, even with a user or port. |
| `repos` | Required (calling repository in shared mode) | Nonempty list of checkout repository patterns or GitHub organization rules. |
| `item_sources` | `[]` | Exact repository names or GitHub organization rules for source issues outside `repos`. Does not grant checkout or output-target access to those repositories. |
| `bases` | Required | Nonempty list of base branch patterns. For push destinations, use `branches` under the push output instead. |
| `max_outputs` | Required, at least 1 | Total request ceiling, including reports and a secondary PR. The reusable workflow's `max-outputs` defaults to `"3"`; use `"max"` to take the bounds' ceiling, or specify a positive count within it. |
| `max_patch_bytes` | Unset | Primary patch size limit, at least 1,024 bytes when set. See [patch limits](#hand-back-and-patch-limits). |
| `max_patch_files` | Unset | Primary patch file count limit, at least 1 when set. |
| `protected` | `[]` | Additional path patterns that patches cannot touch: up to 64 patterns of up to 256 bytes each, case-sensitive. Also applies to a secondary PR. |
| `unprotected_files` | No exemptions | Limits where built-in protections may be lifted. See [file exemptions](#file-exemptions). |
| `commit_author` | Unset | Require a primary patch author of the form `Name <address>` in plain ASCII (name at most 60 bytes, whole value at most 200 bytes). Replacement series keep their own authors. |
| `private` | `false` | Opt in to [private-repository handling](private-repositories.md), which keeps outputs for a private target in that repository and requires a read token and egress allowlist. |
| `allowed_domains` | `[]` | Accepted for compatibility, no longer used. The collector's HTTPS link policy uses the shipped list of top-level domains, not this key. |
| `native_handlers` | `[]` | GitHub only. Route selected enabled types to agentic-job instead of gh-aw. Choices are the nine forge-write types marked **All** in the [request table](#request-fields), plus `document`. List each at most once; `document` requires it. |
| `dedupe` | `false` | Avoid overlapping dispatches for the same item and work kind. |
| `provenance` | Publisher's default footer | See [provenance](#provenance). |
| `github`, `gitlab`, `forgejo` | Exactly one required | Selects the publisher and its [forge settings](#forge-tables); requests cannot select the forge. |

In repository and base patterns, `*` matches within a path segment and `**`
also matches `/`. Both ignore case. GitHub and Forgejo repository names are
`owner/name`; GitLab also accepts nested namespaces. An organization rule has
required `org` (organization login) and `forks` (whether to match forks), plus
`properties` (string key/value pairs) and `topics` (strings), both empty by
default. Rules require GitHub and `github.com` hosts. They match live,
non-archived repositories with the specified metadata; fork rules require both
properties and topics. If `repos` includes an organization rule, any string
entries in `repos` must be exact names.

### Shared defaults and repository differences

Existing bounds files work unchanged. To opt in, pass `--shared-bounds` to
`policy` and `event`. In this mode, `--allow` points to shared bounds from the
caller's pinned wrapper or trusted base commit. Resolve the path in the trusted
policy job, outside the pull request checkout. Never take the path, revision or
calling repository from an event payload or agent output. `--allow-read-only`
guards both paths when configured. `--allow-sha256` only pins `--allow`; protect
the differences file separately from other jobs that share the runner UID.

Give `policy` the trusted caller identity with `--calling-repo OWNER/REPO`
(for GitHub, `github.repository`), not the requested target `--repo`. `event`
uses its existing `--repository` argument. When the shared file omits `repos`,
it admits the calling repository; an explicit `repos` list replaces that default.
Use the same files for both commands. `policy --org-allow` remains a separate
restriction: it must still admit the request.

The optional `--repo-allow FILE` names a slim overlay or a full standalone
bounds file. Any of `hosts`, `repos` or `bases` selects the full format. A full
file must match the shared policy field for field, including list order. An
omitted key differs from an explicit empty list or default value. The shared
file's `repository_options` table configures slim overlays, not the policy a
full file confirms; leave it out of the caller file. Both commands then use
the shared bounds. If the policies differ, the error lists the differing keys; use a slim overlay
for intentional differences. Load the repository file from the trusted base, too. Omit the flag
if the repository has no differences; a named file that is missing or invalid
refuses admission. Each file in shared mode must be a regular file; a symlink
in the last path component is refused.

A slim overlay accepts only these keys. Omitted keys inherit the shared
settings; all other keys, including host, forge, and file exemption settings,
are rejected.

| Repository key | Allowed difference |
| --- | --- |
| `max_outputs` | Set a lower count, or use a higher count up to an explicit `repository_options.max_outputs` ceiling. |
| `max_patch_bytes`, `max_patch_files` | Add a limit where none is set or lower the shared limit. |
| `trigger_bots` | Replace the shared `[github.trigger]` bot list with a subset. Use `[]` to admit no bots by name if the trigger still admits at least one role. |
| `extra_repos` | Add only exact repository names listed in shared `repository_options.extra_repos`. |
| `extra_outputs` | Enable only types defined under shared `[repository_options.extra_outputs]`, using their shared per-type options unchanged. |

For example, a shared review file can cap ordinary runs at 11 outputs and
offer a twelfth slot and a specific label to callers that opt in:

```toml
hosts = ["github.com"]
bases = ["main"]
max_outputs = 11
max_patch_bytes = 1024

[github.outputs]
add_comment = { max = 1 }
create_pull_request_review_comment = { max = 10 }

[github.trigger]
events = ["pull_request_target"]
bots = ["dependabot[bot]"]

[repository_options]
max_outputs = 12
extra_repos = ["example-org/extra"]

[repository_options.extra_outputs]
add_labels = { max = 1, allowed = ["needs-human"] }
```

A repository differences file could then contain just:

```toml
max_outputs = 12
extra_outputs = ["add_labels"]
trigger_bots = []
```

The merged bounds go through the usual validation and compile to the same
policy used by `check`. The agent doesn't supply either file or the policy.

#### Use shared bounds in a review wrapper

When calling `policy.yml` directly, set `shared-bounds` to the public
`OWNER/REPO@COMMIT:PATH.toml` of the defaults. The workflow uses the same pinned
file for event admission and policy compilation. `allow` is then optional; if
set, it names a slim overlay or matching full file in the trusted caller checkout. The workflow
passes `--tighten-only` to both commands: even if the shared file declares
`repository_options`, the caller cannot add repositories or output types or
raise the shared output ceiling. A missing or invalid named file fails the
policy job. Without `shared-bounds`, `allow` is the standalone bounds file as before.

This is the policy job of a review wrapper for `pull_request_target`. Replace
the example pins with full commit SHAs. The repository using the wrapper needs
no bounds file; `max` takes the ceiling from the effective bounds. The wrapper
still feeds the policy job's outputs to its agent, check and apply jobs in the
[usual way](workflow.md#the-pieces-and-an-agent-job-of-your-own).

```yaml
jobs:
  policy:
    uses: cgwalters-forge/agentic-job/.github/workflows/policy.yml@POLICY_COMMIT
    permissions:
      actions: read
      contents: read
    with:
      id: review-${{ github.event.pull_request.number }}
      repo: ${{ github.repository }}
      event: true
      review: true
      review-shared-task: example-org/templates@TEMPLATES_COMMIT
      kind: analysis
      outputs: add_comment,noop,create_pull_request_review_comment
      max-outputs: max
      shared-bounds: example-org/templates@TEMPLATES_COMMIT:workflow/review.toml
```

Select the pin and any differences path in trusted workflow code, never from
the event or agent. Shared bounds are not accepted with pull request checkouts
or `push-item`.

### File exemptions

In `[unprotected_files]`, each list defaults to `[]`:

| Key | Meaning |
| --- | --- |
| `repos` | Exact names or GitHub organization rules (not globs) where exemptions apply. |
| `files` | Exact basenames to remove from the [built-in protected list](../crates/safe-outputs/src/contract.rs#L142-L184), at any depth. |
| `dot_folders` | Top-level dot-folder exemptions. The only allowed entry is `.github`; [publishing safeguards](safe-outputs.md#pushing-to-a-pull-requests-branch) still apply. |

Exemptions do not override `protected` or other independent patch checks.

### Provenance

`[provenance]` has one optional key, `footer`. It replaces the default run
attribution, with `{run_url}` expanded at apply. Use nonblank text of at most
500 characters. Newlines are allowed, but not other control characters, lines
whose first non-whitespace character is `/`, or apply's marker. If caller and
organization bounds both specify a footer, they must agree. On GitHub, check
refuses nonempty `body`, `summary`, `text` or `draft_body` for a type left to
gh-aw rather than a native handler. See [footer placement](safe-outputs.md#provenance-footer).

## Forge tables

| Table or key | Default and meaning |
| --- | --- |
| `[github.outputs]`, `[gitlab.outputs]`, `[forgejo.outputs]` | Required for the selected forge. Each `TYPE` entry takes the [per-type options](#per-type-options). |
| `own-branch-repos` in `outputs` | `[]`. Up to 100 case-insensitive repository patterns, each 1–256 bytes. Matching repositories can receive admitted pushes to their own PR branches on GitHub or GitLab. A nonempty list is refused on Forgejo. |
| `upstream-pull-request-base` in `[github.outputs]` | `false`. Resolve the replacement base for a fork-side PR through a same-author, same-head PR in the fork's parent. |
| `in-repo-pull-requests` in `[github.outputs]` | `false`. Allow new `dispatch/` branches in the output repository rather than the fork. Requires `own-branch-repos` and the [publication safeguards](safe-outputs.md#pushing-to-a-pull-requests-branch). |
| `stack-steps` in `[github.outputs]` | `0` (disabled). Experimental check ceiling of up to 10 steps; a positive value requires `create_pull_request`. Workflow publication does not support stacks. |
| `push_repo` in `[gitlab]` or `[forgejo]` | Unset. Exact fork name for new PR branches; required when allowing PR creation unless GitLab uses `own-branch-repos`. A GitLab fork must be outside the target's top-level group. For Forgejo, also give apply the same fork as `--push-repo`. |
| `[github.trigger]` | Absent: events cannot start runs. For event admission, set the required `events` list from the [supported events](events.md). `roles` defaults to `["admin", "maintain", "write"]` (`["all"]` admits any human). `bots`, `commands`, and `labels` default to `[]`; `forks` defaults to `false`. Comment events require slash `commands`. Nonempty `labels` restrict item events to listed label additions (at most 50 bytes per label). Optional RFC 3339 `stop-after` prevents runs at or after that time. |
| `[github.memory]` | Absent: no memory hand-back. In the table, `max_files` defaults to 20 (1–100), `max_file_bytes` to 16 KiB (1 byte–100 KiB), and `max_bytes` to 64 KiB (`max_file_bytes`–1 MiB). `extensions` defaults to `["md", "txt", "json"]`; choose a nonempty list from those plus `jsonl` and `csv`. |
| `[github.test_evidence]` | Absent: no test evidence. In the table, `max_attempts` defaults to 5 (1–10) and `max_log_bytes` to 256 KiB (1 byte–1 MiB) per log. |
| `[github.secondary_pull_request]` | Absent: no secondary PR. Requires an exact `repo` and `base`, `branch_prefix` ending in `/`, `max = 1`, `max_patch_bytes` of at least 1,024 and `max_patch_files` of at least 1. Always draft. Optional nested `unprotected_files` defaults to no exemptions; its `repos` may name only the secondary repo. |

## Per-type options

[`OutputLimit`](../crates/safe-outputs/src/contract.rs) defines the keys under
`[FORGE.outputs.TYPE]`. Options that apply only to particular types are listed
below; defaults shown for required options do not satisfy validation.

| Option | Applies to | Default and meaning |
| --- | --- | --- |
| `max` | All types | Required, at least 1. Exactly 1 for `create_pull_request`, `push_to_pull_request_branch` and `document`. For label changes and person outputs, also caps labels or logins per request. |
| `document` | `document` | Unset. The settings default to `public = false` (a secret gist, readable by anyone with the URL) and `gist_ids = []` (creation only). List up to 100 IDs of owned gists for updates; each ID is 1–64 lowercase hex digits. |
| `allowed` | `create_issue`, `create_pull_request`, `add_labels`, `remove_labels`, `add_reviewer`, `assign_to_user` | Unset. For issue and PR creation, omission adds no check-side label restriction and `[]` admits none. Native GitHub PR creation adds no labels without a list. Label changes require an explicit list. Reviewer and assignee outputs require a nonempty list of exact logins (up to 39 characters per login). |
| `blocked` | `create_issue`, `add_labels`, `remove_labels` | `[]`. Deny these labels even if `allowed` lists them. |
| `projects` | `update_project` | `[]`; requires a nonempty list of exact GitHub Projects v2 URLs. |
| `fields` | `update_project`, `update_issue`, `update_pull_request` | `[]`; requires a nonempty list of project field names, issue fields (`title`, `body`, `status`), or PR fields (`title`, `body`, `draft`, `update_branch`), respectively. |
| `branches` | `push_to_pull_request_branch` | `[]`; requires a nonempty list of case-sensitive branch patterns. |
| `replacement_max_commits` | `push_to_pull_request_branch` | `0` (off). Up to 50 commits; workflow publication of a replacement is GitHub-only. |
| `replacement_max_files` | Push with `replacement_max_commits` enabled | `0` (use `max_patch_files` for the series). A positive value up to 500 sets the series-wide file limit instead; the regular file limit still applies per commit. |
| `own_author` | GitHub `push_to_pull_request_branch` | Unset. One login whose own PRs may be admitted beyond `repos`; apply must push as that login. |
| `name` | `create_check_run` | Unset; requires one fixed nonempty name, up to 64 bytes. Do not use a name required by branch protection or a ruleset. |
| `category` | `create_discussion` | Unset; requires one fixed category name, slug or node ID, up to 64 bytes. |
| `allowed_reasons` | `hide_comment` | `[]`; requires a nonempty subset of `SPAM`, `ABUSE`, `OFF_TOPIC`, `OUTDATED`, `RESOLVED`, `LOW_QUALITY`. |
| `ready_when_complete` | `create_pull_request`, GitHub `push_to_pull_request_branch` | `false`. Open a completed PR ready rather than draft, or mark an existing GitHub PR ready after a verified push. GitLab and Forgejo refuse a push with this setting enabled. |
| `comment_on_duplicate` | Native GitHub `create_issue` | `false`. Post the body on a same-title open issue instead of opening another. The match is in the output repository, not limited to the fixed comment target. |

## Request fields

Write one JSON object per line with `type` and the fields listed below.
**Bold** fields are required by the collector schema. The field lists and
gh-aw fallback counts come from [`validation.json`](../safe-outputs/validation.json);
these counts are not defaults for the bounds' required `max`. Collection is
not permission to publish: check and apply also enforce policy, targets and
forge-specific restrictions. **All** means GitHub, GitLab and Forgejo workflow
publishers; **Report** means all three accept it without a forge write.

| `type` | Where | gh-aw default count | Request fields |
| --- | --- | --- | --- |
| `add_comment` | All | 1 | **`body`**, `comment_id`, `item_number`, `pr`, `pr_number`, `reply_to_id`, `repo`, `target`, `temporary_id` |
| `create_pull_request` | All | 1 | `base`, **`body`**, **`branch`**, `dependencies`, `draft`, `labels`, `repo`, `stack_position`, `stack_root`, `temporary_id`, **`title`** |
| `push_to_pull_request_branch` | All | 1 | `branch`, **`message`**, `pull_request_number`, `repo` |
| `create_pull_request_review_comment` | All | 1 | **`body`**, **`line`**, **`path`**, `pull_request_number`, `repo`, `side`, `start_line` (GitHub only) |
| `create_issue` | All | 1 | `blocked_by`, **`body`**, `fields`, `labels`, `parent`, `repo`, `temporary_id`, **`title`** |
| `close_issue` | All | 1 | `body`, `confidence`, `duplicate_of`, `issue_number`, `rationale`, `repo`, `state_reason`, `suggest` |
| `close_pull_request` | All | 1 | **`body`**, `pull_request_number`, `repo` |
| `add_labels`, `remove_labels` | All | 5 each | `item_number`, **`labels`**, `repo`. On GitLab replace `item_number` with exactly one of `issue_number` or `pull_request_number`. |
| `noop` | Report | 2 | **`message`** |
| `missing_data` | Report | 20 | `alternatives`, `context`, `data_type`, `reason` |
| `missing_tool` | Report | 20 | `alternatives`, **`reason`**, `tool` |
| `add_reviewer` | GitHub | 3 | `pull_request_number`, `repo`, `reviewers`, `team_reviewers` |
| `assign_to_user` | GitHub | 1 | `assignee`, `assignees`, `confidence`, `issue_number`, `rationale`, `repo`, `suggest` |
| `create_check_run` | GitHub | 1 | **`conclusion`**, `pr`, `pr_number`, `pull_number`, `pull_request_number`, **`summary`**, `text`, **`title`** |
| `create_discussion` | GitHub | 1 | **`body`**, `category`, `repo`, **`title`** |
| `hide_comment` | GitHub | 5 | **`comment_id`**, `reason`, `repo` |
| `link_sub_issue` | GitHub | 5 | **`parent_issue_number`**, `repo`, **`sub_issue_number`** |
| `mark_pull_request_as_ready_for_review` | GitHub | 1 | `pull_request_number`, **`reason`**, `repo` |
| `reply_to_pull_request_review_comment` | GitHub | 10 | **`body`**, **`comment_id`**, `pull_request_number`, `repo` |
| `resolve_pull_request_review_thread` | GitHub | 10 | **`thread_id`** |
| `update_issue` | GitHub | 1 | `assignees`, `body`, `issue_number`, `labels`, `milestone`, `operation`, `repo`, `status`, `title` |
| `update_pull_request` | GitHub | 1 | `body`, `draft`, `operation`, `pr`, `pr_number`, `pull_request_number`, `repo`, `title`, `update_branch` |
| `update_project` | GitHub | 10 | `content_number`, `content_type`, `create_if_missing`, `draft_body`, `draft_issue_id`, `draft_title`, `field_definitions`, `fields`, `issue`, `operation`, **`project`**, `pull_request`, `target_repo`, `temporary_id`, `view` |
| `document` | GitHub, native only | — | **`title`**, **`files`**, **`summary`**, `gist_id` |

For `document`, give a nonblank title of at most 128 bytes, an object mapping 1–10
Markdown filenames to nonblank text, and an array of exactly three nonblank
summary lines of at most 200 bytes each. The title and summary cannot contain
control characters. Filenames are at most 128 bytes, end
in `.md`, do not start with a dot, and use ASCII letters, digits, `_`, `-` and
`.` only. The title, filenames, file contents and summary together may use at
most 46,000 bytes. With `gist_id`, update that allowed, owned gist; otherwise
create one. The summary goes on the fixed issue. Do not batch other writes
with it.

Some collector fields have narrower rules at check:

- For a fixed comment target, `add_comment` cannot use `comment_id`, `reply_to_id`
  or `target` to redirect the comment. GitLab notes need a fixed item and kind;
  Forgejo issues and PRs share numbers.
- `close_issue` needs a nonblank `body`; `state_reason`, if supplied, must be
  `completed` or `not_planned`. `create_issue` cannot use `blocked_by` or `parent`
  to link another issue. Label changes and close requests need an explicit
  `repo` and a positive item number.
- `update_issue` and `update_pull_request` may change only the configured
  `fields`. Use `issue_number` or `pull_request_number`, respectively, not an
  alias. `operation` requires permission to change the body.
- `add_reviewer` and `assign_to_user` need explicit `repo` and item number;
  use `reviewers` or `assignees`, not `team_reviewers` or `assignee`.
  `create_check_run` needs `pull_request_number` and cannot conclude `success`.
- `update_project` passes check with an allowed `project`, `target_repo`
  matching the policy repository, `content_type: "issue"`, positive
  `content_number`, and a nonempty `fields` object with allowed field names
  and string or numeric values. Check refuses the other schema fields.
- GitLab and Forgejo inline comments need an admitted PR and a trusted review
  head. `side` defaults to `RIGHT`; a stale head or unresolvable diff position
  refuses publication. For new drafts, GitHub uses the draft flag. GitLab
  prefixes the title with `Draft:` followed by a space, and Forgejo prefixes
  it with `WIP:` followed by a space.

## Hand-back and patch limits

| Item | Limit |
| --- | --- |
| Agent request file | 1 MiB and 1,000 nonblank lines; going over either refuses the entire hand-back. |
| Outcome file | 64 KiB. |
| Primary patch | Check reads at most 64 MiB, lowered by `max_patch_bytes` when set. The GitHub handler size setting rounds a configured limit down to whole KiB. With `max_patch_files` unset, there is no configured file count limit. |
| Replacement series | At most the smaller of 4 MiB and the primary patch read limit. Each commit must have a nonempty patch and pass check. The commit and file limits come from the [push options](#per-type-options). |
| Collector text cuts | The common body cutoff is 65,000 UTF-16 units, with field-specific cuts in `validation.json` (for example, 128 for a new issue or PR title and 256 for `missing_data` or `missing_tool`'s `reason`). Sanitized text can get a truncation notice. |
| `add_comment` handler budget | Check reserves 1,842 of 65,536 UTF-16 units and 4 of 50 links for apply and the footer. A native comment accompanying a verified push reserves additional space for the push note. |
| Label count | Check enforces the pinned handler caps of 10 distinct labels on `create_issue` and 10 entries on `add_labels`, in addition to caller limits. |

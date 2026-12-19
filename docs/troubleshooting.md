# Troubleshoot a GitHub Actions run

> This text is LLM generated.

Open the run in the **calling** repository, not the repository that hosts the
reusable workflow. GitHub shows called jobs under names such as `run / policy`
and `run / check`. Start with the job that stopped progress.

| Symptom | First evidence to inspect |
| --- | --- |
| **Policy skipped the run.** The policy job succeeded, but the agent and later jobs were skipped. | Open the policy job summary and the **Decide whether the event may start a run, and write the task** step. Its reason explains the `admitted=false` decision. A failed policy job is a different case: see [where a run is refused](workflow.md#where-a-run-is-refused). |
| **Check refused the hand-back.** | In the check job, open **Show why check refused the outputs** for the collector or policy errors. If the caller retained `check-diagnostics`, read `report.json` for policy errors (`check_refused` in the audit) or `agent_output.json` for collector errors. The collector can refuse before the policy check writes a report. |
| **Apply was blocked rather than failed.** | Check the apply job's conclusion and its summary for the missing prerequisite. A blocked run has a successful apply and `blocked: true` in `applied.json`; when there is an item status comment, its blocked line starts with the hidden marker `<!-- agentic-job-outcome: blocked -->`. If apply failed, start with its first failed step even if an `applied.json` exists. See [what a run leaves](workflow.md#what-a-run-leaves). |
| **Startup failed and there is no run summary.** | The exit 4 annotation names a failure class and a one-line reason. For example, `clone_failed` covers repository clone failures, including timeouts; the log has Git's detailed diagnostic. A launch error from `run` can still be exit 2 with no failure class. See the [exit states](interface.md#exit-states) and [failure and retry contract](stable-interfaces.md#why-a-run-failed). |

## Auditing downloaded artifacts

From `https://github.com/OWNER/REPO/actions/runs/RUN_ID`, take the repository
and numeric run ID. Download the evidence available for that run into a fresh
directory:

```sh
repo=OWNER/REPO
run=RUN_ID
dir=$(mktemp -d)
gh run download "$run" --repo "$repo" --dir "$dir" \
  --pattern 'agent-run' --pattern 'safe-outputs' --pattern 'checked-outputs' \
  --pattern 'check-diagnostics' --pattern 'applied'
agentic-job audit "$dir"
```

The patterns select whichever of those artifacts exist. If a caller adds an
`artifact-prefix`, or the artifact names include a run or attempt suffix, use
the actual names shown on the run page. For audit, rename the downloaded
directories to the unadorned names above. Where there are several attempts or
workflow calls, keep each one's evidence separate. For a local `run --out DIR`,
audit reads `DIR/run/summary.json`; it also accepts a flat download.

The audit reads available evidence offline without executing it or applying
the patch. It reports tool calls, denials, handed-back requests, refusals and
[estimated cost](workflow.md#run-cost). Read `applied/applied.json` separately
for what apply published. Audit prefers `checked-outputs` to `check-diagnostics`,
which contains only refusal reports, not requests or patches. A caller can
retain those reports with `agentic-job diagnostics copy SOURCE DESTINATION`
in a step that runs after either refusal gate fails; they are not input to apply.

Add `--json` for the `agentic-job-audit/v1` report. Its stable finding codes
are `proxy_denied`, `permission_denied`, `run_failure`, `patch_dropped`,
`collector_refused`, `check_refused`, `cost_unknown`, `collector_missing`,
`check_missing` and `handback_missing`. Findings alone do not cause a
nonzero exit; malformed input does. Audit reads the summary rather than
replaying the transcript and is not an attestation.

## If an artifact is missing

Artifacts may expire or never have been uploaded. Missing artifacts do not
mean a check passed. Audit needs `summary.json`; if it is missing, read the
job logs instead. For a missing refusal report, use the check job's annotations
or refusal step. Open the relevant attempt in the browser, or use the same
`repo` and `run` values to fetch its logs (`--attempt 1` selects the first attempt):

```sh
gh run view "$run" --repo "$repo" --attempt 1 --verbose
gh run view "$run" --repo "$repo" --attempt 1 --log
```

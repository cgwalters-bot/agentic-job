---
description: Run untrusted CI steps, a coding agent included, without the credentials they could misuse.
---

# agentic-job

> This text is LLM generated.

agentic-job runs a coding agent in CI with no write token and no
model key in its reach, and has another machine check what it
produced before anything with a write token acts on it.

[Get started](../docs/quickstart.md), or read [how it works](overview.md).

## Try it in a workflow

To harden a job without an agent, start with a fresh, trusted runner from the
[host guide](../docs/secure-host.md#example-harden-a-deterministic-job).
Replace `SOURCE_OWNER/SOURCE_REPO` with the repository publishing the action,
`COMMIT` with a reviewed commit and `make check` with your test command.
Install any system packages before hardening the runner.

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: SOURCE_OWNER/SOURCE_REPO/secure-host@COMMIT
        with:
          egress: write-policy
      - run: make check
```

## Compared with GitHub Agentic Workflows

agentic-job callers write [ordinary workflow YAML](../docs/workflow.md), not
Markdown compiled into workflows. See the [gh-aw comparison](../docs/background-ghaw.md)
for the differences in runners, agents and publishing.

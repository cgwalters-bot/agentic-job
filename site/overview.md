# How it works

> This text is LLM generated.

## Core model

The [GitHub workflow](../docs/workflow.md) separates these stages:

1. **Policy** decides where the run may act and which outputs it may request.
2. **Produce** runs the script or agent without publishing credentials. It leaves
   a hand-back: requests for changes and, when needed, a patch.
3. **Check** validates the hand-back against policy on a separate trusted runner.
4. **Apply** publishes only admitted requests. It holds the publishing credential
   and does not execute agent-produced code.

See [Safe outputs](../docs/safe-outputs.md) for what a hand-back may contain.

## Host Security vs Agent Security

On supported GitHub Actions runners, [`secure-host`](../docs/secure-host.md)
prevents later steps from regaining `sudo`. Removing root access does not
hide credentials from code running as the same user. For broker-backed
agents, the provider key stays with the [inference broker](../docs/inference.md);
the agent receives only a token for its own run.

## Try it

Use the [Quickstart](../docs/quickstart.md) to run a model-backed agent on
your GitHub repository, try a fixed issue note on GitLab, or check a
scripted patch on Forgejo.

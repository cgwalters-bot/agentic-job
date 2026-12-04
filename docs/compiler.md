# Hand-written workflows, not a compiler

> This text is LLM generated.

Workflows that call agentic-job are written by hand. Nothing generates them,
and no workflow compiler or generator is a supported way to write them. A
caller writes ordinary CI YAML that calls the [reusable workflow](workflow.md)
pinned to a reviewed commit.

## What the reusable workflow fixes

A caller that calls `agentic-job.yml` whole cannot add steps to its jobs, so
the agent job's steps and the split between proposing, checking and applying a
change stay as reviewed. A caller that
[writes its own agent job](workflow.md#the-pieces-and-an-agent-job-of-your-own)
owns those steps and that split. Either way the caller chooses the runner and
the inputs it is [trusted with](requirements.md#actors-and-trust).

## What stands in for compiler guarantees

A compiler can own a whole generated workflow and reject hand edits to it. Here
the YAML around the call is yours, and these checks cover it:

- [`agentic-job workflows check`](workflows-check.md) requires each job not [exempted](workflows-check.md#exemptions) to
  follow one of the [supported layouts](workflows-check.md#choose-a-job-layout)
  and checks action pins and expressions in executable fields.
- A [required caller check](workflows-check.md#installing-a-caller-check), run
  from a trusted revision as [workflow ingress](workflow-ingress.md) describes,
  keeps a pull request from changing the rules that vet it.

These checks catch known unsafe patterns; they do not replace review of
workflow changes. The [gh-aw comparison](background-ghaw.md) explains how
compiled gh-aw workflows differ.

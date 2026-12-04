# Why there is no workflow compiler

> This text is LLM generated.

GitHub callers write YAML and call a [reusable workflow](workflow.md) by
reviewed commit. A caller cannot insert steps into the called jobs, but it
still chooses the runner and provides inputs. In particular, `packages` and
`npm` are trusted setup inputs, not values to forward from untrusted dispatch
data.

## What a compiler can enforce

A compiler can control the entire generated workflow and reject edits to the
generated file. A reusable workflow controls only its own jobs. Check the YAML
around the call with [`agentic-job workflows check`](workflows-check.md), and
use [workflow ingress](workflow-ingress.md) to check changes before merging.

## The options that were not chosen

The [workflow-compiler prototype](https://github.com/cgwalters-forge/workflow-compiler)
and a [gh-aw host-user fork](https://github.com/cgwalters-forge/gh-aw) explored
generating GitHub Actions YAML. They are not supported authoring paths.
See the [gh-aw comparison](background-ghaw.md) for the difference between
compiled workflows and the reusable workflow used here.

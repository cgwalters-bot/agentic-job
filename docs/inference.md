# Inference through an external service

> This text is LLM generated.

Use [Praxis](inference-praxis.md) to keep the provider key off the runner.
Praxis still gives the agent a run token. The standalone CLI's experimental
[`external` mode](#credentialless-runs) does not; it leaves admission,
metering and cleanup to the external service and its operator.

## Credential boundary

The agent and `run` share the runner's user, so the agent can read anything
`run` holds; separate processes, environment filtering, Yama or `hidepid=2` do
not change that. Keep provider keys, MCP credentials and OIDC request
credentials off the agent machine. `run --runner-home` refuses API-key mode,
configured MCP and known OIDC request environment variables; those checks do
not inventory credentials on the machine. Check and apply run elsewhere and
never execute agent-produced code.

Do not work around a [runner-mode refusal](interface.md#removed-keys-and-runner-mode-refusals).
See [which tokens reach what](workflow.md#which-tokens-reach-what) for the
GitHub workflow. A disposable container can take over
[host isolation](gitlab.md#explicit-external-host-isolation), not credential
handling.

## Standalone AWF compatibility spike

The [mock test](../crates/agentic-job/tests/awf_spike.rs) exercises incremental
Anthropic and OpenAI streaming and mock Anthropic identity exchange and renewal
against a pinned AWF proxy. It uses HTTP clients, not agent binaries. It does
not establish live compatibility or make AWF a supported backend.

### Reproduce the mock check

Run only on an already permitted disposable Linux host with no live credentials
in use for the check. It needs rootless Podman, `unshare`, `timeout`, `ip`, Git, Node and
npm, and the usual Rust build tools. Fetch public build dependencies first;
the actual check runs offline. From the repository root, with `AWF_CHECKOUT`
set to an empty scratch path outside this repository:

```sh
git init "$AWF_CHECKOUT"
git -C "$AWF_CHECKOUT" fetch --depth=1 https://github.com/github/gh-aw-firewall.git \
    ceeeaf9d3457472021c36d234070b37d4a910d82
git -C "$AWF_CHECKOUT" checkout --detach FETCH_HEAD
npm --prefix "$AWF_CHECKOUT/containers/api-proxy" ci --ignore-scripts --omit=dev --no-audit --no-fund
cargo fetch --locked
just awf-spike "$AWF_CHECKOUT"
```

If the network namespace cannot be created, skip the check rather than run
on the host network. Ordinary workspace checks leave the spike off.

## Contract for an externally managed service

This is a deployment contract, not a management API implemented by `run`.
A trusted operator off the runner provisions a run before launch. The service
holds and renews upstream credentials, admits only the assigned job, and
enforces request and spend limits before forwarding work, including retries
and concurrent requests. It reports run-correlated usage and distinguishes
denials from upstream failures and incomplete accounting.

Before launch, verify model access, streaming, job-scoped admission, limits
and expiry. End the run on success, failure or cancellation, then reconcile
usage. Expiry must stop admission even if the operator disappears. Verify
those properties with the intended service and clients before replacing Praxis;
the mock spike does not prove them.

## What a broker provides

See the [Praxis run API and default routes](inference-praxis.md#what-a-broker-provides).

## What `run` does

See the [Praxis configuration and lifecycle](inference-praxis.md#what-run-does).

### Configuration

See [Praxis configuration](inference-praxis.md#configuration) for the current
CLI keys and reusable workflow inputs.

### Registration modes

See [Praxis registration modes](inference-praxis.md#registration-modes) for
how the current CLI gets a run token or skips registration.

### Credentialless runs

See [the experimental `external` mode](inference-praxis.md#credentialless-runs)
for what the current CLI does and what the owner must supply.

### What you can rely on

See [Praxis run behavior](inference-praxis.md#what-you-can-rely-on) for
request accounting and cleanup.

## Forges

See [Praxis registration by forge](inference-praxis.md#forges) for the
supported registration paths.

## Which workflows a broker admits

See the [Praxis workflow admission policy](inference-praxis.md#which-workflows-a-broker-admits).

## Reaching the broker

See [Praxis runner egress and broker routing](inference-praxis.md#reaching-the-broker).

## Prompt caching

See [Praxis prompt caching](inference-praxis.md#prompt-caching) for the
current integration's cache reporting and configuration.

## A provider API key

These options would put a provider credential where the agent can read it,
and are refused in runner mode and by the reusable workflows:

| Option | Why it is refused |
| --- | --- |
| `register = "api-key"` | `run` would hold the provider key. `INFERENCE_API_KEY` is declared for compatibility but forwarded to no job. |
| `inference-provider: github` | Implies `api-key`; a Copilot-capable token pays for inference. Do not grant `copilot-requests: write` or pass that token to the agent job. |
| `inference.front = true` | `run` would hold the broker's upstream token in its own memory |
| `stop-long-retry-after` | Needs `front` or `api-key` to see upstream 429s, so it has no runner-mode effect |

Do not compose a second-user caller to enable them. Externally owned billing
or key injection needs a [verified external service](#contract-for-an-externally-managed-service).

### On a multi-user guest

Some test systems put a secret on a wrapper's command line. Mounting `/proc`
with `hidepid` hides other users' processes, not same-user processes or
`run`'s memory, so it is not a credential solution. Keep credential injection
off the agent's machine.

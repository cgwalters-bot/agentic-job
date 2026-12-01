# Inference through an external service

> This text is LLM generated.

The goal is for an agent to reach its model through a per-run provider base URL,
with only a public placeholder if its SDK requires a key. A trusted owner off
the agent machine holds the upstream credential and controls who can use the
endpoint, how much they can spend, and when access ends. The agent uses ordinary
model API routes; it does not exchange identity tokens or run the proxy.

The owner can source credentials from a stored API key, provider OIDC federation
(such as Anthropic Workload Identity Federation or Azure Entra), or an external
broker. See [gh-aw authentication](https://github.github.com/gh-aw/reference/auth/)
for the names gh-aw uses to configure federation in its AWF api-proxy. These
are credential sources for the external service, not agentic-job settings.

Today, [Praxis](inference-praxis.md) is the supported production deployment:
the agent still gets a short-lived broker run token, not just a base URL. The
credentialless client contract below is a proposal, not an available backend
selector. The AWF spike verified Anthropic and OpenAI wire shapes and Anthropic
federation with mocks only; Vibe and Entra were not tested.

## Credential boundary

The agent and `run` share the runner's user, so the agent can read anything
`run` holds; separate processes, environment filtering, Yama or `hidepid=2` do
not change that. Keep provider keys, MCP credentials and OIDC request
credentials off the agent machine. `run --runner-home` refuses API-key mode,
configured MCP and known OIDC request environment variables; those checks do
not inventory credentials on the machine. Check and apply run elsewhere and
never execute agent-produced code.

What the agent can still read:

| Credential | Why it is there | How to limit it |
| --- | --- | --- |
| The broker's run token | The agent's model requests carry it | Broker caps, expiry and `run` ending the run at finish; none under [`external`](#credentialless-runs) |
| A forge read token (GitHub workflow) | Lets the agent read issues, pull requests and logs | `github-reads: false` stops forwarding it |

So broker inference is not credentialless inference
([#2903](https://github.com/cgwalters-forge/agentic-job/issues/2903)). Do not
add a second user or a local proxy to work around a
[runner-mode refusal](interface.md#removed-keys-and-runner-mode-refusals).
A disposable container job can take over host controls, not credentials; see
[external host isolation](gitlab.md#explicit-external-host-isolation).

## Standalone AWF compatibility spike

**Go for the tested wire protocols; no-go as a drop-in inference backend.**
The [AWF api-proxy at `ceeeaf9`](https://github.com/github/gh-aw-firewall/tree/ceeeaf9d3457472021c36d234070b37d4a910d82/containers/api-proxy)
ran standalone from its unmodified source, without the AWF firewall or a
runner configuration change. The spike ran with Node 24.22.3 and synthetic
credentials in a rootless, loopback-only network namespace.

| Surface | Observed result |
| --- | --- |
| Claude Code wire shape | `ANTHROPIC_BASE_URL` is the Anthropic listener origin, **without** `/v1`. `GET /v1/models` returned the mock model and `POST /v1/messages` streamed SSE. The mock saw AWF's stored Anthropic key, not the client's placeholder bearer. |
| OpenCode wire shape | The OpenAI listener base ends in `/v1`; use it as OpenCode's provider `options.baseURL` (`OPENAI_BASE_URL` in the probe). `GET /v1/models` returned the mock model. Chat Completions and Responses both streamed SSE with AWF's stored OpenAI key upstream. |
| Anthropic federation | AWF requested and exchanged a mock identity assertion with the configured audience. A short lifetime triggered a second mint and exchange, and a subsequent Messages stream used the refreshed bearer. |
| Vibe | No dedicated Mistral adapter among this pin's standalone defaults. A Chat Completions pass is not Vibe compatibility: the current launcher expects `/mistral/v1`, and `external` cannot satisfy Vibe's request-cap requirement. Not tested. |
| Azure Entra | AWF has an Entra flow, but this pin selects a Microsoft login host from the configured cloud rather than accepting a local exchange URL. A separate offline DNS/TLS fixture or a supported endpoint override is needed to test exchange and refresh. Not tested. |

The stream fixture waits for the client to see the first event before sending
the last one. This checks incremental delivery, not just SSE formatting after
a buffered response. The probes use HTTP clients with the same base URL and
auth shape, not Claude Code or OpenCode binaries. Full agent sessions, live
federation, release images, and production TLS were not verified.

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

The fresh network namespace prevents accidental calls to live upstreams. The
check supplies only synthetic process credentials and a dynamically bound
loopback mock; it kills and reaps the sidecar between cases and removes its
scratch logs on normal exit. The four-minute deadline covers the build and the
probe; a PID namespace also tears down processes on timeout. This is traffic
containment for the fixture, not isolation
between an agent and production secrets. If the namespace cannot be created,
leave the capabilities unverified on that host; don't run the check on its
normal network. Ordinary workspace checks leave the spike off.

## Contract for an externally managed service

Start with a client contract, not a proxy implementation. This is a proposal,
not a new configuration option:

- The agent receives only configured, per-run provider base URLs and a public
  placeholder where its SDK requires a key. Use the provider's normal model
  routes and streaming. The service must not treat the placeholder as proof
  of admission. No identity exchange, token refresh or control API is part of
  the agent-facing contract.
- A trusted owner off the agent machine provisions the endpoint and picks
  the credential source: stored key, provider federation or external broker.
  It limits admission to the assigned job and keeps the upstream route, control
  plane and credentials outside the agent's reach. A loopback URL alone does
  not do this; use a job-scoped transport or an isolated disposable job network
  with no route to other runs' listeners.
- The owner waits for usable credentials and the requested model path before
  launch, failing closed if readiness is late or unknown. A bound listener or
  health response is not proof of model access. AWF has health, validation
  and discovery signals; the spike waited for model listing and verified a
  stream, not a production readiness gate.
- The owner enforces the run's request and spending limits on the service
  path, obtains usage separately from agent output, and reports missing usage
  explicitly rather than assuming zero. AWF has usage logs, rate limits and
  credit-budget settings, but this check proves neither their accounting
  semantics nor parity with `limits.max-requests`. Agent-side polling is not
  a hard cap.
- On success, failure or cancellation, the owner stops admission, reaps the
  sidecar or revokes the run, and collects final usage before discarding its
  state. Set an independent expiry so a lost owner cannot leave inference
  open. Process exit in this check does not verify revocation or that expiry.

Keep AWF a candidate for the service's forwarding component, outside the
runner. Recommend reuse only after the externally managed service demonstrates
this contract and the required client/provider combinations. The mock result
does not justify starting a credentialed sidecar from `run` or trading away a
runner refusal or cap.

### Praxis migration

The [internal Praxis adapter](../crates/agentic-job/src/run/inference/praxis.rs)
keeps the [current deployment](inference-praxis.md)'s run control API separate
from the provider URLs Claude Code, OpenCode and Vibe use. Existing configuration
and workflow defaults, separate-job token handoff, request counting,
end-before-handback, redaction, and legacy summary and audit fields are unchanged.
Current Praxis callers should not switch to `external`: that mode neither
counts requests nor ends a run.

The external owner still needs to demonstrate isolation, readiness, metering,
caps and teardown with disposable mocks, then verify real client behavior and
close the Vibe and Entra gaps before proposing new caller settings. The
standalone AWF spike did not deploy a service or establish that contract.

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

`summary.json` reports `cache_ratio` from the broker's `cache_read` and
`input` token counts, or marks agent-reported figures as such when the broker
has no record. Caching is set by agent and provider configuration. For
opencode models that need encrypted reasoning replay, set
`"options": {"include": ["reasoning.encrypted_content"]}` in the configuration
repository.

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

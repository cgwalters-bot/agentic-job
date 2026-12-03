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

This draft specifies behavior, not a management API or a new configuration
option. The inference service is externally managed and opt-in; `run` does not
start or manage a proxy. The agent gets per-run provider base URLs and, where
an SDK requires a key, a public placeholder. Model calls use the provider's
normal routes and streaming. The placeholder grants no access.

A trusted owner off the agent machine provisions the run and holds the stored
key, provider federation credentials or broker access outside the agent's
reach. The service admits only the assigned job, so another job cannot consume
its budget or use its endpoint. A loopback URL by itself is not isolation.
Neither the upstream credentials nor the service's controls for provisioning,
metering or ending runs are exposed to the agent. Read-only forge access is
separate; it is not inference admission or a credential source.

### Readiness

Before launch, the owner must verify that the assigned job can reach the
configured provider route, that the service has usable upstream credentials
for the requested model, and that the run's limits and expiry are in force.
A listener or health response alone does not show model access. Wait only up
to a caller-defined startup deadline; do not launch if any required check
fails or remains unknown. If upstream credentials need renewal, the service
handles it without involving the agent or falling back to a runner-side key.

### Usage and caps

The service is the source of truth for usage. It must give the trusted owner
a run-correlated request count during the run and a final record after it
ends, along with provider-reported token usage and spend in declared units
where available. State which calls count toward the request limit and how
retries, failures and interrupted streams affect counts and charges. Mark
missing or partial data as such; unknown spend is not zero. Agent output is
not evidence that a cap held.

Apply configured request and spending limits before forwarding work that
would exceed them, including concurrent requests and retries. If cost is
known only after a response, bound the cost of in-flight work before admitting
it; a service that cannot bound spend must not claim a hard spending cap.
Stop admitting work if the service cannot determine that it is within the
required limits. Report each effective limit and unit, the corresponding
usage and whether enforcement denied work. Distinguish a cap denial from
ordinary rate limiting, upstream failure or unavailable accounting, so that
the owner does not treat a cap as a transient error. Polling by the runner
is not a substitute for enforcement on the service path.

### Teardown

On success, failure or cancellation, the owner must explicitly end the run.
Ending it stops new admissions, bounds settlement of in-flight requests and
leaves final usage available to the owner. Ending an already closed run must
not reopen it. The service enforces an expiry independent of the owner to
bound access when the owner disappears. The owner checks closure and collects
final usage within a deadline; if closure cannot be confirmed or usage is
incomplete, report that separately rather than presenting a clean teardown.

### Praxis migration

The [internal Praxis adapter](../crates/agentic-job/src/run/inference/praxis.rs)
keeps the [current deployment](inference-praxis.md)'s run control API separate
from the provider URLs Claude Code, OpenCode and Vibe use. Existing configuration
and workflow defaults, separate-job token handoff, request counting,
end-before-handback, redaction, and legacy summary and audit fields are unchanged.
Praxis registration OIDC authenticates to the broker, not to the model
provider. Keep the existing Praxis path and caller settings unchanged. The
experimental `external` mode is not a drop-in replacement: it neither counts
requests nor ends a run, refuses `limits.max-requests` (which Vibe requires),
and is not supported through the reusable workflow.

### Evidence before changing defaults

The [standalone AWF spike](#standalone-awf-compatibility-spike) is mock evidence
for wire compatibility and mock Anthropic exchange and refresh. It does not
establish service readiness, accounting, access isolation or revocation. AWF
is a candidate for forwarding, not a selected service or a drop-in backend.

- **Disposable verification.** For a pinned service version, provide
  repeatable results for readiness success and timeout, usage reconciliation
  (including partial streams and missing usage), cap denials under concurrent
  work and retries, and closure on success, failure and cancellation. Show
  that loss of the owner still ends admission by expiry and that a closed run
  rejects new work. Include expected and observed counts and cap outcomes.
- **Live opt-in verification.** With real clients and the intended provider
  routes, verify model access and incremental streaming over the intended
  transport, job-scoped admission with two concurrent jobs, and isolation of
  credentials from the runner. Reconcile service usage and cap outcomes
  against provider records, and confirm closure and expiry in that deployment.
  Where federation is proposed, show real exchange and renewal for that
  provider. Record versions, tested combinations and gaps without credentials.
- **Compatibility and rollback.** Demonstrate every client and credential
  source the proposed default would cover. Vibe and Entra remain unverified;
  a passing OpenAI probe or mock Anthropic exchange does not cover them. Keep
  unsupported combinations on their existing path, verify unchanged Praxis
  behavior, and show how an opted-in caller returns to Praxis before proposing
  any default change.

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

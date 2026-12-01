# Inference through a broker

> This text is LLM generated.

A real agent reaches its model through a broker on another machine that holds
the provider key. The run normally gets a short-lived, capped run token from it
and ends that token when the agent finishes.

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

### Contract for an externally managed service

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

### Migrate the current Praxis backend without changing it

Keep existing inputs, defaults and workflow jobs. Behind the current modes,
move the Praxis protocol into an adapter, without changing registration proof,
run-token handoff, usage polling, or retry and end-before-handback behavior.
In particular, do not map current Praxis callers to `external`:
that mode does not count requests or end a run.

1. Keep [route defaults, registration headers, and usage schema](../crates/agentic-job/src/run/inference.rs#L47-L56)
   in the Praxis adapter and retain its register, poll and end semantics.
   Keep the separately registered workflow token and `plain`/`token-file`
   behavior as they are. Cover the adapter with the existing mock broker tests.
2. Share only client endpoint rendering across backends: today
   [Claude Code](../crates/agentic-job/src/run/agent.rs#L658-L675) and
   [OpenCode](../crates/agentic-job/src/run/agent.rs#L941) already take resolved
   URLs; [Vibe](../crates/agentic-job/src/run/agent.rs#L630) derives a Praxis
   path. Keep existing redaction and the compatibility fields in
   [`summary.json`](../crates/agentic-job/src/run/summary.rs#L475-L486), which
   the [audit reader](../crates/agentic-job/src/audit.rs#L144) consumes.
3. Prove the external owner's isolation, readiness, metering, caps and
   teardown on disposable mocks, then verify real client protocol behavior
   and close the Vibe and Entra gaps before proposing new caller settings.

## What a broker provides

The current backend speaks
[praxis-credential-broker](https://github.com/cgwalters-bot/praxis-credential-broker)'s
run API.

| Request | Purpose |
| --- | --- |
| `POST /v1/runs` | Register a run; 201 returns the run token and a usage record |
| `GET /v1/runs/self` | Read the run's usage; `run` polls it to count requests |
| `DELETE /v1/runs/self` | End the run, so the token admits nothing more |

Agents reach the model under the broker's root URL:

| Agent | Default route | Override |
| --- | --- | --- |
| Claude Code | `/anthropic` | `inference.anthropic-url` |
| opencode | `/v1` | `inference.openai-url` |
| Vibe | `/mistral/v1/chat/completions` | none |

Broker policy owns admission, caps, expiry and injecting the provider key;
reachability is not authentication.

## What `run` does

`run` registers a run (or takes over one an earlier job registered), writes
the token into the agent's configuration, counts requests while the agent
works, and ends the run at finish.

### Configuration

| `[inference]` key | Workflow input | Meaning |
| --- | --- | --- |
| `url` | `inference-url` | The broker's root URL, not one of its routes. Required for any other key. |
| `register` | `inference-register` | How to get a run token; see the modes below. No default in the binary; the reusable workflow passes `github-oidc`. |
| `audience` | `inference-audience` | The OIDC audience the broker expects, for `github-oidc` |
| `token-file` | `inference-token-file` | Absolute path of a token, for `token-file` |
| `identity-proxy` | none | An HTTPS CONNECT proxy for the identity-token request only, for a host that reaches the CI system only through one |
| `anthropic-url`, `openai-url` | none | Override the routes above |

`limits.max-requests` caps the run's model requests. Read the broker's
address from configuration or the environment; never copy it into code.

### Registration modes

| Mode | What it does | Limits |
| --- | --- | --- |
| `github-oidc` | A separate job with `id-token: write` registers with its identity token; the agent job takes the run over through `AGENTIC_JOB_INFERENCE_RUN_TOKEN` | GitHub only. The agent job must not hold OIDC request credentials. |
| `plain` | Registers with a name (`x-run-id`, up to 128 letters, digits, `.`, `_`, `-`) and no proof, if the broker admits unproven runs (off by default; otherwise 401) | The agent can register another run to reset its per-run cap; only broker-wide quotas and the job timeout bound it. A name stays taken for a day after expiry; a 409 is not retried. |
| `token-file` | Reads a bearer token from a file | No counting and no ending the run. `limits.max-requests` is refused, so a workflow caller must pass `max-requests: "0"` (its default is 150). Not an isolation mechanism. |
| `external` | Holds no credential; see [credentialless runs](#credentialless-runs) | No counting and no ending the run; `limits.max-requests` is refused, so Vibe cannot use it. Not a stable interface yet, and not supported through the reusable workflow. |

### Credentialless runs

With `register = "external"`, `run` contacts the broker for nothing. The
agent gets only the broker's routes, plus the public placeholder
`agentic-job-no-credential` wherever Claude Code or opencode require a key.
Copying it grants nothing, so it is neither redacted nor treated as a secret.
This removes the run token from what the agent can read: `run` never holds
one, writes none into the agent's configuration, and refuses to start when
`AGENTIC_JOB_INFERENCE_RUN_TOKEN` is set. It does not inventory other
credentials on the machine.

Admission, the request cap and cleanup belong to a trusted owner off the
runner. That owner registers the run before the agent starts and ends it
afterwards, and the broker's expiry ends it if the owner does not. The
broker must admit the agent by an identity other than a bearer and must
never admit the placeholder. An identity of the host or its network also
admits every other process on that runner, so use it only for a disposable
single-job runner. If it does not admit the agent, every model
request fails and so does the run. No broker offers such admission yet: the
identity and listener contract waits on
[broker#60](https://github.com/cgwalters-bot/praxis-credential-broker/issues/60).
Until it lands, this mode only fails closed.

### What you can rely on

- The token is kept in memory and written only into the agent's
  configuration, which the agent can read.
- The request cap is enforced by polling the broker, not by the broker. If
  polling keeps failing, a run with `max-requests` stops within about three
  and a half minutes. Treat it as a guard, not a hard spending cap.
- Registering and ending the run are retried on timeouts, 429 and 5xx. A 404
  is a failure: a broker without the run API never runs an agent uncapped.
  Ambiguous retries can leave a registration whose token never arrived; the
  broker's expiry cleans it up.
- Requests to the broker ignore the job's `HTTP_PROXY` and follow no
  redirects: `url` must reach the broker directly.
- If the broker no longer knows the run when it is ended (401), the run fails
  even after a successful turn: exit 1, or exit 3 when it retains a change,
  classified `inference_unreachable`. Nothing is uploaded until the run is
  ended. Same-user interference can stop cleanup, so the broker's expiry must
  not rely on `run` alone.
- Configured `host:port` literals of the broker are replaced by
  `<inference-address>` in hand-backs, logs and transcripts. A URL rendered
  without its explicit port does not match, so give ports explicitly. The
  replacement can break a patch, so review it. This is not comprehensive
  address nondisclosure. Known run tokens, upstream credentials and private
  keys refuse the upload.

## Forges

| Forge | Registration |
| --- | --- |
| GitHub | `github-oidc` through the reusable workflow's separate `register` job; see [the run token](workflow.md#the-run-token) |
| GitLab | Agent runs unsupported: no supported registration proof yet; see [GitLab](gitlab.md) |
| Forgejo | Agent runs unsupported: no supported registration proof yet; see the [Forgejo trial](try-forgejo.md) |

Do not substitute a provider key for a missing identity contract. On GitHub,
`agentic-job register` writes the token as a job output, which the workflow
passes to the agent job as the secret `INFERENCE_RUN_TOKEN`. Step debug
logging would print job outputs, so registration refuses to run with it. To
retry, rerun all jobs: the agent job's token has ended.

## Which workflows a broker admits

On GitHub the broker's token policy admits runs by the identity token's
claims:

| Policy | Admits |
| --- | --- |
| `called_workflows` | A reusable workflow at a ref or commit, called from listed repository IDs |
| `any_workflow` | Any workflow of a repository or owner |

Move pins and the broker's admitted workflow commits together. If you compose
the agent job in your own workflow file, it does not carry the reusable
workflow's `job_workflow_ref`: admit your separate registration job instead.
Repository-wide admission is broader than admitting one workflow; choose it
deliberately. Never grant OIDC to the agent job to make admission succeed.

## Reaching the broker

On a managed runner, `egress.write-policy` enforces the configured proxy
policy. The default still allows reads to unlisted public hosts. To restrict
read destinations as well, set `[egress] mode = "allowlist"` and list the
needed domains in `allow` in the proxy policy file (`egress.policy`). Forge
write exceptions still prevent private-source confinement. With external
isolation, enforce egress on the host instead.

See the [egress write policy](secure-host.md#the-egress-write-policy-for-an-agent-job)
for routing a public broker or using `egress.direct` for a tailnet IPv4
address. If you join a tailnet, do it in trusted steps before host lockdown,
with no join credential left readable by the agent.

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
or key injection needs its own verified broker contract.

### On a multi-user guest

Some test systems put a secret on a wrapper's command line. Mounting `/proc`
with `hidepid` hides other users' processes, not same-user processes or
`run`'s memory, so it is not a credential solution. Keep credential injection
off the agent's machine.

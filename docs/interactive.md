# Interactive sessions

> This text is LLM generated.

Use an interactive session to ask an agent follow-up questions in the same run.
Start with a task, or let the first prompt start the conversation. Sessions are
off by default. Chat does not change the run's permissions or approve writes:
proposed changes still go through [safe outputs](safe-outputs.md) after the run ends.

## Start a session

For standalone `agentic-job run`, enable the listener in the runner configuration:

```toml
[session]
listen = true
```

With the listener enabled, you can omit `--task` or supply a blank task file.
An explicitly named file must still exist and fit the task size limit.

| Forge | How to start a session from CI |
| --- | --- |
| GitHub | Use `session: true` in the reusable workflow or [start a session on a chosen runner](dispatch.md#start-a-session-on-a-chosen-runner). Both need an initial task and the [GitHub session deployment](#github-session-deployment-with-tailscale). |
| GitLab | Use standalone `run` with an [attach gateway](#an-attach-gateway) on a runner with [external host isolation](gitlab.md#explicit-external-host-isolation). |
| Forgejo | The shipped dispatch workflow does not support sessions. |

## Attaching to a session

The client needs network access to the session endpoint. For a runner set up
for [direct client access](#github-session-deployment-with-tailscale), use the
`wss://NAME/` endpoint from the setup log or from your caller while the run is
live. The job summary and `session-endpoint` workflow output arrive after the
agent job ends, too late to attach.

```sh
agentic-job session connect wss://NAME/
```

| To… | Do this |
| --- | --- |
| Send a prompt | Enter one line. The terminal client sends one turn at a time; if the task is still running, it waits and retries the prompt. |
| End the session | Close standard input (Ctrl-D in a terminal). Work already in progress can finish before the run ends. |
| Leave without ending it | Press Ctrl-C. The client prints its last replay cursor. |
| Resume a detached session | Run `agentic-job session connect --since CURSOR wss://NAME/` before the session ends. This rejoins the same conversation; the terminal client also tries to reconnect automatically after a dropped connection. |
| Read the stream from a program | Add `--json` for one JSON message per line. See the [ACP wire reference](../specs/session.md#wire) for custom clients and cursors. |

By default, the terminal client replays everything still retained. If a cursor
is too old, the client resumes from the oldest available point; see the run's
`acp.jsonl` transcript for older events. A prompt accepted before a connection
dropped is not resent automatically.

## GitHub session deployment with Tailscale

The shipped GitHub workflow uses Tailscale for the optional session listener.
This is for client attachment, not a requirement for inference. Enable HTTPS
certificates on the tailnet and join the runner before host setup. With the
egress proxy enabled, join without accepting tailnet DNS
(`tailscale up --accept-dns=false`). Configure the runner's `[session]` table:

| Setting | What to set |
| --- | --- |
| `origins` | List at least one allowed browser origin, even if you only use the terminal client. Use HTTPS except for local clients on `localhost` or `127.0.0.1`. This prevents other sites from using the browser's tailnet access to attach. |
| `operators` | List allowed Tailscale logins. A client connecting by login also needs an allowed origin. This list can be empty if `capability` is set. |
| `capability` | Name the app capability for tagged clients. Grant it in the tailnet policy to client devices, not CI runners. If the client sends an origin, it must be allowed. |

The terminal client does not send an `Origin` header. Use it from a device
with the capability grant; to connect by operator login alone, use an allowed
browser client.

## An attach gateway

For a standalone runner, use a gateway that can
reach the runner over a private or encrypted network. The gateway authenticates
the operator; the bridge checks a per-run secret to keep out other jobs or
services that can reach it.

| Where | What to set |
| --- | --- |
| Runner configuration | Set `[session] listen = true` and `bind` to the `ADDRESS:PORT` the gateway can reach. Leave `operators`, `origins` and `capability` unset. |
| Run environment | Set `AGENTIC_JOB_ATTACH_TOKEN` to a fresh secret for each run (32–1024 bytes of visible ASCII; `openssl rand -hex 32` is one way to generate it). The reusable workflow does not pass this variable. |
| Gateway | Open the WebSocket with `Authorization: Bearer SECRET`, using the same secret. The bridge does not encrypt this connection, so do not expose it on a public or shared network without transport encryption. |

To attach with `session connect`, put the secret in a file only you can read
(`chmod 600`) and pass `--token-file PATH`. Point the client at a `wss://`
gateway for the bridge, with a publicly trusted certificate for the name in
the URL. That requirement holds even through an SSH forward. The client
does not take the secret as an argument or include it in its diagnostics.
For a gateway client, see the
[ACP wire reference](../specs/session.md#wire).

## From an ACP client

An editor or other standard ACP client can use the session as its agent:
configure its agent command as
`agentic-job session connect --stdio [--token-file PATH] ENDPOINT`. The client
sends `initialize`, `session/new` and its prompts itself, and gets only the
answers to its requests and the session's updates. There is no automatic
reconnection: when the connection drops, the command fails, and the client
starts it again. Closing its input ends the session once its requests are
answered.

## Session limits

| Limit | What to expect |
| --- | --- |
| Idle time | `session.idle-minutes` defaults to 10 and can be set to at most 60. It starts when a taskless session is ready or when the initial task turn ends, and resets after each client turn. Attaching or polling does not reset it. |
| Overall time and budget | The run's limits still apply from startup. For a taskless counted run, the first-inference watchdog starts with the first prompt, not while waiting for it. |
| Client access | One client can be connected at a time. The agent shares the runner user and can take that slot, preventing the operator from attaching. Do not treat a session prompt as proof of operator consent. |

## What the log and summary say

The job log has a `session:` line, with a UTC time, for each client that
connects, drops or leaves, and for each refused connection up to ten, then
one saying that later refusals are only counted, since anyone who reaches the
port can cause them.
The line that says the session waits for a prompt has a UTC time too. One line
at the end gives why the session ended (`idle`, `client_left`, `timeout`,
`budget`, `no_requests`, `signal`, `failed` or `finished`) and the counts of
connections accepted, dropped, left and refused by reason: not let in, no
WebSocket handshake in time, another client connected, or the session ending.
A session's `summary.json` has the same in its optional `session` field, and
`summary.md` in one line; a run a signal stopped has no summary of its
session, so `signal` is in the log only. These logs are public, so the lines
hold only fixed words and numbers, never an address, login, header or message.

For implementation details, see the [session bridge](../crates/agentic-job/src/session/bridge.rs)
and [terminal client](../crates/agentic-job/src/session/connect.rs).

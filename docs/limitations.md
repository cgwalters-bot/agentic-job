# Known limitations

> This text is LLM generated.

See [verification coverage](workflow.md#what-has-run-and-what-has-not) for
what has been tested and where.

## Forge support

| Forge | What works | Limits |
| --- | --- | --- |
| GitHub | The reusable workflow: policy, agent, check and apply jobs. | Use a [trusted caller with the permissions for the chosen outputs](workflow.md#event-triggered-callers). |
| GitLab | Policy, check and apply ([GitLab](gitlab.md)). | Not a supported live agent pipeline. |
| Forgejo | Publishing a subset of safe outputs ([Forgejo publishing](safe-outputs.md#publishing-to-forgejo)). | Only the output types listed there. |

## The host and the agent

Host hardening does not hide [credentials from code running as the same
user](sandbox.md#keep-credentials-and-publishing-separate). An egress write
policy is not a read allowlist; see [network access](sandbox.md#network-access).
The runner-mode launch refuses [private targets](private-repositories.md)
unless every bounds file accepts that exfiltration is not prevented.

### External host isolation

[External host isolation](gitlab.md#explicit-external-host-isolation) skips
host setup; neither declaring nor detecting it proves the host is isolated.
The caller must provide that isolation.

## Credentials

A broker-backed run is not credentialless. See the [inference credential
boundary](inference.md#credential-boundary) and [GitHub token placement](workflow.md#which-tokens-reach-what).
Runner mode refuses [managed MCP servers](mcp.md#current-status).

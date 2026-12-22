# agentic-job threat model

> This text is LLM generated.

## Trust boundaries

agentic-job trusts the operator, collaborators with push access, the forge,
and workflows on the default branch. Pull request code and agent outputs are
untrusted. A malicious collaborator with push access, a compromised maintainer,
and a compromised GitHub are out of scope.

### Caller-provided agent runtimes

When the caller supplies the runtime, it owns the install and its supply
chain, including transitive dependencies. A runtime found on PATH is not
proof of a pinned install. The agentic-job package pins apply only when its
own pinned installer is used, through managed setup or `pinned-agents install`.

For runner isolation, see the secure-host threat models for the
[crate](crates/secure-host/THREAT-MODEL.md) and the
[action](secure-host/docs/threat-model.md).

## Accepted residuals

The operator must approve adding a risk to this list or declaring it out of
scope instead of pursuing another fix.

### Writes to GitHub's Artifact Service

At the current time, we do not attempt to limit writes to the GitHub artifact service.
Eventually we may have the secure-host step support filtering, but right now GitHub
projects a credential for this by default, and dropping access to it would require
us to basically run in a container (like GH-AW) or another user, etc. which would
undermine a core principle of this project.

We hope that eventually GitHub changes things to ensure that only particular
workflow jobs get the ability to upload artifacts by making it part of the `permissions`
set given to the job's `GH_TOKEN`.

### Flagged run artifacts

The [finding flag](docs/harness.md) prevents accidental disclosure after an
agent reports a finding. Only holders of the private key for the caller's
certificate can decrypt the uploaded bundle. Without a certificate the
action withholds the artifacts. Run metadata and a fixed notice remain
public. The flag does not retract safe outputs the agent chose to publish;
an agent can still disclose details in a public safe output.

For artifact upload authority shared with processes running as the runner UID,
see [Writes to GitHub's Artifact Service](#writes-to-githubs-artifact-service).

Egress is open. A hostile agent or local process can forge step outputs or
files, signal another run's latch, or send a finding directly over the network.
These are outside this protection. Defense against hostile agents waits until
egress is filtered.

### Notifier review attribution

With the [fork notifier fallback](https://github.com/cgwalters-forge/agentic-job/pull/5966),
the `workflow_run` consumer uses GitHub's recorded PR association when there is
one. If the association list is empty, a fork notifier can claim a PR number
in an artifact. The consumer accepts the claim only if the API confirms that
the PR is open, isn't a draft, and targets the configured base; its head
repository and SHA match the run's; no other open PR shares that SHA; and its
author is the run's actor.

A notifier event for one PR can still attach a review to a different PR by the
same author with the same head repository and SHA. For example, the event may
come from a sibling PR against another base that closed before resolution. A
consumer that merges on the review result can merge the other PR. Review and
publication stay bound to that exact commit, and consumers must bind any merge
to it too. The claim can't supply code or receive a token. We accept this risk
because GitHub supplies no trusted PR association for fork runs, and the only
alternative is `/review`.

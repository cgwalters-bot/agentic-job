# Securing the CI host

> This text is LLM generated.

An agent is one more untrusted step of a job, like a build script from a
pull request. secure-host hardens the host before such steps run, agent or
not. Start with a fresh, disposable runner from a trusted image without
arbitrary privileged helpers. Setup checks known privileged binaries; it
does not inventory the filesystem for setuid-root programs. The default
check fails the step if a probe fails; a pass is evidence for the case
probed, not proof that the runner image meets that prerequisite.

On GitHub, the step is the action
[`cgwalters-forge/agentic-job/secure-host`](../secure-host/README.md),
which runs the attested, digest-pinned image this repository builds. Its
documents are the reference for what setup does to the host
([further reading](#further-reading)). This page covers using it, and
what agentic-job adds on top.

## Example: harden a deterministic job

Use a fresh runner from a trusted image as described above. Install any
system packages before the hardening step. Replace `COMMIT` with a reviewed
commit and `make check` with your repository's test command:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: cgwalters-forge/agentic-job/secure-host@COMMIT
        with:
          egress: write-policy
      - run: make check
```

`egress: write-policy` enables write filtering, as does
`egress.write-policy = true` in the TOML file when the input is unset
([inputs](#inputs-and-outputs)).

Later steps run as the runner's user, which is also the agent's user.
Losing root does not hide the job's tokens from them, so keep write
credentials in other jobs, as the reusable workflow does
([token boundaries](workflow.md#which-tokens-reach-what)).

## What a later step can rely on

| After the step | Unless |
| --- | --- |
| No general-purpose sudo, root group membership or access to the container daemon socket. A limited sudo grant to the root-owned probe helper remains | `host.lock-runner = false`, which also turns off the rows below but the world-write one |
| No connection to the cloud metadata service | `host.deny-runner-metadata = false` |
| A world-writable file or non-sticky directory on the root filesystem changes only by its owner. Other filesystems, such as a tmpfs, are outside the policy | |
| A process of the runner's user cannot read the environment of another (`/proc/PID/environ`), the Worker among them, unless it is that process's ancestor or the Worker itself. Command lines and `status` stay readable | `host.deny-runner-reads = false`, or off the image, the loader ran without `--deny-runner-reads` ([below](#on-a-host-without-a-github-actions-runner)) |
| The Worker's diagnostic socket is unlinked | `host.unlink-worker-diagnostics = false`; independent of the row above |
| HTTP(S) requests of the runner's user go through the egress proxy and its write rules | Write filtering is off by default ([inputs](#inputs-and-outputs)) |

The write policy is not exfiltration prevention. Reads (GET, HEAD,
OPTIONS) pass to most hosts and can carry data in their URLs, the
runner's own writes to the Actions service and artifact storage are
allowed, and DNS to the configured resolvers, connections open before
setup and configured direct endpoints pass outside the proxy
([`policy.rs`](../crates/secure-host/src/proxy/policy.rs),
[`network.rs`](../crates/secure-host/src/network.rs)).

Unless `check: false`, `sandbox check` probes these and fails the step if
a probe fails; it checks the diagnostic socket only when its row is on. It
does not probe the runner-read rule: the image's loader enables and proves
that one.

Every later step shares one uid and one trust level, so each can read
what another left in the workspace, the environment or the job's tokens
([threat model](../secure-host/docs/threat-model.md#what-a-later-step-can-count-on-and-what-it-cannot)).

## Inputs and outputs

The action, [`secure-host/action.yml`](../secure-host/action.yml), runs the
image [`Containerfile.pin`](../secure-host/Containerfile.pin) names, with
these inputs, all optional:

| Input | Default | What it sets |
| --- | --- | --- |
| `config` | [hosted.toml](../secure-host/hosted.toml) on Ubuntu 26.04, [rhel-cloud.toml](../secure-host/rhel-cloud.toml) on RHEL 10 | A TOML file with the `[host]`, `[egress]` and `[setup]` tables. Your file replaces the default whole. `[sandbox]`, `[host]`'s deprecated name, is still read; images before v0.6.13 read only that name |
| `check` | `true` | `false` skips `sandbox check` after setup. The action does not pass `--record`, so either choice leaves no [check record](sandbox-check.md) for a later check to reuse |
| `egress` | the file's `egress.write-policy` | `write-policy` turns write filtering on, with the proxy; `off` turns it off |
| `egress-policy` | none | A TOML file of `[[write]]` rules replacing the image's policy; needs `egress: write-policy` |
| `image-archive` | none | An image archive, as `podman load` takes it, run unverified in place of the pinned image: for a job that built it |

It has no outputs. Inputs of the action before tracker#674, such as `lock`
or `sandbox-user`, fail the step rather than set up another host than the
one asked for. Without `egress`, it refuses a `config` with a backslash
outside a comment or a multi-line string, which could set
`egress.write-policy` in a way it does not read.

### Moving from cgwalters-forge/actions

The action lived in `cgwalters-forge/actions/secure-host` until
agentic-job#5323. A job that names it there can name
`cgwalters-forge/agentic-job/secure-host@COMMIT` instead, with the same
inputs. Two defaults differ: without `config` the egress proxy is on, as in
[hosted.toml](../secure-host/hosted.toml), where the old action's own file
turned it off; and without `egress` the file's `egress.write-policy`
applies, where the old action's `off` overrode it. These are separate
switches: to keep the old behavior, pass a `config` with `[egress]`
`proxy = false` to turn the proxy off, and `egress: off` to turn the write
policy off; `egress: off` alone leaves the proxy on.
At the time of the move, this repository's callers used v0.6.17; the old
action at its main pinned a later release. See [the current pin](#the-pinned-image).

## Supported hosts

The pinned image and current source admit the same hosts: Ubuntu 26.04,
RHEL 10 including minor releases, and CentOS Stream 10.
Admission reads `ID` and `VERSION_ID` in `/etc/os-release`; `ID_LIKE`
never admits a host. Ubuntu 26.04 is the only host with runtime
evidence; RHEL admission is not proof that every control works there.

### The pinned image

[`Containerfile.pin`](../secure-host/Containerfile.pin) names the
[v0.6.26](https://github.com/cgwalters-forge/agentic-job/releases/tag/v0.6.26)
image, digest
`sha256:da3c401c11c195b4170fc62a74729f729e95aa263b17718f9c8bcb7b07adeb10`.
Its provenance names source `43d80b3d609d82764445b43b021fa03c58cc300e`,
the `v0.6.26` tag's commit, built by this repository's `release.yml` on
`refs/heads/main`, which the action verifies before pulling it. The image
is standalone: it makes no second user and installs no agent code
([the agent job](#the-agent-job)). Under `host.deny-runner-reads` it
discards every core dump on the host
([#1618](https://github.com/cgwalters-forge/agentic-job/issues/1618));
set `host.deny-runner-reads = false` if you need them.

The [v0.6.26 source](https://github.com/cgwalters-forge/agentic-job/blob/v0.6.26/crates/secure-host/src/setup.rs#L397-L407)
gives Ubuntu package downloads a shared 10-minute deadline, then up to
5 seconds to stop apt. A stalled connection can
still fail sooner on apt's own timeout, and the failure names the stage
that timed out.

CI's push-only `secure-host-published` job reads the pushed commit's pin
and requires the image to report the matching version (`secure-host 0.6.26`
for this pin) under both installed executable names, with identical bytes.
It also checks compatibility and that later steps have no root. A pull
request cannot run it, so its evidence comes from main after the pin lands.

## On a host without a GitHub Actions runner

On a GitLab or Forgejo runner, a self-hosted machine or a VM of your own,
run the binary directly. Use a fresh, disposable host from a trusted image
without arbitrary privileged helpers. These commands change users, sudo,
services and firewall rules, so never run them inside an existing sandbox.
Follow the [release manifest verification recipe](gitlab.md#pinned-release-binaries),
then check `secure-host-x86_64-unknown-linux-musl` against `.sha256["secure-host"]`
and `world_write.bpf.o` against `.sha256["world_write.bpf.o"]` from the same
verified manifest before installing either asset. Check the
[loader prerequisites](../secure-host/docs/world-write.md#loading).

Save this as `host.toml`, replacing `runner` with the existing non-root job user:

```toml
[host]
runner-user = "runner"
deny-runner-reads = false
```

Run the setup commands from the job user's shell with sudo, and run the
check as that same user without sudo. The check reads the installed
configuration, not `host.toml`:

```sh
sudo secure-host world-write /path/to/world_write.bpf.o
sudo secure-host setup --config host.toml
secure-host check
```

The loader needs kernel BTF and installs bpftool if missing. It leaves the
runner-read rule off unless given `--deny-runner-reads` (and
`--sole-worker` when the Worker did not start it); setup never loads that
rule itself. `agentic-job secure-host world-write`, `agentic-job sandbox
setup` and `agentic-job sandbox check` do the same and also prepare the
agent's part.
A runner whose jobs run in a container the job does not own cannot be
hardened this way. `host.isolation = "external"` disables managed setup and
declares isolation that the runner host must supply itself
([external host isolation](gitlab.md#explicit-external-host-isolation)).

| Without | What changes |
| --- | --- |
| A `Runner.Worker` process | The runner-read rule exempts exactly one Worker, so where the image's loader runs, set `host.deny-runner-reads = false`. Setup skips unlinking the Worker's diagnostic socket and says so |
| sudo from the runner's user | Set `host.runner-user` to the non-root user whose job to harden |
| `RUNNER_TEMP` and `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GITHUB_JOB` | No [check record](sandbox-check.md), so every check runs its probes |

## The agent job

The reusable workflow's agent job runs the same step, then the
configuration's `setup.script`, then the agent, both as the runner's user
(`run --runner-home`). Nothing stands between the agent and the job's own
credentials, so the job holds only the broker's run token and, by default,
a read-only forge token. A separate job registers with the inference
broker ([the run token](workflow.md#the-run-token)), and another machine
checks what the agent hands back ([safe outputs](safe-outputs.md)).

The secure-host image, pinned or an `image-archive` of this source,
installs no agent code, so the job first writes the host's file with
`agentic-job config --host --prepared` and runs `sudo agentic-job sandbox
prepare` on it to install the agents and the helper `run` goes through.
The image installs its own binary as `/usr/local/bin/agentic-job` for the
host action. Setup scripts and the agent use the prepared helper as their
full CLI ([sandbox.md](sandbox.md#what-setup-does-for-an-agent)).
A composed agent job of a caller's own does the same
([example-compose.yml](../.github/workflows/example-compose.yml)). Images
before v0.6.13 reject the prepared configuration.

### The egress write policy for an agent job

Without the
[egress write policy](../secure-host/docs/egress.md#egress-write-policy-opt-in),
the runner's user can write anywhere but the metadata service. An agent
run with the egress proxy on requires it: `agentic-job config` turns it on
when unset and refuses an explicit `false`. The workflow's
`egress-write-policy` input requests it too.

On a standard GitHub-hosted runner, a reusable workflow's agent job that
does not join a caller network leaves the egress proxy off by default.
Only an `agent-runner` (agent.yml's `runner`) of exactly one standard
label, such as `"ubuntu-26.04"`, counts; the labels are listed in
agent.yml's "Select the agent configuration" step. Any other value keeps
the ordinary configuration: a larger runner, since its runner group can
put it on a private network before any step runs, another label, a list
of labels or a runner group. Where the default applies, the agent job's file
sets `egress.proxy = false` unless
the configuration sets `egress.proxy`, `egress.write-policy` or
`egress.policy`, the `egress-write-policy` input is on, or the
`runner-gate` input (dispatch's `RUNNER_GATE`) asks for the launch gate.
To keep the proxy there, set `egress.proxy = true` in the configuration
or use one of those inputs. A backend setting (`egress.rust-proxy`) alone
does not opt in. Without the proxy the agent, and every step after
secure-host, can send what it reads to any host, the job's read token included where
`github-reads` passes it. The runner's user is still refused the
metadata service (`host.deny-runner-metadata`), but no longer Azure's
WireServer (168.63.129.16), IPv6, private addresses or ports other than
80 and 443, which only the proxy's write policy refused. A job that joins
a caller network keeps the ordinary configuration, including an explicit
`egress.proxy = false`. Self-hosted runners, composed agent jobs, GitLab
or Forgejo jobs, and direct `run` also keep their existing defaults.

The policy holds the agent, the setup script and every later step. Because
the agent is the runner's uid, it also gets the runner's own write rules:
the Actions service, and PUTs to the artifact storage accounts listed in
[the proxy's policy](../crates/secure-host/src/proxy/policy.rs).

The register and agent runners need network access to the inference endpoint.
With the write policy on, a public broker must be reachable on port 80 or 443
and needs a `[[write]]` rule for the agent job. Copy the
[shipped policy](../crates/secure-host/egress/policy.toml) and add rules for the
broker host and the [run and model routes](inference-praxis.md#what-a-broker-provides)
your agent uses. In your caller-owned runner TOML, set `[egress]` `policy` to
the absolute path of that trusted file on the agent runner and pass the runner
TOML as the workflow's `config` input. The policy file replaces the shipped
file rather than extending it. For a supported private endpoint, see
[direct inference egress](../secure-host/docs/egress.md#optional-direct-inference-egress).

### The runner-only launch gate

Because the agent shares the runner's uid, it can read whatever another
process of that uid holds. The run action's `runner-gate: true`
(`run --runner-gate`, off by default) checks the host as that uid before
starting the agent: credentials in environments, command lines and known
files, an inference mode that hands the agent a bearer, sudo and root-equivalent groups, memory reads, the Worker's
diagnostic socket and egress around the proxy. It refuses to start the
agent if any check fails, naming each missing control in the job log
without printing a value. A refusal is not worth retrying on the same
host: `run` exits 2 before writing any output, so the run action's `exit`
is 2 with no `failure-class` or summary ([outputs](stable-interfaces.md)).

To pass, a job needs `egress.write-policy`, no `github-token`, no inference
or [`external` inference](inference-praxis.md#credentialless-runs) (every
other mode writes a run token or local proxy token into the agent's
configuration),
`persist-credentials: false` on checkout, the lock's defaults, Yama scope 3
(irreversible until reboot), IPv6 disabled at boot, no subordinate uid
allocations and the runner's registration out of the uid's reach. No
hosted configuration passes yet; do not turn off the runner-read rule to
make one pass. The reusable workflow's `runner-gate` input turns the gate
on; a gated caller also sets `github-reads: false`, since the agent's job
token fails the gate. `dispatch.yml` does both for a non-scripted run of a
caller whose `RUNNER_GATE` variable is `true`. The reusable workflow does
not offer `external` yet, so a gated run with inference cannot pass through
it. [`run/gate.rs`](../crates/agentic-job/src/run/gate.rs)
documents each check.

## The secure-host binary

`crates/secure-host` builds `secure-host`, the host's side with nothing
that runs an agent: `supported`, `apt`, `world-write`, `setup`, `check`,
`config`, and `image`, the image's entrypoint. Its
[command line](../crates/secure-host/src/cli.rs) and
[configuration](../crates/secure-host/src/config.rs) document the rest.

## Where the binary and image come from

A release pushes `ghcr.io/cgwalters-forge/secure-host:vVERSION`, a
`FROM scratch` image with the static binary and `world_write.bpf.o`
([`Containerfile`](../secure-host/Containerfile)), and attests it by digest
from `release.yml` on main. The action verifies that attestation before it
pulls the image. Releases and main's attested build artifacts also carry
`secure-host-x86_64-unknown-linux-musl`, with its checksum in the attested
manifest beside agentic-job's.

The reusable workflow fetches the binaries with
[`binary.sh`](../secure-host/binary.sh), which verifies the manifest's
attestation and every checksum and stops the job on any mismatch
([binary trust model](workflow.md#things-a-caller-should-know)).

## Further reading

The action's documents describe the host in full:

| Topic | Document |
| --- | --- |
| The contract and its caveats | [README](../secure-host/README.md) |
| What a later step can count on | [threat model](../secure-host/docs/threat-model.md) |
| What setup changes, the lock, containers | [setup](../secure-host/docs/setup.md) |
| The egress proxy and write policy | [egress](../secure-host/docs/egress.md) |
| The world-write policy and its loader | [world-write](../secure-host/docs/world-write.md) |
| Reads between the runner's processes | [runner reads](../secure-host/docs/runner-reads.md) |
| What `sandbox check` proves | [probes](../secure-host/docs/probes.md) |
| Where each probe has been seen to fail, timings | [evidence](../secure-host/docs/evidence.md) |

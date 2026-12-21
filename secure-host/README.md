# secure-host

> This text is LLM generated.

One step that secures the machine a job runs on, for whatever the job
does next: a build, a test suite, an agent. Every later step runs as the
runner's user, without root. This README and [`docs/`](#documentation)
are the documentation of record for the host's hardening; they describe
the pinned image, which can lag agentic-job's main.

The action runs agentic-job's secure-host image as root podman:

```sh
sudo podman run --rm --privileged --pid=host --network=none -v /:/host IMAGE@sha256:... CONFIG
```

The image holds only agentic-job's static binary and its BPF object. It
installs the binary on the host and sets the host up through the host's
own `nsenter -t 1`, so the BPF links and the network rules outlive the
container. Docker is not used: setup stops it. There is no `exec` command:
this action runs nothing as another user.

## The contract

The unit of trust is the job. A job that runs code you don't trust holds
nothing worth stealing. A separate job holds the secrets and runs none of
the first job's code. It takes the first job's output by artifact ID and
file SHA-256, and validates it as data, as agent safe outputs are handled.
The concrete threat is build-produced code running beside a deployment
secret. The consumer below follows the bounded shape in agentic-job's
[Trusted artifact consumers](../docs/workflows-check.md#trusted-artifact-consumers):
one reviewed download, a fixed file check, then trusted data validation.

```yaml
on: pull_request
permissions: {}
jobs:
  build:                                     # untrusted: nothing worth stealing
    runs-on: ubuntu-26.04
    permissions: {contents: read}
    outputs:
      id: ${{ steps.up.outputs.artifact-id }}
      digest: ${{ steps.hash.outputs.digest }}
    steps:
      - uses: actions/checkout@<sha>
        with: {persist-credentials: false}
      - uses: cgwalters-forge/agentic-job/secure-host@<sha>  # runs as root: pin it
        with: {egress: write-policy}
      - run: make test artifact              # produces the single payload file, artifact; no root
      - id: hash
        run: |
          digest=$(sha256sum artifact)
          printf 'digest=%s\n' "${digest%% *}" >> "$GITHUB_OUTPUT"
      - id: up
        uses: actions/upload-artifact@<sha>
        with: {name: out, path: artifact}
  publish:
    needs: build
    runs-on: ubuntu-26.04
    permissions: {contents: read, actions: read}
    environment: release
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with: {artifact-ids: '${{ needs.build.outputs.id }}'}
      - shell: bash
        env: {ARTIFACT_SHA256: '${{ needs.build.outputs.digest }}'}
        run: |
          shopt -s dotglob nullglob
          entries=(*)
          [[ ${#entries[@]} -eq 1 && ${entries[0]} == artifact && -f artifact && ! -L artifact ]]
          [[ "$ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ ]]
          printf '%s  artifact\n' "$ARTIFACT_SHA256" | sha256sum --check --strict -
      - run: validate artifact
        env: {TOKEN: '${{ secrets.DEPLOY }}'}
```

The build uploads exactly one file named `artifact`. Its `sha256sum` is
the digest of that file; upload-artifact's `artifact-digest` hashes the
ZIP archive, not the extracted file, and cannot be used for this check.
The check requires exactly one regular, non-symlink workspace entry,
including hidden entries, so unchecked producer files cannot sit beside
the payload. A producer's digest binds its output, not an independent
approval. `validate` stands for a trusted data validator available on the
fresh consumer runner without checkout or another action. It must treat
`artifact` as data, never execute it; only its step receives the secret.

The standalone secure-host step opts into `egress: write-policy` to
restrict HTTP writes to allowed destinations; it is off by default and
is not complete exfiltration prevention. Leave `config` and
`egress-policy` unset for the checker-admitted shape.

The job that runs secure-host has no `id-token` permission and no
secrets, checks out with `persist-credentials: false`, and uses no Docker
actions, `container:` or `services:`. secure-host comes before any step
the job does not trust. Everything that needs root (packages, services,
joining a network) comes before it too.

**What is claimed:** after secure-host, no step gets root or reaches the
cloud metadata service, and writes to world-writable files on the root
filesystem go only to their owner. Steps cannot read another runner
process's environment through `/proc/PID/environ`.

**What is not claimed:** that the steps of one job are kept apart from
each other, or from that job's own tokens. GitHub's step model gives
those to every step.

The following historical CI evidence and recipes are from
cgwalters-forge/actions, where the action lived before it moved here.
[Its secure-host workflow](https://github.com/cgwalters-forge/actions/blob/main/.github/workflows/secure-host.yml)
tests host hardening,
the inputs, and the world-write policy against the pinned image on
`ubuntu-26.04`, with a positive control before the action for each claim.
[example-plain-ci](https://github.com/cgwalters-forge/actions/blob/main/.github/workflows/example-plain-ci.yml) is an executable
caller example, with the action named by commit and the checks as `just`
recipes. It uses the standalone action with `egress: write-policy` and
exercises the file-digest consumer with a commit ID as data, without
secrets or a release environment. That executable example is covered
separately by [actions#169](https://github.com/cgwalters-forge/actions/issues/169)
and [actions#171](https://github.com/cgwalters-forge/actions/pull/171).
secure-host.yml still uses a ZIP-digest handoff, not the file-digest
consumer above, and does not prove this new example.

Its `just test-lint` runs the Rust read-probe startup regressions on Linux.
It checks readiness before PID publication,
the detached process's environment and session, and fail-closed startup without
a stuck timeout launcher. These local tests need no root; they do not prove the host's
post-hardening `/proc` denial, which remains a hosted workflow check.

The same suite exercises the Rust egress probe with queued responses rather
than a real network. It checks positive
reads, proxy-specific write refusals, rule-allowed writes (including origin
errors), replacement rather than merged defaults, request options and response
cleanup. `just test-secure-host` runs both probe suites alone; they use Python
for child startup fixtures and OpenSSL over a Unix socket for the TLS check.
In CI the probe
connects without an explicit proxy and trusts only the bundle exported for
Node. The subsequent artifact upload exercises an actual JavaScript client.

## Caveats of running everything as the runner's user

Out of scope: a step tampering with later steps of the same job, through
`GITHUB_ENV`, `LD_PRELOAD`, dotfiles, the tool cache or post-step code.
Any step can compromise the steps after it. The job is the unit of trust.

1. **`ACTIONS_RUNTIME_TOKEN`** (artifacts and caches) reaches every
   JavaScript action, and an earlier step can steer such an action. Run
   untrusted code only on triggers that can't write default-branch caches,
   don't restore in a trusted job a cache the untrusted job could have
   written, and pass artifacts by ID and file SHA-256, as data.
2. **The OIDC request token** under `id-token: write` mints tokens for any
   audience: the untrusted job never has `id-token`.
3. **checkout's persisted credentials and `GITHUB_TOKEN`** are readable by
   every step: use `persist-credentials: false` and minimal permissions.
4. **Another process's `/proc/PID/environ`** is refused by the BPF
   [runner-read rule](docs/runner-reads.md), enabled in the default
   hosted configuration. CI on `ubuntu-26.04` checks a later step cannot
   read a process left by an earlier step, with a successful read before
   the action as control. This is not isolation between steps or
   protection of the job's tokens.
5. **A process left behind** lives until the job ends; the read rule does
   not terminate it. Runner cleanup remains responsible for ending it,
   and the CI job must still finish successfully with the rule enabled.
6. **Container actions** fail with dockerd stopped.
7. **Egress** is open by default except for metadata. Opt in with
   `egress: write-policy` to stop later steps sending HTTP writes to
   arbitrary destinations: every runner process's new public TCP
   connections on 80/443 go through the proxy, reads stay open except for
   the threat feed, and writes need a `[[write]]` rule or one of the
   runner's built-in endpoints. This is not complete exfiltration
   prevention: reads and DNS can carry data, the pinned image lets PUTs
   through to any `*.blob.core.windows.net` account, an attacker's
   included, and the proxy sees the credentials sent through it. See
   [egress](docs/egress.md) and the [agent job's write policy](../docs/secure-host.md#the-egress-write-policy-for-an-agent-job).
8. **The Worker's .NET diagnostic sockets** let any step have
   `Runner.Worker` dump its memory, every secret of the job in it, if a
   caller's configuration sets `sandbox.unlink-worker-diagnostics = false`;
   it follows `lock-runner` otherwise ([runner reads](docs/runner-reads.md#the-workers-diagnostic-sockets)).

## The sandbox user (opt-in)

Setup creates a second, unprivileged user by default, `runner-sandbox`,
so that opting into running code as a user that holds nothing of the
job's stays easy. That user has its own home and subordinate uids, no
sudo, polkit, cron, at or lingering, no group that is root by another
name and none of the job's environment, and is refused the metadata
service ([at IPv6 only with `deny-runner-metadata`](docs/egress.md#network)); the runner's home and the job's directories are closed to it
([setup](docs/setup.md#what-the-step-does-to-the-host),
[probes](docs/probes.md#the-sandbox-users-probes)).

This action runs nothing as it, and offers no supported way to yet:
every later step is the runner's user's, and the protections above do
not depend on the sandbox user. agentic-job enters it through the
root-owned helper's `enter` operation, which the lock leaves the
runner's user a sudo rule for and which gives no root; that is
agentic-job's interface, not this action's. A key for a host to skip
creating the user is planned
([agentic-job#1617](https://github.com/cgwalters-forge/agentic-job/issues/1617)).

## Hosts

Exactly **Ubuntu 26.04** and **RHEL 10**, by `ID` and `VERSION_ID` of
`/etc/os-release`; the image refuses any other host before it changes
anything. Only GitHub's hosted `ubuntu-26.04` is tested. The action
needs `jq`, `gh` and podman, and installs podman with apt where it is
missing. A load, setup or probe failure fails the step and can leave the
host partly changed: the job must not continue with untrusted code, and
reuse of that host is unsupported ([setup](docs/setup.md#supported-hosts)).

## The image and its pin

[`Containerfile.pin`](Containerfile.pin) is one `FROM` line naming the
image by tag and digest, which Dependabot moves together. The action runs
only the digest. Before pulling it, it checks the image's build
attestation with `gh attestation verify`, against the signer in
[`signer.json`](signer.json): agentic-job's release workflow on its main
branch, on a GitHub-hosted runner. Every host fix takes a release, then
a pin update here, so the action can lag main.

The pin is [v0.6.26](https://github.com/cgwalters-forge/agentic-job/releases/tag/v0.6.26),
digest `sha256:da3c401c11c195b4170fc62a74729f729e95aa263b17718f9c8bcb7b07adeb10`.
Its attestation names source commit `43d80b3d609d82764445b43b021fa03c58cc300e`,
the commit tagged `v0.6.26`. Both installed names, `secure-host` and
`agentic-job`, report `secure-host 0.6.26` with `--version`.
The [release source](https://github.com/cgwalters-forge/agentic-job/blob/v0.6.26/crates/secure-host/src/setup.rs#L397-L407)
gives Ubuntu package downloads a shared 10-minute deadline, then up to
5 seconds to stop apt.

For historical evidence, the
[adoption checkpoint](docs/evidence.md#adoption-checkpoint-2026-11-15)
records the attestation and hosted Ubuntu results of v0.6.14, which
cgwalters-forge/actions pinned. From v0.6.14 on, under
`deny-runner-reads` it discards all new host core dumps
([agentic-job#3154](https://github.com/cgwalters-forge/agentic-job/pull/3154)),
so a step cannot force another process of the runner's user to dump core
and read its memory, and its check has a `core-pattern` probe. This also
loses new core dumps for deterministic CI, but does not remove stored
cores ([runner reads](docs/runner-reads.md#forced-core-dumps)). The job
remains the trust unit; no credential refusal is lifted.

## Inputs

| Input | Default | |
| --- | --- | --- |
| `config` | [`hosted.toml`](hosted.toml) on Ubuntu 26.04, [`rhel-cloud.toml`](rhel-cloud.toml) on RHEL 10 and CentOS Stream 10, as [`default-config.sh`](default-config.sh) selects; both leave the egress proxy on | A host configuration (agentic-job's `[sandbox]`, `[egress]` and `[setup]` tables). The image's `agentic-job config --host` checks it and adds the runner's user. Another runner image needs one of its own: the probes fail on each socket left open and name it |
| `check` | `true` | Prove the result with `agentic-job sandbox check` before the step returns |
| `egress` | the config's `egress.write-policy` | `write-policy` enables the proxy and its Rust implementation and overrides the config's write-policy setting. Requires `sandbox.lock-runner = true`; the image rejects otherwise. `off` overrides write-policy to false. Unset, the action reads the config's `egress.write-policy` and refuses a config with a backslash outside a comment or a multi-line string |
| `egress-policy` | | A TOML file of `[[write]]` rules replacing the image's policy, copied to a host path. Requires `egress: write-policy`; overrides `egress.policy` in `config`. Choose only trusted policy files. With `check`, keep the image's git fetch rule (POST to `/**/git-upload-pack` on `github.com`): the check's `egress-git` fetches from GitHub. An unreadable file fails the action before the image runs; the proxy parses the rules at setup, which fails if it cannot start. The `egress-policy` job of cgwalters-forge/actions's CI tests a [fixture](https://github.com/cgwalters-forge/actions/blob/main/secure-host/ci-egress-policy.toml) on `ubuntu-26.04`: its probe rule's POST passes, a POST elsewhere is refused, and an artifact uploads |
| `image-archive` | | An image archive (`podman load`) to run in place of the pinned image, to test an unreleased image. It is not verified: only for a job that built it |

## Documentation

| Document | What it covers |
| --- | --- |
| [Threat model](docs/threat-model.md) | what the action assumes and claims, the tokens a later step still holds, R4, R10 and R11 |
| [Setup](docs/setup.md) | the image, supported hosts, what setup changes, the lock, what a job has to know, containers |
| [Egress](docs/egress.md) | the opt-in write policy, its policy file and allowlist, the network rules |
| [World-write policy](docs/world-write.md) | the BPF policy, its loader and its limits |
| [Runner reads](docs/runner-reads.md) | the rule against reading another runner process, and the Worker's diagnostic sockets |
| [Probes](docs/probes.md) | what `sandbox check` proves |
| [Evidence](docs/evidence.md) | what CI has shown, where, and what is unverified |

Where the host sections of agentic-job's `docs/` and README moved (each
is a heading, so its anchor is the heading's):

| Old location | Here |
| --- | --- |
| `docs/secure-host.md#egress-write-policy-opt-in` | [egress](docs/egress.md#egress-write-policy-opt-in) |
| `docs/secure-host.md#access-time-world-write-policy` | [world-write](docs/world-write.md#access-time-world-write-policy) |
| `docs/secure-host.md#what-went-with-the-walk` | [world-write](docs/world-write.md#what-went-with-the-walk) |
| `docs/secure-host.md#reads-between-the-runners-own-processes-opt-in` | [runner-reads](docs/runner-reads.md#reads-between-the-runners-own-processes-opt-in) |
| `docs/secure-host.md#what-the-step-does-to-the-host` | [setup](docs/setup.md#what-the-step-does-to-the-host) |
| `docs/secure-host.md#what-a-job-has-to-know` | [setup](docs/setup.md#what-a-job-has-to-know) |
| `docs/secure-host.md#containers` | [setup](docs/setup.md#containers) |
| `docs/secure-host.md#the-image` | [setup](docs/setup.md#the-image) |
| `docs/secure-host.md#without-the-action` | [setup](docs/setup.md#without-the-action) |
| `docs/secure-host.md#what-the-final-probe-proves` | [probes](docs/probes.md#what-the-final-probe-proves) |
| `docs/secure-host.md#what-a-later-step-can-count-on-and-what-it-cannot` | [threat model](docs/threat-model.md#what-a-later-step-can-count-on-and-what-it-cannot) |
| `docs/secure-host.md#one-trust-level-for-the-rest-of-the-job` | [threat model](docs/threat-model.md#one-trust-level-for-the-rest-of-the-job) |
| `docs/secure-host.md#run-time-controls-through-the-action-on-hosted-ubuntu-2604` | [evidence](docs/evidence.md#run-time-controls-through-the-action-on-hosted-ubuntu-2604) |
| `docs/secure-host.md#acceptance-evidence-and-remaining-host-work` | [evidence](docs/evidence.md) |
| `docs/secure-host.md#rhel-10-follow-up-issue-obtain-a-disposable-runner-and-publish-acceptance` | [evidence](docs/evidence.md#rhel-10) |
| `docs/secure-host.md#job-start-to-the-agent-before-and-after-the-walk-went` | [evidence](docs/evidence.md#timing) |
| `docs/sandbox.md#what-it-assumes` | [threat model](docs/threat-model.md#what-it-assumes) |
| `docs/sandbox.md#what-sandbox-setup-does` | [setup](docs/setup.md#what-the-step-does-to-the-host) |
| `docs/sandbox.md#network` | [egress](docs/egress.md#network) |
| `docs/sandbox.md#the-egress-proxy` | [egress](docs/egress.md#the-policy-file) |
| `docs/sandbox.md#opt-in-domain-allowlist` | [egress](docs/egress.md#opt-in-domain-allowlist) |
| `docs/sandbox.md#what-it-does-not-do` | [threat model](docs/threat-model.md#not-claimed), [egress](docs/egress.md#what-egress-does-not-stop) |
| `docs/sandbox-check.md#the-probes` | [probes](docs/probes.md#the-sandbox-users-probes) |
| `docs/sandbox-check.md#after-setup-nothing-has-root` | [probes](docs/probes.md#after-setup-nothing-has-root), [the lock](docs/setup.md#the-lock) |
| `docs/sandbox-check.md#the-runners-probes` | [probes](docs/probes.md#after-setup-nothing-has-root) |
| `docs/sandbox-check.md#the-network-probes` | [probes](docs/probes.md#the-network-probes) |
| `docs/sandbox-check.md#local-sockets` | [probes](docs/probes.md#local-sockets) |
| `docs/sandbox-check.md#the-jobs-work-directories` | [probes](docs/probes.md#the-jobs-work-directories) |
| `docs/sandbox-check.md#where-each-probe-has-been-seen-to-fail` | [evidence](docs/evidence.md#where-each-probe-has-been-seen-to-fail) |
| `docs/requirements.md#r4-the-runners-user-loses-root-before-the-agent-runs` | [threat model](docs/threat-model.md#r4-the-runners-user-loses-root-before-untrusted-steps-run) |
| `docs/requirements.md#r10-what-the-guarantees-depend-on` | [threat model](docs/threat-model.md#r10-what-the-guarantees-depend-on) |
| `docs/requirements.md#r11-lints-are-not-boundaries` | [threat model](docs/threat-model.md#r11-lints-are-not-boundaries) |
| `README.md#sandbox-execution-and-runner-deprivileging` | [the contract](#the-contract), [threat model](docs/threat-model.md) |

The rest stays in agentic-job's `docs/`: using this action and where its
binary and image come from ([secure-host](../docs/secure-host.md)), the
agent on a hardened host and `run`'s token probes
([sandbox](../docs/sandbox.md#what-is-tested)), and the agent's actors
and trust ([requirements](../docs/requirements.md#actors-and-trust); the
host's are in the [threat model](docs/threat-model.md#actors-and-trust)).

# Non-root job container

> This text is LLM generated.

With `jobs.<id>.container`, GitHub runs every step of a job in a container,
by its own mechanism and before any step can intervene. The image in
[`job-container/`](../job-container/Containerfile) is for that: its steps run
as uid 1001, the hosted runner's, so the workspace and home GitHub mounts
in are theirs, and they can still run and build images with nested
rootless podman. It is a generic CI building block, separate from
[secure-host](secure-host.md), which hardens the runner itself and stops its
container daemon.

## What it gives

GitHub mounts the host's Docker socket into every job container, and root
in the container can use it to control the host. The image removes the
routes from its user back to root: there is no sudo, and every setuid and
setgid bit and file capability is stripped except `cap_setuid` on
`newuidmap` and `cap_setgid` on `newgidmap`, which map the user's
subordinate ids (100000 to 165535) for rootless podman. The build fails if
anything else privileged remains ([audit.sh](../job-container/audit.sh)).
Inside `podman unshare` the user is root only in its own user namespace,
which cannot use the socket either.

A job uses it with exactly these options:

```yaml
container:
  image: IMAGE
  options: >-
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined
    --security-opt systempaths=unconfined --device /dev/fuse
```

They let rootless podman create its namespaces, mount `/proc` and use
fuse-overlayfs. Do not add `no-new-privileges`: it disables the mapping
helpers' capabilities.

## What it does not give

- **No network policy.** Nothing can provision the host before GitHub starts
  the container, so no egress rule or proxy applies to the job.
- **Seccomp and AppArmor are off** for the workload, system paths are
  unmasked and `/dev/fuse` is exposed; the host kernel is shared.
- **Shared host directories.** The runner's whole work tree, its temp
  directory and downloaded actions included, and the world-writable tool
  cache are mounted in from the host and writable, so a step can change
  what later steps and the runner itself read there.
- **Docker actions, `docker://` steps and service containers** are sibling
  containers the runner starts on the host, as root and with the socket;
  they do not run in this image. Because a step can rewrite a downloaded
  action, any such later step is under the control of earlier ones, so a
  job using this image should have none.
- Credentials a step is given are readable by every later step.

## How CI proves it

The `job-container` job in [ci.yml](../.github/workflows/ci.yml) builds the
image, checks that the audit refuses an added setuid or setgid file or file
capability, and starts it the way GitHub starts a job container: with the
options above and the host's socket, running `tail -f /dev/null`, each step
then a `docker exec` as the image's user. Its steps print a `PASS:` or
`FAIL:` line for each claim: the step is not root, has no capabilities and
no sudo; the socket, which root in the container can use, is refused
directly and from `podman unshare`; git works in the checked-out workspace
and the step can write it; `podman run` of Fedora works, as does a
`podman build` that creates a second user and runs as it; and the container
sees only its own processes.

The image is not published yet, so CI does not run it as a real
`jobs.<id>.container` or run `actions/checkout` inside it. Publishing it to
the repository's ghcr needs a job with `packages: write`, and a workflow
with a container job is one the [workflow check](workflows-check.md) refuses
without an exemption; both are a maintainer's decision.

Earlier probes on hosted Ubuntu 26.04 showed the mechanism, with Podman's
own image: the [probe report](https://github.com/cgwalters-forge/tracker/issues/445#issuecomment-6045692740),
the [probe5 workflow](https://github.com/cgwalters-bot/agentic-job-trial/blob/main/.github/workflows/container-probe5.yml)
and [its run](https://github.com/cgwalters-bot/agentic-job-trial/actions/runs/37677907684).
Its uid 1000 user ran Fedora and built an image with a second user but could
not write the workspace, which this image's uid 1001 fixes.

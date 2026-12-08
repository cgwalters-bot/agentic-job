# Donating agentic-job to fullsend

> This text is LLM generated.

This is the findings document for the plan to donate agentic-job to the
[fullsend-ai](https://github.com/fullsend-ai) organization
([#5236](https://github.com/cgwalters-forge/agentic-job/issues/5236)). It
links the research rather than restating it; status lives in the issues.
[Related projects](related-projects.md#fullsend) describes fullsend itself.
Like the other tracker links in the docs, this page is removed before the
transfer.

## Recommendations

**Pilot agentic-job as the publication step for one comment-only harness,
not as a replacement for `fullsend run`.** Sources: the
[architecture map](https://github.com/cgwalters-forge/agentic-job/issues/5237#issuecomment-7408171859)
and the
[pilot recommendation](https://github.com/cgwalters-forge/agentic-job/issues/5237#issuecomment-7408493860)
on #5237.

**Donate the whole repository by transfer, as its own Apache-2.0 repository
under fullsend-ai, not into fullsend core.** fullsend's core is Go (its ADR
0004), and fullsend would consume agentic-job's released binaries and
reusable workflows, not a library. Before the transfer the operator decides
the license holder and relicensing, the history's DCO status, the
attribution trailer policy and whether fullsend needs a new ADR for Rust. Source:
[donation readiness](https://github.com/cgwalters-forge/agentic-job/issues/5238#issuecomment-7406614488)
on #5238, which also lists the ordered migration steps and what does not
move with a transfer (rulesets, environments, Pages, images, attestation
identities, caller pins).

**Areas the readiness review flagged for the transfer**, each listed with
files in the same #5238 comment:

- CI and repository config that names this deployment;
- shipped example policies, action forwarders, the Forgejo example's
  release download URL, `agent-board` schema constants and Cargo metadata;
- dependencies on `cgwalters-forge/actions` (see the decoupling design below);
- docs and code comments linking tracker issues and runs;
- recorded test fixtures naming the deployment;
- files fullsend-ai's policy check requires: CODEOWNERS and SECURITY.md;
- license gaps: no copyright holder, no NOTICE crediting gh-aw, and the
  eBPF object's license string.

## Settled designs

- [Decoupling from `cgwalters-forge/actions`](https://github.com/cgwalters-forge/agentic-job/issues/5318#issuecomment-7444576171):
  the secure-host action and its docs moved here, and the Renovate preset was
  inlined in [9104320](https://github.com/cgwalters-forge/agentic-job/commit/9104320f9a6e83245ce49636891c16691e7f8551).
- [Comment-only publication pilot](https://github.com/cgwalters-forge/agentic-job/issues/5319#issuecomment-7444685453):
  [101c576](https://github.com/cgwalters-forge/agentic-job/commit/101c57638904ad1f05f3274e0315b785ec855848)
  exercises the retro pilot with a fixture through proposals mode.
- [App installation tokens](https://github.com/cgwalters-forge/agentic-job/issues/5338#issuecomment-7446036201):
  [8fae39b](https://github.com/cgwalters-forge/agentic-job/commit/8fae39b66374006122c327c2ca03944c948c133d)
  added minting for the review and publication roles in apply, off by default.
- [Safe-output parity with gh-aw](https://github.com/cgwalters-forge/agentic-job/issues/5279):
  keep the Rust port. CI compares the Rust sanitizer with pinned gh-aw
  ([f968c13](https://github.com/cgwalters-forge/agentic-job/commit/f968c1342adadac697e8da3ba2bb43298172c8c6)),
  and a separate report tracks drift against stable gh-aw releases
  ([2b58df7](https://github.com/cgwalters-forge/agentic-job/commit/2b58df7070be25e17d4f240f17ff78bebe591440)).

## Remaining slices

- [#5527](https://github.com/cgwalters-forge/agentic-job/issues/5527): remove
  the remaining owner-specific assumptions.
- [#5528](https://github.com/cgwalters-forge/agentic-job/issues/5528): finish
  the App installation token follow-ups.
- [#2656](https://github.com/cgwalters-forge/agentic-job/issues/2656): move
  the remaining secure-host callers to the in-repo action and finish the
  host config migration.

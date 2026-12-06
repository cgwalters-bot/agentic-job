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
not as a replacement for `fullsend run`.** fullsend keeps its routing,
sandbox and result validation, then hands agentic-job a proposal to check
and publish, likely through `proposals-artifact` (an inferred integration). fullsend's runtime registry has no
external-executor seam, so the publication post-script is the narrowest
place to plug in. Sources: the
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

**Leftovers to make neutral before the transfer**, each listed with files in
the same #5238 comment:

- CI and repository config that names this deployment;
- shipped example policies, action forwarders, the Forgejo example's
  release download URL, `agent-board` schema constants and Cargo metadata;
- the dependency on `cgwalters-forge/actions` (secure-host, Tailscale,
  Renovate preset), which test regexes also pin;
- docs and code comments linking tracker issues and runs;
- recorded test fixtures naming the deployment;
- files fullsend-ai's policy check requires: CODEOWNERS and SECURITY.md;
- license gaps: no copyright holder, no NOTICE crediting gh-aw, and the
  eBPF object's license string.

## Slices

The implementation slices under #5236, besides the two research issues;
see the epic for their status:

- [#5317](https://github.com/cgwalters-forge/agentic-job/issues/5317): make
  examples, CI and docs owner-neutral.
- [#5318](https://github.com/cgwalters-forge/agentic-job/issues/5318):
  decouple from `cgwalters-forge/actions`.
- [#5319](https://github.com/cgwalters-forge/agentic-job/issues/5319): design
  the comment-only publication pilot.
- [#5279](https://github.com/cgwalters-forge/agentic-job/issues/5279): share
  safe-output logic with gh-aw instead of porting it;
  [recommended](https://github.com/cgwalters-forge/agentic-job/issues/5279#issuecomment-7440178365)
  testing the ported check side and GitLab and Forgejo publishers against
  a pinned gh-aw, since GitHub apply already runs gh-aw's handlers.
  CI compares the Rust sanitizer with the pinned gh-aw sanitizer on
  the same inputs, without depending on gh-aw at runtime.
- [#5239](https://github.com/cgwalters-forge/agentic-job/issues/5239) and
  [#5240](https://github.com/cgwalters-forge/agentic-job/issues/5240): docs
  and code slop cleanup.

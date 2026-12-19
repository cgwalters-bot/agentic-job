# Recipes the workflows run, so a check reads the same here and in CI.
# Timings below are observations on one unprivileged runner, not CI guarantees.

set shell := ["bash", "-euo", "pipefail", "-c"]
set positional-arguments := true

test-feed-refresh:
    cargo test --locked -p agentic-job --bin refresh-feed

# Format Rust before check.
fmt:
    cargo fmt --all
    cargo fmt --manifest-path crates/secure-host/fuzz/Cargo.toml

# What CI's rust job runs; nothing slower or networked beyond Cargo's fetch.
check:
    just fmt-check
    just clippy
    just test
    just fuzz-check

# Dependencies already checked: 19 seconds.
build:
    cargo build --locked

# Under 1 second.
fmt-check:
    cargo fmt --all --check

# Cold dependency cache: 42 seconds.
clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings

# Including compilation: 92 seconds; session tests alone took 22 seconds.
test:
    cargo test --workspace --locked

# Under 1 second; local fixtures, no forge or inference credentials.
proxy-test:
    python3 -B -m unittest discover -s crates/secure-host/egress -v

# 4 seconds including download; CI's markdownlint-cli2-action uses the same glob/config.
markdown-lint:
    npx --yes markdownlint-cli2 '**/*.md'

# CI's relative-link/anchor check; requires lychee, timing not measured.
markdown-links:
    lychee --offline --include-fragments --no-progress "**/*.md"

# Requires musl-tools and rustup target add x86_64-unknown-linux-musl; CI limit 30 minutes.
build-static:
    cargo build --release --locked --target x86_64-unknown-linux-musl -p agentic-job

# Bounded corpus replay; coverage-guided fuzzing is opt-in (fuzz/README.md).
fuzz-check:
    cargo fmt --manifest-path crates/secure-host/fuzz/Cargo.toml --check
    CARGO_TARGET_DIR=target cargo clippy --manifest-path crates/secure-host/fuzz/Cargo.toml --all-targets --locked -- -D warnings
    CARGO_TARGET_DIR=target cargo test --manifest-path crates/secure-host/fuzz/Cargo.toml --lib --locked

# Writes docs/workflow-reference.md again from agentic-job.yml's declarations;
# `just test` fails while the page differs from them. Under 1 second built.
workflow-reference:
    AGENTIC_JOB_BLESS_WORKFLOW_REFERENCE=1 cargo test --locked -p agentic-job --test workflow_reference

# Writes crates/agentic-job/src/run/models-dev/ again from the models.dev
# commit its prices.json names: a partial Git fetch, never the live site.
models-dev:
    cargo run --quiet --locked -p agentic-job --bin models-dev

# CI: fails while that directory differs from its commit's files, as on a
# Renovate pull request that moved the commit. Networked; seconds once built.
models-dev-check:
    cargo run --quiet --locked -p agentic-job --bin models-dev -- --check

refresh-feed:
    cargo run --quiet --locked -p agentic-job --bin refresh-feed -- update

# What refresh-feed built: no build runs in the step feed.yml gives the
# token, though the job's earlier steps built the locked dependencies.
publish-feed-refresh:
    target/debug/refresh-feed publish

# Pinned collector and mocked forge handlers; no forge writes.
test-safe-output-handlers:
    node --test crates/agentic-job/tests/corpus/handlers.test.mjs

# Copied-tree export proof, unprivileged/offline after dependencies are cached.
# Builds only the component and a test-support consumer, never runner/host source.
test-safe-outputs-export:
    cargo test --locked -p safe-outputs --test export -- --ignored --nocapture

# The parity fixtures of `collect` (crates/agentic-job/tests/data/collect):
# what gh-aw's collector makes of each case's lines and configuration,
# with links kept as `policy` keeps them. GH_AW_JS is actions/setup/js of
# gh-aw at the commit apply.yml pins its setup action at.
collect-fixtures gh-aw-js:
    #!/usr/bin/env bash
    set -euo pipefail
    domains=$(grep -v '^#' crates/safe-outputs/src/top-level-domains.txt | tr '[:upper:]' '[:lower:]' | paste -sd, -)
    scratch=$(mktemp -d)
    trap 'rm -rf "$scratch"' EXIT
    for case in crates/agentic-job/tests/data/collect/*/; do
        env -u GITHUB_SERVER_URL -u GITHUB_API_URL GH_AW_ALLOWED_DOMAINS="$domains" \
            node crates/agentic-job/tests/corpus/collect.cjs "$1" "$case/outputs.jsonl" "$case/config.json" \
            safe-outputs/validation.json owner/name "$scratch/collected.json"
        node -e 'const fs = require("node:fs"); const [from, to] = process.argv.slice(1); fs.writeFileSync(to, JSON.stringify(JSON.parse(fs.readFileSync(from, "utf8")), null, 2) + "\n");' \
            "$scratch/collected.json" "$case/collected.json"
    done

# The publication corpus (crates/agentic-job/tests/publication.rs), recorded
# again from gh-aw and actions/github-script at the commits apply.yml pins.
# Needs node, git, jq and the network; replaces /tmp/gh-aw. Review the diff:
# it is what the pinned handlers now send to GitHub.
publication-corpus:
    #!/usr/bin/env bash
    set -euo pipefail
    scratch=$(mktemp -d)
    trap 'rm -rf "$scratch"' EXIT
    for action in github/gh-aw/actions/setup actions/github-script; do
        commit=$(grep -o -m1 "$action@[0-9a-f]\{40\}" .github/workflows/apply.yml | cut -d@ -f2)
        repo=$(cut -d/ -f1-2 <<< "$action")
        dir="$scratch/${repo#*/}"
        git init --quiet "$dir"
        # What the test reads of each: gh-aw's scripts, github-script's bundle.
        git -C "$dir" sparse-checkout set --no-cone /actions/setup/js/ /action.yml /dist/
        git -C "$dir" fetch --quiet --depth 1 "https://github.com/$repo" "$commit"
        git -C "$dir" checkout --quiet --detach FETCH_HEAD
    done
    AGENTIC_JOB_TEST_GH_AW="$scratch/gh-aw" AGENTIC_JOB_TEST_GITHUB_SCRIPT="$scratch/github-script" AGENTIC_JOB_BLESS_PUBLICATION=1 \
        cargo test --locked -p agentic-job --test publication -- --ignored

# Privileged integration proof: only on a fresh disposable supported host.
# The checkout's binary loads the policy, as secure-host has it do.
world-write-evidence out:
    cargo build --locked -p agentic-job --bin agentic-job --bin world-write-evidence
    target/debug/world-write-evidence "$1" target/debug/agentic-job

# The session server in a restricted rootless Podman container with a
# fake caller-installed agent and the mock broker (docs/interactive.md);
# no network or image pull. 25 seconds after the build. No CI job runs it yet.
test-deployed-session:
    cargo test --locked -p agentic-job --test run -- --ignored --exact a_deployed_session_server_attaches_restarts_and_stops

world-write-test:
    cargo test --locked -p agentic-job --bin world-write-evidence --test world_write_worker

test-binary:
    cargo test --locked -p agentic-job --test binary_sh

# Opt-in AWF protocol spike. Use a disposable host with rootless Podman;
# the fresh loopback-only namespace prevents accidental live upstream calls.
# The PID namespace tears down descendants if the deadline kills its init.
awf-spike checkout:
    AWF_SPIKE_CHECKOUT="$1" ANTHROPIC_BASE_URL=http://127.0.0.1:10001 OPENAI_BASE_URL=http://127.0.0.1:10000/v1 \
        timeout --kill-after=5s 4m podman unshare unshare --pid --fork --kill-child --net \
        sh -ec 'ip link set lo up; exec cargo test --offline --locked -p agentic-job --test awf_spike -- --ignored --nocapture'

# Disposable GitLab CE and the gitlab-runner at AGENTIC_JOB_TEST_GITLAB_RUNNER
# supplied by CI; no external forge access. Up to 25 minutes.
test-gitlab:
    cargo build --locked -p safe-outputs --bin safe-outputs
    cargo test --locked -p agentic-job --test gitlab -- --ignored --nocapture

# Unprivileged regression tests for setup, its probe batching and summaries.
setup-tests:
    cargo test --locked -p agentic-job --lib sandbox::setup::tests
    cargo test --locked -p secure-host --lib -- setup::tests check:: timed::

# Refuses VERSION unless it may be released from this checkout (its tags
# included); prints the previous version tag. See src/bin/release-check.rs.
release-check version:
    git tag --list 'v*' | cargo run --quiet --locked -p agentic-job --bin release-check -- "$1"

# SOURCE, OWNER/REPO@COMMIT, is the forge's shared workflow check, whose
# lint/ directory runs as its README says; CI takes it from the
# WORKFLOW_LINT repository variable. A full commit, so a later push there
# cannot change this check's code unreviewed; its analyzers' images are
# still pulled by tag. The shape check keeps the value from reaching git
# as an option. The analyzers read this checkout's configuration, a pull
# request's included, so workflow-ingress.yml, not this, is the gate.
# actionlint, zizmor and a denial of ubuntu-latest over this checkout.
# Needs just, cargo, network and docker (or CONTAINER=podman); 5 seconds cached.
workflow-lint source:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ "$1" =~ ^([A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9._-]*)@([0-9a-f]{40})$ ]] || { echo "workflow-lint: want OWNER/REPO@COMMIT, not '$1'" >&2; exit 2; }
    repository="${BASH_REMATCH[1]}" commit="${BASH_REMATCH[2]}"
    checkout=$(mktemp -d)
    trap 'rm -rf "$checkout"' EXIT
    git -C "$checkout" init --quiet
    git -C "$checkout" fetch --quiet --depth 1 "${GITHUB_SERVER_URL:-https://github.com}/$repository" "$commit"
    git -C "$checkout" checkout --quiet --detach FETCH_HEAD
    {{ just_executable() }} --justfile "$checkout/lint/Justfile" --working-directory . check

# The real Claude Code ACP adapter, at the version the reusable workflow
# installs, against a loopback stub: native file tools, foreground Bash and
# the listening control (one minute to idle out). Needs node, bubblewrap and
# the registry; no npm or model key. Managed settings are private to the fixture.
claude-acp-test:
    #!/usr/bin/env bash
    set -euo pipefail
    spec=$(grep -o -m1 '@agentclientprotocol/claude-agent-acp@[0-9][0-9.]*' .github/workflows/policy.yml)
    prefix=$(mktemp -d)
    trap 'rm -rf "$prefix"' EXIT
    # As setup installs it: from the pins, without npm.
    installed=$(cargo run --quiet --locked --bin pinned-agents -- install "$prefix" "$spec")
    AGENTIC_JOB_TEST_CLAUDE_ACP="$installed/node_modules/@agentclientprotocol/claude-agent-acp" \
        cargo test --locked --test claude -- --nocapture

# Both pinned opencodes in a run without a listening session, against a
# loopback stub: 2.x's shell commands must hand back their exit status in
# the foreground, or say they were stopped at the run's foreground limit,
# and 1.x must start as before (tests/opencode.rs). About 90 seconds with
# a warm build. Needs bubblewrap and the registry; no npm or model key.
opencode-acp-test:
    #!/usr/bin/env bash
    set -euo pipefail
    spec=$(grep -o -m1 '@opencode/cli@[0-9][0-9.]*' .github/workflows/policy.yml)
    spec1=$(grep -o -m1 'opencode-ai@[0-9][0-9.]*' .github/workflows/policy.yml)
    prefix=$(mktemp -d)
    trap 'rm -rf "$prefix"' EXIT
    for s in "$spec" "$spec1"; do
        cargo run --quiet --locked --bin pinned-agents -- install "$prefix/$s" "$s" >/dev/null
    done
    AGENTIC_JOB_TEST_OPENCODE="$prefix/$spec/bin/opencode" AGENTIC_JOB_TEST_OPENCODE_1="$prefix/$spec1/bin/opencode" \
        cargo test --locked --test opencode -- --nocapture

# Prints SPEC's entry for crates/agentic-job/src/sandbox/setup/agents.toml,
# from npm's resolution of PACKAGE for the runners' platform, without its
# scripts; each LINK is NAME=PATH, a program and what it runs. PACKAGE is
# SPEC unless SPEC's install script picks a platform package: then that.
# Needs npm and the registry; review the entry before replacing the old.
agents-lock spec package +links:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    echo '{}' > "$dir/package.json"
    npm install --prefix "$dir" --package-lock-only --ignore-scripts --no-audit --no-fund \
        --os=linux --cpu=x64 --libc=glibc -- "$2" >&2
    cargo run --quiet --locked --bin pinned-agents -- lock "$1" "${@:3}" < "$dir/package-lock.json"

# IANA's top-level domains, the hosts whose https links gh-aw keeps in
# what a run posts (safe_outputs::link_domains). A domain added since the
# last refresh has its links redacted until this runs; review the diff.
refresh-top-level-domains:
    curl --fail --silent --show-error --proto '=https' --output crates/safe-outputs/src/top-level-domains.txt https://data.iana.org/TLD/tlds-alpha-by-domain.txt

# The documentation site in site/, rendering its own pages and docs/,
# copied by route into site/pages/ for the build (site/repo_links.py maps
# their links).
# Zensical comes from the hashed lock alone, as wheels: no build scripts.
# SITE_URL and SITE_SOURCE_URL (site/mkdocs.yml) place it. 4 seconds
# with the wheels cached.
site-build:
    python3 -m venv --clear site/.venv
    site/.venv/bin/pip install --quiet --disable-pip-version-check --require-hashes --only-binary :all: -r site/requirements.txt
    rm -rf site/pages && mkdir -p site/pages/docs
    cp docs/*.md site/pages/docs/ && cp site/index.md site/overview.md site/favicon.svg site/pages/
    cd site && PYTHONPATH=. .venv/bin/zensical build --clean
    # The copies' links, relative to their sources, would fail markdown-links.
    rm -r site/pages

# site-build for GitHub Pages, from a GitHub Actions run's own variables:
# served at the repository's default project-site address,
# https://OWNER.github.io/REPO/ (a custom domain or a REPO named
# OWNER.github.io would need other values), and linking repository files
# at the built commit.
site-build-pages:
    SITE_URL="https://$GITHUB_REPOSITORY_OWNER.github.io/${GITHUB_REPOSITORY#*/}/" SITE_SOURCE_URL="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/" {{ just_executable() }} site-build

# Builds first: site.yml's link check reads the build this leaves.
site-test: site-build
    cd site && .venv/bin/python -m unittest test_repo_links

# Links and fragments of a build served at /, as site-build makes it by
# default; links to repository files then name the checkout's files.
site-check:
    lychee --offline --include-fragments --index-files index.html,. --no-progress --root-dir "$PWD/site/dist" 'site/dist/**/*.html'

# Gets the release at the workflow's vX.Y.Z tag, an attested main-run artifact
# when opted in, the release at the workflow's commit, or a legacy
# source-addressed release; a build of
# this source only when asked for. It runs before any
# agentic-job exists on the machine, so it is shell and not the binary's
# Rust. It uses curl, sha256sum, jq, coreutils' timeout, git and gh, which
# `gh` installs where it is missing; every step after it is the binary's.
#
# What decides that a file is the release's is its checksum in the
# verified, source-matching manifest, and not where it came from:
# one that does not match stops the job, and nothing is built in
# its place. A build is not kept in a cache: a cache is the calling
# repository's, where any workflow on its default branch or on the run's
# own ref can leave an entry for a commit nobody has built yet. A push
# to main now uploads an attested workflow artifact (pin.yml). Opted-in
# readers take the latest successful main run, or a hand rollback pin;
# absence or verification failure stops them rather than falling back.
# Where nothing prebuilt matches, `get` stops unless --build asks for a
# build: a run that silently compiles for minutes is a misconfiguration.
#
#   binary.sh get --out DIR [--build]   the binaries, into DIR
#                                       see get --help for its environment
#   binary.sh object --out DIR          the world-write policy object, into DIR
#   binary.sh digest [--root DIR]       the digest of the source at DIR
#   binary.sh gh                        install gh, where it is missing
#   binary.sh fetch --url URL --out FILE [--missing]
#                                       one GitHub URL, with bounded retries
#   binary.sh pin --dist DIR --release TAG [--repository OWNER/NAME]
#                                       release.json for a build of this source
#
# The policy and dispatch workflows' jobs run `get`, the
# workflows that publish a release run `pin`, and
# crates/agentic-job/tests/binary_sh.rs covers verification: the rule is
# written once.

set -euo pipefail
shopt -s inherit_errexit
# Names sort by their bytes, as the digest needs.
export LC_ALL=C
shopt -s dotglob nullglob

# This repository at this file's commit.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Set by the trusted workflow, never the caller's repository or event input.
REPOSITORY=${WORKFLOW_REPOSITORY-}

# What the binaries are built from. Whatever the build comes to read from
# elsewhere (an `include_str!` of a file outside these, a toolchain file)
# has to be added, or a job would take a release for its own source when
# it is not; CI's `lint` job looks for the first of those. This file
# decides what a release holds: a release published before that changed
# lacks a file this one requires, and must not be taken for this source.
# `skills` and `workflow/review.md` are the agents' skills, built in.
BUILT_FROM=(Cargo.lock Cargo.toml crates skills workflow/review.md secure-host/binary.sh)

# The scripted agent too: a run with `agent: fake` needs it. secure-host
# is what the image holds: the host's side, with no agent code.
NAMES=(agentic-job fake-agent secure-host)

# The standalone safe-outputs CLI is for a caller outside an agent run
# (#2398): a check and apply job of its own. It is staged with the
# others and its checksum joins the release manifest, but it is not one
# of the bootstrap's runtime set: `get` neither requires, fetches nor
# builds it, and pin.yml's prebuilt artifact holds none of it, so the
# inventory an opted-in reader verifies is the same six names in either
# generation's hands.
STANDALONE=(safe-outputs)

# One static binary, so that it runs on whatever the job's runner is.
TARGET=x86_64-unknown-linux-musl

# The access-time world-write policy, compiled once with the binaries and
# taken by its checksum, so that a host loading it needs no compiler. Its
# source and recipe are secure-host's, which builds it the same way alone.
OBJECT=world_write.bpf.o
OBJECT_RECIPE=crates/secure-host/bpf/build.sh

SHA256='^[0-9a-f]{64}$'

fail() {
  echo "error: $*" >&2
  exit 1
}

sha256() {
  sha256sum | cut -d' ' -f1
}

# Every file under PATH of ROOT, in the order of their names, as
# `KIND SHA256 PATH`: `x` for a program, `f` for another file, `l` for a
# link, whose content is where it points.
entries() {
  local root=$1 path=$2 full="$1/$2" name kind=f target sum mode
  # One line each: a name with a newline in it could pass for another's.
  [[ "$path" != *$'\n'* ]] || fail "$full has a newline in its name"
  if [ -L "$full" ]; then
    # All of the target, though command substitution drops final newlines.
    target=$(readlink -- "$full"; echo .)
    target=${target%$'\n.'}
    sum=$(printf %s "$target" | sha256)
    printf 'l %s %s\n' "$sum" "$path"
  elif [ -f "$full" ]; then
    mode=$(stat -c %a -- "$full")
    sum=$(sha256 < "$full")
    (( 8#$mode & 8#100 )) && kind=x
    printf '%s %s %s\n' "$kind" "$sum" "$path"
  elif [ -d "$full" ]; then
    for name in "$full"/*; do entries "$root" "$path/${name##*/}"; done
  else
    fail "$full is neither a file, a link nor a directory"
  fi
}

# The digest of the source at ROOT: of the content, modes and names of
# everything the binaries are built from, and of nothing else. It needs
# no git, so that it is the same in a checkout and in the copy of this
# repository a runner fetches for an action. A file that is not the
# source's (a build's leavings) changes it, and the job then builds.
digest() {
  local root=$1 path part listing=""
  for path in "${BUILT_FROM[@]}"; do
    part=$(entries "$root" "$path")
    [ -z "$part" ] || listing+=$part$'\n'
  done
  printf %s "$listing" | sha256
}

# How long one fetch may spend retrying GitHub's signaled throttling,
# in seconds, and the most one backoff waits unless GitHub asks for more.
GITHUB_BUDGET=120
GITHUB_BACKOFF_MAX=30

# The wait, in seconds, before a failed tag listing is tried again.
TAGS_RETRY_DELAY=2

# Set, as a local, by a lookup whose requests share one budget; never by
# the environment.
lookup_deadline=""

# gh, where the image lacks it: by the host's package manager, as root.
need_gh() {
  local manager
  command -v gh > /dev/null && return 0
  for manager in dnf apt-get; do
    if command -v "$manager" > /dev/null; then
      sudo "$manager" install -y gh || fail "could not install gh"
      return 0
    fi
  done
  fail "gh is required; no supported package manager found"
}

# `gh ARGS`, which fetches URL, with its output in FILE, retrying a response GitHub marks as
# throttled within GITHUB_BUDGET, or by a caller's `lookup_deadline`, in
# epoch seconds, that several requests share: a transient limit should not lose a job
# before it starts, and a permission denial should not wait. With
# `missing` for MISSING, a 404 returns 1; any other failure stops. gh's
# API trace (GH_DEBUG) is how the status and headers are known; it can
# hold credentials, so it stays in this variable and is never printed.
github() {
  local file=$1 missing=$2 url=$3 deadline attempt=0 left trace code status response after reset remaining delay requested
  local timed_out="fetching $url: no complete answer from GitHub within its time budget"
  shift 3
  deadline=${lookup_deadline:-$(( $(date +%s) + GITHUB_BUDGET ))}
  while :; do
    left=$(( deadline - $(date +%s) ))
    (( left > 0 )) || fail "$timed_out"
    trace=$(GH_DEBUG=api timeout "$left" gh "$@" 2>&1 > "$file") && return 0 || code=$?
    # timeout's status: the trace can hold an earlier status line, a 200.
    [ "$code" != 124 ] || fail "$timed_out"
    status=$(grep -oE 'HTTP/[^[:space:]]+[[:space:]]+[0-9]{3}' <<< "$trace" | tail -n 1 | grep -oE '[0-9]{3}$') || status=""
    [ "$missing" != missing ] || [ "$status" != 404 ] || return 1
    # A request can follow redirects: the headers are the failed
    # response's, from its status line on, not an earlier one's.
    response=$(awk '/HTTP\/[^[:space:]]+[[:space:]]+[0-9][0-9][0-9]/ { kept = "" } { kept = kept $0 "\n" } END { printf "%s", kept }' <<< "$trace")
    after=$(header "$response" retry-after)
    reset=$(header "$response" x-ratelimit-reset)
    remaining=$(header "$response" x-ratelimit-remaining)
    if ! { [[ "$status" == 403 || "$status" == 429 ]] && { [ -n "$after" ] || [ "$remaining" = 0 ] ||
        grep -qiE 'secondary rate limit|API rate limit exceeded' <<< "$trace"; }; }; then
      fail "fetching $url: GitHub request failed${status:+ (HTTP $status)}; check token permissions and resource availability"
    fi
    delay=$(( 1 << attempt ))
    (( delay <= GITHUB_BACKOFF_MAX )) || delay=$GITHUB_BACKOFF_MAX
    # Retry-After is seconds or an HTTP date; the reset is epoch seconds.
    if [ -n "$after" ]; then
      if [[ "$after" =~ ^[0-9]+$ ]]; then requested=$after
      else requested=$(( $(date -d "$after" +%s 2> /dev/null || date +%s) - $(date +%s) ))
      fi
      (( requested <= delay )) || delay=$requested
    fi
    if [ "$remaining" = 0 ] && [[ "$reset" =~ ^[0-9]+$ ]]; then
      requested=$(( reset - $(date +%s) ))
      (( requested <= delay )) || delay=$requested
    fi
    (( $(date +%s) + delay < deadline )) || fail "fetching $url: GitHub rate limit (HTTP $status); retry budget exhausted"
    sleep "$delay"
    attempt=$(( attempt + 1 ))
  done
}

# The first header NAME of RESPONSE, a trace's `< Name: value` lines.
header() {
  sed -nE "s/^< $2:[[:blank:]]*(.*[^[:space:]])[[:space:]]*$/\1/Ip" <<< "$1" | head -n 1
}

# URL into FILE using authenticated gh and bounded rate-limit retries.
# With `missing`, only an absent release or asset returns 1.
fetch() {
  local url=$1 file=$2 missing=${3-} repository tag name id
  if [[ "$url" =~ ^https://api\.github\.com/(.+)$ ]]; then
    github "$file" "$missing" "$url" api "${BASH_REMATCH[1]}" || return 1
    return 0
  fi
  [[ "$url" =~ ^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/([^/]+)$ ]] || fail "unsupported release URL: $url"
  repository=${BASH_REMATCH[1]} tag=${BASH_REMATCH[2]} name=${BASH_REMATCH[3]}
  # Not `gh release download`: it looks up published (REST) and draft
  # (GraphQL) releases concurrently, so the last status in its trace need
  # not be the lookup's, and an absent release can end in GraphQL's 200.
  # One REST lookup at a time keeps 404 and rate-limit statuses unambiguous.
  github "$file" "$missing" "$url" api "repos/$repository/releases/tags/$(jq -rn --arg tag "$tag" '$tag | @uri')" || return 1
  id=$(jq -r --arg name "$name" 'first(.assets[]? | select(.name == $name) | .id | select(type == "number" and . >= 0 and . == floor)) // ""' "$file" 2> /dev/null) || id=""
  if [ -z "$id" ]; then
    [ "$missing" != missing ] || return 1
    fail "release $tag has no asset $name"
  fi
  github "$file" "" "$url" api -H "Accept: application/octet-stream" "repos/$repository/releases/assets/$id"
}

# Throws unless MANIFEST pins a checksum for each file; then each file of
# FROM into OUT, kept only when it has the checksum the manifest names.
take() {
  local manifest=$1 from=$2 out=$3 release name asset mode found want
  release=$(jq -r .release "$manifest")
  for name in "${NAMES[@]}" "$OBJECT"; do
    jq -e --arg name "$name" --arg pattern "$SHA256" '.sha256[$name] | type == "string" and test($pattern)' "$manifest" > /dev/null ||
      fail "$manifest pins $release with no checksum for $name"
  done
  for name in "${NAMES[@]}" "$OBJECT"; do
    asset=$name-$TARGET
    [ "$name" != "$OBJECT" ] || asset=$name
    if [[ "$from" == /* ]]; then
      cp -- "$from/$asset" "$out/$name.part"
    else
      fetch "$from/$asset" "$out/$name.part"
    fi
    found=$(sha256 < "$out/$name.part")
    want=$(jq -r --arg name "$name" '.sha256[$name]' "$manifest")
    [ "$found" = "$want" ] || fail "$name of $release has SHA-256 $found, and the pin says $want: refusing it"
  done
  # Don't expose any executable until the complete payload set checks out.
  for name in "${NAMES[@]}" "$OBJECT"; do
    mode=0755
    [ "$name" != "$OBJECT" ] || mode=0644
    chmod "$mode" "$out/$name.part"
    mv -f -- "$out/$name.part" "$out/$name"
  done
}

# The vX.Y.Z tags of REPOSITORY at COMMIT, an annotated tag by the commit
# it peels to, highest first. One listing of every tag, by git rather
# than the REST API: one request, and none of the token's API quota. A
# failed listing is tried once more within the caller's lookup_deadline,
# as git does not tell a transient failure from another.
tags_at() {
  local repository=$1 commit=$2 listing attempt left code
  for attempt in 1 2; do
    left=$(( lookup_deadline - $(date +%s) ))
    if (( left <= 0 )); then code=124; break; fi
    if listing=$(GIT_TERMINAL_PROMPT=0 timeout "$left" git -c credential.helper= \
        -c 'credential.helper=!gh auth git-credential' ls-remote --tags "https://github.com/$repository.git"); then
      code=0
      break
    else
      code=$?
    fi
    # Not after a timeout: the budget is spent.
    [ "$code" != 124 ] && [ "$attempt" = 1 ] && (( $(date +%s) + TAGS_RETRY_DELAY < lookup_deadline )) || break
    # Not to stdout, which is the tags.
    echo "listing the tags of $repository failed; trying once more" >&2
    sleep "$TAGS_RETRY_DELAY"
  done
  [ "$code" = 0 ] || return "$code"
  awk -v commit="$commit" '
    $2 ~ /^refs\/tags\/v[0-9]+\.[0-9]+\.[0-9]+(\^\{\})?$/ {
      name = substr($2, 11)
      if (sub(/\^\{\}$/, "", name)) peeled[name] = $1; else direct[name] = $1
    }
    END { for (name in direct) if (((name in peeled) ? peeled[name] : direct[name]) == commit) print name }' <<< "$listing" |
    sort -rV
}

# A reusable workflow's identity, never the caller's ref, selects a
# release: what it is pinned at, as `tag NAME` for a workflow of its own
# repository at a vX.Y.Z tag, `commit` at a full commit, and nothing for
# any other pin. An opted-in policy at a non-version tag still refuses
# that pin, as it did before the commit lookup was added.
pinned() {
  local repository=${WORKFLOW_REPOSITORY-} commit=${WORKFLOW_SHA-} identity ref
  [ -n "$repository" ] && [ -n "${WORKFLOW_IDENTITY-}" ] || return 0
  identity=$(jq -r '.workflow_ref // ""' <<< "$WORKFLOW_IDENTITY")
  [[ "$identity" =~ ^(.+)/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@(.+)$ ]] || return 0
  [ "${BASH_REMATCH[1]}" = "$repository" ] || return 0
  ref=${BASH_REMATCH[2]}
  if [[ "$ref" =~ ^refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "tag ${BASH_REMATCH[1]}"
  elif [[ "${BUILD_ARTIFACTS:-false}" == true && "$identity" == "$repository/.github/workflows/policy.yml@refs/tags/"* ]]; then
    fail "invalid tagged workflow identity"
  elif [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
    [ "$ref" = "$commit" ] || fail "workflow reference $ref is not the workflow commit $commit"
    echo commit
  fi
}

# The release of the version tag a workflow is pinned at, which must be
# at the workflow commit; any failure stops the job.
fetch_pinned_tag() {
  local source=$1 out=$2 tag=$3 repository=$WORKFLOW_REPOSITORY commit=${WORKFLOW_SHA-} resolved
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "invalid tagged workflow identity"
  # Resolve the tag, including annotated tags, rather than trusting a release's
  # target_commitish (which may be a moving branch). A moved tag must not make
  # a workflow resolved earlier execute another commit's binary.
  if fetch "https://api.github.com/repos/$repository/git/ref/tags/$tag" "$out/commit.json" missing &&
      [ "$(jq -r '.object.type // ""' "$out/commit.json")" = commit ]; then
    resolved=$(jq -r '.object.sha // ""' "$out/commit.json")
  else
    fetch "https://api.github.com/repos/$repository/commits/$tag" "$out/commit.json"
    resolved=$(jq -r '.sha // ""' "$out/commit.json")
  fi
  rm -f -- "$out/commit.json"
  [ "$resolved" = "$commit" ] || fail "release tag does not match the workflow commit"
  fetch_tagged "$source" "$out" "$tag"
}

# The release of the highest version tag at the workflow commit whose
# release and manifest are published: an absent one is passed over for
# the next, and verification failures stop the job. If only the listing
# fails, try the verified legacy release with its own budget. The listing
# and tagged release lookups share one GITHUB_BUDGET, which a found
# release's downloads do not count against.
fetch_commit_tags() {
  local source=$1 out=$2 tags tag lookup_deadline listing_error
  lookup_deadline=$(( $(date +%s) + GITHUB_BUDGET ))
  if ! tags=$(tags_at "$WORKFLOW_REPOSITORY" "$WORKFLOW_SHA"); then
    listing_error="listing the tags of $WORKFLOW_REPOSITORY failed"
    echo "::notice::$listing_error; trying the legacy release"
    lookup_deadline=""
    fetch_release "$source" "$out"
    [ -n "$fetched" ] || fail "$listing_error"
    return 0
  fi
  for tag in $tags; do
    # Called alone, as errexit is off for a function in a condition.
    fetch_tagged "$source" "$out" "$tag" missing
    [ -z "$fetched" ] || return 0
  done
}

# The release of TAG at the workflow commit, by its attested checksums.
# With `missing` for MISSING, an absent release or manifest leaves
# `fetched` unset.
fetch_tagged() {
  local source=$1 out=$2 tag=$3 missing=${4-} repository=$WORKFLOW_REPOSITORY commit=$WORKFLOW_SHA from
  from="https://github.com/$repository/releases/download/$tag"
  if ! fetch "$from/release.json" "$out/release.json" "$missing"; then
    rm -f -- "$out/release.json"
    echo "::notice::$tag at the workflow commit has no release manifest"
    return 0
  fi
  # The release is found: its downloads each have a budget of their own.
  local lookup_deadline=""
  fetch "$from/provenance.jsonl" "$out/provenance.jsonl"
  # Verify before trusting any manifest field: a release editor can replace
  # assets and checksums, but cannot sign a manifest as release.yml on main
  # running at the workflow's commit.
  gh attestation verify "$out/release.json" --bundle "$out/provenance.jsonl" \
    --repo "$repository" --cert-identity "https://github.com/$repository/.github/workflows/release.yml@refs/heads/main" \
    --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners
  jq -e --arg repository "$repository" --arg release "$tag" --arg target "$TARGET" --arg source "$source" --arg commit "$commit" \
    '.repository == $repository and .release == $release and .target == $target and .source == $source and .commit == $commit' \
    "$out/release.json" > /dev/null || fail "tagged release manifest does not match the workflow source"
  take "$out/release.json" "$from" "$out"
  fetched=tagged
}

fetch_release() {
  local source=$1 out=$2 release="build-$1" from
  from="https://github.com/$REPOSITORY/releases/download/$release"
  fetch "$from/release.json" "$out/release.json" missing || { rm -f -- "$out/release.json"; return 0; }
  fetch "$from/provenance.jsonl" "$out/provenance.jsonl"
  verify_build "$source" "$out" "$from"
  fetched=release
}

verify_build() {
  local source=$1 out=$2 from=$3 release="build-$1"
  # Verify before trusting any manifest field. A release editor cannot
  # substitute bytes or attest a manifest from a PR or another workflow.
  gh attestation verify "$out/release.json" --bundle "$out/provenance.jsonl" \
    --repo "$REPOSITORY" --cert-identity "https://github.com/$REPOSITORY/.github/workflows/pin.yml@refs/heads/main" \
    --source-ref refs/heads/main --deny-self-hosted-runners
  jq -e --arg repository "$REPOSITORY" --arg release "$release" --arg target "$TARGET" --arg source "$source" \
    '.repository == $repository and .release == $release and .target == $target and .source == $source' \
    "$out/release.json" > /dev/null || fail "release manifest does not describe this source: refusing it"
  take "$out/release.json" "$from" "$out"
}

# A substituted workflow artifact could replace the policy/check/apply binary.
# Select only successful main pushes of our publisher, then bind the offline
# attestation to that run's head SHA before accepting its manifest/checksums.
# Opt-in: latest main deliberately need not match the workflow checkout.
fetch_artifact() {
  local out=$1 base="https://api.github.com/repos/$REPOSITORY" query run commit run_id attempt id stage name inventory_bytes
  local pin=${BUILD_COMMIT-}
  [ -z "$pin" ] || [[ "$pin" =~ ^[0-9a-f]{40}$ ]] || fail "BUILD_COMMIT must be a full commit SHA"
  stage=$(mktemp -d "$(realpath "$out")/artifact.XXXXXXXX")
  query="branch=main&event=push&status=success&per_page=1"
  [ -z "$pin" ] || query+="&head_sha=$pin"
  fetch "$base/actions/workflows/pin.yml/runs?$query" "$stage/runs.json"
  run=$(jq -ce '.workflow_runs[0] | select(.status == "completed" and .conclusion == "success" and
    .event == "push" and .head_branch == "main" and .path == ".github/workflows/pin.yml")' "$stage/runs.json") || fail "no successful main prebuilt run; use --build explicitly"
  commit=$(jq -er '.head_sha | select(test("^[0-9a-f]{40}$"))' <<< "$run")
  [ -z "$pin" ] || [ "$commit" = "$pin" ] || fail "prebuilt run does not match BUILD_COMMIT"
  run_id=$(jq -er '.id | select(type == "number" and . > 0 and . == floor)' <<< "$run")
  attempt=$(jq -er '.run_attempt | select(type == "number" and . > 0 and . == floor)' <<< "$run")
  fetch "$base/actions/runs/$run_id/artifacts?name=agentic-job-verified&per_page=100" "$stage/artifacts.json"
  id=$(jq -er '[.artifacts[] | select(.name == "agentic-job-verified")] | select(length == 1) | .[0] |
    select(.expired == false and .size_in_bytes > 0 and .size_in_bytes <= 268435456) |
    .id | select(type == "number" and . > 0 and . == floor)' "$stage/artifacts.json") || fail "verified artifact missing, expired or oversized; use --build explicitly"
  # Bound download and decompression even if metadata lies or the ZIP is a bomb.
  (ulimit -f 262144; github "$stage/payload.zip" "" "$base/actions/artifacts/$id/zip" api "repos/$REPOSITORY/actions/artifacts/$id/zip")
  printf '%s\n' release.json provenance.jsonl "${NAMES[@]/%/-$TARGET}" "$OBJECT" | sort > "$stage/expected"
  # A hostile central directory can exhaust disk/time before attestation. Bound
  # the listing before sorting, retaining one extra byte to detect overflow.
  inventory_bytes=$(stat -c %s "$stage/expected")
  timeout --kill-after=5 120 bash -o pipefail -c 'unzip -Z1 "$1" | head -c "$2" > "$3"' _ \
    "$stage/payload.zip" "$(( inventory_bytes + 1 ))" "$stage/names" || fail "artifact inventory failed or exceeded its bounds"
  [ "$(stat -c %s "$stage/names")" -le "$inventory_bytes" ] || fail "artifact inventory too large"
  sort -o "$stage/names" "$stage/names"
  cmp -s "$stage/expected" "$stage/names" || fail "unexpected or duplicate artifact inventory files"
  for name in release.json provenance.jsonl "${NAMES[@]/%/-$TARGET}" "$OBJECT"; do
    timeout --kill-after=5 120 bash -o pipefail -c 'unzip -p "$1" "$2" | head -c 268435457 > "$3"' _ "$stage/payload.zip" "$name" "$stage/$name" || fail "artifact extraction failed: $name"
    [ "$(stat -c %s "$stage/$name")" -le 268435456 ] || fail "artifact file too large: $name"
  done
  # A different attempt or run at the same SHA must not supply this run's
  # payload. Use the verified OIDC certificate, not workflow-authored metadata.
  gh attestation verify "$stage/release.json" --bundle "$stage/provenance.jsonl" --format json \
    --repo "$REPOSITORY" --cert-identity "https://github.com/$REPOSITORY/.github/workflows/pin.yml@refs/heads/main" \
    --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners |
    jq -e --arg uri "https://github.com/$REPOSITORY/actions/runs/$run_id/attempts/$attempt" \
      'any(.[]; .verificationResult.signature.certificate.runInvocationURI == $uri)' > /dev/null ||
    fail "attestation does not verify for the selected main run $run_id attempt $attempt at $commit"
  jq -e --arg repository "$REPOSITORY" --arg commit "$commit" --arg target "$TARGET" --arg pattern "$SHA256" \
    '.repository == $repository and .commit == $commit and .target == $target and
    (.source | type == "string" and test($pattern)) and .release == ("build-" + .source)' \
    "$stage/release.json" > /dev/null || fail "artifact manifest does not match selected main build"
  take "$stage/release.json" "$stage" "$out"
  # Return the artifact's source digest to get, not the checkout's digest.
  source=$(jq -r .source "$stage/release.json")
  printf 'verified main artifact: repository=%s run_id=%s artifact_id=%s head_sha=%s source=%s\n' \
    "$REPOSITORY" "$run_id" "$id" "$commit" "$source"
  rm -rf -- "$stage"
  fetched=artifact
}

object() {
  mkdir -p -- "$1"
  bash "$ROOT/$OBJECT_RECIPE" "$1/$OBJECT"
}

# musl-gcc is for the C that dependencies bring with them, clang for the
# policy object.
build() {
  local out=$1 missing=() name
  command -v musl-gcc > /dev/null || missing+=(musl-tools)
  command -v clang > /dev/null || missing+=(clang)
  if [ "${#missing[@]}" -gt 0 ]; then
    command -v apt-get > /dev/null || fail "a build needs ${missing[*]}, and this machine has no apt-get to install them with"
    # Before agentic-job exists to tune apt (`secure-host apt`): the same
    # network bounds, for this command only.
    sudo apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=10 -o Acquire::https::Timeout=10 \
      install -y --no-install-recommends "${missing[@]}"
  fi
  object "$out"
  rustup target add "$TARGET"
  (cd "$ROOT" && cargo build --release --locked --target "$TARGET" -p agentic-job -p secure-host)
  for name in "${NAMES[@]}"; do install -m 0755 -- "$ROOT/target/$TARGET/release/$name" "$out/$name"; done
}

# In order: a build when asked for; the release of a workflow pinned at its
# vX.Y.Z tag; main's artifact when opted in, which no later source
# overrides; the release tagged at a pinned commit; the legacy release.
get() {
  local out=$1 asked=$2 source fetched="" pin
  [ -n "$out" ] || fail "get: --out DIR is required"
  source=$(digest "$ROOT")
  mkdir -p -- "$out"
  if [ "$asked" != true ]; then
    [[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "trusted WORKFLOW_REPOSITORY is required"
    need_gh
    pin=$(pinned)
    if [[ "$pin" == "tag "* ]]; then fetch_pinned_tag "$source" "$out" "${pin#tag }"; fi
    if [ -z "$fetched" ] && [ "${BUILD_ARTIFACTS:-false}" = true ]; then fetch_artifact "$out"; fi
    if [ -z "$fetched" ] && [ "$pin" = commit ]; then fetch_commit_tags "$source" "$out"; fi
    [ -n "$fetched" ] || fetch_release "$source" "$out"
  fi
  case $fetched in
    tagged) echo "fetched tagged release by its attested checksums" ;;
    artifact) ;;
    release) echo "fetched build-$source by its attested checksums" ;;
    *)
      [ "$asked" = true ] || fail "no prebuilt binaries match this workflow's commit (source $source). Pin the workflow to a released vX.Y.Z tag or its commit, set the repository variable SOURCE_BUILD_ARTIFACTS=true (BUILD_ARTIFACTS=true here) for main's latest attested build, or ask for a build with build-binary: true (--build here)"
      echo "::notice::A build was requested; building from this source, about two minutes"
      build "$out"
      echo "built from this source"
      ;;
  esac
  [ -z "${GITHUB_OUTPUT-}" ] || printf 'fetched=%s\nsource=%s\n' "$([ -n "$fetched" ] && echo true || echo false)" "$source" >> "$GITHUB_OUTPUT"
}

# release.json for the files of DIST, as a build of this source left
# them: the bootstrap's set, and the standalone CLI's checksum with it.
pin() {
  local dist=$1 release=$2 repository=${3:-$REPOSITORY} sums='{}' name file sum source
  [ -n "$dist" ] && [ -n "$release" ] || fail "pin: --dist DIR and --release TAG are required"
  [[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "pin: --repository OWNER/NAME is required"
  for name in "${NAMES[@]}" "$OBJECT" "${STANDALONE[@]}"; do
    file=$name-$TARGET
    [ "$name" != "$OBJECT" ] || file=$name
    sum=$(sha256 < "$dist/$file")
    sums=$(jq -c --arg name "$name" --arg sum "$sum" '.[$name] = $sum' <<< "$sums")
  done
  source=$(digest "$ROOT")
  jq -n --arg repository "$repository" --arg release "$release" --arg target "$TARGET" --arg source "$source" \
    --arg commit "${GITHUB_SHA-}" --argjson sha256 "$sums" \
    '{repository: $repository, release: $release, target: $target, source: $source, commit: $commit, sha256: $sha256}
      | if .commit == "" then del(.commit) else . end'
}

get_help() {
  cat <<'EOF'
Usage: binary.sh get --out DIR [--build]

Install the prebuilt binaries and policy object in DIR. With --build, build
from this checkout instead of fetching.

Environment:
  WORKFLOW_REPOSITORY  Trusted OWNER/NAME (required to fetch).
  WORKFLOW_IDENTITY    Trusted job JSON, e.g.
                       {"workflow_ref":"OWNER/NAME/.github/workflows/policy.yml@refs/tags/v1.2.3"}
  WORKFLOW_SHA         Full commit of that workflow, used for release selection.
  BUILD_ARTIFACTS      Set to true to enable lookup of main's attested artifact.
  BUILD_COMMIT         With BUILD_ARTIFACTS=true, select a retained main build
                       at this full commit instead of the latest successful run.
  GH_TOKEN             Read token for gh (also accepts GITHUB_TOKEN).
  GITHUB_OUTPUT        Optional file to append the fetched flag and source digest.
EOF
}

main() {
  if { [ "$#" = 1 ] && [ "$1" = --help ]; } ||
      { [ "$#" = 2 ] && [ "$1" = get ] && [ "$2" = --help ]; }; then
    get_help
    return
  fi
  local command=${1-} out="" build=false root=$ROOT dist="" release="" repository="" url="" missing=""
  [ $# -eq 0 ] || shift
  while [ $# -gt 0 ]; do
    case $1 in
      --build) build=true; shift; continue ;;
      --missing) missing=missing; shift; continue ;;
      --out | --root | --dist | --release | --repository | --url) [ $# -ge 2 ] || fail "$1 needs a value" ;;
      *) fail "unknown argument: $1" ;;
    esac
    case $1 in
      --out) out=$2 ;;
      --root) root=$2 ;;
      --dist) dist=$2 ;;
      --release) release=$2 ;;
      --repository) repository=$2 ;;
      --url) url=$2 ;;
    esac
    shift 2
  done
  case $command in
    get) get "$out" "$build" ;;
    object) [ -n "$out" ] || fail "object: --out DIR is required"; object "$out" ;;
    digest) digest "$root" ;;
    pin) pin "$dist" "$release" "$repository" ;;
    gh) need_gh ;;
    # Exit status 2 for an absent resource, with --missing.
    fetch) [ -n "$url" ] && [ -n "$out" ] || fail "fetch: --url URL and --out FILE are required"; fetch "$url" "$out" "$missing" || exit 2 ;;
    *) fail "usage: binary.sh get|object|digest|pin|gh|fetch [options]" ;;
  esac
}

main "$@"

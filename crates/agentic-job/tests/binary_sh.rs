//! `secure-host/binary.sh`: the digest names content, modes and names and
//! nothing else, and a file that is not the pinned one is refused.
//! binary.sh runs in a copy of a small source tree, with gh and the build
//! tools replaced by stubs: gh serves fixture files as GitHub's REST API
//! would and logs what it was asked, and sleep logs the waits of the
//! retries. The clock is fixed so fixture setup cannot consume a retry wait.

// clippy.toml lets only test functions unwrap, and the helpers here are
// test code too.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use regex::Regex;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const REPOSITORY: &str = "example-org/tool";
const TARGET: &str = "x86_64-unknown-linux-musl";
const NAMES: [&str; 3] = ["agentic-job", "fake-agent", "secure-host"];
/// The standalone CLI the release publishes beside the bootstrap's set,
/// which `get` never requires, fetches or builds.
const STANDALONE: &str = "safe-outputs";
const OBJECT: &str = "world_write.bpf.o";
const OBJECT_RECIPE: &str = "crates/secure-host/bpf/build.sh";
const BYTES: &str = "binary";

const NOW: i64 = 1_700_000_000;

/// The environment `binary.sh` would take a tagged release's identity from,
/// which the caller's own must not leak into.
const WORKFLOW_PREFIX: &str = "WORKFLOW_";

/// gh's API calls log the URL they stand for. The Nth call fails with the
/// trace in trace-N, where there is one; a URL ending in the name in
/// `fail` fails with a server error. A release's assets get IDs in the
/// order they are listed.
const GH: &str = r#"
missing() { printf '< HTTP/2.0 404 Not Found\n' >&2; exit 1; }
serve() {
  echo "fetch https://$1" >> "$STUB_LOG"
  if [ -e "$STUB_FILES/fail" ] && [[ "$1" == */"$(cat "$STUB_FILES/fail")" ]]; then
    printf '< HTTP/2.0 500 Internal Server Error\n' >&2; exit 1
  fi
  [ -f "$STUB_FILES/$1" ] || missing
  cat "$STUB_FILES/$1"
}
if [ "$1" != api ]; then
  echo "gh $*" >> "$STUB_LOG"
  [ ! -e "$STUB_FILES/gh-fail" ] || { echo "signature refused" >&2; exit 1; }
  if [[ " $* " == *" --format json "* ]]; then
    jq -n --arg uri "$STUB_INVOCATION" '[{verificationResult: {signature: {certificate: {runInvocationURI: $uri}}}}]'
  fi
  exit 0
fi
[ "$GH_DEBUG" = api ] || { echo "no API trace asked for" >&2; exit 3; }
if [ -n "${STUB_CLOCK_JUMP_AFTER-}${STUB_LOG_API-}" ]; then echo "gh $*" >> "$STUB_LOG"; fi
calls=$(( $(cat "$STUB_FILES/calls" 2> /dev/null || echo 0) + 1 ))
echo "$calls" > "$STUB_FILES/calls"
[ ! -e "$STUB_FILES/trace-$calls" ] || { cat "$STUB_FILES/trace-$calls" >&2; exit 1; }
shift
if [ "$1" = -H ]; then
  [ "$2" = "Accept: application/octet-stream" ] || exit 3
  serve "$(cat "$STUB_FILES/asset-${3##*/}")"
elif [[ "$1" =~ ^repos/([^/]+/[^/]+)/releases/tags/([^/]+)$ ]]; then
  release="github.com/${BASH_REMATCH[1]}/releases/download/${BASH_REMATCH[2]}"
  [ -d "$STUB_FILES/$release" ] || missing
  for name in "$STUB_FILES/$release"/*; do
    id=$(( $(cat "$STUB_FILES/ids" 2> /dev/null || echo 0) + 1 ))
    echo "$id" > "$STUB_FILES/ids"
    echo "$release/${name##*/}" > "$STUB_FILES/asset-$id"
    jq -n --arg name "${name##*/}" --argjson id "$id" '{name: $name, id: $id}'
  done | jq -s '{assets: .}'
else
  if [[ "$1" == */actions/artifacts/2/zip ]] && [ -n "${STUB_ARCHIVE-}" ]; then
    echo "fetch https://api.github.com/$1" >> "$STUB_LOG"
    [ ! -e "$STUB_FILES/fail" ] || { printf '< HTTP/2.0 500 Error\n' >&2; exit 1; }
    cat "$STUB_ARCHIVE"
    exit 0
  fi
  serve "api.github.com/$1"
fi
"#;

const CLANG: &str =
    r#"echo "clang $*" >> "$STUB_LOG"; while [ "$1" != -o ]; do shift; done; echo object > "$2""#;

const CARGO: &str = r#"
echo "cargo $*" >> "$STUB_LOG"; mkdir -p target/x86_64-unknown-linux-musl/release
for name in agentic-job fake-agent secure-host; do echo built > target/x86_64-unknown-linux-musl/release/$name; done"#;

/// `git ls-remote --tags URL` answers with the served `tags` listing, and
/// a remote with none is unreachable, and so is one with `tags-flaky`
/// for the first listing.
const GIT: &str = r#"
echo "git ${*: -3}" >> "$STUB_LOG"
[ "${*: -3:2}" = "ls-remote --tags" ] || exit 3
if [ -f "$STUB_FILES/tags-flaky" ]; then
  rm -- "$STUB_FILES/tags-flaky"; echo "fatal: unable to access" >&2; exit 128
fi
[ -f "$STUB_FILES/tags" ] || { echo "fatal: unable to access" >&2; exit 128; }
cat "$STUB_FILES/tags""#;

const STUBS: [(&str, &str); 9] = [
    ("gh", GH),
    ("git", GIT),
    ("sleep", r#"echo "sleep $*" >> "$STUB_LOG""#),
    (
        "date",
        r#"[ "$*" = +%s ] || exec /usr/bin/date "$@"
if [ -n "${STUB_CLOCK_JUMP_AFTER-}" ] && [ "$(cat "$STUB_FILES/calls" 2>/dev/null || echo 0)" -ge "$STUB_CLOCK_JUMP_AFTER" ]; then
  echo "$((STUB_NOW + 120))"
else
  echo "$STUB_NOW"
fi"#,
    ),
    ("clang", CLANG),
    ("musl-gcc", "exit 0"),
    ("rustup", r#"echo "rustup $*" >> "$STUB_LOG""#),
    ("cargo", CARGO),
    ("sudo", r#"echo "sudo $*" >> "$STUB_LOG""#),
];

/// Held while a stub is written and while a child is forked: a child forked
/// while another thread has a stub open for writing would keep it open, and
/// running that stub would fail with ETXTBSY.
static SPAWN: Mutex<()> = Mutex::new(());

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../secure-host/binary.sh")
}

fn built_from() -> Vec<String> {
    let text = fs::read_to_string(script()).unwrap();
    let re = Regex::new(r"(?m)^BUILT_FROM=\(([^)]*)\)$").unwrap();
    let names = &re.captures(&text).unwrap()[1];
    names.split(' ').map(str::to_owned).collect()
}

/// The file names pin.yml's publish job enumerates for the verified
/// artifact — the publisher's side of the inventory contract, parsed from
/// the workflow rather than restated — without the `dist/` prefix the
/// archive's entries lack.
fn uploaded_paths() -> Vec<String> {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/pin.yml"),
    )
    .unwrap();
    let pin = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
    pin["jobs"]["publish"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/upload-artifact"))
        })
        .unwrap()["with"]["path"]
        .as_str()
        .unwrap()
        .lines()
        .map(|line| line.trim().trim_start_matches("dist/").to_owned())
        .collect()
}

fn sha256(bytes: impl AsRef<[u8]>) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes.as_ref())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new().prefix(prefix).tempdir().unwrap()
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn matches(text: &str, pattern: &str) -> bool {
    Regex::new(pattern).unwrap().is_match(text)
}

fn write_stub(dir: &Path, name: &str, body: &str) {
    let _guard = SPAWN.lock().unwrap();
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
    chmod(&path, 0o755);
}

fn spawn(command: &mut Command) -> Output {
    let child = {
        let _guard = SPAWN.lock().unwrap();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

fn bin() -> &'static Path {
    static BIN: OnceLock<TempDir> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = tempdir("stubs-");
        for (name, body) in STUBS {
            write_stub(bin.path(), name, body);
        }
        bin
    })
    .path()
}

/// A source with every part of BUILT_FROM, and this binary.sh and the
/// policy object's recipe in it.
fn tree() -> TempDir {
    let root = tempdir("source-");
    for name in built_from() {
        if name.contains('.') {
            write(&root.path().join(&name), &name);
        } else {
            write(&root.path().join(&name).join("src/lib.rs"), "// lib\n");
        }
    }
    fs::copy(script(), root.path().join("secure-host/binary.sh")).unwrap();
    let recipe = root.path().join(OBJECT_RECIPE);
    fs::create_dir_all(recipe.parent().unwrap()).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(OBJECT_RECIPE),
        recipe,
    )
    .unwrap();
    root
}

#[derive(Default)]
struct Opts {
    env: Vec<(String, String)>,
    files: Vec<(String, String)>,
    fail: Option<String>,
    gh_fail: bool,
    traces: Vec<Option<String>>,
    script: Option<PathBuf>,
}

struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    log: Vec<String>,
    output: String,
}

fn lines(text: &str) -> Vec<String> {
    text.trim()
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn run(root: &Path, args: &[&str], opts: Opts) -> Run {
    let served = tempdir("served-");
    let served = served.path();
    for (at, trace) in opts.traces.iter().enumerate() {
        if let Some(trace) = trace {
            write(&served.join(format!("trace-{}", at + 1)), trace);
        }
    }
    for (url, bytes) in &opts.files {
        write(
            &served.join(url.strip_prefix("https://").unwrap_or(url)),
            bytes,
        );
    }
    if let Some(fail) = &opts.fail {
        write(&served.join("fail"), fail);
    }
    if opts.gh_fail {
        write(&served.join("gh-fail"), "");
    }
    let log = served.join("log");
    write(&log, "");
    let output = served.join("output");
    let path = std::env::var("PATH").unwrap_or_default();
    let script = opts
        .script
        .unwrap_or_else(|| root.join("secure-host/binary.sh"));
    let mut command = Command::new("bash");
    command
        .arg(script)
        .args(args)
        .env_clear()
        .envs(
            std::env::vars_os()
                .filter(|(key, _)| !key.to_string_lossy().starts_with(WORKFLOW_PREFIX)),
        )
        .env("PATH", format!("{}:{path}", s(bin())))
        .env("STUB_FILES", served)
        .env("STUB_LOG", &log)
        .env("STUB_NOW", NOW.to_string())
        .env("GITHUB_OUTPUT", &output)
        .env("WORKFLOW_REPOSITORY", REPOSITORY)
        .envs(opts.env);
    let result = spawn(&mut command);
    Run {
        status: result.status.code(),
        stdout: String::from_utf8(result.stdout).unwrap(),
        stderr: String::from_utf8(result.stderr).unwrap(),
        log: lines(&fs::read_to_string(&log).unwrap()),
        output: fs::read_to_string(&output).unwrap_or_default(),
    }
}

/// By this checkout's binary.sh, which a change to the tree's copy leaves as it is.
fn digest(root: &Path) -> String {
    let result = run(
        root,
        &["digest", "--root", s(root)],
        Opts {
            script: Some(script()),
            ..Opts::default()
        },
    );
    assert_eq!(result.status, Some(0), "{}", result.stderr);
    result.stdout.trim().to_owned()
}

fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn digest_is_of_content_modes_and_names_and_nothing_else() {
    type Change<'a> = (&'a str, fn(&Path), bool);
    let changes: &[Change] = &[
        (
            "a file's content",
            |root| write(&root.join("crates/src/lib.rs"), "// other\n"),
            true,
        ),
        (
            "a file's name",
            |root| {
                fs::rename(
                    root.join("crates/src/lib.rs"),
                    root.join("crates/src/main.rs"),
                )
                .unwrap()
            },
            true,
        ),
        (
            "a new file",
            |root| write(&root.join("crates/secure-host/egress/new.py"), ""),
            true,
        ),
        (
            "a dotfile",
            |root| write(&root.join("crates/secure-host/egress/.new"), ""),
            true,
        ),
        (
            "the executable bit",
            |root| chmod(&root.join("crates/src/lib.rs"), 0o755),
            true,
        ),
        (
            "a link",
            |root| symlink("lib.rs", root.join("crates/src/link.rs")).unwrap(),
            true,
        ),
        (
            "Cargo.lock",
            |root| write(&root.join("Cargo.lock"), "changed"),
            true,
        ),
        (
            "what a release holds",
            |root| write(&root.join("secure-host/binary.sh"), "changed"),
            true,
        ),
        (
            "a file's time",
            |root| {
                let time = UNIX_EPOCH + Duration::from_secs(1);
                fs::File::open(root.join("crates/src/lib.rs"))
                    .unwrap()
                    .set_times(fs::FileTimes::new().set_accessed(time).set_modified(time))
                    .unwrap()
            },
            false,
        ),
        (
            "group and other bits",
            |root| chmod(&root.join("crates/src/lib.rs"), 0o600),
            false,
        ),
        (
            "an empty directory",
            |root| fs::create_dir(root.join("crates/empty")).unwrap(),
            false,
        ),
        (
            "a file outside the source",
            |root| write(&root.join("README.md"), "x"),
            false,
        ),
    ];
    for (what, change, changes_it) in changes {
        let root = tree();
        let before = digest(root.path());
        assert!(matches(&before, "^[0-9a-f]{64}$"), "{what}: {before}");
        assert_eq!(
            digest(tree().path()),
            before,
            "two copies of one source differ"
        );
        change(root.path());
        assert_eq!(digest(root.path()) != before, *changes_it, "{what}");
    }
}

/// Each line `KIND SHA256 PATH`, a directory's names in byte order, depth
/// first: `a/b` before `a.c`, though `.` sorts before `/`.
#[test]
fn digest_is_of_the_listing_binary_sh_documents() {
    let tree = tree();
    let root = tree.path();
    fs::create_dir(root.join("crates/a")).unwrap();
    write(&root.join("crates/a/b"), "b");
    write(&root.join("crates/a.c"), "c");
    chmod(&root.join("crates/a.c"), 0o755);
    symlink("../x", root.join("crates/l")).unwrap();
    let file = |path: &str| sha256(fs::read(root.join(path)).unwrap());
    let listing = [
        format!("f {} Cargo.lock", file("Cargo.lock")),
        format!("f {} Cargo.toml", file("Cargo.toml")),
        format!("f {} crates/a/b", file("crates/a/b")),
        format!("x {} crates/a.c", file("crates/a.c")),
        format!("l {} crates/l", sha256("../x")),
        format!("f {} {OBJECT_RECIPE}", file(OBJECT_RECIPE)),
        format!("f {} crates/src/lib.rs", file("crates/src/lib.rs")),
        format!("f {} skills/src/lib.rs", file("skills/src/lib.rs")),
        format!("f {} workflow/review.md", file("workflow/review.md")),
        format!("f {} secure-host/binary.sh", file("secure-host/binary.sh")),
    ];
    assert_eq!(
        built_from(),
        [
            "Cargo.lock",
            "Cargo.toml",
            "crates",
            "skills",
            "workflow/review.md",
            "secure-host/binary.sh"
        ]
    );
    let text: String = listing.iter().map(|line| format!("{line}\n")).collect();
    assert_eq!(digest(root), sha256(text));
}

#[test]
fn link_is_its_target_not_what_the_target_holds() {
    let (one, other) = (tree(), tree());
    symlink("lib.rs", one.path().join("crates/src/link.rs")).unwrap();
    symlink("../src/lib.rs", other.path().join("crates/src/link.rs")).unwrap();
    assert_ne!(digest(one.path()), digest(other.path()));
}

#[test]
fn link_target_is_all_of_it_and_a_name_with_a_newline_has_no_digest() {
    let (one, other) = (tree(), tree());
    symlink("lib.rs", one.path().join("crates/src/link.rs")).unwrap();
    symlink("lib.rs\n", other.path().join("crates/src/link.rs")).unwrap();
    assert_ne!(digest(one.path()), digest(other.path()));
    let root = tree();
    write(&root.path().join("crates/src/lib.rs\n"), "// lib\n");
    let result = run(
        root.path(),
        &["digest", "--root", s(root.path())],
        Opts {
            script: Some(script()),
            ..Opts::default()
        },
    );
    assert_eq!(result.status, Some(1));
    assert!(
        matches(&result.stderr, "has a newline in its name"),
        "{}",
        result.stderr
    );
}

#[test]
fn source_with_a_part_missing_has_no_digest() {
    let root = tree();
    fs::rename(root.path().join("skills"), root.path().join("elsewhere")).unwrap();
    let result = run(
        root.path(),
        &["digest", "--root", s(root.path())],
        Opts::default(),
    );
    assert_eq!(result.status, Some(1));
    assert_eq!(result.stdout, "");
    assert!(
        matches(
            &result.stderr,
            "skills is neither a file, a link nor a directory"
        ),
        "{}",
        result.stderr
    );
}

fn checksums() -> Value {
    checksums_for(BYTES)
}

fn checksums_for(bytes: &str) -> Value {
    // A manifest of this source's build holds the standalone CLI's
    // checksum too, which `take` reads past: only the bootstrap's set
    // is required of it.
    NAMES
        .iter()
        .chain([&OBJECT])
        .chain([&STANDALONE])
        .map(|name| ((*name).to_owned(), Value::from(sha256(bytes))))
        .collect()
}

fn assets(from: &str, change: impl Fn(&str) -> String) -> Vec<(String, String)> {
    NAMES
        .iter()
        .map(|name| format!("{name}-{TARGET}"))
        .chain([OBJECT.to_owned()])
        .map(|asset| (format!("{from}/{asset}"), change(&asset)))
        .collect()
}

/// The build `get` runs where it takes no release.
fn cargo_build() -> String {
    format!("cargo build --release --locked --target {TARGET} -p agentic-job -p secure-host")
}

/// `get`'s refusal where nothing prebuilt matches: it names the three
/// ways out.
const NO_PREBUILT: &str =
    r"(?m)^error: no prebuilt binaries match .*vX\.Y\.Z.*SOURCE_BUILD_ARTIFACTS=true.*--build";

/// `get` stopped for want of anything prebuilt, and built nothing.
fn no_prebuilt(result: &Run) {
    assert_eq!(result.status, Some(1), "{}", result.stderr);
    assert!(matches(&result.stderr, NO_PREBUILT), "{}", result.stderr);
    assert!(
        !result.log.iter().any(|line| line.starts_with("cargo")),
        "{}",
        result.log.join("\n")
    );
    assert_eq!(result.output, "");
}

/// What `get` left in OUT, and that every file there is the release's.
fn fetched(out: &Path) {
    for name in NAMES {
        assert_eq!(mode(&out.join(name)), 0o755, "{name}");
    }
    assert_eq!(mode(&out.join(OBJECT)), 0o644);
    for name in NAMES.iter().chain([&OBJECT]) {
        assert_eq!(fs::read_to_string(out.join(name)).unwrap(), BYTES, "{name}");
    }
}

/// `{...manifest, ...change}`.
fn merged(manifest: &Value, change: &Value) -> Value {
    let mut merged = manifest.as_object().unwrap().clone();
    merged.extend(change.as_object().unwrap().clone());
    Value::Object(merged)
}

/// What a source-addressed release's `release.json` is.
enum Manifest {
    /// The valid one with these fields replaced.
    Merge(Value),
    /// No release at all.
    Absent,
    /// These bytes.
    Raw(&'static str),
}

struct Case {
    name: String,
    manifest: Manifest,
    gh_fail: bool,
    bad: Option<String>,
    fail: Option<String>,
    /// The refusal stderr matches, or success.
    expected: Option<&'static str>,
}

fn case(name: &str, manifest: Manifest, expected: Option<&'static str>) -> Case {
    Case {
        name: name.to_owned(),
        manifest,
        gh_fail: false,
        bad: None,
        fail: None,
        expected,
    }
}

#[test]
fn source_addressed_releases_verify_before_trusting_bytes_and_fail_closed() {
    let tree = tree();
    let root = tree.path();
    let source = digest(root);
    let from = format!("https://github.com/{REPOSITORY}/releases/download/build-{source}");
    let manifest = json!({
        "repository": REPOSITORY, "release": format!("build-{source}"), "target": TARGET,
        "source": source, "sha256": checksums(),
    });
    let verify = format!(
        "gh attestation verify OUT/release.json --bundle OUT/provenance.jsonl --repo {REPOSITORY} --cert-identity https://github.com/{REPOSITORY}/.github/workflows/pin.yml@refs/heads/main --source-ref refs/heads/main --deny-self-hosted-runners"
    );
    let refusing = Some("refusing it");
    let names_only: Map<String, Value> = NAMES
        .iter()
        .map(|name| ((*name).to_owned(), Value::from(sha256(BYTES))))
        .collect();
    let mut short = checksums();
    short["fake-agent"] = json!("0");
    let mut cases = vec![
        case("valid", Manifest::Merge(json!({})), None),
        case("absent", Manifest::Absent, Some(NO_PREBUILT)),
        case(
            "wrong source",
            Manifest::Merge(json!({"source": "b".repeat(64)})),
            refusing,
        ),
        case(
            "wrong repository",
            Manifest::Merge(json!({"repository": "other/repo"})),
            refusing,
        ),
        case(
            "wrong target",
            Manifest::Merge(json!({"target": "other"})),
            refusing,
        ),
        case(
            "wrong tag",
            Manifest::Merge(json!({"release": "latest"})),
            refusing,
        ),
        case(
            "no checksum for the object",
            Manifest::Merge(json!({"sha256": names_only})),
            Some(r"no checksum for world_write\.bpf\.o"),
        ),
        case(
            "a short checksum",
            Manifest::Merge(json!({"sha256": short})),
            Some("no checksum for fake-agent"),
        ),
        case("not JSON", Manifest::Raw("{"), refusing),
        Case {
            gh_fail: true,
            ..case(
                "bad attestation",
                Manifest::Merge(json!({})),
                Some("signature refused"),
            )
        },
        Case {
            bad: Some(format!("agentic-job-{TARGET}")),
            ..case(
                "bad binary",
                Manifest::Merge(json!({})),
                Some(
                    "agentic-job of build-[0-9a-f]+ has SHA-256 [0-9a-f]{64}, and the pin says [0-9a-f]{64}: refusing it",
                ),
            )
        },
        Case {
            bad: Some(OBJECT.to_owned()),
            ..case(
                "bad object",
                Manifest::Merge(json!({})),
                Some(r"world_write\.bpf\.o of .* refusing it"),
            )
        },
    ];
    for asset in [
        "release.json".to_owned(),
        "provenance.jsonl".to_owned(),
        format!("agentic-job-{TARGET}"),
        OBJECT.to_owned(),
    ] {
        cases.push(Case {
            fail: Some(asset.clone()),
            ..case(
                &format!("{asset} cannot be fetched"),
                Manifest::Merge(json!({})),
                Some("error: fetching https://.*: GitHub request failed"),
            )
        });
    }
    for Case {
        name,
        manifest: change,
        gh_fail,
        bad,
        fail,
        expected,
    } in cases
    {
        let parent = tempdir("release-");
        let out = parent.path().join("bin");
        let release = match change {
            Manifest::Absent => None,
            Manifest::Raw(text) => Some(text.to_owned()),
            Manifest::Merge(change) => Some(merged(&manifest, &change).to_string()),
        };
        let files = match release {
            None => vec![],
            Some(release) => {
                let mut files = vec![
                    (format!("{from}/release.json"), release),
                    (format!("{from}/provenance.jsonl"), "bundle".to_owned()),
                ];
                files.extend(assets(&from, |asset| {
                    if bad.as_deref() == Some(asset) {
                        "tampered".to_owned()
                    } else {
                        BYTES.to_owned()
                    }
                }));
                files
            }
        };
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                files,
                fail,
                gh_fail,
                ..Opts::default()
            },
        );
        if let Some(expected) = expected {
            assert_eq!(result.status, Some(1), "{name}");
            assert!(
                matches(&result.stderr, expected),
                "{name}: {}",
                result.stderr
            );
            assert_eq!(result.output, "", "{name}");
            assert!(
                !result.log.iter().any(|line| line.starts_with("cargo")),
                "{name}: built in place of a refused release"
            );
        } else {
            assert_eq!(result.status, Some(0), "{name}: {}", result.stderr);
        }
        // Nothing but the manifest and its bundle before the attestation.
        let at = result.log.iter().position(|line| line.starts_with("gh "));
        if let Some(at) = at {
            assert_eq!(result.log[at].replace(s(&out), "OUT"), verify, "{name}");
            assert_eq!(
                result.log[..at],
                [
                    format!("fetch {from}/release.json"),
                    format!("fetch {from}/provenance.jsonl")
                ],
                "{name}"
            );
        }
        if name == "valid" {
            fetched(&out);
            assert_eq!(result.output, format!("fetched=true\nsource={source}\n"));
            assert!(
                matches(
                    &result.stdout,
                    &format!("fetched build-{source} by its attested checksums")
                ),
                "{}",
                result.stdout
            );
        }
        if name == "absent" {
            assert_eq!(at, None);
        }
    }
}

#[test]
fn main_artifacts_verify_selected_commit_and_fail_closed() {
    let tree = tree();
    let root = tree.path();
    // Latest main is intentionally independent of the pinned workflow source.
    let source = "c".repeat(64);
    let base = format!("https://api.github.com/repos/{REPOSITORY}");
    for bad in [
        None,
        Some("rollback"),
        Some("run"),
        Some("branch"),
        Some("workflow"),
        Some("failed"),
        Some("absent"),
        Some("size"),
        Some("checksum"),
        Some("commit"),
        Some("repository"),
        Some("target"),
        Some("signature"),
        Some("other-attempt"),
        Some("missing-artifact"),
        Some("bytes"),
        Some("missing"),
        Some("standalone"),
        Some("extra"),
        Some("many-names"),
        Some("long-name"),
        Some("duplicate"),
        Some("malformed-zip"),
        Some("pin"),
        Some("short-pin"),
        Some("expired"),
        Some("transport"),
    ] {
        let parent = tempdir("artifact-");
        let out = parent.path().join("bin");
        let commit = if bad == Some("rollback") { "d" } else { "a" }.repeat(40);
        let run_id = if bad == Some("rollback") { 3 } else { 1 };
        let attempt = if bad == Some("other-attempt") { 2 } else { 1 };
        let invocation =
            format!("https://github.com/{REPOSITORY}/actions/runs/{run_id}/attempts/1");
        let mut release = json!({
            "repository": REPOSITORY, "release": format!("build-{source}"),
            "target": TARGET, "source": source, "commit": commit, "sha256": checksums(),
        });
        for field in ["commit", "repository", "target"] {
            if bad == Some(field) {
                release[field] = json!("wrong");
            }
        }
        if bad == Some("checksum") {
            release["sha256"][OBJECT] = json!("f".repeat(64));
        }
        let mut payloads = assets("", |_| BYTES.to_owned());
        payloads.push(("/release.json".to_owned(), release.to_string()));
        payloads.push(("/provenance.jsonl".to_owned(), "bundle".to_owned()));
        let payload = parent.path().join("payload");
        fs::create_dir(&payload).unwrap();
        for (name, bytes) in payloads {
            let name = name.trim_start_matches('/');
            if bad != Some("missing") || name != OBJECT {
                write(
                    &payload.join(name),
                    if bad == Some("bytes") && name == OBJECT {
                        "tampered".to_owned()
                    } else {
                        bytes
                    },
                );
            }
        }
        if bad == Some("standalone") {
            // The standalone CLI belongs to the versioned release, never
            // to the verified artifact, so an artifact that holds it is
            // refused as a seventh file before verification.
            write(&payload.join(format!("{STANDALONE}-{TARGET}")), BYTES);
        }
        if bad == Some("extra") {
            write(&payload.join("unexpected"), "extra");
        }
        if bad == Some("many-names") {
            for index in 0..100 {
                write(&payload.join(format!("unexpected-{index:03}")), "");
            }
        }
        if bad == Some("long-name") {
            write(&payload.join("x".repeat(240)), "");
        }
        if bad == Some("duplicate") {
            write(&payload.join("world_write.bpf.x"), BYTES);
        }
        let archive = parent.path().join("archive.zip");
        let result = Command::new("zip")
            .current_dir(&payload)
            .args(["-q", "-r", s(&archive), "."])
            .status()
            .unwrap();
        assert!(result.success());
        if bad == Some("duplicate") {
            // Rename both ZIP headers without changing their lengths or data CRCs.
            let mut bytes = fs::read(&archive).unwrap();
            let name = b"world_write.bpf.x";
            for offset in 0..=bytes.len() - name.len() {
                if &bytes[offset..offset + name.len()] == name {
                    bytes[offset + name.len() - 1] = b'o';
                }
            }
            fs::write(&archive, bytes).unwrap();
        }
        if bad == Some("malformed-zip") {
            fs::write(&archive, "not a ZIP").unwrap();
        }
        // The fixture endpoint returns real ZIP bytes; only the forge is mocked.
        let download_path = parent.path().join("download");
        fs::copy(&archive, &download_path).unwrap();
        let mut selected_run = json!({"id": run_id, "run_attempt": attempt, "head_sha": commit, "path": ".github/workflows/pin.yml",
            "status": "completed", "conclusion": "success", "event": "push", "head_branch": "main"});
        for (case, field, value) in [
            ("run", "event", "pull_request"),
            ("branch", "head_branch", "other"),
            ("workflow", "path", ".github/workflows/other.yml"),
            ("failed", "conclusion", "failure"),
        ] {
            if bad == Some(case) {
                selected_run[field] = json!(value);
            }
        }
        let runs = if bad == Some("absent") {
            vec![]
        } else {
            vec![selected_run]
        };
        let artifacts = if bad == Some("missing-artifact") {
            vec![]
        } else {
            vec![
                json!({"id": 2, "name": "agentic-job-verified", "expired": bad == Some("expired"),
                "size_in_bytes": if bad == Some("size") { 268435457 } else { 1024 }}),
            ]
        };
        let mut files = vec![
            (
                format!(
                    "{base}/actions/workflows/pin.yml/runs?branch=main&event=push&status=success&per_page=1"
                ),
                json!({"workflow_runs": runs}).to_string(),
            ),
            (
                format!(
                    "{base}/actions/runs/{run_id}/artifacts?name=agentic-job-verified&per_page=100"
                ),
                json!({"artifacts": artifacts}).to_string(),
            ),
        ];
        if bad == Some("pin") {
            files[0]
                .0
                .push_str(&format!("&head_sha={}", "b".repeat(40)));
        } else if bad == Some("rollback") {
            files[0].0.push_str(&format!("&head_sha={commit}"));
        }
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                files,
                env: {
                    let mut pairs = env(&[
                        ("BUILD_ARTIFACTS", "true"),
                        ("STUB_ARCHIVE", s(&download_path)),
                        ("STUB_INVOCATION", &invocation),
                    ]);
                    if bad == Some("pin") {
                        pairs.push(("BUILD_COMMIT".to_owned(), "b".repeat(40)));
                    } else if bad == Some("rollback") {
                        pairs.push(("BUILD_COMMIT".to_owned(), commit.clone()));
                    } else if bad == Some("short-pin") {
                        pairs.push(("BUILD_COMMIT".to_owned(), commit[..7].to_owned()));
                    }
                    pairs
                },
                fail: (bad == Some("transport")).then(|| "zip".to_owned()),
                gh_fail: bad == Some("signature"),
                ..Opts::default()
            },
        );
        assert_eq!(
            result.status,
            Some(if matches!(bad, None | Some("rollback")) {
                0
            } else {
                1
            }),
            "{bad:?}: {}",
            result.stderr
        );
        if matches!(
            bad,
            Some("standalone" | "many-names" | "long-name" | "duplicate" | "malformed-zip")
        ) {
            assert!(
                result.stderr.contains("artifact inventory"),
                "{bad:?}: {}",
                result.stderr
            );
            assert!(!result.log.iter().any(|line| line.starts_with("gh ")));
            assert!(!out.join("agentic-job").exists());
            assert!(result.output.is_empty());
            let stage = fs::read_dir(&out).unwrap().next().unwrap().unwrap().path();
            let expected = fs::metadata(stage.join("expected")).unwrap().len();
            assert!(fs::metadata(stage.join("names")).unwrap().len() <= expected + 1);
        }
        assert!(
            !result
                .log
                .iter()
                .any(|line| line.contains("/releases/") || line.starts_with("cargo ")),
            "{bad:?}: {:?}",
            result.log
        );
        assert_eq!(
            result
                .log
                .iter()
                .filter(|line| line.contains("/actions/workflows/pin.yml/runs?"))
                .count(),
            usize::from(bad != Some("short-pin"))
        );
        if matches!(bad, None | Some("rollback")) {
            fetched(&out);
            assert_eq!(result.output, format!("fetched=true\nsource={source}\n"));
            assert!(result.stdout.contains(&format!(
                "run_id={run_id} artifact_id=2 head_sha={commit} source={source}"
            )));
            assert!(result.log.iter().any(|line| line.ends_with(&format!(
                "--format json --repo {REPOSITORY} --cert-identity https://github.com/{REPOSITORY}/.github/workflows/pin.yml@refs/heads/main --source-ref refs/heads/main --source-digest {commit} --deny-self-hosted-runners"
            ))));
        } else {
            assert!(
                !result.stdout.contains("verified main artifact:"),
                "{bad:?}"
            );
            assert!(result.output.is_empty(), "{bad:?}");
            for name in NAMES.iter().chain([&OBJECT]) {
                assert!(!out.join(name).exists(), "{bad:?}: exposed {name}");
            }
        }
    }
    for status in ["401", "403", "404", "500"] {
        let out = tempdir("artifact-fail-");
        let result = run(
            root,
            &["get", "--out", s(out.path())],
            Opts {
                env: env(&[("BUILD_ARTIFACTS", "true")]),
                traces: vec![Some(format!("< HTTP/2.0 {status} Refused\n"))],
                ..Opts::default()
            },
        );
        assert_eq!(result.status, Some(1), "{status}: {}", result.stderr);
        assert!(result.log.is_empty(), "{status}: {:?}", result.log);
    }
}

/// The prebuilt artifact's inventory is a contract fixed across
/// generations of this file: a reader takes an artifact and manifest of
/// either generation, where the newer generation's manifest carries the
/// standalone CLI's checksum and its release a further asset, but the
/// artifact no further file. The publisher's side is pin.yml's actual
/// upload list, parsed rather than restated, so a workflow change that
/// adds or drops a file fails here against this checkout's reader.
#[test]
fn prebuilt_artifacts_verify_the_publishers_inventory() {
    let tree = tree();
    let root = tree.path();
    let source = "c".repeat(64);
    let base = format!("https://api.github.com/repos/{REPOSITORY}");
    let commit = "a".repeat(40);
    let invocation = format!("https://github.com/{REPOSITORY}/actions/runs/1/attempts/1");
    // What a publisher of either generation uploads: the same six names.
    let inventory = uploaded_paths();
    assert_eq!(
        inventory,
        [
            "release.json".to_owned(),
            "provenance.jsonl".to_owned(),
            format!("agentic-job-{TARGET}"),
            format!("fake-agent-{TARGET}"),
            format!("secure-host-{TARGET}"),
            OBJECT.to_owned(),
        ]
    );
    // The manifest of either generation: with and without the standalone
    // CLI's checksum, which `get` neither requires nor refuses.
    for standalone_checksum in [true, false] {
        let parent = tempdir("generation-");
        let out = parent.path().join("bin");
        let mut sums: Map<String, Value> = NAMES
            .iter()
            .chain([&OBJECT])
            .map(|name| ((*name).to_owned(), Value::from(sha256(BYTES))))
            .collect();
        if standalone_checksum {
            sums.insert(STANDALONE.to_owned(), Value::from(sha256(BYTES)));
        }
        let release = json!({
            "repository": REPOSITORY, "release": format!("build-{source}"),
            "target": TARGET, "source": source, "commit": commit, "sha256": sums,
        });
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                files: prebuilt_files(&base),
                env: env(&[
                    ("BUILD_ARTIFACTS", "true"),
                    (
                        "STUB_ARCHIVE",
                        s(&prebuilt_archive(parent.path(), &inventory, &release)),
                    ),
                    ("STUB_INVOCATION", &invocation),
                ]),
                ..Opts::default()
            },
        );
        assert_eq!(
            result.status,
            Some(0),
            "standalone checksum {standalone_checksum}: {}",
            result.stderr
        );
        fetched(&out);
    }
    // An artifact that does hold a seventh file — what a publisher that
    // added the standalone CLI to the bootstrap's set would upload — is
    // refused before verification, which is why it is published beside
    // the artifact, never in it; the main-artifact fixture's
    // "standalone" case holds that refusal against this same list.
}

/// The Actions API responses a `get` of the selected prebuilt run reads.
fn prebuilt_files(base: &str) -> Vec<(String, String)> {
    let run = json!({"workflow_runs": [{"id": 1, "run_attempt": 1, "head_sha": "a".repeat(40),
        "path": ".github/workflows/pin.yml", "status": "completed", "conclusion": "success",
        "event": "push", "head_branch": "main"}]});
    let artifact = json!({"artifacts": [{"id": 2, "name": "agentic-job-verified",
        "expired": false, "size_in_bytes": 1024}]});
    vec![
        (
            format!(
                "{base}/actions/workflows/pin.yml/runs?branch=main&event=push&status=success&per_page=1"
            ),
            run.to_string(),
        ),
        (
            format!("{base}/actions/runs/1/artifacts?name=agentic-job-verified&per_page=100"),
            artifact.to_string(),
        ),
    ]
}

/// The payload ZIP the selected prebuilt run serves, holding exactly
/// these files.
fn prebuilt_archive(parent: &Path, names: &[String], release: &Value) -> PathBuf {
    let payload = parent.join("payload");
    fs::create_dir(&payload).unwrap();
    for name in names {
        let bytes = match name.as_str() {
            "release.json" => release.to_string(),
            "provenance.jsonl" => "bundle".to_owned(),
            _ => BYTES.to_owned(),
        };
        write(&payload.join(name), bytes);
    }
    let archive = parent.join("archive.zip");
    let zipped = Command::new("zip")
        .current_dir(&payload)
        .args(["-q", "-r", s(&archive), "."])
        .status()
        .unwrap();
    assert!(zipped.success());
    let download = parent.join("download");
    fs::copy(&archive, &download).unwrap();
    download
}

#[test]
fn artifact_rollout_is_off_by_default() {
    let tree = tree();
    let out = tempdir("legacy-default-");
    let result = run(
        tree.path(),
        &["get", "--out", s(out.path())],
        Opts {
            env: env(&[("BUILD_COMMIT", "invalid")]),
            ..Opts::default()
        },
    );
    no_prebuilt(&result);
    assert!(
        !result.log.iter().any(|line| line.contains("/actions/")),
        "{}",
        result.log.join("\n")
    );
}

#[test]
fn requested_build_fetches_nothing_and_installs_only_the_compilers_missing() {
    let tree = tree();
    let root = tree.path();
    let parent = tempdir("build-");
    let out = parent.path().join("bin");
    let result = run(
        root,
        &["get", "--out", s(&out), "--build"],
        Opts {
            env: env(&[("BUILD_ARTIFACTS", "true"), ("BUILD_COMMIT", "invalid")]),
            ..Opts::default()
        },
    );
    assert_eq!(result.status, Some(0), "{}", result.stderr);
    assert!(
        !result.log.iter().any(|line| {
            ["fetch", "gh", "sudo"]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        }),
        "{}",
        result.log.join("\n")
    );
    assert_eq!(
        result.log,
        [
            format!(
                "clang -O2 -g -target bpfel -Wall -Wextra -Werror -c {}/crates/secure-host/bpf/world_write.bpf.c -o {}/{OBJECT}",
                s(root),
                s(&out)
            ),
            format!("rustup target add {TARGET}"),
            cargo_build(),
        ]
    );
    assert!(
        matches(&result.stdout, "::notice::A build was requested"),
        "{}",
        result.stdout
    );
    assert!(
        matches(&result.output, "^fetched=false\n"),
        "{}",
        result.output
    );
    for name in NAMES {
        assert_eq!(fs::read_to_string(out.join(name)).unwrap(), "built\n");
    }
    assert_eq!(fs::read_to_string(out.join(OBJECT)).unwrap(), "object\n");
}

#[test]
fn tagged_releases_check_identity_and_bytes_and_fail_closed() {
    let tree = tree();
    let root = tree.path();
    let source = digest(root);
    let (repository, commit) = ("example/tool", "a".repeat(40));
    let from = format!("https://github.com/{repository}/releases/download/v1.2.3");
    let identity = json!({
        "workflow_ref": format!("{repository}/.github/workflows/policy.yml@refs/tags/v1.2.3"),
        "other": 1,
    })
    .to_string();
    let base_env = env(&[
        ("WORKFLOW_REPOSITORY", repository),
        ("WORKFLOW_SHA", &commit),
        ("WORKFLOW_IDENTITY", &identity),
    ]);
    let manifest = json!({
        "repository": repository, "commit": commit, "source": source, "release": "v1.2.3",
        "target": TARGET, "sha256": checksums(),
    });
    let other_commit = "b".repeat(40);
    for bad in [
        None,
        Some("annotated"),
        Some("absent-ref"),
        Some("tag"),
        Some("attestation"),
        Some("repository"),
        Some("commit"),
        Some("source"),
        Some("release"),
        Some("target"),
        Some("sha256"),
        Some("bytes"),
        Some("missing"),
        Some("identity"),
    ] {
        let parent = tempdir("tagged-");
        let out = parent.path().join("bin");
        let sha = if bad == Some("tag") {
            &other_commit
        } else {
            &commit
        };
        let mut files = vec![];
        if bad != Some("absent-ref") {
            let kind = if bad == Some("annotated") {
                "tag"
            } else {
                "commit"
            };
            files.push((
                format!("https://api.github.com/repos/{repository}/git/ref/tags/v1.2.3"),
                json!({"object": {"type": kind, "sha": sha}}).to_string(),
            ));
        }
        files.push((
            format!("https://api.github.com/repos/{repository}/commits/v1.2.3"),
            json!({"sha": sha}).to_string(),
        ));
        let change = bad.map_or_else(|| json!({}), |bad| json!({bad: "wrong"}));
        files.push((
            format!("{from}/release.json"),
            merged(&manifest, &change).to_string(),
        ));
        files.push((format!("{from}/provenance.jsonl"), "bundle".to_owned()));
        let bytes = if bad == Some("bytes") {
            "altered"
        } else {
            BYTES
        };
        files.extend(assets(&from, |_| bytes.to_owned()));
        let mut env = base_env.clone();
        if bad.is_none() {
            // Policy prefers a version tag even when the artifact is enabled.
            env.push(("BUILD_ARTIFACTS".to_owned(), "true".to_owned()));
        }
        if bad == Some("identity") {
            env.push(("WORKFLOW_SHA".to_owned(), "main".to_owned()));
        }
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                files,
                gh_fail: bad == Some("attestation"),
                fail: (bad == Some("missing")).then(|| "release.json".to_owned()),
                env,
                ..Opts::default()
            },
        );
        let resolved_by_commit = matches!(bad, Some("annotated" | "absent-ref"));
        if bad.is_some() && !resolved_by_commit {
            assert_eq!(result.status, Some(1), "{bad:?}");
            let source_addressed = format!("/{REPOSITORY}/");
            assert!(
                !result
                    .log
                    .iter()
                    .any(|line| { line.starts_with("cargo") || line.contains(&source_addressed) }),
                "{bad:?}: {}",
                result.log.join("\n")
            );
            continue;
        }
        assert_eq!(result.status, Some(0), "{}", result.stderr);
        assert_eq!(
            result
                .log
                .iter()
                .any(|line| line.contains("/commits/v1.2.3")),
            resolved_by_commit,
            "{bad:?}"
        );
        let out = s(&out);
        let gh: Vec<_> = result
            .log
            .iter()
            .filter(|line| line.starts_with("gh "))
            .collect();
        assert_eq!(
            gh,
            [&format!(
                "gh attestation verify {out}/release.json --bundle {out}/provenance.jsonl --repo {repository} --cert-identity https://github.com/{repository}/.github/workflows/release.yml@refs/heads/main --source-ref refs/heads/main --source-digest {commit} --deny-self-hosted-runners"
            )]
        );
        fetched(Path::new(out));
        assert!(
            matches(
                &result.stdout,
                "fetched tagged release by its attested checksums"
            ),
            "{}",
            result.stdout
        );
        assert_eq!(result.output, format!("fetched=true\nsource={source}\n"));
    }
}

/// A branch, or a caller's own ref, selects no release though one is
/// tagged at the commit; with no build asked for, `get` stops.
#[test]
fn branches_and_caller_refs_select_no_release_and_build_nothing() {
    let tree = tree();
    let root = tree.path();
    let commit = "a".repeat(40);
    let caller_commit = format!("other/caller/.github/workflows/policy.yml@{commit}");
    for workflow_ref in [
        None,
        Some("example/tool/.github/workflows/policy.yml@refs/heads/main"),
        Some("other/caller/.github/workflows/policy.yml@refs/tags/v1.2.3"),
        Some(caller_commit.as_str()),
    ] {
        let parent = tempdir("untagged-");
        let out = parent.path().join("bin");
        let identity = match workflow_ref {
            None => json!({}),
            Some(workflow_ref) => json!({"workflow_ref": workflow_ref}),
        }
        .to_string();
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                env: env(&[
                    ("WORKFLOW_REPOSITORY", "example/tool"),
                    ("WORKFLOW_SHA", &commit),
                    ("WORKFLOW_IDENTITY", &identity),
                ]),
                files: vec![("tags".to_owned(), format!("{commit}\trefs/tags/v1.2.3\n"))],
                ..Opts::default()
            },
        );
        no_prebuilt(&result);
        assert!(
            !result
                .log
                .iter()
                .any(|line| line.starts_with("git ") || line.contains("/tags/v")),
            "{workflow_ref:?}: {}",
            result.log.join("\n")
        );
    }
}

/// What a commit-pinned `get` comes to.
enum Pinned {
    /// The release of this tag, by its attested checksums.
    Fetched(&'static str),
    /// The verified legacy release after tag listing failed.
    Legacy,
    /// Nothing prebuilt, and so a refusal that names the ways out.
    NoPrebuilt,
    /// A refusal whose stderr matches, before any other source.
    Refused(&'static str),
    /// The build asked for, with no lookup.
    Built,
    /// Main's opted-in artifact, with no tag listing.
    Artifact,
}

struct PinCase {
    name: &'static str,
    /// The workflow repository's `git ls-remote --tags`, or unreachable.
    tags: Option<String>,
    /// The tag whose release is published.
    released: Option<&'static str>,
    /// A tag whose release is published without its manifest.
    staged: Option<&'static str>,
    legacy: bool,
    /// Opted into main's artifact, held to the pinned commit: whether
    /// its run is there.
    artifact: Option<bool>,
    /// Replaced fields of its manifest.
    change: Value,
    workflow_ref: String,
    /// The workflow commit, where it is not the pinned one.
    workflow_sha: Option<&'static str>,
    /// Where the pinned tag of a tag pin resolves.
    tag_at: Option<String>,
    /// Whether the first tag listing fails.
    flaky: bool,
    gh_fail: bool,
    tampered: bool,
    build: bool,
    dispatch: bool,
    expected: Pinned,
}

/// A workflow pinned by commit takes the release whose version tag is at
/// that commit, by the checks a tag pin has; a failed check stops the job.
/// A pin at another tag names no release, as a branch does not.
#[test]
fn commit_pins_take_the_release_tagged_at_their_commit_and_fail_closed() {
    let tree = tree();
    let root = tree.path();
    let source = digest(root);
    let (commit, elsewhere, object) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
    let pinned = |file: &str, at: &str| format!("{REPOSITORY}/.github/workflows/{file}@{at}");
    let lightweight = format!("{commit}\trefs/tags/v1.2.3\n");
    let case = |name, tags: &str, expected| PinCase {
        name,
        tags: Some(tags.to_owned()),
        released: Some("v1.2.3"),
        staged: None,
        legacy: false,
        artifact: None,
        change: json!({}),
        workflow_ref: pinned("policy.yml", &commit),
        workflow_sha: None,
        tag_at: None,
        flaky: false,
        gh_fail: false,
        tampered: false,
        build: false,
        dispatch: false,
        expected,
    };
    let refused = "tagged release manifest does not match the workflow source";
    let cases = [
        case("lightweight tag", &lightweight, Pinned::Fetched("v1.2.3")),
        case(
            "annotated tag",
            &format!("{object}\trefs/tags/v1.2.3\n{commit}\trefs/tags/v1.2.3^{{}}\n"),
            Pinned::Fetched("v1.2.3"),
        ),
        PinCase {
            released: Some("v1.10.0"),
            ..case(
                "the highest of several tags",
                &format!(
                    "{commit}\trefs/tags/latest\n{commit}\trefs/tags/v1.10.0\n{lightweight}{commit}\trefs/tags/v1.9.0\n"
                ),
                Pinned::Fetched("v1.10.0"),
            )
        },
        PinCase {
            staged: Some("v1.2.4"),
            ..case(
                "a higher tag with no manifest",
                &format!("{commit}\trefs/tags/v1.2.4\n{lightweight}"),
                Pinned::Fetched("v1.2.3"),
            )
        },
        PinCase {
            artifact: Some(true),
            ..case(
                "an opted-in rollback over a tagged release",
                &lightweight,
                Pinned::Artifact,
            )
        },
        PinCase {
            artifact: Some(false),
            ..case(
                "an opted-in artifact that is absent",
                &lightweight,
                Pinned::Refused("no successful main prebuilt run"),
            )
        },
        PinCase {
            workflow_ref: pinned("agentic-job.yml", &commit),
            ..case(
                "another workflow of the repository",
                &lightweight,
                Pinned::Fetched("v1.2.3"),
            )
        },
        case("no tag at the commit", "", Pinned::NoPrebuilt),
        case(
            "a tag that resolves elsewhere",
            &format!("{elsewhere}\trefs/tags/v1.2.3\n{commit}\trefs/tags/v1.2.3-rc1\n"),
            Pinned::NoPrebuilt,
        ),
        case(
            "an annotated tag that peels elsewhere",
            &format!("{commit}\trefs/tags/v1.2.3\n{elsewhere}\trefs/tags/v1.2.3^{{}}\n"),
            Pinned::NoPrebuilt,
        ),
        PinCase {
            released: None,
            ..case("a tag with no release", &lightweight, Pinned::NoPrebuilt)
        },
        PinCase {
            tags: None,
            legacy: true,
            ..case("unreachable tags with a legacy release", "", Pinned::Legacy)
        },
        PinCase {
            tags: None,
            ..case(
                "unreachable tags",
                "",
                Pinned::Refused("listing the tags of .* failed"),
            )
        },
        PinCase {
            flaky: true,
            ..case(
                "a listing that fails once",
                &lightweight,
                Pinned::Fetched("v1.2.3"),
            )
        },
        PinCase {
            workflow_ref: pinned("dispatch.yml", "refs/tags/stable"),
            artifact: Some(true),
            ..case(
                "another tag with a retained artifact",
                &lightweight,
                Pinned::Artifact,
            )
        },
        PinCase {
            workflow_ref: pinned("dispatch.yml", "refs/tags/v1.2.3"),
            tag_at: Some(commit.clone()),
            artifact: Some(true),
            dispatch: true,
            ..case(
                "dispatch rollback at a version tag",
                &lightweight,
                Pinned::Artifact,
            )
        },
        PinCase {
            workflow_ref: pinned("dispatch.yml", "refs/tags/v1.2.3"),
            tag_at: Some(commit.clone()),
            artifact: Some(true),
            dispatch: true,
            build: true,
            ..case(
                "dispatch explicit build with opt-in",
                &lightweight,
                Pinned::Built,
            )
        },
        PinCase {
            workflow_ref: pinned("policy.yml", "refs/tags/stable"),
            artifact: Some(true),
            ..case(
                "policy opt-in at a non-version tag",
                &lightweight,
                Pinned::Refused("invalid tagged workflow identity"),
            )
        },
        PinCase {
            workflow_ref: pinned("dispatch.yml", "refs/tags/stable"),
            ..case(
                "another tag with no opt-in",
                &lightweight,
                Pinned::NoPrebuilt,
            )
        },
        PinCase {
            workflow_ref: pinned("policy.yml", "refs/tags/v1.2.3-rc1"),
            ..case("a pre-release tag", &lightweight, Pinned::NoPrebuilt)
        },
        PinCase {
            workflow_ref: pinned("policy.yml", "refs/tags/v1.2.3"),
            tag_at: Some(elsewhere.clone()),
            ..case(
                "a moved version tag",
                &lightweight,
                Pinned::Refused("release tag does not match the workflow commit"),
            )
        },
        PinCase {
            workflow_ref: pinned("policy.yml", "refs/tags/v1.2.3"),
            workflow_sha: Some("main"),
            tag_at: Some(commit.clone()),
            ..case(
                "a version tag with a malformed workflow commit",
                &lightweight,
                Pinned::Refused("invalid tagged workflow identity"),
            )
        },
        PinCase {
            workflow_ref: pinned("policy.yml", &elsewhere),
            ..case(
                "a reference that is not the workflow commit",
                &lightweight,
                Pinned::Refused("is not the workflow commit"),
            )
        },
        PinCase {
            gh_fail: true,
            ..case(
                "wrong attestation",
                &lightweight,
                Pinned::Refused("signature refused"),
            )
        },
        PinCase {
            change: json!({"commit": elsewhere}),
            ..case(
                "wrong manifest commit",
                &lightweight,
                Pinned::Refused(refused),
            )
        },
        PinCase {
            change: json!({"source": "d".repeat(64)}),
            ..case(
                "wrong manifest source",
                &lightweight,
                Pinned::Refused(refused),
            )
        },
        PinCase {
            change: json!({"source": "d".repeat(64)}),
            legacy: true,
            ..case(
                "wrong manifest source with a legacy release",
                &lightweight,
                Pinned::Refused(refused),
            )
        },
        PinCase {
            change: json!({"release": "v1.2.4"}),
            ..case(
                "wrong manifest release",
                &lightweight,
                Pinned::Refused(refused),
            )
        },
        PinCase {
            tampered: true,
            ..case(
                "a file off its checksum",
                &lightweight,
                Pinned::Refused("has SHA-256 .* refusing it"),
            )
        },
        PinCase {
            build: true,
            ..case("an explicit build", &lightweight, Pinned::Built)
        },
    ];
    for PinCase {
        name,
        tags,
        released,
        staged,
        legacy,
        artifact,
        change,
        workflow_ref,
        workflow_sha,
        tag_at,
        flaky,
        gh_fail,
        tampered,
        build,
        dispatch,
        expected,
    } in cases
    {
        let parent = tempdir("pinned-");
        let out = parent
            .path()
            .join(if dispatch { "agentic-job-bin" } else { "bin" });
        let mut files = vec![];
        let mut pairs = env(&[
            ("WORKFLOW_SHA", workflow_sha.unwrap_or(&commit)),
            (
                "WORKFLOW_IDENTITY",
                &json!({"workflow_ref": workflow_ref}).to_string(),
            ),
        ]);
        let listing_fails = tags.is_none();
        if let Some(tags) = tags {
            files.push(("tags".to_owned(), tags));
        }
        if listing_fails || legacy {
            pairs.extend(env(&[("STUB_LOG_API", "1")]));
        }
        if flaky {
            files.push(("tags-flaky".to_owned(), String::new()));
        }
        if let Some(sha) = &tag_at {
            files.push((
                format!("https://api.github.com/repos/{REPOSITORY}/git/ref/tags/v1.2.3"),
                json!({"object": {"type": "commit", "sha": sha}}).to_string(),
            ));
        }
        if let Some(tag) = staged {
            let from = format!("https://github.com/{REPOSITORY}/releases/download/{tag}");
            files.push((format!("{from}/provenance.jsonl"), "bundle".to_owned()));
        }
        if let Some(present) = artifact {
            // A rollback to the pinned commit's own main build.
            let base = format!("https://api.github.com/repos/{REPOSITORY}");
            let mut prebuilt = prebuilt_files(&base);
            prebuilt[0].0.push_str(&format!("&head_sha={commit}"));
            if !present {
                prebuilt[0].1 = json!({"workflow_runs": []}).to_string();
            }
            files.extend(prebuilt);
            let main = "c".repeat(64);
            let release = json!({
                "repository": REPOSITORY, "release": format!("build-{main}"), "target": TARGET,
                "source": main, "commit": commit, "sha256": checksums(),
            });
            let archive = prebuilt_archive(parent.path(), &uploaded_paths(), &release);
            pairs.extend(env(&[
                ("BUILD_ARTIFACTS", "true"),
                ("BUILD_COMMIT", &commit),
                ("STUB_ARCHIVE", s(&archive)),
                (
                    "STUB_INVOCATION",
                    &format!("https://github.com/{REPOSITORY}/actions/runs/1/attempts/1"),
                ),
            ]));
        }
        if let Some(tag) = released {
            let from = format!("https://github.com/{REPOSITORY}/releases/download/{tag}");
            let release_bytes = if dispatch { "tagged release" } else { BYTES };
            let manifest = json!({
                "repository": REPOSITORY, "commit": commit, "source": source, "release": tag,
                "target": TARGET, "sha256": checksums_for(release_bytes),
            });
            files.push((
                format!("{from}/release.json"),
                merged(&manifest, &change).to_string(),
            ));
            files.push((format!("{from}/provenance.jsonl"), "bundle".to_owned()));
            let bytes = if tampered { "altered" } else { release_bytes };
            files.extend(assets(&from, |_| bytes.to_owned()));
        }
        let legacy_tag = format!("build-{source}");
        if legacy {
            let from = format!("https://github.com/{REPOSITORY}/releases/download/{legacy_tag}");
            let manifest = json!({
                "repository": REPOSITORY, "source": source, "release": legacy_tag,
                "target": TARGET, "sha256": checksums(),
            });
            files.push((format!("{from}/release.json"), manifest.to_string()));
            files.push((format!("{from}/provenance.jsonl"), "bundle".to_owned()));
            files.extend(assets(&from, |_| BYTES.to_owned()));
        }
        let mut args = vec!["get", "--out", s(&out)];
        if build {
            args.push("--build");
        }
        let dispatch_script = dispatch.then(|| {
            let checkout = parent.path().join(".agentic-job-source");
            symlink(root, checkout).unwrap();
            pairs.extend(env(&[
                ("RUNNER_TEMP", s(parent.path())),
                ("BUILD", if build { "true" } else { "false" }),
            ]));
            args.clear();
            dispatch_get_script(parent.path())
        });
        let result = run(
            root,
            &args,
            Opts {
                env: pairs,
                files,
                gh_fail,
                script: dispatch_script,
                ..Opts::default()
            },
        );
        let gits = result
            .log
            .iter()
            .filter(|line| line.starts_with("git "))
            .count();
        let legacy_lookup = format!("gh api repos/{REPOSITORY}/releases/tags/{legacy_tag}");
        if listing_fails {
            let listing = format!("git ls-remote --tags https://github.com/{REPOSITORY}.git");
            assert!(
                result.log.starts_with(&[
                    listing.clone(),
                    "sleep 2".to_owned(),
                    listing,
                    legacy_lookup.clone()
                ]),
                "{name}: {}",
                result.log.join("\n")
            );
        }
        // Only a commit pin lists tags, and only a vX.Y.Z tag pin resolves its tag.
        if !workflow_ref.ends_with(&format!("@{commit}")) {
            assert_eq!(gits, 0, "{name}");
        }
        if tag_at.is_none() {
            assert!(
                !result.log.iter().any(|line| line.contains("/git/ref/")),
                "{name}: {}",
                result.log.join("\n")
            );
        }
        if artifact.is_some() {
            // The opt-in comes first: no release is looked for.
            assert_eq!(gits, 0, "{name}");
            assert!(
                !result.log.iter().any(|line| line.contains("/download/v")),
                "{name}: {}",
                result.log.join("\n")
            );
        }
        match expected {
            Pinned::Fetched(tag) => {
                assert_eq!(result.status, Some(0), "{name}: {}", result.stderr);
                fetched(&out);
                assert_eq!(
                    gits,
                    1 + usize::from(flaky),
                    "{name}: one tag listing, and one retry"
                );
                if flaky {
                    assert!(
                        result.log.iter().any(|line| line == "sleep 2"),
                        "{name}: {}",
                        result.log.join("\n")
                    );
                }
                if let Some(staged) = staged {
                    assert!(
                        matches(
                            &result.stdout,
                            &format!("{staged} at the workflow commit has no release manifest")
                        ),
                        "{name}: {}",
                        result.stdout
                    );
                }
                let out = s(&out);
                let gh: Vec<_> = result
                    .log
                    .iter()
                    .filter(|line| line.starts_with("gh ") || line.contains("/api.github.com/"))
                    .collect();
                assert_eq!(
                    gh,
                    [&format!(
                        "gh attestation verify {out}/release.json --bundle {out}/provenance.jsonl --repo {REPOSITORY} --cert-identity https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/heads/main --source-ref refs/heads/main --source-digest {commit} --deny-self-hosted-runners"
                    )],
                    "{name}"
                );
                assert!(
                    result.log.contains(&format!(
                        "fetch https://github.com/{REPOSITORY}/releases/download/{tag}/release.json"
                    )),
                    "{name}: {}",
                    result.log.join("\n")
                );
                assert_eq!(result.output, format!("fetched=true\nsource={source}\n"));
            }
            Pinned::NoPrebuilt => {
                no_prebuilt(&result);
                // Looked for, and found without a manifest.
                assert_eq!(
                    matches(
                        &result.stdout,
                        "v1.2.3 at the workflow commit has no release manifest"
                    ),
                    released.is_none(),
                    "{name}: {}",
                    result.stdout
                );
                assert!(
                    !result.log.iter().any(|line| line.contains("/download/v")),
                    "{name}: {}",
                    result.log.join("\n")
                );
            }
            Pinned::Legacy => {
                assert_eq!(result.status, Some(0), "{name}: {}", result.stderr);
                fetched(&out);
                assert!(
                    result.stdout.contains(&format!(
                        "::notice::listing the tags of {REPOSITORY} failed"
                    )),
                    "{name}: {}",
                    result.stdout
                );
                assert!(
                    result.log.iter().any(|line| {
                        line.starts_with("gh attestation verify ")
                            && line.contains("/.github/workflows/pin.yml@refs/heads/main")
                    }),
                    "{name}: {}",
                    result.log.join("\n")
                );
                assert_eq!(result.output, format!("fetched=true\nsource={source}\n"));
            }
            Pinned::Refused(pattern) => {
                assert_eq!(result.status, Some(1), "{name}");
                assert!(
                    matches(&result.stderr, pattern),
                    "{name}: {}",
                    result.stderr
                );
                assert!(
                    !result.log.iter().any(|line| {
                        (!listing_fails && (line == &legacy_lookup || line.contains("/build-")))
                            || (artifact.is_none() && line.contains("/actions/"))
                            || line.starts_with("cargo")
                    }),
                    "{name}: {}",
                    result.log.join("\n")
                );
            }
            Pinned::Artifact => {
                assert_eq!(result.status, Some(0), "{name}: {}", result.stderr);
                fetched(&out);
                assert!(
                    result
                        .stdout
                        .contains(&format!("verified main artifact: repository={REPOSITORY} run_id=1 artifact_id=2 head_sha={commit} ")),
                    "{name}: {}",
                    result.stdout
                );
            }
            Pinned::Built => {
                assert_eq!(result.status, Some(0), "{name}: {}", result.stderr);
                assert_eq!(gits, 0, "{name}");
                assert!(result.log.contains(&cargo_build()), "{name}");
                assert!(
                    !result.log.iter().any(|line| line.starts_with("fetch")),
                    "{name}"
                );
            }
        }
    }
}

/// Execute the actual dispatch step against the same fixture as direct `get`.
fn dispatch_get_script(parent: &Path) -> PathBuf {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/dispatch.yml"),
    )
    .unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
    let run = workflow["jobs"]["target"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|step| step["name"].as_str() == Some("Get the binary"))
        .unwrap()["run"]
        .as_str()
        .unwrap();
    let script = parent.join("dispatch-get.sh");
    write(
        &script,
        format!("set -e\ncd -- \"$(dirname -- \"$0\")\"\n{run}"),
    );
    script
}

#[test]
fn get_stops_looking_up_releases_when_the_shared_deadline_expires() {
    let tree = tree();
    let out = tree.path().join("bin");
    let commit = "a".repeat(40);
    let identity =
        json!({"workflow_ref": format!("{REPOSITORY}/.github/workflows/policy.yml@{commit}")});
    let result = run(
        tree.path(),
        &["get", "--out", s(&out)],
        Opts {
            env: env(&[
                ("WORKFLOW_SHA", &commit),
                ("WORKFLOW_IDENTITY", &identity.to_string()),
                ("STUB_CLOCK_JUMP_AFTER", "2"),
            ]),
            files: vec![(
                "tags".to_owned(),
                (1..=4)
                    .map(|patch| format!("{commit}\trefs/tags/v1.2.{patch}\n"))
                    .collect(),
            )],
            ..Opts::default()
        },
    );
    assert_eq!(result.status, Some(1));
    assert!(
        result
            .stderr
            .contains("v1.2.2/release.json: no complete answer from GitHub within its time budget"),
        "{}",
        result.stderr
    );
    assert_eq!(
        result.log,
        [
            format!("git ls-remote --tags https://github.com/{REPOSITORY}.git"),
            format!("gh api repos/{REPOSITORY}/releases/tags/v1.2.4"),
            format!("gh api repos/{REPOSITORY}/releases/tags/v1.2.3"),
        ]
    );
}

#[test]
fn get_help_needs_no_build_or_workflow_environment() {
    let tree = tree();
    for args in [&["--help"][..], &["get", "--help"][..]] {
        let result = run(
            tree.path(),
            args,
            Opts {
                env: env(&[("WORKFLOW_REPOSITORY", "")]),
                ..Opts::default()
            },
        );
        assert_eq!(result.status, Some(0), "{args:?}: {}", result.stderr);
        assert!(result.stdout.contains("get --out DIR [--build]"));
        for variable in [
            "WORKFLOW_REPOSITORY",
            "WORKFLOW_IDENTITY",
            "WORKFLOW_SHA",
            "BUILD_ARTIFACTS",
            "BUILD_COMMIT",
            "GH_TOKEN",
            "GITHUB_OUTPUT",
        ] {
            assert!(
                result.stdout.contains(variable),
                "{variable}: {}",
                result.stdout
            );
        }
        assert!(result.log.is_empty(), "{:?}", result.log);
    }
}

#[test]
fn manifest_binds_the_source_digest_to_the_checksums_of_the_build() {
    let tree = tree();
    let root = tree.path();
    let dist = tempdir("dist-");
    for name in NAMES {
        write(&dist.path().join(format!("{name}-{TARGET}")), name);
    }
    write(&dist.path().join(OBJECT), OBJECT);
    // The standalone CLI, which pin checksums with the bootstrap's set.
    write(
        &dist.path().join(format!("{STANDALONE}-{TARGET}")),
        STANDALONE,
    );
    let dist_path = s(dist.path());
    let pinned = run(
        root,
        &[
            "pin",
            "--dist",
            dist_path,
            "--release",
            "build-x",
            "--repository",
            "example/tool",
        ],
        Opts {
            env: env(&[("GITHUB_SHA", &"c".repeat(40))]),
            ..Opts::default()
        },
    );
    assert_eq!(pinned.status, Some(0), "{}", pinned.stderr);
    let sha256s: Map<String, Value> = NAMES
        .iter()
        .chain([&OBJECT])
        .chain([&STANDALONE])
        .map(|name| ((*name).to_owned(), Value::from(sha256(name))))
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&pinned.stdout).unwrap(),
        json!({
            "repository": "example/tool", "release": "build-x", "target": TARGET,
            "source": digest(root), "commit": "c".repeat(40), "sha256": sha256s,
        })
    );
    let local = run(
        root,
        &["pin", "--dist", dist_path, "--release", "build-x"],
        Opts {
            env: env(&[("GITHUB_SHA", "")]),
            ..Opts::default()
        },
    );
    let local: Value = serde_json::from_str(&local.stdout).unwrap();
    assert_eq!(local["repository"], REPOSITORY);
    assert_eq!(local.get("commit"), None);
    let missing = tempdir("dist-");
    let refused = run(
        root,
        &["pin", "--dist", s(missing.path()), "--release", "build-x"],
        Opts::default(),
    );
    assert_eq!(refused.status, Some(1));
    assert_eq!(refused.stdout, "");
}

#[test]
fn unknown_command_or_argument_is_refused() {
    let root = tree();
    let cases: &[&[&str]] = &[
        &[],
        &["verify"],
        &["get", "--out"],
        &["get", "--outdir", "x"],
        &["object"],
    ];
    for args in cases {
        let result = run(root.path(), args, Opts::default());
        assert_eq!(result.status, Some(1), "{args:?}");
        assert!(
            matches(&result.stderr, "^error: "),
            "{args:?}: {}",
            result.stderr
        );
    }
}

struct Fetch {
    result: Run,
    bytes: Option<String>,
    waits: Vec<i64>,
}

/// One fetch as `get` makes it: the bytes, exit status 2 for an absent
/// resource where that is asked for, and the waits it slept.
fn fetch_one(
    url: &str,
    missing: bool,
    traces: &[Option<&str>],
    files: &[(String, String)],
) -> Fetch {
    let root = tree();
    let parent = tempdir("fetch-");
    let file = parent.path().join("file");
    let mut args = vec!["fetch", "--url", url, "--out", s(&file)];
    if missing {
        args.push("--missing");
    }
    let result = run(
        root.path(),
        &args,
        Opts {
            traces: traces.iter().map(|t| t.map(str::to_owned)).collect(),
            files: files.to_vec(),
            ..Opts::default()
        },
    );
    let waits = result
        .log
        .iter()
        .filter_map(|line| line.strip_prefix("sleep "))
        .map(|wait| wait.parse().unwrap())
        .collect();
    Fetch {
        bytes: fs::read_to_string(&file).ok(),
        result,
        waits,
    }
}

#[test]
fn fetch_tells_an_absent_resource_from_a_refusal() {
    let url = "https://api.github.com/repos/o/r/ok";
    let files = [(url.to_owned(), "bytes".to_owned())];
    let cases: &[(&str, bool, Option<&str>, i32)] = &[
        ("ok", false, None, 0),
        ("ok", true, None, 0),
        ("absent", true, None, 2),
        ("absent", false, None, 1),
        ("ok", true, Some("< HTTP/2.0 403 Forbidden\n"), 1),
    ];
    for &(resource, missing, trace, expected) in cases {
        let Fetch {
            result,
            bytes,
            waits,
        } = fetch_one(
            &format!("https://api.github.com/repos/o/r/{resource}"),
            missing,
            &[trace],
            &files,
        );
        assert_eq!(
            result.status,
            Some(expected),
            "{resource} {missing}: {}",
            result.stderr
        );
        if expected == 0 {
            assert_eq!(bytes.as_deref(), Some("bytes"));
        }
        if expected == 1 {
            assert!(
                matches(
                    &result.stderr,
                    r"(?m)^error: fetching https://api\.github\.com/repos/o/r/\w+: GitHub request failed \(HTTP 40[34]\); check token permissions"
                ),
                "{}",
                result.stderr
            );
        }
        assert_eq!(waits, [] as [i64; 0]);
    }
}

/// How a throttled fetch ends.
enum Waits {
    /// It succeeds after exactly this wait.
    One(i64),
    /// It fails at once.
    Failed,
    /// It fails at once, as the wait would exceed the budget.
    Budget,
}

/// The failed response's own headers decide, not a redirect's before it,
/// and a wait that would end past the two minutes fails at once.
#[test]
fn only_a_throttled_response_is_retried_as_long_as_github_asks_within_the_budget() {
    let http_date = chrono::DateTime::from_timestamp(NOW + 20, 0)
        .unwrap()
        .format("%a, %d %b %Y %H:%M:%S GMT");
    let url = "https://api.github.com/repos/o/r/ok";
    let files = [(url.to_owned(), "bytes".to_owned())];
    let cases = [
        (
            "< HTTP/2.0 403 Forbidden\n< Retry-After: 0\n".to_owned(),
            Waits::One(1),
        ),
        (
            "< HTTP/2.0 403 Forbidden\n\nYou have exceeded a secondary rate limit.\n".to_owned(),
            Waits::One(1),
        ),
        (
            "< HTTP/2.0 429 Too Many Requests\n< retry-after: 3\n".to_owned(),
            Waits::One(3),
        ),
        (
            format!("< HTTP/2.0 429 Too Many Requests\n< Retry-After: {http_date}\n"),
            Waits::One(20),
        ),
        (
            format!(
                "< HTTP/2.0 403 Forbidden\n< X-Ratelimit-Remaining: 0\n< X-Ratelimit-Reset: {}\n",
                NOW + 10
            ),
            Waits::One(10),
        ),
        (
            format!(
                "< HTTP/2.0 302 Found\n< X-Ratelimit-Remaining: 4999\n< X-Ratelimit-Reset: 1\n< HTTP/2.0 403 Forbidden\n< X-Ratelimit-Remaining: 0\n< X-Ratelimit-Reset: {}\n",
                NOW + 60
            ),
            Waits::One(60),
        ),
        ("< HTTP/2.0 403 Forbidden\n".to_owned(), Waits::Failed),
        (
            "< HTTP/2.0 302 Found\n< Retry-After: 1\n< HTTP/2.0 403 Forbidden\n".to_owned(),
            Waits::Failed,
        ),
        (
            "< HTTP/2.0 500 Internal Server Error\n< Retry-After: 1\n".to_owned(),
            Waits::Failed,
        ),
        (
            "< HTTP/2.0 429 Too Many Requests\n< Retry-After: 121\n".to_owned(),
            Waits::Budget,
        ),
    ];
    for (trace, expected) in cases {
        let Fetch {
            result,
            bytes,
            waits,
        } = fetch_one(url, false, &[Some(&trace)], &files);
        match expected {
            Waits::One(wait) => {
                assert_eq!(result.status, Some(0), "{trace}: {}", result.stderr);
                assert_eq!(bytes.as_deref(), Some("bytes"));
                assert_eq!(waits, [wait], "{trace}");
            }
            Waits::Failed | Waits::Budget => {
                let pattern = if matches!(expected, Waits::Budget) {
                    r"GitHub rate limit \(HTTP 429\); retry budget exhausted"
                } else {
                    "GitHub request failed"
                };
                assert_eq!(result.status, Some(1), "{trace}");
                assert!(
                    matches(&result.stderr, pattern),
                    "{trace}: {}",
                    result.stderr
                );
                assert_eq!(waits, [] as [i64; 0], "{trace}");
            }
        }
    }
    // Backoff doubles while GitHub names no wait.
    let limited = Some("< HTTP/2.0 429 Too Many Requests\n< X-Ratelimit-Remaining: 0\n");
    let Fetch { result, waits, .. } = fetch_one(url, false, &[limited, limited, limited], &files);
    assert_eq!(result.status, Some(0), "{}", result.stderr);
    assert_eq!(waits, [1, 2, 4]);
}

/// In `get`, where a fetch's failure must still stop the job: a throttled
/// lookup of the release waits and takes it, a refused one builds nothing.
#[test]
fn get_waits_out_a_throttled_lookup_and_stops_at_a_refused_one() {
    let tree = tree();
    let root = tree.path();
    let source = digest(root);
    let from = format!("https://github.com/{REPOSITORY}/releases/download/build-{source}");
    let manifest = json!({
        "repository": REPOSITORY, "release": format!("build-{source}"), "target": TARGET,
        "source": source, "sha256": checksums(),
    });
    let mut files = vec![
        (format!("{from}/release.json"), manifest.to_string()),
        (format!("{from}/provenance.jsonl"), "bundle".to_owned()),
    ];
    files.extend(assets(&from, |_| BYTES.to_owned()));
    for (trace, expected) in [
        ("< HTTP/2.0 429 Too Many Requests\n< Retry-After: 2\n", 0),
        ("< HTTP/2.0 403 Forbidden\n", 1),
    ] {
        let parent = tempdir("throttled-");
        let out = parent.path().join("bin");
        let result = run(
            root,
            &["get", "--out", s(&out)],
            Opts {
                files: files.clone(),
                traces: vec![Some(trace.to_owned())],
                ..Opts::default()
            },
        );
        assert_eq!(result.status, Some(expected), "{}", result.stderr);
        assert!(
            !result.log.iter().any(|line| line.starts_with("cargo")),
            "{}",
            result.log.join("\n")
        );
        if expected == 0 {
            fetched(&out);
            let sleeps: Vec<_> = result
                .log
                .iter()
                .filter(|line| line.starts_with("sleep "))
                .collect();
            assert_eq!(sleeps, ["sleep 2"]);
        } else {
            assert!(
                matches(
                    &result.stderr,
                    r"fetching .*release\.json: GitHub request failed \(HTTP 403\)"
                ),
                "{}",
                result.stderr
            );
        }
    }
}

#[test]
fn release_asset_comes_from_one_rest_lookup_then_the_asset_by_its_id() {
    let from = "https://github.com/o/r/releases/download/build-1";
    let files = [
        (format!("{from}/other"), "other".to_owned()),
        (format!("{from}/release.json"), "manifest".to_owned()),
    ];
    // The exit status, or the refusal stderr matches.
    let cases: &[(&str, bool, Result<i32, &str>)] = &[
        ("release.json", false, Ok(0)),
        ("release.json", true, Ok(0)),
        ("absent", true, Ok(2)),
        ("absent", false, Err("release build-1 has no asset absent")),
    ];
    for &(name, missing, expected) in cases {
        let Fetch { result, bytes, .. } =
            fetch_one(&format!("{from}/{name}"), missing, &[], &files);
        match expected {
            Err(pattern) => {
                assert_eq!(result.status, Some(1), "{name}");
                assert!(matches(&result.stderr, pattern), "{}", result.stderr);
            }
            Ok(status) => assert_eq!(result.status, Some(status), "{}", result.stderr),
        }
        if expected == Ok(0) {
            assert_eq!(bytes.as_deref(), Some("manifest"));
        }
    }
    // An absent release is the lookup's 404.
    for (missing, expected) in [(true, 2), (false, 1)] {
        let fetch = fetch_one(
            "https://github.com/o/r/releases/download/build-2/release.json",
            missing,
            &[],
            &files,
        );
        assert_eq!(fetch.result.status, Some(expected), "{missing}");
    }
    assert_eq!(
        fetch_one("https://example.com/release.json", false, &[], &[])
            .result
            .status,
        Some(1)
    );
}

/// With only what `gh` needs on PATH: the stubs, and dirname for the script.
#[test]
fn gh_is_installed_only_where_it_is_missing_by_dnf_or_apt_get() {
    // What is logged, or the refusal stderr matches.
    type Case<'a> = (&'a [&'a str], Result<&'a [&'a str], &'a str>);
    let cases: &[Case] = &[
        (&["gh", "dnf"], Ok(&[])),
        (&["dnf", "apt-get"], Ok(&["sudo dnf install -y gh"])),
        (&["apt-get"], Ok(&["sudo apt-get install -y gh"])),
        (&[], Err("no supported package manager")),
    ];
    let dirname = spawn(Command::new("bash").args(["-c", "command -v dirname"]));
    let dirname = String::from_utf8(dirname.stdout).unwrap();
    for (present, expected) in cases {
        let bin = tempdir("path-");
        let log = bin.path().join("log");
        for name in present.iter().chain(&["sudo"]) {
            write_stub(
                bin.path(),
                name,
                &format!(r#"echo "{name} $*" >> "{}""#, s(&log)),
            );
        }
        symlink(dirname.trim(), bin.path().join("dirname")).unwrap();
        let mut command = Command::new("/bin/bash");
        command
            .arg(script())
            .arg("gh")
            .env_clear()
            .env("PATH", bin.path());
        let result = spawn(&mut command);
        let stderr = String::from_utf8(result.stderr).unwrap();
        let logged = fs::read_to_string(&log)
            .map(|text| lines(&text))
            .unwrap_or_default();
        match expected {
            Err(pattern) => {
                assert_eq!(result.status.code(), Some(1), "{present:?}");
                assert!(matches(&stderr, pattern), "{stderr}");
            }
            Ok(expected) => {
                assert_eq!(result.status.code(), Some(0), "{stderr}");
                assert_eq!(logged, *expected, "{present:?}");
            }
        }
    }
}

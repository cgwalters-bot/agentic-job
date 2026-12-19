//! `agentic-job apply` against a real Forgejo, where the unit tests of
//! `apply::forgejo` have recorded answers: the API, its token scopes and
//! the git push to a fork, as a release of the forge has them. Also the
//! Forgejo caller's credential lint and its scripted producer and check
//! steps, which end at check.
//!
//! Needs a fresh Forgejo at `AGENTIC_JOB_TEST_FORGEJO` (`http://127.0.0.1:3000`)
//! running in the container `AGENTIC_JOB_TEST_FORGEJO_CONTAINER`, where
//! `docker exec` makes its admin; a second run needs a new container.
//! The caller's dispatch through Forgejo Actions also needs Docker on the
//! host and a `forgejo-runner` binary at `AGENTIC_JOB_TEST_FORGEJO_RUNNER`.
//! CI's `forgejo` job provides them and runs:
//!
//! ```text
//! cargo test --locked --test forgejo -- --include-ignored --nocapture
//! ```

// Helpers outside a #[test] function are still test code.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

#[path = "support/forge.rs"]
mod support;
use support::{PROXY_VARS, assert_success, checked_items};

const SERVER_VAR: &str = "AGENTIC_JOB_TEST_FORGEJO";
const CONTAINER_VAR: &str = "AGENTIC_JOB_TEST_FORGEJO_CONTAINER";
const RUNNER_VAR: &str = "AGENTIC_JOB_TEST_FORGEJO_RUNNER";

/// A second fresh server, with authorized integrations (Forgejo 17 and
/// later), its container, and a forgejo-runner binary to serve its Actions
/// jobs on this host.
const OIDC_SERVER_VAR: &str = "AGENTIC_JOB_TEST_FORGEJO_OIDC";
const OIDC_CONTAINER_VAR: &str = "AGENTIC_JOB_TEST_FORGEJO_OIDC_CONTAINER";

/// How long a dispatched run has to finish.
const RUN_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a starting server has to answer its health check.
const STARTUP: Duration = Duration::from_secs(120);

/// `admin` is a name Forgejo reserves.
const ADMIN: &str = "forge-admin";
const BOT: &str = "bot";
/// Fixtures of a throwaway server, not secrets.
const PASSWORD: &str = "test-password-not-secret";
/// What apply needs and no more: read the repositories, push the branch,
/// open the pull request, comment, create labelled issues and close items.
const SCOPES: &[&str] = &["write:repository", "write:issue"];

const NAME: &str = "target";
const RUN_URL: &str = "https://ci.example/runs/1";

fn dispatch_source() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../workflow/forgejo/dispatch.yml"),
    )
    .unwrap()
}

fn dispatch(source: &str) -> Yaml {
    let mut docs = YamlLoader::load_from_str(source).unwrap();
    assert_eq!(docs.len(), 1);
    docs.remove(0)
}

fn step<'a>(doc: &'a Yaml, job: &str, id: &str) -> &'a Yaml {
    let steps = doc["jobs"][job]["steps"].as_vec().unwrap();
    &steps[step_index(steps, id)]
}

fn step_index(steps: &[Yaml], id: &str) -> usize {
    steps
        .iter()
        .position(|step| step["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing step {id}"))
}

/// What step ID of the caller's JOB wrote to `FORGEJO_OUTPUT`, by name.
type Outputs = HashMap<String, String>;

/// Runs step ID of JOB as a runner would, in the job's own TEMP, with
/// ENV over the caller's environment, and no proxy, job token or role
/// bindings. The checkout's binary is not on `PATH`: the job runs the one
/// its install step placed in TEMP.
fn run_step(
    doc: &Yaml,
    job: &str,
    id: &str,
    temp: &Path,
    env: &[(&str, String)],
) -> (Output, Outputs) {
    let file = temp.join(format!("{id}.output"));
    std::fs::write(&file, "").unwrap();
    let mut command = Command::new("bash");
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    let output = command
        .args([
            "-eo",
            "pipefail",
            "-c",
            step(doc, job, id)["run"].as_str().unwrap(),
        ])
        .env_remove("FORGEJO_TOKEN")
        .env_remove("APPLY_ROLE_BINDINGS")
        .env_remove("AGENT_RETAIN_DIR")
        .env_remove("AGENT_BOUNDS_SHA256")
        .env("RUNNER_TEMP", temp)
        .env("FORGEJO_OUTPUT", &file)
        .envs(env.iter().map(|(name, value)| (name, value)))
        .output()
        .unwrap();
    let outputs: Outputs = std::fs::read_to_string(&file)
        .unwrap()
        .lines()
        .map(|line| {
            let (name, value) = line.split_once('=').unwrap();
            (name.to_owned(), value.to_owned())
        })
        .collect();
    // The runner logs each output unless the step masked it first.
    let stdout = String::from_utf8_lossy(&output.stdout);
    for (name, value) in &outputs {
        assert!(
            stdout
                .lines()
                .any(|line| line == format!("::add-mask::{value}")),
            "{id} does not mask {name}"
        );
    }
    (output, outputs)
}

/// ENV as [`run_step`] takes it.
fn borrowed(env: &[(String, String)]) -> Vec<(&str, String)> {
    env.iter()
        .map(|(name, value)| (name.as_str(), value.clone()))
        .collect()
}

/// The environment of step ID of JOB that names the outputs of the job it
/// needs, resolved through that job's `outputs` to what its step wrote,
/// in WRITTEN by step ID: the hand-off as the workflow wires it.
fn needs_env(
    doc: &Yaml,
    job: &str,
    id: &str,
    written: &HashMap<String, Outputs>,
) -> Vec<(String, String)> {
    let needs = regex::Regex::new(r"^\$\{\{ needs\.([a-z]+)\.outputs\.([a-z]+) \}\}$").unwrap();
    let steps = regex::Regex::new(r"^\$\{\{ steps\.([a-z]+)\.outputs\.([a-z]+) \}\}$").unwrap();
    let mut env = Vec::new();
    for (name, value) in step(doc, job, id)["env"].as_hash().into_iter().flatten() {
        let Some(needed) = needs.captures(value.as_str().unwrap()) else {
            continue;
        };
        assert_eq!(doc["jobs"][job]["needs"].as_str(), Some(&needed[1]));
        let source = doc["jobs"][&needed[1]]["outputs"][&needed[2]]
            .as_str()
            .unwrap();
        let source = steps.captures(source).unwrap();
        assert!(step(doc, &needed[1], &source[1])["run"].as_str().is_some());
        let value = written
            .get(&source[1])
            .and_then(|outputs| outputs.get(&source[2]))
            .unwrap_or_else(|| {
                panic!(
                    "{job} needs {} that {} did not write",
                    &source[2], &source[1]
                )
            });
        env.push((name.as_str().unwrap().to_owned(), value.clone()));
    }
    env
}

/// Reject explicit publishing credentials wherever they are wired: a
/// tripwire for wiring one in, not a test of what a job can reach. The
/// automatic job token is separate and is not a publication credential.
fn no_publishing_credentials(node: &Yaml, credential: &regex::Regex) -> bool {
    match node {
        Yaml::Hash(map) => map.iter().all(|(key, value)| {
            no_publishing_credentials(key, credential)
                && no_publishing_credentials(value, credential)
        }),
        Yaml::Array(items) => items
            .iter()
            .all(|node| no_publishing_credentials(node, credential)),
        Yaml::String(text) => !credential.is_match(text),
        _ => true,
    }
}

/// Only the publish job may request an OIDC token, and it hands apply that
/// token alone; [`dispatch_publishes_only_from_its_publish_job`] tests what
/// the jobs can reach.
#[test]
fn forgejo_dispatch_places_the_publishing_credential() {
    let source = dispatch_source();
    let doc = dispatch(&source);
    // Any token spelling, `.token` aliases of the automatic one included.
    let credential =
        regex::Regex::new(r"(?i)\bsecrets\b|token|openid|\bforgejo_apply_runner\b").unwrap();
    for (key, value) in doc.as_hash().unwrap() {
        if key.as_str() != Some("jobs") {
            assert!(no_publishing_credentials(value, &credential), "{key:?}");
        }
    }
    let jobs: Vec<&str> = doc["jobs"]
        .as_hash()
        .unwrap()
        .keys()
        .map(|job| job.as_str().unwrap())
        .collect();
    assert_eq!(jobs, ["produce", "check", "publish"]);
    for job in ["produce", "check"] {
        let job = &doc["jobs"][job];
        assert!(no_publishing_credentials(job, &credential));
        assert!(job["if"].is_badvalue());
        assert!(job["continue-on-error"].is_badvalue());
    }
    let publish = &doc["jobs"]["publish"];
    assert_eq!(publish["enable-openid-connect"].as_bool(), Some(true));
    // Off by default: on only once the caller names its integration.
    assert_eq!(
        publish["if"].as_str(),
        Some("${{ vars.TRIAL_PUBLISH_AUDIENCE != '' }}")
    );
    assert!(publish["continue-on-error"].is_badvalue());
    let other = regex::Regex::new(r"(?i)\bsecrets\b|\.token\b|\bforgejo_apply_runner\b").unwrap();
    assert!(no_publishing_credentials(publish, &other));
    // The runner sets FORGEJO_TOKEN to the automatic token in every job.
    let script = step(&doc, "publish", "publish")["run"].as_str().unwrap();
    assert!(script.contains("FORGEJO_TOKEN=\"$id_token\" \"$RUNNER_TEMP/bin/agentic-job\" apply "));
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The jobs of the trial, each of which installs `agentic-job`.
const JOBS: [&str; 3] = ["produce", "check", "publish"];

/// A `PATH` with the tools the install step needs, as on a stock image
/// that supplies no `agentic-job`.
const STOCK_PATH: &str = "/usr/bin:/bin";

/// Runs JOB's install step into `runner_temp`, from there, on a stock
/// image, with `overrides` in place of its own environment where given.
fn install(doc: &Yaml, job: &str, runner_temp: &Path, overrides: &[(&str, &str)]) -> Output {
    let step = step(doc, job, "install");
    let mut command = Command::new("bash");
    command
        .args(["-eo", "pipefail", "-c", step["run"].as_str().unwrap()])
        .current_dir(runner_temp)
        .env("RUNNER_TEMP", runner_temp)
        .env("PATH", STOCK_PATH);
    for (name, value) in step["env"].as_hash().unwrap() {
        command.env(name.as_str().unwrap(), value.as_str().unwrap());
    }
    command.envs(overrides.iter().copied());
    command.output().unwrap()
}

fn file_url(path: &Path) -> String {
    use std::fmt::Write as _;

    assert!(path.is_absolute());
    let mut url = String::from("file://");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            url.push(char::from(byte));
        } else {
            write!(url, "%{byte:02X}").unwrap();
        }
    }
    url
}

/// What a mirror serving the checkout's binary at `url` sets in place of
/// the release's URL, digest and size cap. A debug build is larger than
/// the cap allows a release.
fn checkout_mirror(url: &str) -> [(&'static str, String); 3] {
    let bin = std::fs::read(BIN).unwrap();
    [
        ("AGENTIC_JOB_URL", url.to_owned()),
        ("AGENTIC_JOB_SHA256", sha256_hex(&bin)),
        ("MAX_DOWNLOAD_KIB", bin.len().div_ceil(1024).to_string()),
    ]
}

/// Installs the checkout's binary through JOB's install step, as a mirror
/// would serve a release.
fn install_checkout_binary(doc: &Yaml, job: &str, runner_temp: &Path) {
    let mirror = checkout_mirror(&file_url(Path::new(BIN)));
    let overrides: Vec<(&str, &str)> = mirror
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let output = install(doc, job, runner_temp, &overrides);
    assert_success("install", &output);
    assert_downloaded(runner_temp);
}

/// Asserts that the install step into `runner_temp` downloaded its
/// binary rather than linking an image's.
fn assert_downloaded(runner_temp: &Path) {
    let installed = runner_temp.join("bin/agentic-job");
    let meta = std::fs::symlink_metadata(&installed).unwrap();
    assert!(meta.is_file(), "{installed:?}: {meta:?}");
}

/// The workflow as a caller mirroring the checkout's binary at `url`
/// commits it.
fn mirrored_dispatch_source(url: &str) -> String {
    let mut source = dispatch_source();
    for (name, value) in checkout_mirror(url) {
        let pinned = regex::Regex::new(&format!("(?m)^( +{name}: ).*$")).unwrap();
        assert_eq!(pinned.find_iter(&source).count(), JOBS.len(), "{name}");
        source = pinned
            .replace_all(&source, format!("${{1}}'{value}'"))
            .into_owned();
    }
    let doc = dispatch(&source);
    for job in JOBS {
        assert_eq!(
            step(&doc, job, "install")["env"]["AGENTIC_JOB_URL"].as_str(),
            Some(url)
        );
    }
    source
}

#[test]
fn forgejo_dispatch_installs_only_the_pinned_binary() {
    let doc = dispatch(&dispatch_source());
    // Every job installs the same release, so one pin moves them all.
    let produce = step(&doc, "produce", "install");
    for job in JOBS {
        let install = step(&doc, job, "install");
        assert_eq!(install["env"], produce["env"], "{job}");
        assert_eq!(install["run"], produce["run"], "{job}");
    }
    let pinned = produce["env"]["AGENTIC_JOB_SHA256"].as_str().unwrap();
    assert!(
        regex::Regex::new("^[0-9a-f]{64}$")
            .unwrap()
            .is_match(pinned)
    );
    let temp = tempfile::Builder::new()
        .prefix("forgejo install ")
        .tempdir()
        .unwrap();
    // A mirror the workflow names installs despite conflicting curl defaults.
    let mirrored = dispatch(&mirrored_dispatch_source(&file_url(Path::new(BIN))));
    let mirror = temp.path().join("mirror");
    std::fs::create_dir(&mirror).unwrap();
    std::fs::write(mirror.join(".curlrc"), "proto = \"=https\"\n").unwrap();
    let curl_home = [("CURL_HOME", mirror.to_str().unwrap())];
    assert_success(
        "mirror",
        &install(&mirrored, "publish", &mirror, &curl_home),
    );
    assert_downloaded(&mirror);
    let impostor = temp.path().join("impostor");
    std::fs::write(&impostor, "#!/bin/sh\n").unwrap();
    let impostor_url = file_url(&impostor);
    // An image's own binary is used as it is, without a download, whether
    // PATH names its directory absolutely or relative to the step's.
    for case in ["absolute", "relative"] {
        let linked = temp.path().join(case);
        let image = linked.join("image");
        std::fs::create_dir_all(&image).unwrap();
        let image_bin = image.join("agentic-job");
        std::fs::write(&image_bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&image_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let entry = match case {
            "absolute" => image.display().to_string(),
            _ => "image".to_owned(),
        };
        let image_path = format!("{entry}:{STOCK_PATH}");
        let output = install(
            &doc,
            "check",
            &linked,
            &[("PATH", &image_path), ("AGENTIC_JOB_URL", &impostor_url)],
        );
        assert_success(case, &output);
        let installed = linked.join("bin/agentic-job");
        assert_eq!(std::fs::read_link(&installed).unwrap(), image_bin, "{case}");
        assert!(!linked.join("bin/download").exists(), "{case}");
        // Later steps run it from elsewhere.
        assert_success(case, &Command::new(&installed).output().unwrap());
    }
    let wrong = WrongRelease::new();
    let output = install(
        &doc,
        "produce",
        temp.path(),
        &[
            ("AGENTIC_JOB_URL", &wrong.mirror.url),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("is not the pinned agentic-job"),
        "{output:?}"
    );
    assert_uninstalled(temp.path());
    assert_eq!(wrong.mirror.gets(), 1);
    assert_eq!(wrong.marker.gets(), 0);
    // Positive control: run the script we served, not anything downloaded.
    let output = Command::new("sh")
        .args(["-c", &wrong.script])
        .output()
        .unwrap();
    assert_success("execution marker", &output);
    assert_eq!(wrong.marker.gets(), 1);
}

fn assert_uninstalled(temp: &Path) -> std::fs::Metadata {
    let bin = temp.join("bin");
    assert!(!bin.join("agentic-job").exists());
    let meta = std::fs::metadata(bin.join("download")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o111, 0);
    meta
}

#[test]
fn forgejo_dispatch_caps_downloads_on_disk() {
    const CAP: u64 = 1024;
    let source = dispatch_source();
    let doc = dispatch(&source);
    // Older curl can't enforce --max-filesize without Content-Length. Drop
    // just that option to exercise the same fallback with newer curl, too.
    let flag = "--max-filesize \"$max_bytes\" ";
    assert_eq!(source.matches(flag).count(), JOBS.len());
    let fallback = dispatch(&source.replace(flag, ""));
    let body = "x".repeat(8 * CAP as usize);
    for (installer, headers, inherited_blocks, bytes, status, refused) in [
        (
            &doc,
            format!("Content-Length: {}\r\n", body.len()),
            None,
            0,
            63,
            false,
        ),
        (&fallback, String::new(), None, CAP, 23, true),
        (&fallback, String::new(), Some(3), CAP, 23, true),
        (&fallback, String::new(), Some(1), CAP / 2, 23, false),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n{body}");
        let mirror = Loopback::start(move |_, stream| {
            let _ = stream.write_all(response.as_bytes());
        });
        let temp = tempfile::tempdir().unwrap();
        let bash_env = temp.path().join("bash-env");
        let mut overrides = vec![
            ("AGENTIC_JOB_URL", mirror.url.as_str()),
            ("MAX_DOWNLOAD_KIB", "1"),
            ("no_proxy", "127.0.0.1"),
        ];
        if let Some(blocks) = inherited_blocks {
            // Bash uses 512-byte blocks in POSIX mode, so the inherited
            // limit can sit half a KiB above or below the download cap.
            std::fs::write(
                &bash_env,
                format!("set -o posix\nulimit -Sf {blocks}\nset +o posix\n"),
            )
            .unwrap();
            overrides.push(("BASH_ENV", bash_env.to_str().unwrap()));
        }
        let output = install(installer, "produce", temp.path(), &overrides);
        assert_eq!(mirror.gets(), 1, "{output:?}");
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(assert_uninstalled(temp.path()).len(), bytes, "{output:?}");
        // The file-size limit refuses the partial file before the digest check.
        let size_error =
            String::from_utf8_lossy(&output.stdout).contains(&format!("is over {CAP} bytes"));
        assert_eq!(size_error, refused, "{output:?}");
    }
}

#[test]
fn forgejo_dispatch_backs_off_after_transient_failures() {
    let body = "#!/bin/sh\nexit 0\n";
    let mirror = Loopback::start(move |attempt, stream| {
        let (response, response_body) = match attempt {
            0 => (
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n".to_owned(),
                "",
            ),
            // Longer than the two-second backoff it replaces.
            1 => (
                "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 3\r\nContent-Length: 0\r\n"
                    .to_owned(),
                "",
            ),
            _ => (
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", body.len()),
                body,
            ),
        };
        let _ = write!(stream, "{response}Connection: close\r\n\r\n{response_body}");
    });
    let temp = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let output = install(
        &dispatch(&dispatch_source()),
        "check",
        temp.path(),
        &[
            ("AGENTIC_JOB_URL", &mirror.url),
            ("AGENTIC_JOB_SHA256", &sha256_hex(body.as_bytes())),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert_success("install after two 503s", &output);
    assert_eq!(mirror.gets(), 3, "{output:?}");
    assert!(start.elapsed() >= Duration::from_secs(4), "{output:?}");
    assert_downloaded(temp.path());
    // The deadline also interrupts a server-requested wait, without retrying.
    let mirror = Loopback::start(|_, stream| {
        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    let short = temp.path().join("deadline");
    std::fs::create_dir(&short).unwrap();
    let start = Instant::now();
    let output = install(
        &dispatch(&dispatch_source()),
        "publish",
        &short,
        &[
            ("AGENTIC_JOB_URL", &mirror.url),
            ("DOWNLOAD_DEADLINE", "2"),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert!(
        matches!(output.status.code(), Some(124 | 137)),
        "{output:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(6), "{output:?}");
    assert_eq!(mirror.gets(), 1, "{output:?}");
    assert_uninstalled(&short);
}

#[test]
fn forgejo_dispatch_honors_http_date_retry_after() {
    let body = "#!/bin/sh\nexit 0\n";
    let mirror = Loopback::start(move |attempt, stream| {
        if attempt == 0 {
            let date = Command::new("date")
                .env("LC_ALL", "C")
                .args(["-u", "-d", "+5 seconds", "+%a, %d %b %Y %H:%M:%S GMT"])
                .output()
                .unwrap();
            assert_success("format Retry-After", &date);
            let date = std::str::from_utf8(&date.stdout).unwrap().trim();
            write!(stream, "HTTP/1.1 503 Service Unavailable\r\nRetry-After: {date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        } else {
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let output = install(
        &dispatch(&dispatch_source()),
        "check",
        temp.path(),
        &[
            ("AGENTIC_JOB_URL", &mirror.url),
            ("AGENTIC_JOB_SHA256", &sha256_hex(body.as_bytes())),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert_success("install after HTTP-date Retry-After", &output);
    assert_eq!(mirror.gets(), 2, "{output:?}");
    assert!(start.elapsed() >= Duration::from_secs(4), "{output:?}");
    assert_downloaded(temp.path());
}

#[test]
fn forgejo_dispatch_deadline_stops_a_stalled_retry() {
    let mirror = Loopback::start(|attempt, stream| {
        if attempt == 0 {
            let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        } else {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nx");
            // Without a total deadline this response outlives the test budget.
            stream
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let _ = stream.read(&mut [0]);
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let output = install(
        &dispatch(&dispatch_source()),
        "publish",
        temp.path(),
        &[
            ("AGENTIC_JOB_URL", &mirror.url),
            ("DOWNLOAD_DEADLINE", "3"),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert!(start.elapsed() < Duration::from_secs(6), "{output:?}");
    assert!(
        matches!(output.status.code(), Some(124 | 137)),
        "{output:?}"
    );
    assert_eq!(mirror.gets(), 2, "{output:?}");
    assert_uninstalled(temp.path());
}

#[test]
fn forgejo_dispatch_discards_partial_download_before_retrying() {
    let body = "#!/bin/sh\nexit 0\n";
    let mirror = Loopback::start(move |attempt, stream| {
        let len = if attempt == 0 {
            body.len() + 2
        } else {
            body.len()
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
        )
        .unwrap();
        if attempt == 0 {
            // Leave a tail a retry must truncate, but don't complete the response.
            stream.write_all(b"x").unwrap();
            // Keep the response incomplete until curl's deadline closes it.
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let output = install(
        &dispatch(&dispatch_source()),
        "produce",
        temp.path(),
        &[
            ("AGENTIC_JOB_URL", &mirror.url),
            ("AGENTIC_JOB_SHA256", &sha256_hex(body.as_bytes())),
            ("DOWNLOAD_TIMEOUT", "1"),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert_success("install after timeout", &output);
    assert_eq!(mirror.gets(), 2, "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("curl: (28)"));
    assert_downloaded(temp.path());
    let installed = temp.path().join("bin/agentic-job");
    assert_eq!(std::fs::read(&installed).unwrap(), body.as_bytes());
    assert_success(
        "run installed fixture",
        &Command::new(installed).output().unwrap(),
    );
}

/// Writes bounds without a byte limit under TEMP, pinned by the runner's
/// configuration; their path and the environment the trial's jobs see.
fn trial_without_a_byte_limit(temp: &Path) -> (PathBuf, Vec<(&'static str, String)>) {
    let bounds = temp.join("bounds.toml");
    std::fs::write(
        &bounds,
        r#"hosts = ["forge.example"]
repos = ["example/target"]
bases = ["main"]
max_outputs = 1
max_patch_files = 1

[forgejo]
push_repo = "bot/target"

[forgejo.outputs]
create_pull_request = { max = 1 }
"#,
    )
    .unwrap();
    let bounds_digest = sha256_hex(&std::fs::read(&bounds).unwrap());
    // Stub only the remote base lookup; policy, collect and check use the
    // binary the install step placed.
    let stub = temp.join("stub");
    std::fs::create_dir(&stub).unwrap();
    let git = stub.join("git");
    std::fs::write(&git, "#!/bin/sh\nprintf '%040d\\trefs/heads/main\\n' 1\n").unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let path =
        std::env::join_paths([stub].into_iter().chain(std::env::split_paths(&path))).unwrap();
    let env = vec![
        ("PATH", path.into_string().unwrap()),
        ("AGENT_BOUNDS", bounds.to_str().unwrap().to_owned()),
        ("AGENT_BOUNDS_SHA256", bounds_digest),
        ("FORGEJO_URL", "https://forge.example".to_owned()),
        ("TARGET_REPO", "example/target".to_owned()),
        ("TARGET_BASE", "main".to_owned()),
        ("FORGEJO_RUN_ID", "451".to_owned()),
        ("FORGEJO_REPOSITORY", "example/dispatch".to_owned()),
        ("SCRIPTED", "true".to_owned()),
        ("KIND", "implement".to_owned()),
        ("DEFAULT_BRANCH", "main".to_owned()),
        ("FORGEJO_REF", "refs/heads/main".to_owned()),
    ];
    (bounds, env)
}

/// What the trial's produce and check steps wrote and logged, by step ID,
/// run with ENV in PRODUCE and CHECK, where each job's install step ran;
/// asserts that check accepted one draft.
fn accepted_trial(
    doc: &Yaml,
    env: &[(&str, String)],
    produce: &Path,
    check: &Path,
) -> (HashMap<String, Outputs>, HashMap<&'static str, Vec<u8>>) {
    let mut written = HashMap::new();
    let mut logs = HashMap::new();
    for (job, id, temp) in [
        ("produce", "admit", produce),
        ("produce", "produce", produce),
        ("check", "verify", check),
    ] {
        let needed = needs_env(doc, job, id, &written);
        let mut env = env.to_vec();
        env.extend(borrowed(&needed));
        let (output, outputs) = run_step(doc, job, id, temp, &env);
        assert_success(id, &output);
        written.insert(id.to_owned(), outputs);
        logs.insert(id, output.stdout);
    }
    let checked = check.join("checked");
    let report: Value =
        serde_json::from_slice(&std::fs::read(checked.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["items"][0]["draft"], true, "{report}");
    assert!(checked.join("aw-agent-run-451.patch").is_file());
    (written, logs)
}

/// The workflow as shipped, with its pinned release fetched from where it
/// names, accepts bounds the release supports.
#[test]
#[ignore = "downloads the pinned release; CI's forgejo job runs it"]
fn forgejo_dispatch_pinned_release_accepts_bounds() {
    let doc = dispatch(&dispatch_source());
    let temp = tempfile::tempdir().unwrap();
    let (_, env) = trial_without_a_byte_limit(temp.path());
    let produce = temp.path().join("produce");
    let check = temp.path().join("check");
    for (job, temp) in [("produce", &produce), ("check", &check)] {
        std::fs::create_dir(temp).unwrap();
        assert_success("install", &install(&doc, job, temp, &[]));
        assert_downloaded(temp);
    }
    accepted_trial(&doc, &env, &produce, &check);
}

#[test]
fn forgejo_dispatch_accepts_bounds_without_a_byte_limit() {
    let doc = dispatch(&dispatch_source());
    let temp = tempfile::tempdir().unwrap();
    let (bounds, env) = trial_without_a_byte_limit(temp.path());
    // Each job has a temporary directory of its own.
    let produce = temp.path().join("produce");
    let check = temp.path().join("check");
    for (job, temp) in [("produce", &produce), ("check", &check)] {
        std::fs::create_dir(temp).unwrap();
        install_checkout_binary(&doc, job, temp);
    }

    // The pin holds for the file `policy` reads, whatever path names it:
    // other valid bounds at a newline-suffixed name are refused.
    let mut other = bounds.clone().into_os_string();
    other.push("\n");
    let other = PathBuf::from(other);
    let widened = std::fs::read_to_string(&bounds)
        .unwrap()
        .replace("max_outputs = 1", "max_outputs = 2");
    std::fs::write(&other, widened).unwrap();
    let mut redirected = env.to_vec();
    redirected.push(("AGENT_BOUNDS", other.to_str().unwrap().to_owned()));
    let (refused, _) = run_step(&doc, "produce", "produce", &produce, &redirected);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not the pinned"),
        "{refused:?}"
    );
    assert!(!produce.join("handback").exists(), "{refused:?}");

    let (written, logs) = accepted_trial(&doc, &env, &produce, &check);
    let checked = check.join("checked");

    // Keep the admitted hand-back unchanged and change only the checker's pin.
    let needed = needs_env(&doc, "check", "verify", &written);
    for (pin, refusal) in [
        ("0".repeat(64), "not the pinned"),
        (String::new(), "lowercase hex"),
    ] {
        let check = tempfile::tempdir_in(temp.path()).unwrap();
        install_checkout_binary(&doc, "check", check.path());
        let mut env = env.to_vec();
        env.extend(borrowed(&needed));
        env.push(("AGENT_BOUNDS_SHA256", pin));
        let (output, sent) = run_step(&doc, "check", "verify", check.path(), &env);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{refusal}: {stderr}");
        assert!(stderr.contains(refusal), "{stderr}");
        assert!(
            sent.is_empty(),
            "checker emitted outputs after refusing bounds"
        );
        assert!(!check.path().join("checked/report.json").exists());
    }

    // Exercise the real-runner fixture offline, even after rewording the
    // comments at job level (including the one above publish).
    let reworded = dispatch_source()
        .lines()
        .map(|line| {
            if line.starts_with("  #") {
                "  # Reworded for the fixture test."
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let fixture = dispatch(&retention_dispatch_source(&reworded));
    let limited = temp.path().join("limited.toml");
    let contents = format!(
        "max_patch_bytes = 65536\n{}",
        std::fs::read_to_string(&bounds).unwrap()
    );
    std::fs::write(&limited, &contents).unwrap();
    let refused_check = tempfile::tempdir_in(temp.path()).unwrap();
    install_checkout_binary(&fixture, "check", refused_check.path());
    let mut refused_env = env.clone();
    refused_env.extend(borrowed(&needed));
    refused_env.extend([
        ("AGENT_BOUNDS", limited.to_str().unwrap().to_owned()),
        ("AGENT_BOUNDS_SHA256", sha256_hex(contents.as_bytes())),
        ("TRIAL_REFUSE_PATCH", "true".to_owned()),
    ]);
    let (refused, _) = run_step(
        &fixture,
        "check",
        "verify",
        refused_check.path(),
        &refused_env,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stdout).contains("Safe outputs: refused"));

    // Retention is off unless the runner names a directory.
    let run = |id: &str, retain: Option<&Path>| {
        let mut env = env.to_vec();
        env.extend(retain.map(|retain| ("AGENT_RETAIN_DIR", retain.to_str().unwrap().to_owned())));
        run_step(&fixture, "check", id, &check, &env).0
    };
    let retain = temp.path().join("retain");
    let unset = run("retain", None);
    assert_success("retain unset", &unset);
    assert!(unset.stdout.is_empty(), "{unset:?}");
    std::fs::create_dir(&retain).unwrap();
    for bad in [Path::new("retain"), &temp.path().join("missing")] {
        let refused = run("retain", Some(bad));
        assert!(!refused.status.success(), "{bad:?}: {refused:?}");
    }
    assert_success("retain", &run("retain", Some(&retain)));
    let retained = retain.join("run-451");
    assert_retained_trial(
        &retained,
        &checked,
        451,
        &String::from_utf8_lossy(&logs["verify"]),
    );
    // A later run with the same ID never overwrites what was kept.
    std::fs::write(retained.join("report.json"), "kept").unwrap();
    let refused = run("retain", Some(&retain));
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(
        std::fs::read_to_string(retained.join("report.json")).unwrap(),
        "kept"
    );
    assert_eq!(std::fs::read_dir(&retain).unwrap().count(), 1);

    // The check job hands the publisher what it checked, byte for byte.
    for (name, file) in [
        ("policy", "policy.json"),
        ("report", "report.json"),
        ("patch", "aw-agent-run-451.patch"),
    ] {
        assert_eq!(
            STANDARD.decode(&written["verify"][name]).unwrap(),
            std::fs::read(checked.join(file)).unwrap(),
            "{name}"
        );
    }

    // The publisher sends its tokens to the issuing Forgejo alone, never
    // to the clone address, which bounds may admit over plain HTTP.
    let clone = Loopback::serve(None);
    let issuer = Loopback::serve(Some((
        "application/json",
        Arc::from(br#"{"value":"inert-marker"}"#.as_slice()),
    )));
    let internal = "http://forge.internal:3000".to_owned();
    let needed = needs_env(&fixture, "publish", "publish", &written);
    for (server, request, published) in [
        (&internal, &issuer.url, false),
        (&issuer.url, &clone.url, false),
        (&issuer.url, &issuer.url, true),
    ] {
        let publish = temp.path().join("publish");
        std::fs::create_dir(&publish).unwrap();
        install_checkout_binary(&fixture, "publish", &publish);
        let mut env = env.to_vec();
        env.extend(borrowed(&needed));
        env.extend([
            ("FORGEJO_URL", clone.url.clone()),
            ("FORGEJO_SERVER_URL", server.clone()),
            (
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                format!("{request}/api/actions/idtoken?api-version=2.0"),
            ),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "inert-request".to_owned()),
            ("AUDIENCE", "inert-audience".to_owned()),
            ("FORGEJO_RUN_NUMBER", "1".to_owned()),
        ]);
        let before = issuer.stats();
        let (output, _) = run_step(&fixture, "publish", "publish", &publish, &env);
        let after = issuer.stats();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Past the gate, apply fails on the mock's answers.
        assert!(!output.status.success(), "{server} {request}: {stdout}");
        assert_eq!(
            stdout.contains("::error::Publishing needs"),
            !published,
            "{server} {request}: {stdout}"
        );
        if published {
            assert!(after.gets > before.gets);
        } else {
            assert_eq!(after.connections, before.connections);
        }
        std::fs::remove_dir_all(&publish).unwrap();
    }
    assert_eq!(clone.stats().connections, 0);
}

const HTTP_FIXTURE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
struct LoopbackStats {
    connections: usize,
    gets: usize,
}

enum LoopbackRequest {
    Stats(Sender<LoopbackStats>),
    Stop,
}

/// A loopback fixture that counts complete GET headers and owns its worker.
struct Loopback {
    url: String,
    request: Sender<LoopbackRequest>,
    worker: Option<JoinHandle<()>>,
}

impl Loopback {
    fn serve(answer: Option<(&'static str, Arc<[u8]>)>) -> Self {
        Self::start(move |_, stream| {
            if let Some((content_type, body)) = &answer {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .and_then(|()| stream.write_all(body));
            }
        })
    }

    /// Calls `reply` only for complete GETs, with a zero-based request index.
    fn start(reply: impl Fn(usize, &mut TcpStream) + Send + 'static) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        let (request, requests) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut stats = LoopbackStats::default();
            loop {
                let snapshot = match requests.recv_timeout(Duration::from_millis(10)) {
                    Ok(LoopbackRequest::Stats(snapshot)) => Some(snapshot),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Ok(LoopbackRequest::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                // Drain after receiving the request: even a client that has
                // already exited can still have a connection queued here.
                loop {
                    match socket.accept() {
                        Ok((mut stream, _)) => {
                            stats.connections += 1;
                            if complete_get(&mut stream) {
                                let index = stats.gets;
                                stats.gets += 1;
                                stream
                                    .set_write_timeout(Some(HTTP_FIXTURE_TIMEOUT))
                                    .unwrap();
                                reply(index, &mut stream);
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("loopback accept: {err}"),
                    }
                }
                if let Some(snapshot) = snapshot {
                    let _ = snapshot.send(stats);
                }
            }
        });
        Self {
            url,
            request,
            worker: Some(worker),
        }
    }

    fn stats(&self) -> LoopbackStats {
        let (send, receive) = mpsc::channel();
        self.request.send(LoopbackRequest::Stats(send)).unwrap();
        receive.recv().unwrap()
    }

    fn gets(&self) -> usize {
        self.stats().gets
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        let _ = self.request.send(LoopbackRequest::Stop);
        let result = self.worker.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

fn complete_get(stream: &mut TcpStream) -> bool {
    let deadline = Instant::now() + HTTP_FIXTURE_TIMEOUT;
    let mut request = [0; 8192];
    let mut len = 0;
    while len < request.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(remaining)).unwrap();
        match stream.read(&mut request[len..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => len += n,
        }
        let request = &request[..len];
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            let line_end = request.windows(2).position(|w| w == b"\r\n").unwrap();
            let line = &request[..line_end];
            let mut fields = line.split(|&b| b == b' ');
            return fields.next() == Some(b"GET")
                && fields.next().is_some_and(|target| !target.is_empty())
                && matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1"))
                && fields.next().is_none();
        }
    }
    false
}

const RELEASE_CONTENT_TYPE: &str = "application/octet-stream";

fn fetch_mirror(
    mut curl: Command,
    url: &str,
    max_bytes: &str,
    timeout: &str,
    digest: &str,
) -> Arc<[u8]> {
    // curl discards a failed attempt's bytes in an output file, but cannot
    // rewind captured stdout before retrying.
    let download = tempfile::NamedTempFile::new().unwrap();
    let output = curl
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--max-time",
            timeout,
            "--max-filesize",
            max_bytes,
            "--output",
        ])
        .arg(download.path())
        .args(["--", url])
        .output()
        .unwrap();
    assert_success("fetch pinned release for loopback mirror", &output);
    let bytes = std::fs::read(download.path()).unwrap();
    assert_eq!(sha256_hex(&bytes), digest, "release digest for {url}");
    bytes.into()
}

#[test]
fn stock_mirror_discards_partial_download_on_retry() {
    const HEADERS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
    let origin = Loopback::start(move |attempt, stream| {
        stream.write_all(HEADERS).unwrap();
        if attempt == 0 {
            stream.write_all(b"ab").unwrap();
            // Keep the partial 200 open until curl times out and retries.
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        } else {
            stream.write_all(b"abcd").unwrap();
        }
    });
    let mut curl = Command::new("curl");
    curl.args(["-q", "--noproxy", "*"]);
    let bytes = fetch_mirror(curl, &origin.url, "4", "1", &sha256_hex(b"abcd"));
    assert_eq!(&*bytes, b"abcd");
    assert_eq!(origin.gets(), 2);
}

#[test]
fn stock_mirror_counts_only_complete_gets_and_releases_socket() {
    let mirror = Loopback::serve(Some((RELEASE_CONTENT_TYPE, Arc::from(b"test".as_slice()))));
    let addr = mirror.url.strip_prefix("http://").unwrap().to_owned();
    // Don't wait for an HTTP response or EOF before taking the snapshot.
    drop(TcpStream::connect(&addr).unwrap());
    let stats = mirror.stats();
    assert_eq!(stats.connections, 1);
    assert_eq!(stats.gets, 0);
    for (request, count) in [
        ("GET / HTTP/1.1\r\n", 0),
        ("HEAD / HTTP/1.1\r\n\r\n", 0),
        ("GET / HTTP/1.1\rX\r\n\r\n", 0),
        ("GET / HTTP/1.1\r\n\r\n", 1),
    ] {
        let mut stream = TcpStream::connect(&addr).unwrap();
        stream.set_read_timeout(Some(HTTP_FIXTURE_TIMEOUT)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert_eq!(mirror.gets(), count, "{request:?}");
        assert_eq!(response.ends_with(b"test"), count == 1, "{request:?}");
    }
    drop(mirror);
    assert!(TcpStream::connect(&addr).is_err());
}

/// A mirror serving a script that records execution independently of runner logs.
struct WrongRelease {
    script: String,
    mirror: Loopback,
    marker: Loopback,
}

impl WrongRelease {
    fn new() -> Self {
        let marker = Loopback::serve(Some((RELEASE_CONTENT_TYPE, Arc::from([]))));
        let script = format!(
            "#!/bin/sh\nexec curl -fsS --noproxy '*' --max-time 5 -o /dev/null -- '{}'\n",
            marker.url
        );
        let mirror = Loopback::serve(Some((RELEASE_CONTENT_TYPE, Arc::from(script.as_bytes()))));
        Self {
            script,
            mirror,
            marker,
        }
    }
}

/// One user's way in to the API.
enum Auth<'a> {
    Basic(&'a str),
    Token(&'a str),
}

struct Forge {
    server: String,
    container: String,
    http: ureq::Agent,
}

impl Forge {
    /// Runs the server's own CLI with ARGS, as its user, not root.
    fn cli(&self, args: &[&str]) -> Output {
        Command::new("docker")
            .args(["exec", "--user", "git", &self.container, "forgejo"])
            .args(args)
            .output()
            .unwrap()
    }

    /// Sends METHOD to PATH under the API, with BODY, and returns the
    /// status and the JSON answer.
    fn call(&self, auth: &Auth, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let url = format!("{}/api/v1{path}", self.server);
        let authorization = match auth {
            Auth::Basic(user) => format!("Basic {}", STANDARD.encode(format!("{user}:{PASSWORD}"))),
            Auth::Token(token) => format!("token {token}"),
        };
        let response = match (method, body) {
            ("GET", None) => self
                .http
                .get(&url)
                .header("authorization", &authorization)
                .call(),
            ("PUT", Some(body)) => self
                .http
                .put(&url)
                .header("authorization", &authorization)
                .header("content-type", "application/json")
                .send(body.to_string().as_bytes()),
            ("POST", Some(body)) => self
                .http
                .post(&url)
                .header("authorization", &authorization)
                .header("content-type", "application/json")
                .send(body.to_string().as_bytes()),
            ("PATCH", Some(body)) => self
                .http
                .patch(&url)
                .header("authorization", &authorization)
                .header("content-type", "application/json")
                .send(body.to_string().as_bytes()),
            _ => panic!("{method} {path} with {body:?}"),
        };
        let mut response = response.unwrap_or_else(|err| panic!("{method} {path}: {err}"));
        let status = response.status().as_u16();
        let text = response.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    fn get(&self, auth: &Auth, path: &str) -> Value {
        let (status, answer) = self.call(auth, "GET", path, None);
        assert_eq!(status, 200, "GET {path}: {answer}");
        answer
    }

    fn post(&self, auth: &Auth, path: &str, body: &Value) -> Value {
        let (status, answer) = self.call(auth, "POST", path, Some(body));
        assert!(
            (200..300).contains(&status),
            "POST {path}: {status} {answer}"
        );
        answer
    }
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// The LTS server, answering, with its admin made.
fn forge() -> Forge {
    forge_at(SERVER_VAR, CONTAINER_VAR)
}

/// The server at the address in SERVER, running in the container named in
/// CONTAINER, answering, with its admin made.
fn forge_at(server: &str, container: &str) -> Forge {
    let server = var(server).trim_end_matches('/').to_owned();
    let container = var(container);
    let http = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let forge = Forge {
        server,
        container,
        http,
    };
    let start = Instant::now();
    loop {
        let healthy = forge
            .http
            .get(format!("{}/api/healthz", forge.server))
            .call()
            .is_ok_and(|response| response.status().is_success());
        if healthy {
            break;
        }
        assert!(
            start.elapsed() < STARTUP,
            "{} does not answer",
            forge.server
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    // The API makes no first admin; the server's own CLI does.
    let output = forge.cli(&[
        "admin",
        "user",
        "create",
        "--admin",
        "--username",
        ADMIN,
        "--password",
        PASSWORD,
        "--email",
        "admin@example.org",
        "--must-change-password=false",
    ]);
    assert_success("forgejo admin user create", &output);
    forge
}

/// The bounds' outputs for a comment and a pull request.
const PUBLISHING: &str = r#"
create_pull_request = { max = 1 }
add_comment = { max = 1 }
"#;

/// The labels' bounds: `status/protected` blocked, and the label named
/// as `bug`'s ID not allowed.
const LABELLING: &str = r#"
add_labels = { max = 2, allowed = ["bug", "Docs", "docs", "status/triaged"], blocked = ["status/protected"] }
remove_labels = { max = 2, allowed = ["bug", "area/apply"], blocked = ["status/protected"] }
"#;

/// What `policy` writes in DIR as NAME for this server's target, from
/// bounds that name the bot's fork and allow OUTPUTS.
fn policy(forge: &Forge, dir: &Path, name: &str, outputs: &str) -> PathBuf {
    policy_at(&forge.server, dir, name, outputs)
}

/// [`policy`] for the target at SERVER, whose bounds have `allow_http`
/// only for an `http://` SERVER.
fn policy_at(server: &str, dir: &Path, name: &str, outputs: &str) -> PathBuf {
    let (authority, allow_http) = match server.strip_prefix("http://") {
        Some(authority) => (authority, format!("allow_http = [\"{authority}\"]")),
        None => (server.strip_prefix("https://").unwrap(), String::new()),
    };
    let bounds = format!(
        r#"
hosts = ["{authority}"]
{allow_http}
repos = ["{ADMIN}/{NAME}"]
bases = ["main"]
max_outputs = 2
max_patch_bytes = 65536
max_patch_files = 10

[forgejo]
push_repo = "{BOT}/{NAME}"

[forgejo.outputs]
{outputs}"#
    );
    let allow = dir.join(format!("{name}.toml"));
    std::fs::write(&allow, bounds).unwrap();
    let types: Vec<&str> = outputs
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .map(|(output, _)| output)
        .collect();
    let output = Command::new(BIN)
        .arg("policy")
        .arg("--allow")
        .arg(&allow)
        .args(["--repo", &format!("{ADMIN}/{NAME}")])
        .args(["--clone-url", &format!("{server}/{ADMIN}/{NAME}")])
        .args(["--base", "main", "--kind", "branch"])
        .args(["--outputs", &types.join(",")])
        .args(["--max-outputs", "max"])
        .output()
        .unwrap();
    assert_success("agentic-job policy", &output);
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, &output.stdout).unwrap();
    path
}

/// An HTTPS front for the forge on loopback, whose certificate only the
/// file `ca` makes git trust: the service itself speaks plain HTTP.
struct Https {
    url: String,
    ca: PathBuf,
    /// Relays connections until it is dropped.
    _runtime: tokio::runtime::Runtime,
}

fn https_front(forge: &Forge, dir: &Path) -> Https {
    use tokio_rustls::rustls::{self, pki_types};
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let ca = dir.join("front.pem");
    std::fs::write(&ca, key.cert.pem()).unwrap();
    let private = pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![key.cert.der().clone()], private.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let upstream = forge.server.strip_prefix("http://").unwrap().to_owned();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    runtime.spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (acceptor, upstream) = (acceptor.clone(), upstream.clone());
            tokio::spawn(async move {
                let (Ok(mut client), Ok(mut server)) = (
                    acceptor.accept(client).await,
                    tokio::net::TcpStream::connect(&upstream).await,
                ) else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    Https {
        url,
        ca,
        _runtime: runtime,
    }
}

/// The target's clone as `run` makes it, over HTTPS from bounds without
/// `allow_http`: the path a forge with a TLS name takes, which the
/// plain-HTTP service alone does not exercise. It must start at BASE.
fn https_clone(forge: &Forge, dir: &Path, base: &str) {
    let front = https_front(forge, dir);
    let path = policy_at(&front.url, dir, "https", PUBLISHING);
    let policy: agentic_job::policy::Policy =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(policy.allow_http.is_empty(), "{:?}", policy.allow_http);
    let checkout = dir.join("https-clone");
    let args = agentic_job::run::clone::target_clone_args(&policy, checkout.to_str().unwrap(), &[])
        .unwrap();
    assert!(args.contains(&"protocol.https.allow=always".to_owned()));
    assert!(!args.iter().any(|arg| arg.starts_with("protocol.http.")));
    let mut command = Command::new(&args[0]);
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    let output = command
        .args(&args[1..])
        .env("GIT_SSL_CAINFO", &front.ca)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert_success("git clone over https", &output);
    let head = Command::new("git")
        .arg("-C")
        .arg(&checkout)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert_success("git rev-parse", &head);
    assert_eq!(String::from_utf8(head.stdout).unwrap().trim(), base);
}

/// A checked upload in DIR, as check's job leaves it: a comment, and a
/// pull request on BRANCH adding FILE on BASE, each mentioning the admin.
fn checked(dir: &Path, base: &str, branch: &str, file: &str) {
    support::checked(dir, base, branch, file, &format!("@{ADMIN}"));
}

/// The names of the labels of issue 1 of REPO, sorted.
fn labels(forge: &Forge, auth: &Auth, repo: &str) -> Vec<String> {
    let answer = forge.get(auth, &format!("/repos/{repo}/issues/1/labels"));
    let mut names: Vec<String> = answer
        .as_array()
        .unwrap()
        .iter()
        .map(|label| label["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

/// Runs apply as a caller's job does, without a proxy git would send the
/// loopback server's traffic to.
fn apply(forge: &Forge, policy: &Path, checked: &Path, token: &str) -> Output {
    apply_to(forge, policy, checked, token, 1)
}

fn apply_to(forge: &Forge, policy: &Path, checked: &Path, token: &str, number: u64) -> Output {
    let mut command = Command::new(BIN);
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    command
        .args(["apply", "--forge", "forgejo", "--server", &forge.server])
        .args(["--repo", &format!("{ADMIN}/{NAME}")])
        .arg("--policy")
        .arg(policy)
        .arg("--checked")
        .arg(checked)
        .args([
            "--comment-target",
            &number.to_string(),
            "--run-url",
            RUN_URL,
        ])
        .args(["--push-repo", &format!("{BOT}/{NAME}")])
        .env("FORGEJO_TOKEN", token)
        .output()
        .unwrap()
}

/// Push fixture commits with the same scoped token apply uses.
fn git(dir: &Path, token: &str, args: &[&str]) {
    support::git(dir, BOT, token, args);
}

/// Exercise diff positions and the pending-review guard on the real API.
fn inline_reviews(forge: &Forge, dir: &Path, token: &str, footer: &str, neutralized: &str) {
    let bot = Auth::Token(token);
    let target = format!("{ADMIN}/{NAME}");
    let checkout = dir.join("inline-checkout");
    git(
        dir,
        token,
        &[
            "clone",
            &format!("{}/{target}.git", forge.server),
            "inline-checkout",
        ],
    );
    std::fs::write(checkout.join("inline.txt"), "before\ncontext\n").unwrap();
    git(&checkout, token, &["add", "inline.txt"]);
    git(&checkout, token, &["commit", "-m", "Seed inline fixture"]);
    git(&checkout, token, &["push", "origin", "main"]);
    git(&checkout, token, &["checkout", "-b", "inline-review"]);
    std::fs::write(checkout.join("inline.txt"), "after\ncontext\n").unwrap();
    git(
        &checkout,
        token,
        &["commit", "-am", "Change inline fixture"],
    );
    git(&checkout, token, &["push", "origin", "inline-review"]);
    // The admin opens it so the apply identity is a reviewer, not the author.
    let pull = forge.post(
        &Auth::Basic(ADMIN),
        &format!("/repos/{target}/pulls"),
        &json!({"title": "Inline fixture", "head": "inline-review", "base": "main"}),
    );
    let number = pull["number"].as_u64().unwrap();
    let head = pull["head"]["sha"].as_str().unwrap();
    let base = pull["base"]["sha"].as_str().unwrap();
    assert_ne!(base, head);
    assert_eq!(pull["merge_base"], base);
    let commits = Command::new("git")
        .current_dir(&checkout)
        .args(["rev-parse", "main", "inline-review"])
        .output()
        .unwrap();
    assert_success("git rev-parse fixture commits", &commits);
    assert_eq!(
        String::from_utf8(commits.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [base, head]
    );
    let reviews_path = format!("/repos/{target}/pulls/{number}/reviews");
    let publishing = policy(
        forge,
        dir,
        "inline",
        "add_comment = { max = 1 }\ncreate_pull_request_review_comment = { max = 1 }\n",
    );
    let publish = |name: &str, head: &str, side: &str, line: u64, earlier_comment: bool| {
        let checked = dir.join(name);
        let mut items = Vec::new();
        if earlier_comment {
            items.push(json!({"type": "add_comment", "body": "Must not appear."}));
        }
        items.push(json!({
            "type": "create_pull_request_review_comment", "repo": target,
            "pull_request_number": number, "path": "inline.txt", "side": side,
            "line": line, "body": format!("{side} finding, @{ADMIN}.")
        }));
        checked_items(&checked, &items);
        let report_path = checked.join("report.json");
        let mut report: Value =
            serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        report["inline_target"] = json!({"repo": target, "number": number, "head": head});
        std::fs::write(report_path, report.to_string()).unwrap();
        apply_to(forge, &publishing, &checked, token, number)
    };
    for (index, side) in ["RIGHT", "LEFT"].into_iter().enumerate() {
        let before = forge.get(&bot, &reviews_path);
        let output = publish(side, head, side, 1, false);
        assert_success("agentic-job apply inline", &output);
        let checked: Value =
            serde_json::from_slice(&std::fs::read(dir.join(side).join("report.json")).unwrap())
                .unwrap();
        let current = forge.get(&bot, &format!("/repos/{target}/pulls/{number}"));
        assert_eq!(current["head"]["sha"], head);
        assert_eq!(
            checked["inline_target"],
            json!({"repo": target, "number": number, "head": current["head"]["sha"]})
        );
        let reviews = forge.get(&bot, &reviews_path);
        let reviews = reviews.as_array().unwrap();
        assert_eq!(reviews.len(), index + 1);
        let review = reviews
            .iter()
            .find(|review| {
                !before
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|old| old["id"] == review["id"])
            })
            .unwrap();
        assert_eq!(review["state"], "COMMENT");
        assert_eq!(review["user"]["login"], BOT);
        // The submitted review binds the checked current head on BOTH sides,
        // independently of the blame-based commit returned for its comment.
        assert_eq!(review["commit_id"], head);
        let comments = forge.get(&bot, &format!("{reviews_path}/{}/comments", review["id"]));
        let [comment] = comments.as_array().unwrap().as_slice() else {
            panic!("{comments}")
        };
        assert_eq!(comment["path"], "inline.txt");
        assert_eq!(comment["pull_request_review_id"], review["id"]);
        // Observed on CI's pinned Forgejo v15.0.11: RIGHT added line ->
        // head, position=1/original_position=0; LEFT deleted line -> base,
        // position=0/original_position=1. services/pull/review.go's
        // CreateCodeCommentKnownReviewID uses LineBlame/ReverseLineBlame;
        // services/convert/pull_review.go exports CommitSHA and signed Line.
        // These equal head/base for THIS one-change fixture, not all PRs.
        // https://codeberg.org/forgejo/forgejo/src/tag/v15.0.11/services/pull/review.go
        assert_eq!(
            comment["commit_id"],
            if side == "RIGHT" { head } else { base }
        );
        assert_eq!(comment["position"], if side == "RIGHT" { 1 } else { 0 });
        assert_eq!(
            comment["original_position"],
            if side == "LEFT" { 1 } else { 0 }
        );
        assert_eq!(
            comment["body"],
            format!("{side} finding, {neutralized}.{footer}")
        );
    }

    // An earlier valid operation must not write when inline preflight refuses.
    // Snapshot review comments too: a pending review must remain unpublished.
    let snapshot = || {
        let reviews = forge.get(&bot, &reviews_path);
        let comments: Vec<_> = reviews
            .as_array()
            .unwrap()
            .iter()
            .map(|review| forge.get(&bot, &format!("{reviews_path}/{}/comments", review["id"])))
            .collect();
        let issue_comments = forge.get(&bot, &format!("/repos/{target}/issues/{number}/comments"));
        (reviews, comments, issue_comments)
    };
    let refuse = |name: &str, head: &str, line: u64, message: &str| {
        let before = snapshot();
        let output = publish(name, head, "RIGHT", line, true);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{output:?}"
        );
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(snapshot(), before);
    };
    refuse("outside-diff", head, 100, "line is outside the diff");

    std::fs::write(checkout.join("inline.txt"), "new head\ncontext\n").unwrap();
    git(&checkout, token, &["commit", "-am", "Move inline head"]);
    git(&checkout, token, &["push", "origin", "inline-review"]);
    // PR synchronization after a push is asynchronous, and Forgejo marks the
    // earlier reviews stale only after moving the head (services/pull/pull.go,
    // ValidatePullRequest): wait for both, or a later snapshot sees the flip.
    let start = Instant::now();
    let current = loop {
        let current = forge.get(&bot, &format!("/repos/{target}/pulls/{number}"));
        let reviews = forge.get(&bot, &reviews_path);
        if current["head"]["sha"] != head
            && reviews
                .as_array()
                .unwrap()
                .iter()
                .all(|review| review["stale"] == true)
        {
            break current;
        }
        assert!(
            start.elapsed() < STARTUP,
            "PR head did not move, or its reviews did not go stale, after push"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    refuse("stale-inline", head, 1, "head is stale");
    let head = current["head"]["sha"].as_str().unwrap();
    let pending = forge.post(
        &bot,
        &reviews_path,
        &json!({"event": "PENDING", "body": "Unchecked draft review.", "commit_id": head, "comments": [{
            "path": "inline.txt", "new_position": 1, "old_position": 0,
            "body": "Unchecked draft must stay pending."
        }]}),
    );
    assert_eq!(pending["state"], "PENDING");
    assert_eq!(pending["user"]["login"], BOT);
    refuse(
        "pending-inline",
        head,
        1,
        "pending review by the apply identity",
    );
}

/// The names of REPO's branches.
fn branches(forge: &Forge, auth: &Auth, repo: &str) -> Vec<String> {
    let answer = forge.get(auth, &format!("/repos/{repo}/branches"));
    let mut names: Vec<String> = answer
        .as_array()
        .unwrap()
        .iter()
        .map(|branch| branch["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

/// Execute the trial's produce and check scripts outside Actions, where
/// the producer reads the base and the checker refuses what bounds do.
fn scripted_dispatch(forge: &Forge, dir: &Path) {
    let target = format!("{ADMIN}/{NAME}");
    let doc = dispatch(&dispatch_source());
    // Each job has a temporary directory of its own.
    let temp = dir.join("produce");
    let check = dir.join("check");
    std::fs::create_dir(&temp).unwrap();
    install_checkout_binary(&doc, "produce", &temp);

    let caller = [
        ("FORGEJO_URL", forge.server.clone()),
        (
            "AGENT_BOUNDS",
            dir.join("publishing.toml").to_str().unwrap().to_owned(),
        ),
        ("TARGET_REPO", target.clone()),
        ("TARGET_BASE", "main".to_owned()),
        ("FORGEJO_RUN_ID", "450".to_owned()),
        ("FORGEJO_REPOSITORY", "example/dispatch".to_owned()),
    ];
    let with = |extra: &[(&str, String)]| -> Vec<(String, String)> {
        caller
            .iter()
            .chain(extra)
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    };
    let run_with = |id: &str, inherited: &[(&str, String)]| {
        run_step(&doc, "produce", id, &temp, &borrowed(&with(inherited)))
    };
    let run = |id: &str| run_with(id, &[]).0;
    // The check job, given the hand-off HANDBACK.
    let verify = |handback: &Outputs| {
        std::fs::create_dir(&check).unwrap();
        install_checkout_binary(&doc, "check", &check);
        let written = HashMap::from([("produce".to_owned(), handback.clone())]);
        let needed = needs_env(&doc, "check", "verify", &written);
        let env = with(&borrowed(&needed));
        run_step(&doc, "check", "verify", &check, &borrowed(&env))
    };

    let edit = |name: &str, change: Value| {
        let (status, answer) = forge.call(
            &Auth::Basic(ADMIN),
            "PATCH",
            &format!("/repos/{ADMIN}/{name}"),
            Some(&change),
        );
        assert_eq!(status, 200, "edit {name} with {change}: {answer}");
    };

    // The base lookup is anonymous: a private target is refused even when
    // the runner's Git configuration, netrc (by `HOME` or `NETRC`) or
    // askpass holds a credential for it.
    let header = format!(
        "Authorization: Basic {}",
        STANDARD.encode(format!("{ADMIN}:{PASSWORD}"))
    );
    let creds = dir.join("creds");
    let config_home = creds.join("config-home");
    let xdg_home = creds.join("xdg-home");
    let netrc_home = creds.join("netrc-home");
    let repo = creds.join("repo");
    for path in [&config_home, &xdg_home.join("git"), &netrc_home, &repo] {
        std::fs::create_dir_all(path).unwrap();
    }
    let gitconfig = config_home.join(".gitconfig");
    std::fs::write(&gitconfig, format!("[http]\n\textraHeader = {header}\n")).unwrap();
    std::fs::copy(&gitconfig, xdg_home.join("git/config")).unwrap();
    let askpass = creds.join("askpass");
    std::fs::write(
        &askpass,
        format!(
            "#!/bin/sh\ncase \"$1\" in Username*) echo {ADMIN} ;; *) echo {PASSWORD} ;; esac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
    let host = forge.server.strip_prefix("http://").unwrap();
    let host = host.split(':').next().unwrap();
    std::fs::write(
        netrc_home.join(".netrc"),
        format!("machine {host} login {ADMIN} password {PASSWORD}\n"),
    )
    .unwrap();
    for args in [
        &["init", "--quiet"][..],
        &["config", "http.extraHeader", &header],
    ] {
        let output = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_success("git init", &output);
    }
    let path = |path: &Path| path.to_str().unwrap().to_owned();
    let inherited: [(&str, Vec<(&str, String)>); 9] = [
        ("global", vec![("HOME", path(&config_home))]),
        ("xdg", vec![("XDG_CONFIG_HOME", path(&xdg_home))]),
        ("askpass", vec![("GIT_ASKPASS", path(&askpass))]),
        ("system", vec![("GIT_CONFIG_SYSTEM", path(&gitconfig))]),
        ("repository", vec![("GIT_DIR", path(&repo.join(".git")))]),
        (
            "environment",
            vec![
                ("GIT_CONFIG_COUNT", "1".to_owned()),
                ("GIT_CONFIG_KEY_0", "http.extraHeader".to_owned()),
                ("GIT_CONFIG_VALUE_0", header.clone()),
            ],
        ),
        (
            "parameters",
            vec![(
                "GIT_CONFIG_PARAMETERS",
                format!("'http.extraheader'='{header}'"),
            )],
        ),
        ("netrc", vec![("HOME", path(&netrc_home))]),
        (
            "netrc-path",
            vec![("NETRC", path(&netrc_home.join(".netrc")))],
        ),
    ];
    let clone_url = format!("{}/{target}", forge.server);
    edit(NAME, json!({"private": true}));
    for (case, env) in &inherited {
        // The credential works where the lookup does not shed it.
        let mut git = Command::new("git");
        for name in PROXY_VARS {
            git.env_remove(name);
        }
        let reachable = git
            .args([
                "ls-remote",
                "--exit-code",
                "--",
                &clone_url,
                "refs/heads/main",
            ])
            .current_dir(&creds)
            .env("GIT_TERMINAL_PROMPT", "0")
            .envs(env.iter().map(|(name, value)| (name, value)))
            .output()
            .unwrap();
        assert_success(&format!("{case} credential"), &reachable);
        let refused = run_with("produce", env).0;
        assert!(!refused.status.success(), "{case}: {refused:?}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("terminal prompts disabled"),
            "{case}: {stderr}"
        );
        assert!(!temp.join("handback").exists(), "{case}: {refused:?}");
    }
    edit(NAME, json!({"private": false}));

    // A renamed target redirects from the name the bounds allow; the
    // producer must not read the new name's base through it.
    edit(NAME, json!({"name": "renamed"}));
    let redirected = run("produce");
    edit("renamed", json!({"name": NAME}));
    assert!(!redirected.status.success(), "{redirected:?}");
    // Git's own refusal, not the separation check or a missing repository.
    let stderr = String::from_utf8_lossy(&redirected.stderr);
    assert!(
        stderr.contains("The requested URL returned error: 30"),
        "{stderr}"
    );
    assert!(temp.join("policy.json").exists(), "{redirected:?}");
    assert!(!temp.join("handback").exists(), "{redirected:?}");

    // Bounds held to the pin the runner's configuration sets.
    let digest = sha256_hex(&std::fs::read(dir.join("publishing.toml")).unwrap());
    let pinned = [("AGENT_BOUNDS_SHA256", digest)];
    // A pin set but empty is refused, not dropped.
    for (pin, refusal) in [
        ("0".repeat(64), "not the pinned"),
        (String::new(), "lowercase hex"),
    ] {
        let refused = run_with("produce", &[("AGENT_BOUNDS_SHA256", pin)]).0;
        assert!(!refused.status.success(), "{refused:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains(refusal),
            "{refused:?}"
        );
        assert!(!temp.join("handback").exists(), "{refused:?}");
    }
    let (produced, handback) = run_with("produce", &pinned);
    assert_success("Forgejo producer", &produced);

    let original = STANDARD.decode(&handback["patch"]).unwrap();
    assert_eq!(
        original,
        std::fs::read(temp.join("handback/aw-agent-run-450.patch")).unwrap()
    );
    let mut oversized = original.clone();
    oversized.extend(std::iter::repeat_n(b'x', 65536));
    let mut tampered = handback.clone();
    tampered.insert("patch".to_owned(), STANDARD.encode(oversized));
    let (refused, sent) = verify(&tampered);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(sent.is_empty(), "{sent:?}");
    let checked = check.join("checked");
    let report: Value =
        serde_json::from_slice(&std::fs::read(checked.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], false, "{report}");
    assert!(!checked.join("aw-agent-run-450.patch").exists());
    std::fs::remove_dir_all(&check).unwrap();

    let (checked_ok, sent) = verify(&handback);
    assert_success("Forgejo check", &checked_ok);
    let policy: Value = serde_json::from_slice(&STANDARD.decode(&sent["policy"]).unwrap()).unwrap();
    assert_eq!(policy["push_repo"], format!("{BOT}/{NAME}"), "{policy}");
    let report: Value =
        serde_json::from_slice(&std::fs::read(checked.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    // Outside Actions no draft is opened, so the checked request is what
    // the publish job would publish.
    assert_eq!(
        report["items"],
        json!([{
            "type": "create_pull_request",
            "branch": "agent-run-450",
            "title": "Exercise the Forgejo caller",
            "body": "Deterministic publishing trial.",
            "draft": true,
        }]),
        "{report}"
    );
    assert_eq!(
        std::fs::read(checked.join("aw-agent-run-450.patch")).unwrap(),
        original
    );
    assert!(!checked.join("outputs.jsonl").exists());
}

/// How long the dispatched Docker trial has to finish, its image already built.
const TRIAL_RUN: Duration = Duration::from_secs(240);

/// Ubuntu 26.04, as CI's host, so the checkout's `agentic-job` runs in it.
const TRIAL_BASE_IMAGE: &str = "docker.io/library/ubuntu@sha256:0d5255be560e2d2ddcfbfda88549e9e815ef29e7cd7fc62183d5709e6e2963c6";

const TRIAL_IMAGE: &str = "agentic-job-trial:test";

/// Where the job image holds the bounds, as docs/dispatch.md has it.
const TRIAL_BOUNDS: &str = "/etc/agentic-job/bounds.toml";

const TRIAL_RETAIN: &str = "/retained";

/// Save a reference before the shipped retain step, and let the host test
/// read and clean up the files created by the root user in the job image.
fn retention_dispatch_source(source: &str) -> String {
    let mut doc = dispatch(source);
    let steps = doc["jobs"]["check"]["steps"].as_mut_vec().unwrap();
    let verify = step_index(steps, "verify");
    let verify = &mut steps[verify]["run"];
    // Inflate the incoming patch rather than splicing into the shipped script.
    *verify = Yaml::String(format!(
        r#"if [[ "$TRIAL_REFUSE_PATCH" == true ]]; then
  HANDBACK_PATCH=$( {{ base64 -d <<< "$HANDBACK_PATCH" && head -c 65536 /dev/zero; }} | base64 -w0 )
fi
{}"#,
        verify.as_str().unwrap()
    ));
    let retain = step_index(steps, "retain");
    steps.insert(
        retain,
        dispatch(
            r#"name: Save staged reference for the test
id: reference
shell: bash
run: |
  staged="$AGENT_RETAIN_DIR/staged-$FORGEJO_RUN_ID"
  mkdir -- "$staged"
  cp -- "$RUNNER_TEMP/checked/report.json" "$RUNNER_TEMP/checked/aw-agent-run-$FORGEJO_RUN_ID.patch" "$staged/"
"#,
        ),
    );
    steps.insert(
        retain + 2,
        dispatch(
            r#"name: Give the test host access to the evidence
shell: bash
run: |
  chown -R --reference="$AGENT_RETAIN_DIR" -- "$AGENT_RETAIN_DIR/staged-$FORGEJO_RUN_ID" "$AGENT_RETAIN_DIR/run-$FORGEJO_RUN_ID"
"#,
        ),
    );
    let mut workflow = String::new();
    YamlEmitter::new(&mut workflow).dump(&doc).unwrap();
    workflow
}

fn assert_retained_trial(kept: &Path, staged: &Path, run: u64, log: &str) {
    let patch = format!("aw-agent-run-{run}.patch");
    let mut names: Vec<_> = std::fs::read_dir(kept)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [patch.as_str(), "report.json"]);
    for name in &names {
        assert!(
            std::fs::read(kept.join(name)).unwrap() == std::fs::read(staged.join(name)).unwrap(),
            "retained {name} differs from the staged file"
        );
    }
    let digest = sha256_hex(&std::fs::read(kept.join(&patch)).unwrap());
    let summary = format!("- patch `{patch}` digest: sha256:{digest}");
    // Forgejo can prepend a timestamp.
    assert!(
        log.lines().any(|line| line.trim_end().ends_with(&summary)),
        "retained patch digest does not match the check log"
    );
}

fn wait_for_trial_teardown(socket: &DockerSocket, label: &str) {
    let start = Instant::now();
    loop {
        let mut docker = Command::new("docker");
        socket.configure(&mut docker);
        let output = docker
            .args(["ps", "-aq", "--filter", &format!("label={label}")])
            .output()
            .unwrap();
        assert_success("list remaining trial containers", &output);
        if output.stdout.is_empty() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "trial containers were not removed"
        );
        thread::sleep(Duration::from_secs(1));
    }
}

/// The stock trial needs a local daemon for the jobs' loopback networking.
struct DockerSocket(String);

impl DockerSocket {
    fn selected(docker: &mut Command) -> Self {
        // Let the CLI resolve DOCKER_CONTEXT, DOCKER_HOST and the active context.
        let output = docker
            .args([
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
            ])
            .output()
            .unwrap();
        assert_success("inspect selected Docker context", &output);
        let host = String::from_utf8(output.stdout).unwrap();
        let host = host.trim_end_matches(['\r', '\n']);
        assert!(
            host.strip_prefix("unix:///")
                .is_some_and(|path| !path.is_empty()),
            "the stock trial requires a local Unix Docker socket, got {host:?}"
        );
        Self(host.to_owned())
    }

    fn configure(&self, command: &mut Command) {
        command
            .env_remove("DOCKER_CONTEXT")
            .env("DOCKER_HOST", &self.0);
    }

    fn configure_build(&self, command: &mut Command) {
        self.configure(command);
        // The stock tag must land in this daemon, not in a custom builder.
        command.env_remove("BUILDX_BUILDER");
    }
}

#[test]
#[ignore = "requires the Docker CLI, not a daemon; CI's forgejo job runs it"]
fn stock_trial_pins_context_selected_docker_socket() {
    let config = tempfile::tempdir().unwrap();
    let docker = || {
        let mut docker = Command::new("docker");
        docker
            .arg("--config")
            .arg(config.path())
            .env_remove("DOCKER_CONTEXT")
            .env_remove("DOCKER_HOST");
        docker
    };
    let expected = "unix:///tmp/forgejo-stock-test.sock";
    let competing = "unix:///tmp/forgejo-competing-test.sock";
    for (name, socket) in [("stock", expected), ("competing", competing)] {
        let output = docker()
            .args([
                "context",
                "create",
                name,
                "--docker",
                &format!("host={socket}"),
            ])
            .output()
            .unwrap();
        assert_success("create Docker context", &output);
    }

    let output = docker().args(["context", "use", "stock"]).output().unwrap();
    assert_success("activate stock Docker context", &output);
    assert_eq!(DockerSocket::selected(&mut docker()).0, expected);

    let output = docker()
        .args(["context", "use", "competing"])
        .output()
        .unwrap();
    assert_success("activate competing Docker context", &output);
    assert_eq!(DockerSocket::selected(&mut docker()).0, competing);
    let selected = DockerSocket::selected(docker().env("DOCKER_CONTEXT", "stock"));
    assert_eq!(selected.0, expected);

    let mut build = docker();
    build
        .env("DOCKER_CONTEXT", "missing")
        .env("BUILDX_BUILDER", "custom");
    selected.configure_build(&mut build);
    assert_eq!(DockerSocket::selected(&mut build).0, expected);
    assert!(
        build
            .get_envs()
            .any(|(key, value)| key == "BUILDX_BUILDER" && value.is_none())
    );
    let mut runner = Command::new("forgejo-runner");
    selected.configure(runner.env_clear());
    assert!(
        runner
            .get_envs()
            .any(|(key, value)| key == "DOCKER_HOST" && value == Some(expected.as_ref()))
    );
}

fn build_trial_image(
    mut docker: Command,
    dir: &Path,
    bounds: &[u8],
    tag: &str,
    image_binary: bool,
) {
    let image = dir.join("image");
    std::fs::create_dir_all(&image).unwrap();
    std::fs::write(image.join("bounds.toml"), bounds).unwrap();
    let binary = if image_binary {
        std::fs::copy(BIN, image.join("agentic-job")).unwrap();
        "COPY agentic-job /usr/local/bin/agentic-job"
    } else {
        "RUN ! command -v agentic-job"
    };
    std::fs::write(
        image.join("Containerfile"),
        format!(
            "FROM {TRIAL_BASE_IMAGE}\n\
             RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git jq \
             && rm -rf /var/lib/apt/lists/*\n\
             {binary}\n\
             COPY bounds.toml {TRIAL_BOUNDS}\n"
        ),
    )
    .unwrap();
    let output = docker
        .args(["build", "--quiet", "--tag", tag, "--file"])
        .arg(image.join("Containerfile"))
        .arg(&image)
        .output()
        .unwrap();
    assert_success("docker build", &output);
}

/// The trial dispatched through Forgejo Actions to a Docker job container
/// whose image holds the bounds, on a runner whose `runner.envs` pins
/// their digest. A check-only run keeps its evidence past teardown; a bad
/// pin fails at policy and a bad patch fails at check, both without retaining.
fn runner_dispatch(forge: &Forge, dir: &Path) {
    let runner = var(RUNNER_VAR);
    let admin = Auth::Basic(ADMIN);
    let repo = format!("{ADMIN}/{DISPATCH}");
    forge.post(
        &admin,
        "/user/repos",
        &json!({"name": DISPATCH, "auto_init": true, "default_branch": "main"}),
    );
    forge.post(
        &admin,
        &format!("/repos/{repo}/contents/.forgejo/workflows/dispatch.yml"),
        &json!({"content": STANDARD.encode(retention_dispatch_source(&dispatch_source())), "branch": "main"}),
    );
    let trial = dir.join("runner");
    let bounds = std::fs::read(dir.join("publishing.toml")).unwrap();
    let mut docker = Command::new("docker");
    let socket = DockerSocket::selected(&mut Command::new("docker"));
    socket.configure_build(&mut docker);
    build_trial_image(docker, &trial, &bounds, TRIAL_IMAGE, true);
    let retained = trial.join("retained");
    std::fs::create_dir(&retained).unwrap();
    // Forgejo 15 leaves the run waiting on a job whose `runs-on` matches no
    // runner, as with `TRIAL_PUBLISHER` unset, even one its `if` skips:
    // this runner takes publish and skips it, so nothing publishes here.
    for (name, value) in [
        ("TRIAL_SCRIPTED", "true"),
        ("TRIAL_FORGEJO_URL", forge.server.as_str()),
        ("AGENT_BOUNDS", TRIAL_BOUNDS),
        ("TRIAL_RUNNER", r#"["agentic-job"]"#),
        ("TRIAL_PUBLISHER", r#"["agentic-job"]"#),
    ] {
        forge.post(
            &admin,
            &format!("/repos/{repo}/actions/variables/{name}"),
            &json!({"value": value}),
        );
    }
    let registered = forge.post(
        &admin,
        &format!("/repos/{repo}/actions/runners"),
        &json!({"name": "trial"}),
    );
    let digest = sha256_hex(&bounds);
    let pulls = || forge.get(&admin, &format!("/repos/{ADMIN}/{NAME}/pulls?state=all"));
    let refs = || [ADMIN, BOT].map(|owner| branches(forge, &admin, &format!("{owner}/{NAME}")));
    let before = pulls();
    let refs_before = refs();
    let label = format!("agentic-job.trial={}", registered["uuid"].as_str().unwrap());
    let inputs = json!({
        "task": "Exercise check-only retention", "repo": format!("{ADMIN}/{NAME}"),
        "item": "1", "kind": "implement", "pool": "trial", "base": "main",
    });
    for (case, pin, bad_patch) in [
        ("accepted", digest.as_str(), false),
        ("bad-pin", &"0".repeat(64), false),
        ("bad-patch", digest.as_str(), true),
    ] {
        // `docker_host: "-"` keeps the Docker socket out of the job.
        // The runner filters even its own `options` binds through `valid_volumes`.
        let config = trial.join("config.yml");
        std::fs::write(
            &config,
            format!(
                r#"log: {{level: info}}
runner:
  file: {state}
  capacity: 1
  envs:
    AGENT_BOUNDS_SHA256: "{pin}"
    AGENT_RETAIN_DIR: {TRIAL_RETAIN}
    TRIAL_REFUSE_PATCH: "{bad_patch}"
  labels: ["agentic-job:docker://{TRIAL_IMAGE}"]
cache: {{enabled: false}}
container:
  network: host
  docker_host: "-"
  force_pull: false
  valid_volumes: ["{retained}"]
  options: "-v {retained}:{TRIAL_RETAIN} --label {label}"
server:
  connections:
    trial:
      url: {server}/
      uuid: {uuid}
      token: {token}
"#,
                state = trial.join(".runner").display(),
                retained = retained.display(),
                server = forge.server,
                uuid = registered["uuid"].as_str().unwrap(),
                token = registered["token"].as_str().unwrap(),
            ),
        )
        .unwrap();
        let log_path = trial.join(format!("runner-{case}.log"));
        let log = std::fs::File::create(&log_path).unwrap();
        let mut daemon = Command::new(&runner);
        socket.configure(&mut daemon);
        for name in PROXY_VARS {
            daemon.env_remove(name);
        }
        let daemon = Runner {
            child: daemon
                .arg("daemon")
                .arg("--config")
                .arg(&config)
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap(),
            log: log_path,
        };
        let (run, status) = dispatch_run(
            forge,
            std::slice::from_ref(&daemon),
            "dispatch.yml",
            "main",
            &inputs,
            TRIAL_RUN,
        );
        wait_for_trial_teardown(&socket, &label);
        drop(daemon);
        // Forgejo 15 exposes this JSON listing on the web route, which
        // takes the repository run number rather than the internal ID.
        let run_number = run["run_number"].as_u64().unwrap();
        let path = format!("/{repo}/actions/runs/{run_number}/artifacts");
        let (http_status, _, text) = fetch_forgejo_text(forge, &path);
        assert_eq!(http_status, 200, "GET {path}: {text}");
        let artifacts: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(artifacts["artifacts"], json!([]), "{case}: {artifacts}");

        let logs = lts_job_logs(forge, run_number);
        let produced = &logs["produce"];
        let id = run["id"].as_u64().unwrap();
        let kept = retained.join(format!("run-{id}"));
        let staged = retained.join(format!("staged-{id}"));
        let accepted = case == "accepted";
        let expected = if accepted { "success" } else { "failure" };
        assert_eq!(status, expected, "{case}");
        // Produce's `policy` checks the pin first.
        assert_eq!(
            produced.contains("not the pinned"),
            case == "bad-pin",
            "{case}"
        );
        if accepted {
            let checked = &logs["check"];
            assert!(checked.contains("Safe outputs: accepted"));
            assert_retained_trial(&kept, &staged, id, checked);
        } else {
            if bad_patch {
                assert!(logs["check"].contains("Safe outputs: refused"));
            }
            assert!(!kept.exists() && !staged.exists(), "{case} kept evidence");
        }
        // No extra files, including partial retention directories.
        assert_eq!(std::fs::read_dir(&retained).unwrap().count(), 2, "{case}");
    }
    assert!(pulls() == before, "the check-only trial must not publish");
    assert_eq!(refs(), refs_before, "the check-only trial must not push");
}

#[test]
#[ignore = "needs a Forgejo container; CI's forgejo job runs it"]
fn apply_publishes_to_forgejo() {
    let forge = forge();
    let admin = Auth::Basic(ADMIN);
    forge.post(
        &admin,
        "/admin/users",
        &json!({"username": BOT, "email": "bot@example.org", "password": PASSWORD,
                "must_change_password": false}),
    );
    let token = forge.post(
        &Auth::Basic(BOT),
        &format!("/users/{BOT}/tokens"),
        &json!({"name": "apply", "scopes": SCOPES}),
    );
    let token = token["sha1"].as_str().unwrap();
    let bot = Auth::Token(token);
    let target = format!("{ADMIN}/{NAME}");
    let fork = format!("{BOT}/{NAME}");
    forge.post(
        &admin,
        "/user/repos",
        &json!({"name": NAME, "auto_init": true, "default_branch": "main"}),
    );
    let issue = forge.post(
        &admin,
        &format!("/repos/{target}/issues"),
        &json!({"title": "Something to fix"}),
    );
    assert_eq!(issue["number"], 1);
    forge.post(&bot, &format!("/repos/{target}/forks"), &json!({}));
    let main = forge.get(&admin, &format!("/repos/{target}/branches/main"));
    let base = main["commit"]["id"].as_str().unwrap();

    let dir = tempfile::tempdir().unwrap();
    // Here, not in a test of its own: a container makes its admin once.
    https_clone(&forge, dir.path(), base);
    let publishing = policy(&forge, dir.path(), "publishing", PUBLISHING);
    let footer = format!("\n\n> Generated by [agentic-job]({RUN_URL})");
    let neutralized = format!("@\u{200b}{ADMIN}");

    // A patch to the forge's own CI configuration is protected: apply
    // refuses the whole hand-back before its first write.
    let protected = dir.path().join("protected");
    checked(&protected, base, "agent-run-1", ".forgejo/workflows/x.yml");
    let output = apply(&forge, &publishing, &protected, token);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("protected files: .forgejo/workflows/x.yml"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(branches(&forge, &bot, &fork), ["main"]);

    let accepted = dir.path().join("accepted");
    checked(&accepted, base, "agent-run-2", "src/x");
    let output = apply(&forge, &publishing, &accepted, token);
    assert_success("agentic-job apply", &output);
    let urls = String::from_utf8(output.stdout).unwrap();
    let urls: Vec<&str> = urls.lines().collect();
    assert_eq!(urls.len(), 2, "{urls:?}");

    // The comment, by the bot, with its mention neutralized and the footer.
    let comments = forge.get(&admin, &format!("/repos/{target}/issues/1/comments"));
    let [comment] = comments.as_array().unwrap().as_slice() else {
        panic!("{comments}")
    };
    assert_eq!(comment["user"]["login"], BOT);
    assert_eq!(comment["body"], format!("Done, {neutralized}.{footer}"));
    assert_eq!(comment["html_url"], urls[1]);

    // The pull request, from the fork's branch, never the target's.
    let pulls = forge.get(&admin, &format!("/repos/{target}/pulls?state=all"));
    let [pull] = pulls.as_array().unwrap().as_slice() else {
        panic!("{pulls}")
    };
    assert_eq!(pull["html_url"], urls[0]);
    assert_eq!(pull["user"]["login"], BOT);
    assert_eq!(pull["title"], "WIP: Fix it");
    assert_eq!(pull["body"], format!("Why, {neutralized}.{footer}"));
    assert_eq!(pull["head"]["repo"]["full_name"], fork.as_str());
    assert_eq!(pull["head"]["ref"], "agent-run-2");
    assert_eq!(pull["base"]["ref"], "main");
    let files = forge.get(
        &admin,
        &format!("/repos/{target}/pulls/{}/files", pull["number"]),
    );
    let files: Vec<&str> = files
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["filename"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["src/x"]);
    assert_eq!(branches(&forge, &admin, &target), ["main"]);
    assert_eq!(branches(&forge, &admin, &fork), ["agent-run-2", "main"]);
    scripted_dispatch(&forge, dir.path());
    runner_dispatch(&forge, dir.path());

    // Labels, where Forgejo's endpoints act on more than they name: a
    // removal takes a name before an ID, and an exclusive label replaces
    // the item's other of its scope. Neither may reach a blocked label.
    let mut ids = std::collections::HashMap::new();
    for (name, exclusive) in [
        ("bug", false),
        ("Docs", false),
        ("docs", false),
        ("status/triaged", true),
        ("status/protected", true),
        ("area/apply", false),
    ] {
        let label = forge.post(
            &admin,
            &format!("/repos/{target}/labels"),
            &json!({"name": name, "color": "#ee0701", "exclusive": exclusive}),
        );
        ids.insert(name, label["id"].clone());
    }
    // A blocked label named as the ID of an allowed one.
    let bug = ids["bug"].to_string();
    forge.post(
        &admin,
        &format!("/repos/{target}/labels"),
        &json!({"name": bug, "color": "#ee0701"}),
    );
    forge.post(
        &admin,
        &format!("/repos/{target}/issues/1/labels"),
        &json!({"labels": [bug, "bug", "status/protected", "area/apply"]}),
    );
    // Commenting needs no more, but labelling needs write access.
    let path = format!("/repos/{target}/collaborators/{BOT}");
    let (status, answer) = forge.call(&admin, "PUT", &path, Some(&json!({"permission": "write"})));
    assert_eq!(status, 204, "PUT {path}: {answer}");
    inline_reviews(&forge, dir.path(), token, &footer, &neutralized);
    let before = labels(&forge, &admin, &target);
    let labelling = policy(&forge, dir.path(), "labelling", LABELLING);
    let label = |name: &str, output: &str, names: &[&str]| -> Output {
        let checked = dir.path().join(name);
        let item = json!({"type": output, "repo": target, "item_number": 1, "labels": names});
        checked_items(&checked, &[item]);
        apply(&forge, &labelling, &checked, token)
    };

    let output = label("add-exclusive", "add_labels", &["status/triaged"]);
    // What the forge says refuses it as an error, before any write.
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("would remove status/protected"), "{stderr}");
    assert_eq!(labels(&forge, &admin, &target), before);

    // By name, its `/` encoded in one path segment.
    let output = label("remove-bug", "remove_labels", &["bug", "area/apply"]);
    assert_success("agentic-job apply remove_labels", &output);
    let mut want = vec![bug.clone(), "status/protected".to_owned()];
    want.sort();
    assert_eq!(labels(&forge, &admin, &target), want);

    let output = label("add-docs", "add_labels", &["Docs", "docs"]);
    assert_success("agentic-job apply add_labels", &output);
    want.extend(["Docs".to_owned(), "docs".to_owned()]);
    want.sort();
    assert_eq!(labels(&forge, &admin, &target), want);

    // Use the same scoped bot token for creation and closing, not the
    // bootstrap admin credential. Read back actual state and comments.
    let metadata = policy(
        &forge,
        dir.path(),
        "metadata",
        r#"
create_issue = { max = 1, allowed = ["bug", "status/triaged"] }
close_issue = { max = 1 }
close_pull_request = { max = 1 }
"#,
    );
    let creating = dir.path().join("create-issue");
    checked_items(
        &creating,
        &[json!({
            "type": "create_issue", "repo": target, "title": "Created by apply",
            "body": format!("Investigate, @{ADMIN}."), "labels": ["bug", "status/triaged"]
        })],
    );
    let output = apply(&forge, &metadata, &creating, token);
    assert_success("agentic-job apply create_issue", &output);
    let url = String::from_utf8(output.stdout).unwrap();
    let number: u64 = url.trim().rsplit('/').next().unwrap().parse().unwrap();
    let created = forge.get(&bot, &format!("/repos/{target}/issues/{number}"));
    assert_eq!(created["html_url"], url.trim());
    assert_eq!(created["user"]["login"], BOT);
    assert_eq!(created["title"], "Created by apply");
    assert_eq!(
        created["body"],
        format!("Investigate, {neutralized}.{footer}")
    );
    let mut names: Vec<_> = created["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|label| label["name"].as_str().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["bug", "status/triaged"]);

    let pull_number = pull["number"].as_u64().unwrap();
    let comments = |number| forge.get(&bot, &format!("/repos/{target}/issues/{number}/comments"));
    let issue_before = comments(number);
    let pull_before = comments(pull_number);
    for (name, wrong) in [
        (
            "close-issue-as-pull",
            json!({"type": "close_pull_request", "repo": target, "pull_request_number": number, "body": "Wrong kind."}),
        ),
        (
            "close-pull-as-issue",
            json!({"type": "close_issue", "repo": target, "issue_number": pull_number, "body": "Wrong kind."}),
        ),
    ] {
        let checked = dir.path().join(name);
        // An otherwise valid earlier operation must not write either.
        checked_items(
            &checked,
            &[
                json!({"type": "create_issue", "repo": target, "title": "Must not appear", "body": "Refused batch."}),
                wrong,
            ],
        );
        let before = forge.get(&bot, &format!("/repos/{target}/issues?state=all"));
        let output = apply(&forge, &metadata, &checked, token);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("not a"),
            "{output:?}"
        );
        assert_eq!(
            forge.get(&bot, &format!("/repos/{target}/issues?state=all")),
            before
        );
        assert_eq!(comments(number), issue_before);
        assert_eq!(comments(pull_number), pull_before);
    }

    let closing = dir.path().join("close-items");
    checked_items(
        &closing,
        &[
            json!({"type": "close_issue", "repo": target, "issue_number": number, "body": format!("Done, @{ADMIN}.")}),
            json!({"type": "close_pull_request", "repo": target, "pull_request_number": pull_number, "body": format!("Superseded, @{ADMIN}.")}),
        ],
    );
    let output = apply(&forge, &metadata, &closing, token);
    assert_success("agentic-job apply close issue and PR", &output);
    let closed_comments: Vec<_> = [(number, "Done"), (pull_number, "Superseded")]
        .into_iter()
        .map(|(number, reason)| {
            let state = forge.get(&bot, &format!("/repos/{target}/issues/{number}"));
            assert_eq!(state["state"], "closed");
            let posted = comments(number);
            let [comment] = posted.as_array().unwrap().as_slice() else {
                panic!("{posted}")
            };
            assert_eq!(comment["user"]["login"], BOT);
            assert_eq!(comment["body"], format!("{reason}, {neutralized}.{footer}"));
            posted
        })
        .collect();
    let output = apply(&forge, &metadata, &closing, token);
    assert_success("agentic-job apply close rerun", &output);
    assert_eq!(comments(number), closed_comments[0]);
    assert_eq!(comments(pull_number), closed_comments[1]);
}

/// The repository the caller's workflow runs in.
const DISPATCH: &str = "dispatch";

/// Negative controls that run where the caller's workflow does. A job
/// without OIDC is minted no token from its own runtime token, at the URL
/// a job with OIDC is given (Forgejo 17 fails to read the OIDC claims such
/// a token lacks; no `"value"` is what shows none was minted); a job with
/// OIDC outside the integration's workflow and ref gets a token the forge
/// refuses.
const PROBE: &str = r#"on: workflow_dispatch
jobs:
  no-oidc:
    runs-on: ${{ fromJSON(vars.TRIAL_RUNNER) }}
    steps:
      - shell: bash
        env:
          AUDIENCE: ${{ vars.TRIAL_PUBLISH_AUDIENCE }}
        run: |
          [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" && -n "$ACTIONS_RUNTIME_TOKEN" ]]
          answer=$(curl -sS -w '\n%{http_code}' -G --data-urlencode "audience=$AUDIENCE" -H "Authorization: bearer $ACTIONS_RUNTIME_TOKEN" \
            -- "${FORGEJO_SERVER_URL%/}/api/actions/_apis/pipelines/workflows/$FORGEJO_RUN_ID/idtoken")
          [[ "${answer##*$'\n'}" == 500 && "$answer" == *'parsing custom claims'* && "$answer" != *'"value"'* ]]
  oidc:
    runs-on: ${{ fromJSON(vars.TRIAL_RUNNER) }}
    enable-openid-connect: true
    steps:
      - shell: bash
        env:
          AUDIENCE: ${{ vars.TRIAL_PUBLISH_AUDIENCE }}
        run: |
          [[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == "${FORGEJO_SERVER_URL%/}/api/actions/_apis/pipelines/workflows/$FORGEJO_RUN_ID/idtoken?"* ]]
          token=$(curl -fsS -G --data-urlencode "audience=$AUDIENCE" -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            -- "$ACTIONS_ID_TOKEN_REQUEST_URL" | jq -er .value)
          answer=$(curl -sS -w '\n%{http_code}' -H "Authorization: token $token" -- "${FORGEJO_SERVER_URL%/}/api/v1/user")
          [[ "${answer##*$'\n'}" == 401 && "$answer" == *'claim mismatch'* ]]
"#;

/// A forgejo-runner daemon on this host, stopped when dropped.
struct Runner {
    child: std::process::Child,
    log: PathBuf,
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct StockRunner<'a> {
    image: &'a str,
    pin: &'a str,
    socket: &'a DockerSocket,
}

/// Registers a runner for REPO's jobs labelled LABEL, with the throwaway
/// server's registration SECRET, and starts it in a directory of its own
/// in DIR. Without a stock image, use a host runner with the checkout's
/// binary on PATH, as an image's own.
fn runner(
    forge: &Forge,
    dir: &Path,
    repo: &str,
    label: &str,
    secret: &str,
    stock: Option<StockRunner<'_>>,
) -> Runner {
    let output = forge.cli(&[
        "forgejo-cli",
        "actions",
        "register",
        "--secret",
        secret,
        "--scope",
        repo,
        "--labels",
        label,
        "--name",
        label,
    ]);
    assert_success("forgejo-cli actions register", &output);
    let binary = var(RUNNER_VAR);
    let home = dir.join(format!("runner-{label}"));
    std::fs::create_dir(&home).unwrap();
    let path = format!(
        "{}:/usr/local/bin:/usr/bin:/bin",
        Path::new(BIN).parent().unwrap().display()
    );
    let command = |args: &[&str]| {
        let mut command = Command::new(&binary);
        command
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &path)
            .current_dir(&home)
            .args(args);
        command
    };
    let output = command(&[
        "create-runner-file",
        "--instance",
        &forge.server,
        "--secret",
        secret,
        "--name",
        label,
    ])
    .output()
    .unwrap();
    assert_success("forgejo-runner create-runner-file", &output);
    let config = match &stock {
        // Host networking reaches the disposable forge on loopback. Keep
        // the runner's Docker socket out of the job container.
        Some(stock) => format!(
            "  labels: [\"{label}:docker://{image}\"]\n  envs:\n    AGENT_BOUNDS_SHA256: \"{pin}\"\n\
             container:\n  network: host\n  docker_host: '-'\n  force_pull: false\n",
            image = stock.image,
            pin = stock.pin,
        ),
        None => format!(
            "  labels: [\"{label}:host\"]\nhost:\n  workdir_parent: {}\n",
            home.join("work").display()
        ),
    };
    std::fs::write(
        home.join("config.yml"),
        format!("runner:\n  file: .runner\n  capacity: 1\n{config}cache:\n  enabled: false\n"),
    )
    .unwrap();
    let log = home.join("runner.log");
    let file = std::fs::File::create(&log).unwrap();
    let mut daemon = command(&["daemon", "--config", "config.yml"]);
    // Use the same local daemon as the image build, without mounting its socket.
    if let Some(stock) = stock {
        stock.socket.configure(&mut daemon);
    }
    let child = daemon
        .stdout(file.try_clone().unwrap())
        .stderr(file)
        .spawn()
        .unwrap();
    Runner { child, log }
}

/// Dispatches and waits for a terminal workflow status on either Forgejo version.
fn dispatch_run(
    forge: &Forge,
    runners: &[Runner],
    workflow: &str,
    git_ref: &str,
    inputs: &Value,
    timeout: Duration,
) -> (Value, String) {
    let admin = Auth::Basic(ADMIN);
    let repo = format!("/repos/{ADMIN}/{DISPATCH}/actions");
    let run = forge.post(
        &admin,
        &format!("{repo}/workflows/{workflow}/dispatches"),
        &json!({"ref": git_ref, "inputs": inputs, "return_run_info": true}),
    );
    let id = run["id"].as_u64().unwrap();
    let start = Instant::now();
    loop {
        let status = forge.get(&admin, &format!("{repo}/runs/{id}"))["status"]
            .as_str()
            .unwrap()
            .to_owned();
        if ["success", "failure", "cancelled", "skipped"].contains(&status.as_str()) {
            return (run, status);
        }
        if start.elapsed() > timeout {
            let logs: Vec<String> = runners
                .iter()
                .map(|runner| std::fs::read_to_string(&runner.log).unwrap())
                .collect();
            panic!("{workflow} on {git_ref} is {status}:\n{}", logs.join("\n"));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Dispatches on the newer server: the run ID and each job's ID, name and status.
fn dispatched(
    forge: &Forge,
    runners: &[Runner],
    workflow: &str,
    git_ref: &str,
    inputs: &Value,
) -> (u64, Vec<(u64, String, String)>) {
    let (run, _) = dispatch_run(forge, runners, workflow, git_ref, inputs, RUN_TIMEOUT);
    let id = run["id"].as_u64().unwrap();
    let jobs = forge.get(
        &Auth::Basic(ADMIN),
        &format!("/repos/{ADMIN}/{DISPATCH}/actions/runs/{id}/jobs"),
    );
    let jobs = jobs
        .as_array()
        .unwrap()
        .iter()
        .map(|job| {
            (
                job["id"].as_u64().unwrap(),
                job["name"].as_str().unwrap().to_owned(),
                job["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    (id, jobs)
}

/// The log of job ID in the dispatch repository, or why it has none.
fn job_log(forge: &Forge, id: u64) -> String {
    let (status, _, text) = fetch_forgejo_text(
        forge,
        &format!("/api/v1/repos/{ADMIN}/{DISPATCH}/actions/jobs/{id}/logs"),
    );
    match status {
        200 => text,
        _ => format!("no log of job {id}: HTTP {status}"),
    }
}

/// Forgejo 15 has only the web download route. It addresses jobs by index
/// but names each download `dispatch-<job name>-<task ID>.log`.
fn lts_job_logs(forge: &Forge, run: u64) -> HashMap<&'static str, String> {
    let mut logs = HashMap::new();
    for index in 0..JOBS.len() {
        let path = format!("/{ADMIN}/{DISPATCH}/actions/runs/{run}/jobs/{index}/attempt/1/logs");
        let (status, disposition, text) = fetch_forgejo_text(forge, &path);
        if status == 404 {
            continue; // A skipped job has no log.
        }
        assert_eq!(status, 200, "GET {path}: {status}");
        let disposition = disposition.unwrap_or_else(|| panic!("GET {path}: missing log filename"));
        let name = JOBS
            .into_iter()
            .find(|name| disposition.contains(&format!("dispatch-{name}-")))
            .unwrap_or_else(|| panic!("GET {path}: unexpected log filename: {disposition}"));
        assert!(
            logs.insert(name, text).is_none(),
            "duplicate log for {name}"
        );
    }
    logs
}

fn fetch_forgejo_text(forge: &Forge, path: &str) -> (u16, Option<String>, String) {
    let authorization = format!("Basic {}", STANDARD.encode(format!("{ADMIN}:{PASSWORD}")));
    let mut response = forge
        .http
        .get(format!("{}{path}", forge.server))
        .header("authorization", &authorization)
        .call()
        .unwrap();
    let status = response.status().as_u16();
    let disposition = response
        .headers()
        .get("content-disposition")
        .map(|value| value.to_str().unwrap().to_owned());
    let text = response.body_mut().read_to_string().unwrap();
    (status, disposition, text)
}

/// Each job's name and status, failing with every log unless they are
/// EXPECTED.
fn assert_jobs(
    forge: &Forge,
    what: &str,
    jobs: &[(u64, String, String)],
    expected: &[(&str, &str)],
) {
    let got: Vec<(&str, &str)> = jobs
        .iter()
        .map(|(_, name, status)| (name.as_str(), status.as_str()))
        .collect();
    if got != expected {
        let logs: Vec<String> = jobs.iter().map(|(id, _, _)| job_log(forge, *id)).collect();
        panic!("{what}: {got:?}\n{}", logs.join("\n"));
    }
}

/// Puts CONTENT at PATH in the dispatch repository, on BRANCH, made from
/// main when it is new.
fn put_file(forge: &Forge, path: &str, content: &str, branch: &str) {
    let admin = Auth::Basic(ADMIN);
    let file = format!("/repos/{ADMIN}/{DISPATCH}/contents/{path}");
    let (status, existing) = forge.call(&admin, "GET", &file, None);
    let mut body = json!({
        "content": STANDARD.encode(content),
        "message": format!("Put {path}"),
        "branch": "main",
    });
    if branch != "main" {
        body["new_branch"] = json!(branch);
    }
    let (method, body) = match status {
        404 => ("POST", body),
        200 => {
            body["sha"] = existing["sha"].clone();
            ("PUT", body)
        }
        _ => panic!("GET {file}: {status} {existing}"),
    };
    let (status, answer) = forge.call(&admin, method, &file, Some(&body));
    assert!(
        (200..300).contains(&status),
        "{method} {file}: {status} {answer}"
    );
}

const READ_PROBE: &str = r#"on:
  workflow_dispatch:
    inputs:
      audience:
        required: true
        type: string
      readable:
        required: true
        type: string
jobs:
  read:
    runs-on: ${{ fromJSON(vars.TRIAL_RUNNER) }}
    enable-openid-connect: true
    steps:
      - shell: bash
        env:
          AUDIENCE: ${{ inputs.audience }}
          READABLE: ${{ inputs.readable }}
        run: |
          mint() { curl -fsS --max-time 15 -G --data-urlencode "audience=$1" -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" -- "$ACTIONS_ID_TOKEN_REQUEST_URL" | jq -er .value; }
          token=$(mint "$AUDIENCE")
          api="${FORGEJO_SERVER_URL%/}/api/v1/repos/bot"
          request() { curl -sS --max-time 15 -H "Authorization: Bearer $token" "$@"; }
          request --fail -- "$api/$READABLE/issues/1" | jq -e '.title == "Seed issue"'
          hidden=$(request -o /dev/null -w '%{http_code}' -- "$api/read-unlisted/issues/1")
          echo "Private issue read: HTTP $hidden (expected 403 or 404)"
          [[ "$hidden" == 403 || "$hidden" == 404 ]]
          write=$(request -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data '{"title":"Unexpected write"}' -- "$api/$READABLE/issues")
          echo "Issue creation: HTTP $write (expected 403)"
          [[ "$write" == 403 ]]
          # A public GET alone could succeed anonymously. Show the same
          # request is rejected when the bearer has no matching integration.
          token=$(mint "unregistered-read-audience")
          rejected=$(request -o /dev/null -w '%{http_code}' -- "$api/$READABLE/issues/1")
          echo "Unregistered audience: HTTP $rejected (expected 401)"
          [[ "$rejected" == 401 ]]
"#;

/// An integration must not inherit all the private reach or write access of
/// its owner. Seed the repositories as that owner so neither denial can be
/// explained by a missing issue or by the owner lacking access.
fn assert_oidc_reads(forge: &Forge, runners: &[Runner]) {
    let bot = Auth::Basic(BOT);
    for (name, private) in [
        ("read-allowed", true),
        ("read-unlisted", true),
        ("read-public", false),
    ] {
        let created = forge.post(
            &bot,
            "/user/repos",
            &json!({"name": name, "private": private, "auto_init": true}),
        );
        assert_eq!(created["private"], private, "visibility of {name}");
        let issue = forge.post(
            &bot,
            &format!("/repos/{BOT}/{name}/issues"),
            &json!({"title": "Seed issue"}),
        );
        assert_eq!(issue["number"], 1);
    }

    let repo = format!("{ADMIN}/{DISPATCH}");
    let workflow = "read-probe.yml";
    let path = format!(".forgejo/workflows/{workflow}");
    put_file(forge, &path, READ_PROBE, "main");
    let repository = format!("repository={repo}");
    let workflow_ref = format!("workflow_ref={repo}/{path}@refs/heads/main");
    let private_repo = format!("{BOT}/read-allowed");
    for (readable, reach) in [
        ("read-allowed", ["--repo", private_repo.as_str()]),
        ("read-public", ["--scope", "public-only"]),
    ] {
        let mut args = vec![
            "admin",
            "user",
            "create-authorized-integration",
            "--username",
            BOT,
            "--name",
            readable,
            "--issuer",
            "urn:forgejo:authorized-integrations:actions",
            "--claim-eq",
            &repository,
            "--claim-eq",
            &workflow_ref,
            "--claim-eq",
            "event_name=workflow_dispatch",
            "--scope",
            "read:issue",
        ];
        args.extend(reach);
        let output = forge.cli(&args);
        assert_success("create read-only authorized integration", &output);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let created: Value = serde_json::from_str(&stdout[stdout.find('{').unwrap()..]).unwrap();
        let inputs =
            json!({"audience": created["audience"].as_str().unwrap(), "readable": readable});
        let (_, jobs) = dispatched(forge, runners, workflow, "main", &inputs);
        assert_jobs(forge, readable, &jobs, &[("read", "success")]);
        let issues = forge.get(&bot, &format!("/repos/{BOT}/{readable}/issues?state=all"));
        assert_eq!(issues.as_array().unwrap().len(), 1, "{issues}");
    }
}

/// The caller's workflow on Actions: produce and check hand on to a
/// publish job, whose OIDC token the caller's authorized integration lets
/// act as the bot for this workflow file on the default branch alone.
/// Nothing holds a publishing secret.
#[test]
#[ignore = "needs a Forgejo 17 container and forgejo-runner; CI's forgejo job runs it"]
fn dispatch_publishes_only_from_its_publish_job() {
    let forge = forge_at(OIDC_SERVER_VAR, OIDC_CONTAINER_VAR);
    let admin = Auth::Basic(ADMIN);
    forge.post(
        &admin,
        "/admin/users",
        &json!({"username": BOT, "email": "bot@example.org", "password": PASSWORD,
                "must_change_password": false}),
    );
    let target = format!("{ADMIN}/{NAME}");
    let fork = format!("{BOT}/{NAME}");
    let dispatch_repo = format!("{ADMIN}/{DISPATCH}");
    for name in [NAME, DISPATCH] {
        forge.post(
            &admin,
            "/user/repos",
            &json!({"name": name, "auto_init": true, "default_branch": "main"}),
        );
    }
    forge.post(
        &Auth::Basic(BOT),
        &format!("/repos/{target}/forks"),
        &json!({}),
    );

    let workflow = ".forgejo/workflows/dispatch.yml";
    let source = dispatch_source();
    put_file(&forge, workflow, &source, "main");
    put_file(&forge, ".forgejo/workflows/probe.yml", PROBE, "main");
    // The caller's workflow file on a branch the integration does not name.
    put_file(&forge, workflow, PROBE, "other");

    let dir = tempfile::tempdir().unwrap();
    let authority = forge.server.strip_prefix("http://").unwrap();
    let bounds = dir.path().join("bounds.toml");
    // Bounds that protect PROTECTED, globs of paths no patch may touch.
    let write_bounds = |protected: &str| {
        std::fs::write(
            &bounds,
            format!(
                r#"hosts = ["{authority}"]
allow_http = ["{authority}"]
repos = ["{target}"]
bases = ["main"]
max_outputs = 1
max_patch_bytes = 65536
max_patch_files = 1
protected = [{protected}]

[provenance]
footer = "Forgejo trial fixture: {{run_url}}"

[forgejo]
push_repo = "{fork}"

[forgejo.outputs]
create_pull_request = {{ max = 1 }}
"#
            ),
        )
        .unwrap();
    };
    write_bounds("");
    let output = forge.cli(&[
        "admin",
        "user",
        "create-authorized-integration",
        "--username",
        BOT,
        "--name",
        "dispatch",
        "--issuer",
        "urn:forgejo:authorized-integrations:actions",
        "--claim-eq",
        &format!("repository={dispatch_repo}"),
        "--claim-eq",
        &format!("workflow_ref={dispatch_repo}/{workflow}@refs/heads/main"),
        "--claim-eq",
        "event_name=workflow_dispatch",
        "--scope",
        "write:repository",
        "--repo",
        &fork,
        "--repo",
        &target,
    ]);
    assert_success("forgejo admin user create-authorized-integration", &output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let created: Value = serde_json::from_str(&stdout[stdout.find('{').unwrap()..]).unwrap();
    let audience = created["audience"].as_str().unwrap();
    let set = |method: &str, name: &str, value: &str| {
        let (status, answer) = forge.call(
            &admin,
            method,
            &format!("/repos/{dispatch_repo}/actions/variables/{name}"),
            Some(&json!({"value": value})),
        );
        assert_eq!(status, 204, "{method} variable {name}: {answer}");
    };
    for (name, value) in [
        ("TRIAL_SCRIPTED", "true"),
        ("TRIAL_RUNNER", r#"["trial"]"#),
        ("TRIAL_FORGEJO_URL", forge.server.as_str()),
        ("AGENT_BOUNDS", bounds.to_str().unwrap()),
    ] {
        set("POST", name, value);
    }
    // Registration secrets of a throwaway server, not credentials. Host
    // runners show the integration's claims and the hand-off, not runner
    // isolation: a job on a host runner can read its runner's credential.
    let runners = [
        ("trial", "0123456789abcdef0123456789abcdef01234567"),
        ("publisher", "76543210fedcba9876543210fedcba9876543210"),
    ]
    .map(|(label, secret)| runner(&forge, dir.path(), &dispatch_repo, label, secret, None));
    let inputs = json!({"task": "say hello", "repo": target, "item": "1",
                        "kind": "implement", "pool": "trial", "base": "main"});
    let pulls = || forge.get(&admin, &format!("/repos/{target}/pulls?state=all"));
    let skipped = [
        ("produce", "success"),
        ("check", "success"),
        ("publish", "skipped"),
    ];

    // Off by default: without the integration's audience, or the
    // publisher's runner, nothing publishes and the rest still runs.
    let (_, jobs) = dispatched(&forge, &runners, "dispatch.yml", "main", &inputs);
    assert_jobs(&forge, "no audience", &jobs, &skipped);
    set("POST", "TRIAL_PUBLISHER", r#"["publisher"]"#);
    set("POST", "TRIAL_PUBLISH_AUDIENCE", audience);
    // Nor does a hand-back check refuses: here, one adding a protected file.
    write_bounds(r#""agentic-job-trial-*""#);
    let (_, jobs) = dispatched(&forge, &runners, "dispatch.yml", "main", &inputs);
    assert_jobs(
        &forge,
        "refused",
        &jobs,
        &[
            ("produce", "success"),
            ("check", "failure"),
            ("publish", "skipped"),
        ],
    );
    assert!(job_log(&forge, jobs[1].0).contains("agentic-job-trial-"));
    assert_eq!(pulls(), json!([]));
    write_bounds("");

    let (run, jobs) = dispatched(&forge, &runners, "dispatch.yml", "main", &inputs);
    assert_jobs(
        &forge,
        "dispatch",
        &jobs,
        &[
            ("produce", "success"),
            ("check", "success"),
            ("publish", "success"),
        ],
    );
    let branch = format!("agent-run-{run}");
    let pull = pulls();
    let [pull] = pull.as_array().unwrap().as_slice() else {
        panic!("{pull}")
    };
    assert_eq!(pull["draft"], true, "{pull}");
    assert_eq!(pull["user"]["login"], BOT, "{pull}");
    assert_eq!(pull["head"]["repo"]["full_name"], fork, "{pull}");
    assert_eq!(pull["head"]["ref"], branch.as_str(), "{pull}");
    assert_eq!(pull["base"]["ref"], "main", "{pull}");
    // The runner logs job outputs; the hand-off is masked in every log.
    // forgejo-runner v12.13.2 drops its own lines while a later step is
    // still to finish, so check's outputs, set before its retain step, are
    // not logged.
    for ((id, name, _), count) in jobs.iter().zip([3, 0, 0]) {
        let log = job_log(&forge, *id);
        let outputs: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("::set-output::"))
            .collect();
        assert_eq!(outputs.len(), count, "{name}: {log}");
        for line in outputs {
            assert!(line.ends_with("=***"), "{name}: {line}");
        }
    }

    // Another workflow file on the default branch, and the caller's
    // workflow file on another branch: each job with OIDC is refused, and
    // a job without it gets no token.
    for (workflow, git_ref) in [("probe.yml", "main"), ("dispatch.yml", "other")] {
        let (_, jobs) = dispatched(&forge, &runners, workflow, git_ref, &json!({}));
        assert_jobs(
            &forge,
            &format!("{workflow} on {git_ref}"),
            &jobs,
            &[("no-oidc", "success"), ("oidc", "success")],
        );
    }
    assert_eq!(pulls().as_array().unwrap().len(), 1);
    assert_eq!(branches(&forge, &admin, &fork), [branch.as_str(), "main"]);
    assert_oidc_reads(&forge, &runners);

    // The same workflow and integration on a stock image: every job must
    // install the released binary, including apply reading check's policy.
    let doc = dispatch(&source);
    let release = &step(&doc, "produce", "install")["env"];
    let url = release["AGENTIC_JOB_URL"].as_str().unwrap();
    let max_bytes = release["MAX_DOWNLOAD_KIB"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024;
    // Fetch once on the host; the job containers only need loopback. Bind
    // each job's mirror separately so one job cannot account for another's fetch.
    let bytes = fetch_mirror(
        Command::new("curl"),
        url,
        &max_bytes.to_string(),
        "120",
        release["AGENTIC_JOB_SHA256"].as_str().unwrap(),
    );
    let mirrors = JOBS.map(|_| Loopback::serve(Some((RELEASE_CONTENT_TYPE, Arc::clone(&bytes)))));
    drop(bytes);
    let mut parts = source.split(url);
    let mut mirrored = parts.next().unwrap().to_owned();
    for mirror in &mirrors {
        mirrored.push_str(&mirror.url);
        mirrored.push_str(parts.next().expect("missing release URL"));
    }
    assert!(parts.next().is_none(), "extra release URL");
    let mirror_doc = dispatch(&mirrored);
    for (job, mirror) in JOBS.into_iter().zip(&mirrors) {
        assert_eq!(
            step(&mirror_doc, job, "install")["env"]["AGENTIC_JOB_URL"].as_str(),
            Some(mirror.url.as_str()),
            "{job}"
        );
    }
    put_file(&forge, workflow, &mirrored, "main");
    let stock_bounds = std::fs::read(&bounds).unwrap();
    let socket = DockerSocket::selected(&mut Command::new("docker"));
    // A cached tag must not let the runner pass if the build used another daemon.
    let image = format!(
        "agentic-job-stock-trial:test-{}",
        dir.path().file_name().unwrap().to_str().unwrap()
    );
    let mut docker = Command::new("docker");
    // If the build honors this override, Buildx must fail instead of using
    // the default builder on the selected socket.
    docker
        .env("DOCKER_BUILDKIT", "1")
        .env("BUILDX_BUILDER", "missing-forgejo-test-builder");
    socket.configure_build(&mut docker);
    build_trial_image(docker, dir.path(), &stock_bounds, &image, false);
    let digest = sha256_hex(&stock_bounds);
    let stock_runners = [
        ("stock", "123456789abcdef0123456789abcdef012345678"),
        (
            "stock-publisher",
            "23456789abcdef0123456789abcdef0123456789",
        ),
    ]
    .map(|(label, secret)| {
        runner(
            &forge,
            dir.path(),
            &dispatch_repo,
            label,
            secret,
            Some(StockRunner {
                image: &image,
                pin: &digest,
                socket: &socket,
            }),
        )
    });
    set("PUT", "AGENT_BOUNDS", TRIAL_BOUNDS);
    set("PUT", "TRIAL_RUNNER", r#"["stock"]"#);
    set("PUT", "TRIAL_PUBLISHER", r#"["stock-publisher"]"#);
    let (run, jobs) = dispatched(&forge, &stock_runners, "dispatch.yml", "main", &inputs);
    assert_jobs(
        &forge,
        "stock image dispatch",
        &jobs,
        &[
            ("produce", "success"),
            ("check", "success"),
            ("publish", "success"),
        ],
    );
    for ((id, name, _), mirror) in jobs.iter().zip(&mirrors) {
        let log = job_log(&forge, *id);
        assert_eq!(mirror.gets(), 1, "{name}: {log}");
        assert!(
            !log.contains("instead of the pinned release"),
            "{name}: {log}"
        );
        if name == "check" {
            assert!(log.contains("Safe outputs: accepted"), "{log}");
        }
    }
    drop(mirrors);
    let stock_branch = format!("agent-run-{run}");
    let published = pulls();
    let pulls_list = published.as_array().unwrap();
    assert_eq!(pulls_list.len(), 2, "{published}");
    let pull = pulls_list
        .iter()
        .find(|pull| pull["head"]["ref"] == stock_branch)
        .unwrap_or_else(|| panic!("no draft for {stock_branch}: {published}"));
    assert_eq!(pull["draft"], true, "{pull}");
    assert_eq!(pull["user"]["login"], BOT, "{pull}");
    assert_eq!(pull["head"]["repo"]["full_name"], fork, "{pull}");
    assert_eq!(pull["base"]["ref"], "main", "{pull}");
    assert!(
        pull["body"].as_str().unwrap().contains(&format!(
            "Forgejo trial fixture: {}/{dispatch_repo}/actions/runs/",
            forge.server
        )),
        "{pull}"
    );

    // Only the producer should fetch the wrong bytes, and the script must
    // never call back, even if the runner drops its output.
    let wrong = WrongRelease::new();
    put_file(
        &forge,
        workflow,
        &source.replace(url, &wrong.mirror.url),
        "main",
    );
    let (_, jobs) = dispatched(&forge, &stock_runners, "dispatch.yml", "main", &inputs);
    assert_jobs(
        &forge,
        "wrong release digest",
        &jobs,
        &[
            ("produce", "failure"),
            ("check", "skipped"),
            ("publish", "skipped"),
        ],
    );
    let log = job_log(&forge, jobs[0].0);
    assert_eq!(wrong.mirror.gets(), 1, "{log}");
    assert_eq!(wrong.marker.gets(), 0, "{log}");
    assert!(log.contains("is not the pinned agentic-job"), "{log}");
    assert!(!log.contains("::set-output::"), "{log}");

    // Run the fixture's script directly on the producer's stock runner,
    // not from the host or from the downloaded file. A missing callback
    // above is only meaningful if this job reaches the same listener.
    put_file(
        &forge,
        ".forgejo/workflows/callback.yml",
        &format!(
            "on: workflow_dispatch\njobs:\n  callback:\n    runs-on: ${{{{ fromJSON(vars.TRIAL_RUNNER) }}}}\n    steps:\n      - run: |\n          {}\n",
            wrong.script.trim_end().replace('\n', "\n          ")
        ),
        "main",
    );
    let (_, jobs) = dispatched(&forge, &stock_runners, "callback.yml", "main", &json!({}));
    assert_jobs(
        &forge,
        "stock callback control",
        &jobs,
        &[("callback", "success")],
    );
    assert_eq!(wrong.marker.gets(), 1);
    assert_eq!(wrong.mirror.gets(), 1);
    drop(wrong);

    assert_eq!(pulls().as_array().unwrap().len(), 2);
    let mut expected_branches = [branch.as_str(), stock_branch.as_str(), "main"];
    expected_branches.sort_unstable();
    assert_eq!(branches(&forge, &admin, &fork), expected_branches);
}

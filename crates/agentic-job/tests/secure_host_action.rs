//! secure-host/action.yml's own bash steps, each run from the file as the
//! runner runs it, with a fake sudo on PATH in place of podman. The
//! forwarder-era steps (old inputs, the default selection, the write
//! policy read from the file) are workflows.rs's and default_config.rs's.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use yaml_rust2::{Yaml, YamlLoader};

const PIN_STEP: &str = "Read the pin";
const CONFIG_STEP: &str = "Write the configuration";
const PROXY_STEP: &str = "Trust the per-job proxy in later JavaScript and Python steps";

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Records its arguments, one to a line, and answers as FAKE_SUDO_* say.
const FAKE_SUDO: &str = r#"#!/bin/sh
printf '%s\n' "$@" >> "$FAKE_SUDO_ARGS"
if [ -n "${FAKE_IMAGE_ID:-}" ]; then
  case "$2 $3" in
    'image inspect') printf '%s\n' "$FAKE_IMAGE_ID"; exit 0 ;;
    'pull --quiet') exit 0 ;;
  esac
fi
printf '%s' "$FAKE_SUDO_STDOUT"
printf '%s' "$FAKE_SUDO_STDERR" >&2
exit "${FAKE_SUDO_STATUS:-0}"
"#;

fn secure_host() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../secure-host")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "secure-host-action-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.path(name)).ok()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A step's script and the names of its environment.
struct Step {
    run: String,
    env: Vec<String>,
}

fn step(name: &str) -> Step {
    let text = fs::read_to_string(secure_host().join("action.yml")).unwrap();
    let action = YamlLoader::load_from_str(&text).unwrap().remove(0);
    let step = action["runs"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|step| step["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("no step {name:?}"));
    assert_eq!(step["shell"].as_str(), Some("bash"), "{name}");
    let env = match &step["env"] {
        Yaml::Hash(env) => env.keys().map(|k| k.as_str().unwrap().to_owned()).collect(),
        _ => Vec::new(),
    };
    Step {
        run: step["run"].as_str().unwrap().to_owned(),
        env,
    }
}

impl Step {
    /// Runs the script as the runner does, in TEMP as RUNNER_TEMP and with
    /// its GITHUB_OUTPUT and GITHUB_ENV, after the fake sudo on PATH. Every
    /// name of the step's environment must be given, as the runner would.
    fn run(&self, temp: &TempDir, env: &[(&str, &Path)], extra: &[(&str, &str)]) -> Output {
        let given: BTreeMap<_, _> = env.iter().copied().collect();
        for name in &self.env {
            assert!(
                given.contains_key(name.as_str()),
                "the test gives no {name}"
            );
        }
        for name in given.keys() {
            assert!(self.env.iter().any(|n| n == name), "the step has no {name}");
        }
        let bin = temp.path("bin");
        fs::create_dir_all(&bin).unwrap();
        let sudo = bin.join("sudo");
        fs::write(&sudo, FAKE_SUDO).unwrap();
        fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-e",
                "-o",
                "pipefail",
                "-c",
                &self.run,
            ])
            .env_clear()
            .env("PATH", path)
            .env("RUNNER_TEMP", &temp.0)
            .env("GITHUB_OUTPUT", temp.path("output"))
            .env("GITHUB_ENV", temp.path("env"))
            .env("FAKE_SUDO_ARGS", temp.path("sudo-args"))
            .envs(env.iter().copied())
            .envs(extra.iter().copied())
            .output()
            .expect("bash")
    }
}

fn failed_with(out: &Output, want: &str) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "succeeded: {text}");
    assert!(text.contains(want), "no {want:?} in {text}");
}

fn succeeded(out: &Output) {
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out + "\""
}

/// signer.json with CHANGES applied, None removing a key.
fn signer(changes: &[(&str, Option<&str>)]) -> String {
    let mut signer: BTreeMap<&str, Option<&str>> = [
        ("repository", Some("example/builder")),
        ("workflow", Some(".github/workflows/release.yml")),
        ("ref", Some("refs/heads/main")),
    ]
    .into();
    signer.extend(changes.iter().copied());
    let fields: Vec<_> = signer
        .iter()
        .filter_map(|(k, v)| v.map(|v| format!("{}: {}", json_string(k), json_string(v))))
        .collect();
    format!("{{{}}}", fields.join(", "))
}

fn pin(pin: &str, signer: &str) -> (TempDir, Output) {
    let temp = TempDir::new();
    temp.write("Containerfile.pin", pin);
    temp.write("signer.json", signer);
    let out = step(PIN_STEP).run(&temp, &[("ACTION", &temp.0)], &[]);
    (temp, out)
}

#[test]
fn pin_names_image_by_digest_and_signer_by_workflow_identity() {
    let (temp, out) = pin(
        &format!("FROM ghcr.io/example/secure-host:v1.2.3@{DIGEST}\n"),
        &signer(&[]),
    );
    succeeded(&out);
    assert_eq!(
        temp.read("output").unwrap(),
        format!(
            "image=ghcr.io/example/secure-host@{DIGEST}\nrepository=example/builder\n\
             cert-identity=https://github.com/example/builder/.github/workflows/release.yml@refs/heads/main\n\
             source-ref=refs/heads/main\n"
        )
    );
    // Without a tag, and with a registry port.
    let (temp, out) = pin(&format!("FROM localhost:5000/a/b@{DIGEST}"), &signer(&[]));
    succeeded(&out);
    let output = temp.read("output").unwrap();
    assert_eq!(
        output.lines().next(),
        Some(format!("image=localhost:5000/a/b@{DIGEST}").as_str())
    );
}

#[test]
fn pin_without_digest_or_with_more_than_one_line_is_refused() {
    for text in [
        "FROM ghcr.io/example/secure-host:v1.2.3".to_owned(),
        format!("FROM ghcr.io/example/secure-host@sha256:{}", "0".repeat(63)),
        format!("FROM ghcr.io/example/secure-host@{DIGEST}\nFROM ghcr.io/other/image@{DIGEST}"),
        format!("FROM ghcr.io/example/secure-host@{DIGEST} --privileged"),
        format!("FROM --platform=linux/amd64 ghcr.io/example/secure-host@{DIGEST}"),
        format!("from ghcr.io/example/secure-host@{DIGEST}"),
        String::new(),
    ] {
        let (temp, out) = pin(&text, &signer(&[]));
        failed_with(&out, "Containerfile.pin");
        assert_eq!(temp.read("output"), None, "{text:?}");
    }
}

#[test]
fn missing_or_malformed_signer_is_refused_newlines_included() {
    for change in [
        ("repository", None),
        ("repository", Some("example")),
        ("repository", Some("example/builder\ninjected=value")),
        ("workflow", Some("release.yml")),
        ("workflow", Some(".github/workflows/../release.yml\n")),
        ("ref", Some("main")),
        ("ref", Some("refs/heads/main\nx=y")),
    ] {
        let (temp, out) = pin(
            &format!("FROM ghcr.io/example/secure-host@{DIGEST}"),
            &signer(&[change]),
        );
        failed_with(&out, "signer.json");
        assert_eq!(temp.read("output"), None, "{change:?}");
    }
}

#[test]
fn checked_in_pin_and_signer_are_valid_and_written_as_outputs() {
    let temp = TempDir::new();
    let out = step(PIN_STEP).run(&temp, &[("ACTION", &secure_host())], &[]);
    succeeded(&out);
    let output = temp.read("output").unwrap();
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 4, "{output}");
    let (name, digest) = lines[0]
        .strip_prefix("image=")
        .and_then(|image| image.split_once("@sha256:"))
        .expect(lines[0]);
    assert!(name.contains('/') && !name.contains(':'), "{name}");
    assert!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

// A failed provenance check must not let untrusted image bytes reach
// acquisition, config or privileged setup. Run the real scripts with a
// refusing gh, not just a string assertion about their ordering.
#[test]
fn failed_attestation_stops_before_image_acquisition_and_setup() {
    let text = fs::read_to_string(secure_host().join("action.yml")).unwrap();
    let action = YamlLoader::load_from_str(&text).unwrap().remove(0);
    let names = [
        "Verify the image attestation",
        "Get the image",
        CONFIG_STEP,
        "Secure the host",
    ];
    // Do not silently ignore a new acquisition/setup step under another
    // name. The input and preparatory steps may precede verification; only
    // trust export and the final check follow the image setup sequence.
    assert_eq!(
        action["runs"]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "Refuse the old action's inputs",
            "Select the host configuration",
            "Read whether the configuration asks for the write policy",
            PIN_STEP,
            "Install podman where the runner lacks it",
            names[0],
            names[1],
            names[2],
            names[3],
            PROXY_STEP,
            "Prove it",
        ]
    );
    let steps: Vec<_> = action["runs"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .filter(|s| names.contains(&s["name"].as_str().unwrap()))
        .collect();
    assert_eq!(steps.len(), names.len());
    for s in &steps {
        // Model only default success gating, never always() or a swallowed
        // failure. An archive deliberately skips the provenance check.
        assert!(s["continue-on-error"].is_badvalue());
        if s["name"].as_str() == Some(names[0]) {
            assert_eq!(s["if"].as_str(), Some("${{ inputs.image-archive == '' }}"));
            for (key, value) in [
                ("IMAGE", "${{ steps.pin.outputs.image }}"),
                ("REPOSITORY", "${{ steps.pin.outputs.repository }}"),
                ("CERT_IDENTITY", "${{ steps.pin.outputs.cert-identity }}"),
                ("SOURCE_REF", "${{ steps.pin.outputs.source-ref }}"),
            ] {
                assert_eq!(s["env"][key].as_str(), Some(value));
            }
        } else {
            assert!(s["if"].is_badvalue());
        }
    }
    let image = format!("ghcr.io/example/secure-host@{DIGEST}");
    let id = "a".repeat(64);
    let config = hosted();
    for (status, archive) in [("42", ""), ("0", ""), ("42", "image archive.tar")] {
        let temp = TempDir::new();
        fs::create_dir(temp.path("bin")).unwrap();
        let gh = temp.write(
            "bin/gh",
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNNER_TEMP/gh-args\"\necho 'attestation test verifier' >&2\nexit \"$VERIFY_STATUS\"\n",
        );
        fs::set_permissions(gh, fs::Permissions::from_mode(0o755)).unwrap();
        let mut attempted = Vec::new();
        let mut last = None;
        for s in &steps {
            let name = s["name"].as_str().unwrap();
            if name == names[0] && !archive.is_empty() {
                continue;
            }
            attempted.push(name);
            let env = match name {
                "Verify the image attestation" => vec![
                    ("GH_TOKEN", Path::new("")),
                    ("IMAGE", Path::new(&image)),
                    ("REPOSITORY", Path::new("example/builder")),
                    (
                        "CERT_IDENTITY",
                        Path::new(
                            "https://github.com/example/builder/.github/workflows/release.yml@refs/heads/main",
                        ),
                    ),
                    ("SOURCE_REF", Path::new("refs/heads/main")),
                ],
                "Get the image" => vec![
                    ("IMAGE", Path::new(&image)),
                    ("ARCHIVE", Path::new(archive)),
                ],
                CONFIG_STEP => vec![
                    ("CONFIG", config.as_path()),
                    ("EGRESS", Path::new("off")),
                    ("EGRESS_POLICY", Path::new("")),
                    ("ID", Path::new(&id)),
                ],
                "Secure the host" => vec![("ID", Path::new(&id))],
                _ => unreachable!(),
            };
            let out = step(name).run(
                &temp,
                &env,
                &[("VERIFY_STATUS", status), ("FAKE_SUDO_STDOUT", &id)],
            );
            let success = out.status.success();
            last = Some(out);
            if !success {
                break; // GitHub's default success() gating.
            }
        }
        let out = last.unwrap();
        if !archive.is_empty() {
            // The acquisition stub does not supply an archive image; only
            // prove the documented bypass reaches load without invoking gh.
            assert_eq!(temp.read("gh-args"), None);
            assert!(temp.read("sudo-args").unwrap().contains("\nload\n"));
        } else {
            assert_eq!(
                temp.read("gh-args").unwrap(),
                format!(
                    "attestation\nverify\noci://{image}\n--repo\nexample/builder\n--cert-identity\nhttps://github.com/example/builder/.github/workflows/release.yml@refs/heads/main\n--source-ref\nrefs/heads/main\n--deny-self-hosted-runners\n"
                )
            );
            if status == "42" {
                failed_with(&out, "attestation test verifier");
                assert_eq!(out.status.code(), Some(42));
                assert_eq!(attempted, [names[0]]);
                assert_eq!(temp.read("sudo-args"), None);
                assert_eq!(temp.read("output"), None);
                assert_eq!(temp.read("secure-host/config.toml"), None);
            } else {
                succeeded(&out);
                assert_eq!(attempted, names);
                assert!(temp.read("sudo-args").unwrap().contains("\n--privileged\n"));
            }
        }
    }
}

// Both the standalone image's compatibility entrypoint and the older
// image accept this interface. Select by inspected ID, never by a mutable
// tag, including when the caller tests an unreleased image archive.
#[test]
fn selected_image_is_inspected_and_setup_uses_its_id() {
    let image = format!("ghcr.io/example/secure-host@{DIGEST}");
    let id = "a".repeat(64);
    for archive in ["", "image archive.tar"] {
        let temp = TempDir::new();
        let out = step("Get the image").run(
            &temp,
            &[
                ("IMAGE", Path::new(&image)),
                ("ARCHIVE", Path::new(archive)),
            ],
            &[
                ("FAKE_IMAGE_ID", &id),
                (
                    "FAKE_SUDO_STDOUT",
                    "Loaded image: localhost/unreleased:latest\n",
                ),
            ],
        );
        succeeded(&out);
        assert_eq!(temp.read("output").unwrap(), format!("id={id}\n"));
        let (load, selected) = if archive.is_empty() {
            (format!("podman\npull\n--quiet\n{image}\n"), image.as_str())
        } else {
            (
                format!("podman\nload\n--quiet\n--input\n{archive}\n"),
                "localhost/unreleased:latest",
            )
        };
        assert_eq!(
            temp.read("sudo-args").unwrap(),
            format!("{load}podman\nimage\ninspect\n--format\n{{{{.Id}}}}\n{selected}\n")
        );
        fs::remove_file(temp.path("sudo-args")).unwrap();
        succeeded(&step("Secure the host").run(&temp, &[("ID", Path::new(&id))], &[]));
        assert_eq!(
            temp.read("sudo-args").unwrap(),
            format!(
                "podman\nrun\n--rm\n--privileged\n--pid=host\n--network=none\n-v\n/:/host\n{id}\n{}/secure-host/config.toml\n",
                temp.0.display()
            )
        );
    }
}

#[test]
fn setup_uses_the_inspected_image_id_and_host_check_is_unchanged() {
    let text = fs::read_to_string(secure_host().join("action.yml")).unwrap();
    let action = YamlLoader::load_from_str(&text).unwrap().remove(0);
    let steps = action["runs"]["steps"].as_vec().unwrap();
    for name in [CONFIG_STEP, "Secure the host"] {
        let s = steps
            .iter()
            .find(|s| s["name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(
            s["env"]["ID"].as_str(),
            Some("${{ steps.image.outputs.id }}")
        );
    }
    assert_eq!(step("Prove it").run.trim(), "agentic-job sandbox check");
}

#[test]
fn archive_without_exactly_one_image_and_malformed_image_ids_are_refused() {
    for (loaded, id, want) in [
        ("", "a".repeat(64), "must hold exactly one image"),
        (
            "Loaded image: first\nLoaded image: second\n",
            "a".repeat(64),
            "must hold exactly one image",
        ),
        ("Loaded image: first\n", "not-an-id".to_owned(), ""),
    ] {
        let temp = TempDir::new();
        let out = step("Get the image").run(
            &temp,
            &[
                ("IMAGE", Path::new("unused")),
                ("ARCHIVE", Path::new("test.tar")),
            ],
            &[("FAKE_IMAGE_ID", &id), ("FAKE_SUDO_STDOUT", loaded)],
        );
        failed_with(&out, want);
        assert_eq!(temp.read("output"), None);
    }
}

fn runner_user() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

/// The default the action selects on GitHub's hosted runner.
fn hosted() -> PathBuf {
    secure_host().join("hosted.toml")
}

/// The configuration step's environment: an absent input is empty, as the
/// runner passes it. EGRESS is the input or the mode read from the file,
/// never empty.
fn configure(
    temp: &TempDir,
    egress: &str,
    policy: &Path,
    config: &Path,
    sudo: &[(&str, &str)],
) -> Output {
    let env = [
        ("CONFIG", config),
        ("EGRESS", Path::new(egress)),
        ("EGRESS_POLICY", policy),
        ("ID", Path::new("image")),
    ];
    step(CONFIG_STEP).run(temp, &env, sudo)
}

/// The fake sudo's record of the configuration command.
fn podman(temp: &TempDir, settings: &[&str]) -> String {
    let volume = format!("{}/secure-host/in:/in:ro,z", temp.0.display());
    let user = format!("sandbox.runner-user={}", runner_user());
    let mut args = vec![
        "podman",
        "run",
        "--rm",
        "--network=none",
        "--entrypoint",
        "/agentic-job",
        "-v",
        &volume,
        "image",
        "config",
        "--host",
        "--from",
        "/in/config.toml",
        "--string",
        &user,
    ];
    args.extend(settings);
    args.join("\n") + "\n"
}

#[test]
fn egress_inputs_compose_as_arguments_and_copy_policy_to_a_host_path() {
    for (egress, with_policy) in [
        ("off", false),
        ("write-policy", false),
        ("write-policy", true),
    ] {
        let temp = TempDir::new();
        let policy_text = "[[write]]\nhost = \"example.com\"\n";
        let policy = temp.write("policy with spaces.toml", policy_text);
        let host_policy = temp.path("secure-host/policy.toml");
        let host_policy_arg = format!("egress.policy={}", host_policy.display());
        let mut settings = vec!["--boolean"];
        if egress == "write-policy" {
            settings.extend([
                "egress.write-policy=true",
                "--boolean",
                "egress.proxy=true",
                "--boolean",
                "egress.rust-proxy=true",
            ]);
            if with_policy {
                settings.extend(["--string", &host_policy_arg]);
            }
        } else {
            settings.push("egress.write-policy=false");
        }
        let given = if with_policy {
            policy.as_path()
        } else {
            Path::new("")
        };
        let out = configure(
            &temp,
            egress,
            given,
            &hosted(),
            &[("FAKE_SUDO_STDOUT", "checked config\n\n")],
        );
        succeeded(&out);
        assert_eq!(
            temp.read("sudo-args").unwrap(),
            podman(&temp, &settings),
            "{egress} {with_policy}"
        );
        // stdout as it was, trailing newlines included.
        assert_eq!(
            temp.read("secure-host/config.toml").unwrap(),
            "checked config\n\n"
        );
        assert_eq!(
            temp.read("secure-host/in/config.toml").unwrap(),
            fs::read_to_string(hosted()).unwrap()
        );
        assert_eq!(
            fs::read_to_string(&host_policy).ok(),
            with_policy.then(|| policy_text.to_owned())
        );
    }
}

#[test]
fn the_selected_config_is_copied() {
    let temp = TempDir::new();
    let config = temp.write("mine.toml", "[sandbox]\n");
    succeeded(&configure(&temp, "off", Path::new(""), &config, &[]));
    assert_eq!(
        temp.read("secure-host/in/config.toml").unwrap(),
        "[sandbox]\n"
    );
}

#[test]
fn bad_egress_inputs_and_unreadable_files_fail_before_the_image_runs() {
    for (egress, policy, want) in [
        ("yes", None, "egress must be off or write-policy"),
        ("", None, "egress must be off or write-policy"),
        (
            "off",
            Some("policy.toml"),
            "egress-policy needs egress: write-policy",
        ),
        // Its rules are parsed only by the image's proxy at setup, which
        // the action waits for: a file that cannot be read fails here.
        ("write-policy", Some("missing.toml"), "missing.toml"),
        ("write-policy", Some("directory"), "directory"),
    ] {
        let temp = TempDir::new();
        temp.write("policy.toml", "");
        fs::create_dir(temp.path("directory")).unwrap();
        let policy = policy.map(|p| temp.path(p)).unwrap_or_default();
        failed_with(&configure(&temp, egress, &policy, &hosted(), &[]), want);
        assert_eq!(temp.read("sudo-args"), None, "{egress} {policy:?}");
    }
}

#[test]
fn a_refused_configuration_fails_with_its_stderr_and_writes_none() {
    let temp = TempDir::new();
    let sudo = [
        ("FAKE_SUDO_STATUS", "1"),
        ("FAKE_SUDO_STDOUT", "partial"),
        ("FAKE_SUDO_STDERR", "lock-runner required"),
    ];
    let out = configure(&temp, "off", Path::new(""), &hosted(), &sudo);
    failed_with(&out, "host configuration refused: lock-runner required");
    assert_eq!(temp.read("secure-host/config.toml"), None);
}

#[test]
fn runner_env_passes_only_trust_store_paths_under_the_proxy_directory() {
    let file = "NODE_EXTRA_CA_CERTS=/etc/egress-proxy/ca.pem\nREQUESTS_CA_BUNDLE=/etc/egress-proxy/ca-bundle.pem\n";
    let cases = [
        (format!("# exported\n{file}\n"), Ok(file)),
        // The last line without its newline.
        (file.trim_end().to_owned(), Ok(file)),
        (String::new(), Err("runner.env: no trust store to export")),
        (
            "# only a comment\n\n".to_owned(),
            Err("runner.env: no trust store to export"),
        ),
        (
            "NODE_OPTIONS=--require=/tmp/x.js".to_owned(),
            Err("runner.env: refused"),
        ),
        (
            "BASH_ENV=/etc/egress-proxy/ca.pem".to_owned(),
            Err("runner.env: refused"),
        ),
        (
            "NODE_EXTRA_CA_CERTS=/tmp/ca.pem".to_owned(),
            Err("runner.env: refused"),
        ),
        (
            "NODE_EXTRA_CA_CERTS=/etc/egress-proxy/..".to_owned(),
            Err("runner.env: refused"),
        ),
        (
            "NODE_EXTRA_CA_CERTS=/etc/egress-proxy/ca.pem\nX<<EOF".to_owned(),
            Err("runner.env: refused"),
        ),
    ];
    for (text, want) in cases {
        let temp = TempDir::new();
        let runner_env = temp.write("runner.env", &text);
        let out = step(PROXY_STEP).run(
            &temp,
            &[("ACTION", &secure_host()), ("PROXY_ENV", &runner_env)],
            &[],
        );
        match want {
            Ok(want) => {
                succeeded(&out);
                assert_eq!(temp.read("env").as_deref(), Some(want), "{text:?}");
            }
            Err(want) => {
                failed_with(&out, want);
                assert_eq!(temp.read("env"), None, "{text:?}");
            }
        }
    }
}

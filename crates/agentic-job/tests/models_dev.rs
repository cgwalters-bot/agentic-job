//! `models-dev` against a local Git repository standing in for models.dev.

// clippy.toml lets test functions unwrap, but not the helpers they share.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

/// Git with no configuration but what is given here, and commits that
/// are the same on every run.
const GIT_ENV: [(&str, &str); 8] = [
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_AUTHOR_NAME", "agent"),
    ("GIT_AUTHOR_EMAIL", "agent@localhost"),
    ("GIT_AUTHOR_DATE", "2026-01-02T03:04:05Z"),
    ("GIT_COMMITTER_NAME", "agent"),
    ("GIT_COMMITTER_EMAIL", "agent@localhost"),
    ("GIT_COMMITTER_DATE", "2026-01-02T03:04:05Z"),
];

const DIR: &str = "crates/agentic-job/src/run/models-dev";
const LICENSE: &str = "MIT License\n\nmodels.dev\n";
const OPUS: &str = "[cost.text.input]\nprice = 5\ncache = { read = 0.5, write = { \"5m\" = 6.25 } }\n\
                    [[cost.text.input.overrides]]\nwhen = { context = { gt = 200_000 } }\nprice = 10\n\
                    [cost.text.output]\nprice = 25.5\n";
const UNPRICED: &str = "[cost.text.input]\nprice = 2\n[cost.text.output]\nprice = 10\n";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .envs(GIT_ENV)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Commits FILES (a path and its text, or None to delete it) to UPSTREAM's
/// checked-out branch, and returns the commit.
fn commit(upstream: &Path, files: &[(&str, Option<&str>)]) -> String {
    for (path, text) in files {
        let path = upstream.join(path);
        match text {
            Some(text) => {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            None => fs::remove_file(path).unwrap(),
        }
    }
    git(upstream, &["add", "--all"]);
    git(upstream, &["commit", "--quiet", "--message=prices"]);
    git(upstream, &["rev-parse", "HEAD"])
}

/// `models-dev` in WORK, pinned to COMMIT by a prices.json whose other
/// fields are no extract at all.
fn run(work: &Path, upstream: &Path, commit: &str, args: &[&str]) -> Output {
    let dir = work.join(DIR);
    fs::create_dir_all(&dir).unwrap();
    let pin = json!({"commit": commit, "models": {"bad": {"input": -1}}});
    fs::write(dir.join("prices.json"), pin.to_string()).unwrap();
    generate(work, upstream, args)
}

fn generate(work: &Path, upstream: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_models-dev"))
        .current_dir(work)
        .args(args)
        .arg(format!("--source=file://{}", upstream.display()))
        .envs(GIT_ENV)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn models_dev() {
    let tmp = tempfile::tempdir().unwrap();
    let upstream = tmp.path().join("models.dev");
    let work = tmp.path().join("work");
    fs::create_dir_all(&upstream).unwrap();
    git(&upstream, &["init", "--quiet", "--initial-branch=dev"]);
    // What a partial fetch of a commit and its blobs by hash needs.
    git(&upstream, &["config", "uploadpack.allowFilter", "true"]);
    git(
        &upstream,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );
    // Enough distinct blobs to cross a fetch batch before reaching gpt-9.
    let openai = upstream.join("providers/openai/models");
    fs::create_dir_all(&openai).unwrap();
    for n in 0..150 {
        fs::write(
            openai.join(format!("fixture-{n}.toml")),
            format!("# {n}\n{UNPRICED}"),
        )
        .unwrap();
    }
    let good = commit(
        &upstream,
        &[
            ("LICENSE", Some(LICENSE)),
            ("README.md", Some("not read\n")),
            ("providers/anthropic/models/claude-opus-9.toml", Some(OPUS)),
            ("providers/openai/models/gpt-9.toml", Some(OPUS)),
            ("providers/openai/models/gpt-9-tts.toml", Some(UNPRICED)),
            ("providers/other/models/x.toml", Some(OPUS)),
        ],
    );

    let help = Command::new(env!("CARGO_BIN_EXE_models-dev"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success(), "{help:?}");

    // A bad row of the old file is written again; only its commit is read.
    let out = run(&work, &upstream, &good, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let rates = json!({"input": 5.0, "cached_input": 0.5, "output": 25.5});
    let prices: Value =
        serde_json::from_str(&fs::read_to_string(work.join(DIR).join("prices.json")).unwrap())
            .unwrap();
    assert_eq!(
        prices,
        json!({
            "source": format!("file://{}", upstream.display()),
            "commit": good,
            "date": "2026-01-02",
            "models": {"anthropic/claude-opus-9": rates, "openai/gpt-9": rates},
        })
    );
    assert_eq!(
        fs::read_to_string(work.join(DIR).join("LICENSE")).unwrap(),
        LICENSE
    );
    let check = generate(&work, &upstream, &["--check"]);
    assert!(check.status.success(), "{}", stderr(&check));
    fs::write(work.join(DIR).join("LICENSE"), "changed\n").unwrap();
    let check = generate(&work, &upstream, &["--check"]);
    assert!(!check.status.success());
    assert!(
        stderr(&check).contains("run `just models-dev`"),
        "{check:?}"
    );

    // Refuse either output before replacing anything, even if the other
    // output is stale. In particular, never write through a local LICENSE.
    let dir = work.join(DIR);
    let prices_path = dir.join("prices.json");
    let license_path = dir.join("LICENSE");
    let stale = json!({"commit": good}).to_string();
    fs::write(&prices_path, &stale).unwrap();
    let outside = tmp.path().join("outside");
    fs::write(&outside, "leave this alone\n").unwrap();
    fs::remove_file(&license_path).unwrap();
    std::os::unix::fs::symlink(&outside, &license_path).unwrap();
    let out = generate(&work, &upstream, &[]);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "leave this alone\n");
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr(&out).contains("LICENSE"), "{out:?}");
    assert_eq!(fs::read_to_string(&prices_path).unwrap(), stale);
    assert!(fs::symlink_metadata(&license_path).unwrap().is_symlink());
    fs::remove_file(&license_path).unwrap();

    fs::remove_file(&prices_path).unwrap();
    fs::write(&outside, &stale).unwrap();
    std::os::unix::fs::symlink(&outside, &prices_path).unwrap();
    let out = generate(&work, &upstream, &[]);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr(&out).contains("prices.json"), "{out:?}");
    assert_eq!(fs::read_to_string(&outside).unwrap(), stale);
    assert!(!license_path.exists());
    fs::remove_file(&prices_path).unwrap();

    // A regular destination with a second hard link must be replaced, not
    // truncated in place. Both paths must have been checked before this.
    fs::hard_link(&outside, &prices_path).unwrap();
    let out = generate(&work, &upstream, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read_to_string(&outside).unwrap(), stale);
    assert_ne!(fs::read_to_string(&prices_path).unwrap(), stale);

    let moved = tmp.path().join("moved-crates");
    fs::rename(work.join("crates"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, work.join("crates")).unwrap();
    let out = generate(&work, &upstream, &[]);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr(&out).contains("crates"), "{out:?}");
    fs::remove_file(work.join("crates")).unwrap();
    fs::rename(&moved, work.join("crates")).unwrap();

    // A commit off the branch, even one in the same repository.
    git(&upstream, &["checkout", "--quiet", "-b", "fork"]);
    let fork = commit(&upstream, &[("LICENSE", Some("fork\n"))]);
    git(&upstream, &["checkout", "--quiet", "dev"]);

    let model = "providers/openai/models/gpt-9.toml";
    let refused: Vec<(String, &str)> = vec![
        (fork, "is not on models.dev's dev branch"),
        (
            commit(&upstream, &[(model, Some(&OPUS.replace("25.5", "-1")))]),
            "not a number of dollars",
        ),
        (
            commit(
                &upstream,
                &[
                    (model, Some(OPUS)),
                    (
                        "providers/openai/models/gpt-9-2026-01-01.toml",
                        Some(&OPUS.replace("25.5", "26")),
                    ),
                ],
            ),
            "and another name for it differently",
        ),
        (
            commit(
                &upstream,
                &[
                    ("providers/openai/models/gpt-9-2026-01-01.toml", None),
                    (model, Some(&format!("{OPUS}#{}\n", "x".repeat(1 << 20)))),
                ],
            ),
            "is larger than",
        ),
        (
            {
                fs::write(upstream.join(model), OPUS).unwrap();
                fs::remove_file(upstream.join("LICENSE")).unwrap();
                std::os::unix::fs::symlink(
                    work.join(DIR).join("prices.json"),
                    upstream.join("LICENSE"),
                )
                .unwrap();
                commit(&upstream, &[])
            },
            "LICENSE is not a regular file",
        ),
    ];
    for (commit, want) in refused {
        let out = run(&work, &upstream, &commit, &[]);
        assert!(!out.status.success(), "{want}");
        assert!(stderr(&out).contains(want), "{want}: {}", stderr(&out));
        assert!(
            fs::read_to_string(work.join(DIR).join("prices.json"))
                .unwrap()
                .contains(r#""bad""#),
            "{want}: written"
        );
    }
}

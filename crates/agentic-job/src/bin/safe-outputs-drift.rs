//! Report path-level drift without checking out or executing any gh-aw code.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use yaml_rust2::{Yaml, YamlLoader};

const UPSTREAM: &str = "https://github.com/github/gh-aw";
const LATEST: &str = "https://api.github.com/repos/github/gh-aw/releases/latest";
const GH_AW: &str = "github/gh-aw";
const SETUP: &str = "github/gh-aw/actions/setup@";
const MAX_LISTED: usize = 12;
const MAX_PATH_BYTES: usize = 180;
// Bound memory if upstream returns a very large release or path list. A list
// over the read limit fails the comparison rather than claiming an exact count.
const MAX_COMMAND_BYTES: u64 = 2 * 1024 * 1024;

type Area = (&'static str, &'static [&'static str]);

// Keep the JS directory together: the collector and handlers share helpers,
// limits, tests and data whose names do not all mention safe outputs.
const RUNTIME: Area = ("Runtime scripts, tests and data", &["actions/setup/js/"]);
const SETUP_ACTION: Area = (
    "Setup action",
    &["actions/setup/", ":(exclude)actions/setup/js/"],
);
const COMPILER: Area = (
    "Compiler and schemas",
    &[
        ":(glob)pkg/workflow/*safe_output*.go",
        "pkg/workflow/js/safe_outputs_tools.json",
        "pkg/parser/schemas/main_workflow_schema.json",
        "schemas/agent-output.json",
    ],
);
const LOCKS: Area = (
    "Compiled workflows (validation generator inputs; may include unrelated changes)",
    &[":(glob).github/workflows/*.lock.yml"],
);

struct Baseline<'a> {
    name: &'static str,
    commit: &'a str,
    areas: &'static [Area],
}

fn commit(value: &str) -> Result<&str> {
    ensure!(
        value.len() == 40
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "expected a full commit SHA"
    );
    Ok(value)
}

fn unique<'a>(mut values: impl Iterator<Item = &'a Yaml>) -> Result<&'a Yaml> {
    let first = values.next().context("pin step not found")?;
    ensure!(values.next().is_none(), "ambiguous pin steps");
    Ok(first)
}

fn ci_pin<'a>(ci: &'a Yaml, job: &str) -> Result<&'a str> {
    let steps = ci["jobs"][job]["steps"].as_vec().context("missing steps")?;
    let step = unique(
        steps
            .iter()
            .filter(|s| s["with"]["repository"].as_str() == Some(GH_AW)),
    )?;
    commit(
        step["with"]["ref"]
            .as_str()
            .context("missing checkout ref")?,
    )
}

fn baselines<'a>(ci: &'a Yaml, apply: &'a Yaml) -> Result<[Baseline<'a>; 3]> {
    let steps = apply["jobs"]["apply"]["steps"]
        .as_vec()
        .context("missing apply steps")?;
    let step = unique(
        steps
            .iter()
            .filter(|s| s["uses"].as_str().is_some_and(|s| s.starts_with(SETUP))),
    )?;
    let publication = commit(
        step["uses"]
            .as_str()
            .and_then(|s| s.strip_prefix(SETUP))
            .context("missing setup ref")?,
    )?;
    ensure!(
        ci_pin(ci, "publication")? == publication && ci_pin(ci, "rust")? == publication,
        "CI publication/handler and apply pins disagree"
    );
    Ok([
        Baseline {
            name: "CI corpus",
            commit: ci_pin(ci, "corpus").context("corpus pin")?,
            areas: &[RUNTIME],
        },
        Baseline {
            name: "CI validation and handler limits",
            commit: ci_pin(ci, "lint").context("validation pin")?,
            areas: &[RUNTIME, COMPILER, LOCKS],
        },
        Baseline {
            name: "GitHub apply and CI publication",
            commit: publication,
            areas: &[RUNTIME, SETUP_ACTION],
        },
    ])
}

fn workflow(name: &str) -> Result<Yaml> {
    let source = fs::read_to_string(format!(".github/workflows/{name}.yml"))?;
    YamlLoader::load_from_str(&source)?
        .into_iter()
        .next()
        .context("empty workflow")
}

// Do not replay child stderr: remote messages are data, not Actions commands.
fn output(cmd: &mut Command) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .context("missing command stdout")?
        .take(MAX_COMMAND_BYTES + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() as u64 > MAX_COMMAND_BYTES {
        let _ = child.kill();
        child.wait()?;
        read?;
        anyhow::bail!("command output exceeded the read limit");
    }
    let status = child.wait()?;
    ensure!(
        status.success(),
        "{} exited with {status}",
        cmd.get_program().to_string_lossy()
    );
    Ok(bytes)
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

fn latest_release() -> Result<String> {
    let json = output(Command::new("curl").args([
        "--disable",
        "--fail",
        "--silent",
        "--max-time",
        "30",
        LATEST,
    ]))?;
    let release: Release = serde_json::from_slice(&json)?;
    ensure!(
        !release.draft && !release.prerelease,
        "expected a stable release"
    );
    let tag = release.tag_name;
    // Only use a simple tag in the Git ref and release link; don't let release
    // metadata supply refspec syntax or markup.
    ensure!(
        !tag.is_empty()
            && tag.len() <= 64
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid release tag"
    );
    Ok(tag)
}

fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(["-c", "credential.helper="])
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn fetch(dir: &Path, refs: &[&str]) -> Result<()> {
    output(
        git(dir)
            .args([
                "fetch",
                "--quiet",
                "--no-tags",
                "--depth=1",
                "--filter=blob:none",
                UPSTREAM,
            ])
            .args(refs),
    )?;
    Ok(())
}

fn compare(dir: &Path, baseline: &Baseline<'_>, latest: &str, summary: &mut String) -> Result<()> {
    let mut total = 0;
    for (name, paths) in baseline.areas {
        let diff = output(
            git(dir)
                .args([
                    "diff",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    "--no-ext-diff",
                    baseline.commit,
                    latest,
                    "--",
                ])
                .args(*paths),
        )
        .with_context(|| format!("comparing {}: {name}", baseline.name))?;
        let mut names = diff.split(|&b| b == 0).filter(|p| !p.is_empty());
        let count = names.clone().count();
        total += count;
        writeln!(summary, "\n**{name}: {count} changed paths**")?;
        if count == 0 {
            continue;
        }
        writeln!(summary, "\n```text")?;
        for path in names.by_ref().take(MAX_LISTED) {
            // An upstream path could close the code fence or add misleading
            // lines. Only show short, ordinary paths, not arbitrary bytes.
            let safe = path.len() <= MAX_PATH_BYTES
                && path
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b));
            writeln!(
                summary,
                "{}",
                if safe {
                    std::str::from_utf8(path)?
                } else {
                    "[path not displayed]"
                }
            )?;
        }
        if count > MAX_LISTED {
            writeln!(summary, "… {} more", count - MAX_LISTED)?;
        }
        writeln!(summary, "```")?;
    }
    if total == 0 {
        writeln!(summary, "\nNo relevant changes.")?;
    }
    Ok(())
}

fn report(summary: &mut String) -> Result<()> {
    let ci = workflow("ci").context("reading CI pins")?;
    let apply = workflow("apply").context("reading apply pin")?;
    let baselines = baselines(&ci, &apply).context("reading compatibility pins")?;
    let tag = latest_release().context("looking up the latest stable gh-aw release")?;
    writeln!(
        summary,
        "\nLatest stable release: [{tag}]({UPSTREAM}/releases/tag/{tag})"
    )?;
    let repo = tempfile::tempdir()?;
    let dir = repo.path();
    output(git(dir).args(["init", "--quiet", "--bare"]))
        .context("initializing comparison repository")?;
    fetch(dir, &[&format!("refs/tags/{tag}")]).context("fetching the release tag")?;
    let sha = output(git(dir).args(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]))
        .context("resolving the release tag to a commit")?;
    let latest = commit(std::str::from_utf8(&sha)?.trim())?;
    writeln!(summary, "\nRelease commit: `{latest}`")?;
    for b in &baselines {
        let pin = b.commit;
        writeln!(
            summary,
            "\n- {}: `{pin}` ([diff]({UPSTREAM}/compare/{pin}..{latest}))",
            b.name
        )?;
    }
    let pins = baselines.each_ref().map(|b| b.commit);
    fetch(dir, &pins).context("fetching the pinned commits")?;
    for b in &baselines {
        writeln!(summary, "\n### {}", b.name)?;
        compare(dir, b, latest, summary)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut summary = String::from("## gh-aw safe-outputs drift\n");
    let result = report(&mut summary);
    if let Err(e) = &result {
        // Only the outer context belongs in the summary; detailed errors
        // may contain data from the upstream response.
        writeln!(summary, "\n**Report failed: {e}.**")?;
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?
            .write_all(summary.as_bytes())?;
    } else {
        print!("{summary}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(dir: &Path) -> String {
        output(git(dir).args(["add", "."])).unwrap();
        output(git(dir).args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--no-gpg-sign",
            "--quiet",
            "--allow-empty",
            "-m",
            "snapshot",
        ]))
        .unwrap();
        String::from_utf8(output(git(dir).args(["rev-parse", "HEAD"])).unwrap())
            .unwrap()
            .trim()
            .to_owned()
    }

    #[test]
    fn reads_distinct_compatibility_pins() {
        let corpus = "1".repeat(40);
        let validation = "2".repeat(40);
        let publication = "3".repeat(40);
        let mut ci = String::from("jobs:\n");
        for (job, pin) in [
            ("lint", &validation),
            ("corpus", &corpus),
            ("publication", &publication),
            ("rust", &publication),
        ] {
            writeln!(
                ci,
                "  {job}: {{steps: [{{with: {{repository: {GH_AW}, ref: '{pin}'}}}}]}}"
            )
            .unwrap();
        }
        let ci = YamlLoader::load_from_str(&ci).unwrap();
        let apply = |pin: &str| {
            YamlLoader::load_from_str(&format!(
                "jobs: {{apply: {{steps: [{{uses: '{SETUP}{pin}'}}]}}}}"
            ))
            .unwrap()
        };
        let matching = apply(&publication);
        let pins = baselines(&ci[0], &matching[0]).unwrap().map(|b| b.commit);
        assert_eq!(pins, [&corpus, &validation, &publication]);
        assert!(baselines(&ci[0], &apply(&corpus)[0]).is_err());
    }

    #[test]
    fn compares_trees_and_bounds_the_path_summary() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        output(git(dir).args(["init", "--quiet"])).unwrap();
        let old = snapshot(dir);
        let baseline = Baseline {
            name: "test",
            commit: &old,
            areas: &[RUNTIME, SETUP_ACTION, COMPILER, LOCKS],
        };
        fs::create_dir_all(dir.join("actions/setup/js")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("pkg/workflow")).unwrap();
        for path in [
            "actions/setup/js/00\n```",
            "actions/setup/action.yml",
            ".github/workflows/example.lock.yml",
            "pkg/workflow/compiler_safe_outputs.go",
            "unrelated.txt",
        ] {
            fs::write(dir.join(path), "test").unwrap();
        }
        for i in 0..MAX_LISTED {
            fs::write(
                dir.join(format!("actions/setup/js/file-{i:02}.cjs")),
                "test",
            )
            .unwrap();
        }
        let new = snapshot(dir);

        let mut summary = String::new();
        compare(dir, &baseline, &old, &mut summary).unwrap();
        assert!(summary.contains("No relevant changes."));
        summary.clear();
        compare(dir, &baseline, &new, &mut summary).unwrap();
        for expected in [
            "Runtime scripts, tests and data: 13 changed paths",
            "Setup action: 1 changed paths",
            "actions/setup/action.yml",
            ".github/workflows/example.lock.yml",
            "pkg/workflow/compiler_safe_outputs.go",
            "[path not displayed]",
            "… 1 more",
        ] {
            assert!(summary.contains(expected), "missing {expected}: {summary}");
        }
        assert!(!summary.contains("unrelated.txt"));
        assert!(!summary.contains("No relevant changes."));
        summary.clear();
        assert!(compare(dir, &baseline, &"0".repeat(40), &mut summary).is_err());
        assert!(!summary.contains("No relevant changes."));
    }
}

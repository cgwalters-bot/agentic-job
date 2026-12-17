//! models-dev: writes the vendored models.dev price extract again.
//!
//! ```text
//! models-dev [--check]
//! ```
//!
//! Run from the repository root. Reads only the models.dev commit that
//! `crates/agentic-job/src/run/models-dev/prices.json` names, so a bad row
//! there can be written again, and fetches that commit with Git, never the
//! live site, so the same commit always gives the same file. The commit
//! must be on models.dev's `dev` branch before anything of its tree is
//! fetched. Its license and provider model files are read as regular
//! blobs of its tree, each of bounded size, in a bare repository: there is
//! no checkout, so no symlink is followed. The extract holds each model's
//! base-tier text rates and passes the validation runs read it with before
//! it is written beside models.dev's MIT notice. Renovate moves the
//! commit; `--check` writes nothing and fails while the files differ from
//! what the commit holds.
//!
//! Git is asked for branch history without trees, then the pinned tree
//! without blobs, then at most 128 selected blobs per request and 4,096
//! selected paths in all. After each blob fetch, Git's reported sizes
//! limit what we read to 1 MiB per file and 32 MiB in total. These are
//! not limits on downloaded pack bytes or Git's runtime: the server can
//! ignore filters, and the blob sizes are checked after download.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use agentic_job::run::prices::{Extract, Prices, Rates};
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde::Deserialize;
use toml::Value;

const DIR: &str = "crates/agentic-job/src/run/models-dev";
const PRICES: &str = "prices.json";
const LICENSE: &str = "LICENSE";
const SOURCE: &str = "https://github.com/anomalyco/models.dev";
/// The branch Renovate follows (`.github/renovate.json`).
const BRANCH: &str = "dev";
/// The providers runs use, by their directory under `providers/`.
const PROVIDERS: [&str; 2] = ["anthropic", "openai"];
/// A license or model file is a page of text; anything far larger is not one.
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 32 * MAX_BYTES;
const MAX_FILES: usize = 4096;
const BATCH_SIZE: usize = 128;
/// `git ls-tree`'s modes of a regular file.
const REGULAR: [&str; 2] = ["100644", "100755"];

/// Writes crates/agentic-job/src/run/models-dev/ again from the
/// models.dev commit its prices.json names. Run from the repository root.
#[derive(Parser)]
struct Args {
    /// Write nothing, and fail while the files differ from what the
    /// commit holds.
    #[arg(long)]
    check: bool,
    /// The models.dev Git repository.
    #[arg(long, default_value = SOURCE)]
    source: String,
}

/// All that is read of the vendored file.
#[derive(Deserialize)]
struct Pin {
    commit: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let dir = output_dir(Path::new(DIR))?;
    // Keep all operations relative to the opened directory, even if a
    // component of its original path is replaced during the fetch.
    let opened = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    for name in [PRICES, LICENSE] {
        check_destination(&opened, name)?;
    }
    let old = fs::read_to_string(opened.join(PRICES)).context("reading the local prices.json")?;
    let commit = serde_json::from_str::<Pin>(&old)
        .context("reading the commit the local prices.json names")?
        .commit;
    ensure!(
        commit.len() == 40
            && commit
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{DIR}/{PRICES} names no full commit: {commit:?}"
    );
    let repo = tempfile::tempdir()?;
    let repo = repo.path();
    let date = fetch(repo, &args.source, &commit)?;
    let mut files = blobs(repo, &commit)?;
    let license = files
        .remove(LICENSE)
        .with_context(|| format!("models.dev {commit} has no {LICENSE}"))?;
    let extract = Extract {
        source: args.source,
        models: models(&files)?,
        commit,
        date,
    };
    let prices = serde_json::to_string_pretty(&extract)? + "\n";
    Prices::parse(&prices).with_context(|| format!("models.dev {}", extract.commit))?;
    let outputs = [(PRICES, prices), (LICENSE, license)];
    if args.check {
        for (name, text) in outputs {
            ensure!(
                fs::read_to_string(opened.join(name)).ok().as_deref() == Some(text.as_str()),
                "{DIR}/{name} is not what models.dev {} holds: run `just models-dev` and commit the result",
                extract.commit
            );
        }
    } else {
        // Recheck both names before publishing either replacement.
        for (name, _) in &outputs {
            check_destination(&opened, name)?;
        }
        let mut pending = Vec::new();
        for (name, text) in outputs {
            let mut tmp = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o666))
                .tempfile_in(&opened)
                .with_context(|| format!("creating temporary file for {DIR}/{name}"))?;
            tmp.write_all(text.as_bytes())
                .with_context(|| format!("writing temporary file for {DIR}/{name}"))?;
            pending.push((name, tmp));
        }
        for (name, tmp) in pending {
            tmp.persist(opened.join(name))
                .with_context(|| format!("replacing {DIR}/{name}"))?;
        }
    }
    Ok(())
}

fn output_dir(path: &Path) -> Result<rustix::fd::OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = openat(CWD, ".", flags, Mode::empty()).context("opening the checkout root")?;
    let mut walked = PathBuf::new();
    for part in path.components() {
        walked.push(part);
        dir = openat(&dir, part.as_os_str(), flags, Mode::empty())
            .with_context(|| format!("opening {} without following symlinks", walked.display()))?;
    }
    Ok(dir)
}

fn check_destination(dir: &Path, name: &str) -> Result<()> {
    match fs::symlink_metadata(dir.join(name)) {
        Ok(meta) => ensure!(meta.is_file(), "{DIR}/{name} is not a regular file"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("checking {DIR}/{name}")),
    }
    Ok(())
}

/// Fetches COMMIT's trees, without blobs, from SOURCE into a bare
/// repository at REPO, and returns the commit's date. COMMIT must be on
/// models.dev's `BRANCH`, checked before its trees are fetched: GitHub
/// serves a fork's or an unmerged pull request's commit by hash from the
/// same URL.
fn fetch(repo: &Path, source: &str, commit: &str) -> Result<String> {
    let branch = format!("+refs/heads/{BRANCH}:refs/remotes/origin/{BRANCH}");
    for args in [
        &["init", "--quiet", "--bare"][..],
        &["remote", "add", "origin", source],
        // The branch's commits alone, for the ancestry check.
        &["fetch", "--quiet", "--filter=tree:0", "origin", &branch],
    ] {
        git(repo, args, None)?;
    }
    let on_branch = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", "--is-ancestor", commit])
        .arg(format!("origin/{BRANCH}"))
        .stderr(Stdio::null())
        .status()
        .context("running git")?;
    ensure!(
        on_branch.success(),
        "{commit} is not on models.dev's {BRANCH} branch"
    );
    git(
        repo,
        &[
            "fetch",
            "--quiet",
            "--depth=1",
            "--filter=blob:none",
            "origin",
            commit,
        ],
        None,
    )?;
    Ok(
        git(repo, &["show", "--no-patch", "--format=%cs", commit], None)?
            .trim_end()
            .to_owned(),
    )
}

/// COMMIT's `LICENSE` and the model files of PROVIDERS by their paths,
/// each a regular file of at most MAX_BYTES of UTF-8.
fn blobs(repo: &Path, commit: &str) -> Result<BTreeMap<String, String>> {
    let dirs = PROVIDERS.map(|p| format!("providers/{p}/models/"));
    let mut args = vec!["ls-tree", "-z", commit, "--", LICENSE];
    args.extend(dirs.iter().map(String::as_str));
    let mut oids = Vec::new();
    for entry in git(repo, &args, None)?.split_terminator('\0') {
        let (meta, path) = entry
            .split_once('\t')
            .with_context(|| format!("unexpected git ls-tree line {entry:?}"))?;
        if path != LICENSE && !path.ends_with(".toml") {
            continue;
        }
        let oid = match meta.split(' ').collect::<Vec<_>>()[..] {
            [mode, "blob", oid] if REGULAR.contains(&mode) => oid,
            _ => bail!("models.dev's {path} is not a regular file ({meta})"),
        };
        ensure!(
            oids.len() < MAX_FILES,
            "models.dev has more than {MAX_FILES} selected files"
        );
        oids.push((path.to_owned(), oid.to_owned()));
    }
    let mut files = BTreeMap::new();
    let mut total_bytes = 0;
    for batch in oids.chunks(BATCH_SIZE) {
        read_batch(repo, batch, &mut files, &mut total_bytes)?;
    }
    Ok(files)
}

fn read_batch(
    repo: &Path,
    batch: &[(String, String)],
    files: &mut BTreeMap<String, String>,
    total_bytes: &mut u64,
) -> Result<()> {
    let list: String = batch.iter().map(|(_, oid)| format!("{oid}\n")).collect();
    git(
        repo,
        &[
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--recurse-submodules=no",
            "--filter=blob:none",
            "--stdin",
            "origin",
        ],
        Some(&list),
    )?;
    let sizes = git(
        repo,
        &["cat-file", "--batch-check=%(objectsize)"],
        Some(&list),
    )?;
    ensure!(
        sizes.lines().count() == batch.len(),
        "unexpected number of Git blob sizes"
    );
    for ((path, _), size) in batch.iter().zip(sizes.lines()) {
        let size = size
            .parse::<u64>()
            .with_context(|| format!("reading Git blob size for models.dev's {path}"))?;
        ensure!(
            size <= MAX_BYTES,
            "models.dev's {path} is larger than {MAX_BYTES} bytes"
        );
        *total_bytes += size;
        ensure!(
            *total_bytes <= MAX_TOTAL_BYTES,
            "models.dev's selected files exceed {MAX_TOTAL_BYTES} bytes in total"
        );
    }
    for (path, oid) in batch {
        let text = git(repo, &["cat-file", "blob", oid], None)
            .with_context(|| format!("reading models.dev's {path}"))?;
        files.insert(path.clone(), text);
    }
    Ok(())
}

/// git's output.
fn git(repo: &Path, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running git")?;
    let (out, wrote) = thread::scope(|scope| {
        // Git can fill stdout or stderr before it finishes reading stdin.
        let writer = input
            .zip(child.stdin.take())
            .map(|(input, mut stdin)| scope.spawn(move || stdin.write_all(input.as_bytes())));
        let out = child.wait_with_output();
        (out, writer.map(|writer| writer.join()))
    });
    let out = out.context("waiting for git")?;
    ensure!(
        out.status.success(),
        "git {}: {}{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim_end()
    );
    if let Some(wrote) = wrote {
        wrote
            .map_err(|_| anyhow::anyhow!("Git input writer panicked"))?
            .context("writing Git input")?;
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// Every model of PROVIDERS in FILES that has base-tier text rates; a
/// model without them is left out, and so unpriced.
fn models(files: &BTreeMap<String, String>) -> Result<BTreeMap<String, Rates>> {
    let mut models = BTreeMap::new();
    let mut unpriced = Vec::new();
    for (path, text) in files {
        let Some((provider, id)) = PROVIDERS.iter().find_map(|p| {
            let id = path.strip_prefix(&format!("providers/{p}/models/"))?;
            Some((p, id.strip_suffix(".toml")?))
        }) else {
            bail!("unexpected models.dev file {path}");
        };
        ensure!(
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)),
            "unexpected model file name {path}"
        );
        let model: toml::Table =
            toml::from_str(text).with_context(|| format!("parsing models.dev's {path}"))?;
        match rates(&model) {
            Some(rates) => {
                models.insert(format!("{provider}/{id}"), rates);
            }
            None => unpriced.push(format!("{provider}/{id}")),
        }
    }
    // So that a model losing its price shows in the log too.
    eprintln!("Left out, unpriced: {}", unpriced.join(", "));
    Ok(models)
}

/// `[cost.text.input]`'s price and cache read price and
/// `[cost.text.output]`'s price: the rates without long-prompt
/// `overrides`, multipliers or cache writes.
fn rates(model: &toml::Table) -> Option<Rates> {
    let text = model.get("cost")?.get("text")?;
    let input = text.get("input")?;
    let price = |v: Option<&Value>| match v? {
        Value::Integer(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    };
    Some(Rates {
        input: price(input.get("price"))?,
        cached_input: price(input.get("cache").and_then(|c| c.get("read")))?,
        output: price(text.get("output").and_then(|o| o.get("price")))?,
    })
}

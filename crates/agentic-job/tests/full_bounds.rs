//! Exact full-file confirmation through the public policy CLI.

use std::{
    fs,
    process::{Command, Output},
};

const FULL: &str = "\
hosts=['github.com']
repos=['octo/repo']
bases=['main']
max_outputs=3
native_handlers=['create_pull_request']
[github.outputs]
create_pull_request={max=1}
[github.trigger]
events=['pull_request_target']
";

fn compile(shared: &str, caller: Option<&str>, org: Option<&str>) -> Output {
    let dir = tempfile::tempdir().expect("create fixture directory");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentic-job"));
    cmd.current_dir(dir.path()).args([
        "policy",
        "--allow",
        "shared.toml",
        "--repo",
        "octo/repo",
        "--clone-url",
        "https://github.com/octo/repo",
        "--base",
        "main",
        "--kind",
        "branch",
        "--outputs",
        "create_pull_request",
        "--max-outputs",
        "max",
    ]);
    fs::write(dir.path().join("shared.toml"), shared).expect("write shared policy");
    if let Some(caller) = caller {
        fs::write(dir.path().join("caller.toml"), caller).expect("write caller policy");
        cmd.args([
            "--shared-bounds",
            "--tighten-only",
            "--calling-repo",
            "octo/repo",
            "--repo-allow",
            "caller.toml",
        ]);
    }
    if let Some(org) = org {
        fs::write(dir.path().join("org.toml"), org).expect("write organization policy");
        cmd.args(["--org-allow", "org.toml"]);
    }
    cmd.output().expect("run policy compiler")
}

fn refused(out: Output, keys: &[&str]) {
    let err = String::from_utf8(out.stderr).expect("UTF-8 diagnostic");
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("slim overlay"), "{err}");
    for key in keys {
        assert!(err.contains(key), "{key}: {err}");
    }
}

#[test]
fn matching_full_policy_compiles_like_standalone() {
    let expected = compile(FULL, None, None);
    assert!(expected.status.success(), "{expected:?}");
    for caller in [
        FULL.to_owned(),
        FULL.replace("{max=1}", "{ max = 1 } # same limit"),
    ] {
        let out = compile(FULL, Some(&caller), None);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, expected.stdout);
    }
}

#[test]
fn shared_overlay_options_are_not_full_policy_fields() {
    let shared = format!("{FULL}[repository_options]\nmax_outputs=4\n");
    let out = compile(&shared, Some(FULL), None);
    assert!(out.status.success(), "{out:?}");
    refused(
        compile(&shared, Some(&shared), None),
        &["repository_options"],
    );
}

#[test]
fn differing_full_policy_names_each_key() {
    let mut combined = FULL.to_owned();
    let mut keys = Vec::new();
    for (from, to, key) in [
        ("'github.com'", "'example.org'", "hosts"),
        ("'octo/repo'", "'octo/other'", "repos"),
        ("'main'", "'release'", "bases"),
        ("max_outputs=3", "max_outputs=2", "max_outputs"),
        ("max=1", "max=2", "github.outputs.create_pull_request.max"),
        (
            "}",
            ",allowed=[]}",
            "github.outputs.create_pull_request.allowed",
        ),
        (
            "[github.trigger]",
            "[github.trigger]\nforks=false",
            "github.trigger.forks",
        ),
    ] {
        refused(compile(FULL, Some(&FULL.replace(from, to)), None), &[key]);
        combined = combined.replace(from, to);
        keys.push(key);
    }
    refused(compile(FULL, Some(&combined), None), &keys);
}

#[test]
fn org_labels_do_not_mask_a_caller_difference() {
    let caller = FULL.replace("max=1", "max=1,allowed=[]");
    let org = FULL.replace("max=1", "max=1,allowed=['review']");
    refused(
        compile(FULL, Some(&caller), Some(&org)),
        &["github.outputs.create_pull_request.allowed"],
    );
}

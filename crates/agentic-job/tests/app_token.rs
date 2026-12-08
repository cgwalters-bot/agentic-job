//! Exercise the trusted mint and its consumer against a loopback forge.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::process::{Command, Output};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use safe_outputs::apply::testing::{Request, serve};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");
const CLIENT_ID: &str = "Iv23liExample0";
const TOKEN: &str = "minted-test-token";

fn key() -> String {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl generates the ephemeral test key");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

fn bindings(role: &str) -> String {
    let mut bindings = json!({
        "status": {"actor_id": 7}, "review": {"actor_id": 7},
        "fork_push": {"actor_id": 7}, "publication": {"actor_id": 7}
    });
    bindings[role] = json!({"actor_id": 7, "app_id": 42, "client_id": CLIENT_ID});
    bindings.to_string()
}

fn jwt(authorization: &str, key: &str) {
    let token = authorization.strip_prefix("Bearer ").unwrap();
    let (input, signature) = token.rsplit_once('.').unwrap();
    let (header, claims) = input.split_once('.').unwrap();
    let decode =
        |part| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    assert_eq!(decode(header)["alg"], "RS256");
    assert_eq!(decode(claims)["iss"], CLIENT_ID);
    let pem: Vec<_> = key.lines().collect();
    let der = STANDARD.decode(pem[1..pem.len() - 1].concat()).unwrap();
    let pair = ring::signature::RsaKeyPair::from_pkcs8(&der).unwrap();
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        pair.public(),
    )
    .verify(
        input.as_bytes(),
        &URL_SAFE_NO_PAD.decode(signature).unwrap(),
    )
    .unwrap();
}

fn result(output: Output, error: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), error.is_empty(), "{stderr}");
    assert!(stderr.contains(error), "wanted {error:?}: {stderr}");
    assert!(!stderr.contains(TOKEN));
}

fn repos(names: &[&str]) -> Value {
    json!({"total_count": names.len(), "repositories": names.iter()
        .map(|name| json!({"full_name": format!("org/{name}")})).collect::<Vec<_>>()})
}

fn reply(request: &Request, mint: &Value, listed: &Value) -> (u16, String) {
    let answer = match request.line.trim_end_matches(" HTTP/1.1") {
        "GET /repos/org/base/installation" | "GET /repos/org/item/installation" => {
            json!({"id": 123})
        }
        "POST /app/installations/123/access_tokens" => return (201, mint.to_string()),
        "POST /graphql" => {
            let login = if request.authorization == "Bearer user-token" {
                "user"
            } else {
                "example[bot]"
            };
            json!({"data": {"viewer": {"databaseId": 7, "login": login}}})
        }
        "GET /users/example%5Bbot%5D" => json!({"id": 7, "type": "Bot"}),
        "GET /apps/example" => json!({"id": 42}),
        "GET /installation/repositories?per_page=100" => listed.clone(),
        "DELETE /installation/token" => return (204, String::new()),
        _ => return (404, json!({"message": "not mocked"}).to_string()),
    };
    (200, answer.to_string())
}

#[test]
fn check_apply_token_holds_the_mint_to_its_exact_scope() {
    let key = key();
    let requested = json!({"contents": "read", "metadata": "read", "pull_requests": "write"});
    let exact: &[&str] = &["Base", "output"];
    for (names, grants, token, error) in [
        (exact, requested.clone(), TOKEN, ""),
        (
            &["base", "output", "extra"][..],
            requested.clone(),
            TOKEN,
            "covers 3 repositories",
        ),
        (
            &["base", "other"][..],
            requested.clone(),
            TOKEN,
            "covers 2 repositories",
        ),
        (
            exact,
            Value::Null,
            "unminted-app-token",
            "missing or invalid App mint receipt",
        ),
        (
            exact,
            requested.clone(),
            "different-app-token",
            "receipt does not match",
        ),
        (
            exact,
            json!({"metadata": "read", "pull_requests": "write"}),
            TOKEN,
            "permissions do not match",
        ),
        (
            exact,
            json!({"contents": "read", "metadata": "read", "pull_requests": "write", "issues": "read"}),
            TOKEN,
            "permissions do not match",
        ),
        (
            exact,
            json!({"contents": "write", "metadata": "read", "pull_requests": "write"}),
            TOKEN,
            "permissions do not match",
        ),
        (exact, Value::Null, TOKEN, "permissions do not match"),
    ] {
        let mint = if token == "unminted-app-token" {
            json!({})
        } else if grants.is_null() {
            json!({"token": TOKEN})
        } else {
            json!({"token": TOKEN, "permissions": grants})
        };
        let listed = repos(names);
        let (api, requests) = serve(usize::MAX, move |req| reply(req, &mint, &listed));
        let command = || {
            let mut command = Command::new(BIN);
            command
                .env("GITHUB_API_URL", &api)
                .env("APPLY_ROLE_BINDINGS", bindings("publication"))
                .env("STATUS_TOKEN", "user-token")
                .env("REVIEW_TOKEN", "user-token")
                .env("PUSH_TOKEN", "user-token");
            command
        };
        let dir = tempfile::tempdir().unwrap();
        let items = dir.path().join("items.json");
        let policy = dir.path().join("policy.json");
        let outputs = dir.path().join("mint");
        std::fs::write(&outputs, "").unwrap();
        std::fs::write(&items, r#"{"items":[{"type":"create_pull_request"}]}"#).unwrap();
        std::fs::write(&policy, json!({
            "repo": "org/output", "clone_url": "https://github.com/org/output", "base": "main",
            "kind": "branch", "max_outputs": 1, "max_patch_bytes": 1024,
                "safe_outputs": {"create_pull_request": {"max": 1, "draft": true,
                    "protected_files": [], "protect_top_level_dot_folders": true,
                    "protected_files_policy": "blocked"}},
            "contract": agentic_job::policy::CONTRACT, "native_handlers": ["create_pull_request"]
        }).to_string()).unwrap();
        let common = [
            "--outputs",
            items.to_str().unwrap(),
            "--output-repo",
            "org/output",
            "--item-repo",
            "org/item",
            "--repo",
            "org/run",
            "--stack-repo",
            "org/base",
        ];
        let minted = command()
            .args(["app-token", "publication"])
            .args(common)
            .env("APP_PRIVATE_KEY", &key)
            .env("GITHUB_OUTPUT", &outputs)
            .output()
            .unwrap();
        let absent = token == "unminted-app-token";
        if absent {
            result(minted, "mint returned no token");
        } else {
            assert_eq!(
                String::from_utf8_lossy(&minted.stdout).trim(),
                format!("::add-mask::{TOKEN}")
            );
            result(minted, "");
        }
        let lookup = requests.try_recv().unwrap();
        let post = requests.try_recv().unwrap();
        jwt(&lookup.authorization, &key);
        assert_eq!(lookup.authorization, post.authorization);
        assert_eq!(
            post.body,
            json!({"repositories": ["base", "output"], "permissions": requested})
        );
        let outputs = std::fs::read_to_string(outputs).unwrap();
        let outputs: BTreeMap<_, _> = outputs
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        assert_eq!(outputs.get("token"), (!absent).then_some(&TOKEN));
        result(
            command()
                .arg("check-apply-token")
                .args(common)
                .arg("--role-policy")
                .arg(&policy)
                .env("PUBLICATION_TOKEN", token)
                .env("PUBLICATION_APP_GRANT", outputs.get("grant").unwrap_or(&""))
                .output()
                .unwrap(),
            error,
        );
        let listed: Vec<_> = requests
            .try_iter()
            .filter(|r| r.line.starts_with("GET /installation/repositories"))
            .collect();
        assert_eq!(
            listed.len(),
            usize::from(error.is_empty() || error.contains("covers"))
        );
        if !absent {
            result(
                command()
                    .args(["app-token", "revoke"])
                    .env("APP_TOKEN", outputs["token"])
                    .output()
                    .unwrap(),
                "",
            );
            let delete = requests.try_recv().unwrap();
            assert!(delete.line.starts_with("DELETE /installation/token "));
            assert_eq!(delete.authorization, format!("Bearer {TOKEN}"));
        }
    }
}

#[test]
fn mint_retries_transient_http_failures_across_lookup_and_issuance() {
    const LOOKUP: &str = "GET /repos/org/item/installation HTTP/1.1";
    const ISSUE: &str = "POST /app/installations/123/access_tokens HTTP/1.1";
    let key = key();
    let items = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(items.path(), r#"{"items":[{"type":"add_comment"}]}"#).unwrap();
    let expected = json!({"issues": "write", "metadata": "read", "pull_requests": "write"});
    for (failures, error, sequence) in [
        (vec![(LOOKUP, 503)], "", vec![LOOKUP, LOOKUP, ISSUE]),
        (vec![(ISSUE, 503)], "", vec![LOOKUP, ISSUE, LOOKUP, ISSUE]),
        (
            vec![(LOOKUP, 404)],
            "could not find the App's repository installation (HTTP 404)",
            vec![LOOKUP],
        ),
        (
            vec![(ISSUE, 422)],
            "the forge did not mint the role's App token (HTTP 422)",
            vec![LOOKUP, ISSUE],
        ),
        (
            vec![(ISSUE, 201)], // Issuance may have succeeded, but its body is unusable.
            "the forge did not mint the role's App token",
            vec![LOOKUP, ISSUE],
        ),
        (
            vec![(LOOKUP, 503), (ISSUE, 503), (ISSUE, 503), (ISSUE, 503)],
            "the forge did not mint the role's App token (HTTP 503)",
            vec![LOOKUP, LOOKUP, ISSUE, LOOKUP, ISSUE, LOOKUP, ISSUE],
        ),
    ] {
        let mut failures = failures.into_iter().peekable();
        let mint = json!({"token": TOKEN, "permissions": expected});
        let (api, requests) = serve(usize::MAX, move |req| {
            if failures.peek().is_some_and(|(line, _)| req.line == *line) {
                let (_, status) = failures.next().unwrap();
                return (status, "refusal-body".to_owned());
            }
            reply(req, &mint, &Value::Null)
        });
        let output = tempfile::NamedTempFile::new().unwrap();
        let minted = Command::new(BIN)
            .args(["app-token", "review", "--outputs"])
            .arg(items.path())
            .args([
                "--item-repo",
                "org/item",
                "--output-repo",
                "org/output",
                "--repo",
                "org/run",
            ])
            .env("GITHUB_API_URL", &api)
            .env("APPLY_ROLE_BINDINGS", bindings("review"))
            .env("APP_PRIVATE_KEY", &key)
            .env("GITHUB_OUTPUT", output.path())
            .output()
            .unwrap();
        for log in [&minted.stdout, &minted.stderr] {
            assert!(!String::from_utf8_lossy(log).contains("refusal-body"));
        }
        result(minted, error);
        let requests: Vec<_> = requests.try_iter().collect();
        let lines: Vec<_> = requests.iter().map(|r| r.line.as_str()).collect();
        assert_eq!(lines, sequence);
        for post in requests.iter().filter(|r| r.line == ISSUE) {
            assert_eq!(
                post.body,
                json!({"repositories": ["item"], "permissions": expected})
            );
        }
        let outputs = std::fs::read_to_string(output.path()).unwrap();
        if error.is_empty() {
            assert!(outputs.starts_with(&format!("token={TOKEN}\ngrant=")));
        } else {
            assert!(outputs.is_empty());
        }
    }
}

#[test]
fn status_app_mints_separately_to_start_and_finish_a_status_comment() {
    let key = key();
    let expected = json!({"issues": "write", "metadata": "read"});
    let cases = [
        ("start", "", Some("POST /repos/org/item/issues/7/comments")),
        (
            "finish",
            "",
            Some("PATCH /repos/org/item/issues/comments/19"),
        ),
        ("wrong-grant", "permissions do not match", None),
        ("wrong-app", "wrong App identity", None),
    ];
    let mut mints = cases.into_iter().map(|(token, _, _)| token);
    let mut comments = vec![];
    let (api, requests) = serve(usize::MAX, move |req| {
        match req.line.trim_end_matches(" HTTP/1.1") {
            "POST /app/installations/123/access_tokens" => {
                let token = mints.next().unwrap();
                let issues = if token == "wrong-grant" {
                    "read"
                } else {
                    "write"
                };
                (
                    201,
                    json!({"token": token, "permissions": {"issues": issues, "metadata": "read"}})
                        .to_string(),
                )
            }
            "GET /apps/example" if req.authorization == "Bearer wrong-app" => {
                (200, json!({"id": 77}).to_string())
            }
            "GET /repos/org/item/issues/7/comments?per_page=100&page=1" => {
                (200, json!(comments).to_string())
            }
            "POST /repos/org/item/issues/7/comments" => {
                comments.push(
                    json!({"id": 19, "body": req.body["body"], "user": {"id": 7},
                    "performed_via_github_app": {"id": 42}}),
                );
                (201, json!({"id": 19}).to_string())
            }
            "PATCH /repos/org/item/issues/comments/19" => (200, json!({"id": 19}).to_string()),
            _ => reply(req, &Value::Null, &repos(&["item"])),
        }
    });
    for (token, error, write_path) in cases {
        let output = tempfile::NamedTempFile::new().unwrap();
        let command = || {
            let mut command = Command::new(BIN);
            command
                .env("GITHUB_API_URL", &api)
                .env("APPLY_ROLE_BINDINGS", bindings("status"));
            command
        };
        result(
            command()
                .args(["app-token", "status", "--item-repo", "org/item"])
                .env("APP_PRIVATE_KEY", &key)
                .env("GITHUB_OUTPUT", output.path())
                .output()
                .unwrap(),
            "",
        );
        let output = std::fs::read_to_string(output.path()).unwrap();
        let output: BTreeMap<_, _> = output
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        assert_eq!(output["token"], token);
        result(
            command()
                .arg("status")
                .env("REPO", "org/item")
                .env("ITEM", "7")
                .env("GITHUB_RUN_ID", "100")
                .env("TEXT", token)
                .env("STATUS_TOKEN", output["token"])
                .env("STATUS_APP_GRANT", output["grant"])
                .output()
                .unwrap(),
            error,
        );
        let requests: Vec<_> = requests.try_iter().collect();
        assert_eq!(
            requests[1].body,
            json!({"repositories": ["item"], "permissions": expected})
        );
        let writes: Vec<_> = requests
            .iter()
            .skip(2)
            .filter(|r| !r.line.starts_with("POST /graphql ") && !r.line.starts_with("GET "))
            .collect();
        assert_eq!(writes.len(), usize::from(write_path.is_some()));
        if let Some(path) = write_path {
            assert_eq!(writes[0].line, format!("{path} HTTP/1.1"));
            assert_eq!(writes[0].authorization, format!("Bearer {token}"));
            assert!(writes[0].body["body"].as_str().unwrap().starts_with(token));
        }
    }
}

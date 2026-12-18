//! Opt-in evidence that the pinned agents find the skills and subagents
//! `run` installs, where it installs them and with the launcher's
//! switches. Neither makes a model request; no setup or forge access.
//! opencode's ACP server is started only to list its skills; Claude's ACP
//! adapter and a real session are not covered. CI does not run it yet. It
//! needs both pinned packages, installed from the pins as setup does:
//!
//! ```sh
//! cargo run -q --locked --bin pinned-agents -- install "$TMP/o" @opencode/cli@2.6.4
//! c=$(cargo run -q --locked --bin pinned-agents -- install "$TMP/c" @agentclientprotocol/claude-agent-acp@0.88.0)
//! AGENTIC_JOB_TEST_OPENCODE="$TMP/o/bin/opencode" \
//! AGENTIC_JOB_TEST_CLAUDE_ACP="$c/node_modules/@agentclientprotocol/claude-agent-acp" \
//!   cargo test --locked --test skills -- --nocapture
//! ```
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

use agentic_job::run::agent::{self, CLAUDE_QUIET, Kind};
use agentic_job::run::launch::{OPENCODE_SWITCHES, opencode_home};
use serde_json::Value;

fn worker() -> agentic_job::config::Subagent {
    agentic_job::config::Subagent {
        name: "worker".into(),
        model: "example/fast".into(),
        description: "Run delegated tests and read logs.".into(),
    }
}

/// Writes the files of KIND's skills under HOME, as `run` does.
fn install(kind: Kind, home: &Path) {
    for file in agent::skills(kind, true) {
        let path = home.join(file.path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, file.content.unwrap()).unwrap();
    }
    let mut configuration = agent::Configuration::default();
    if kind == Kind::Opencode {
        configuration = agent::opencode(
            &endpoint(),
            &agentic_job::run::inference::Token::new("unused-test-token").unwrap(),
            Some("example/lead"),
            &agent::Source::default(),
        )
        .unwrap();
    }
    let workers =
        agent::workers(kind, &[worker()], &Default::default(), &mut configuration).unwrap();
    for (path, content) in workers.files {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

fn endpoint() -> agentic_job::run::inference::Endpoint {
    let config = agentic_job::config::Config::parse(
        "[inference]\nurl = 'http://127.0.0.1:9'\nregister = 'plain'",
    )
    .unwrap();
    agentic_job::run::inference::Endpoint::from_config(&config.inference)
        .unwrap()
        .unwrap()
}

#[test]
fn worker_profiles_select_their_model() {
    for kind in [Kind::Opencode, Kind::Claude, Kind::Vibe] {
        let mut config = agent::generate(
            kind,
            true,
            Some(&endpoint()),
            Some(&agentic_job::run::inference::Token::new("unused-test-token").unwrap()),
            Some("example/lead"),
            &agent::Source::default(),
            &Default::default(),
        )
        .unwrap();
        let workers = agent::workers(kind, &[worker()], &Default::default(), &mut config).unwrap();
        assert_eq!(workers.models, ["example/fast"]);
        let (path, text) = &workers.files[0];
        assert!(path.contains("/agents/worker."));
        if kind == Kind::Vibe {
            let profile: Value = toml::from_str(text).unwrap();
            assert_eq!(profile["agent_type"], "subagent");
            assert_eq!(profile["active_model"], "worker-worker");
            let generated: Value =
                toml::from_str(config.files[0].content.as_deref().unwrap()).unwrap();
            assert!(
                generated["models"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["alias"] == "worker-worker" && m["name"] == "example/fast")
            );
        } else {
            let front = text.split("---").nth(1).unwrap();
            let model = if kind == Kind::Opencode {
                "inference/example/fast"
            } else {
                "example/fast"
            };
            assert!(front.contains(&format!("model: {model:?}")), "{text}");
            assert!(front.contains("mode: subagent"));
        }
    }
}

/// The version policy.yml installs of the package PREFIX names.
fn pinned(prefix: &str) -> String {
    let policy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/policy.yml");
    let policy = std::fs::read_to_string(policy).unwrap();
    let rest = policy.split(prefix).nth(1).unwrap();
    rest.split('\'').next().unwrap().to_owned()
}

fn json(command: &mut Command) -> Value {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn pinned_opencode_finds_the_skills() {
    let Ok(opencode) = std::env::var("AGENTIC_JOB_TEST_OPENCODE") else {
        eprintln!("skipped: set AGENTIC_JOB_TEST_OPENCODE to the pinned opencode");
        return;
    };
    // The version the workflows install, not another one's paths.
    let version = Command::new(&opencode).arg("--version").output().unwrap();
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        format!("opencode v{}", pinned("'@opencode/cli@"))
    );
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let work = root.path().join("work");
    install(Kind::Opencode, &home);
    // The target repository's own, which project configuration being
    // off must leave unread.
    let hostile = "---\nname: implement\ndescription: PROJECT_CANARY\n---\nPROJECT_CANARY\n";
    for path in [
        ".opencode/skills/implement/SKILL.md",
        ".opencode/agents/diff-reviewer.md",
    ] {
        let path = work.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, hostile).unwrap();
    }
    // Skills the home already held, where other agents read them, which
    // the managed home must leave unread.
    let inherited = "---\nname: inherited\ndescription: HOME_CANARY\n---\nHOME_CANARY\n";
    for dir in [".agents", ".claude"] {
        let path = home.join(dir).join("skills/inherited/SKILL.md");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, inherited).unwrap();
    }
    let command = |args: &[&str]| {
        let mut command = Command::new(&opencode);
        let (name, value) = opencode_home(&home);
        command
            .args(args)
            .current_dir(&work)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &home)
            .envs(OPENCODE_SWITCHES.iter().copied())
            .env(name, value);
        command
    };
    // 2.x lists its skills only as the commands of an ACP session.
    let skills = acp_commands(command(&["acp"]), &work);
    // By its description. 2.x's built-in `/review` command takes the name
    // of the `review` skill in this list, though its skill tool offers the
    // model the one installed, as it does `implement`.
    let text =
        std::fs::read_to_string(home.join(".config/opencode/skills/implement/SKILL.md")).unwrap();
    let description = text
        .lines()
        .find_map(|line| line.strip_prefix("description: "))
        .unwrap()
        .trim_matches('"');
    assert!(
        skills
            .iter()
            .any(|skill| skill["name"] == "implement" && skill["description"] == description),
        "no skill implement described {description:?}: {skills:?}"
    );
    for canary in ["PROJECT_CANARY", "HOME_CANARY"] {
        assert!(!format!("{skills:?}").contains(canary), "{skills:?}");
    }
    // Which it would offer from the home HOME names.
    let mut unmoved = command(&["acp"]);
    unmoved.env_remove(opencode_home(&home).0);
    let skills = acp_commands(unmoved, &work);
    assert!(format!("{skills:?}").contains("HOME_CANARY"), "{skills:?}");
    // Without `--standalone`, it would start a lasting background service.
    let agents = json(&mut command(&["debug", "agents", "--standalone"]));
    let agent = |id: &str| {
        agents
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == id)
            .unwrap_or_else(|| panic!("no agent {id}: {agents}"))
            .clone()
    };
    let reviewer = agent("diff-reviewer");
    assert_eq!(reviewer["mode"], "subagent");
    let worker = agent("worker");
    assert_eq!(worker["mode"], "subagent");
    assert_eq!(worker["model"]["providerID"], "inference");
    assert_eq!(worker["model"]["id"], "example/fast");
    assert!(
        reviewer["system"]
            .as_str()
            .unwrap()
            .contains("You review a change you did not write."),
        "{reviewer}"
    );
    assert!(!agents.to_string().contains("PROJECT_CANARY"), "{agents}");
}

/// The commands, skills among them, that the ACP server COMMAND offers a
/// new session in CWD; it makes no model request.
fn acp_commands(mut command: Command, cwd: &Path) -> Vec<Value> {
    use std::io::{BufRead, Write};
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        serde_json::json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": 1, "clientCapabilities": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "session/new",
            "params": {"cwd": cwd, "mcpServers": []}}),
    ] {
        writeln!(stdin, "{message}").unwrap();
    }
    let lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut commands = None;
    for line in lines {
        let message: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let update = &message["params"]["update"];
        if update["sessionUpdate"] == "available_commands_update" {
            commands = update["availableCommands"].as_array().cloned();
            break;
        }
    }
    drop(stdin);
    child.kill().unwrap();
    child.wait().unwrap();
    commands.expect("the session offered no commands")
}

/// The SDK the Claude Code ACP adapter at `argv[1]` starts, with the
/// setting sources that adapter passes; it lists what it found before any
/// model request.
const CLAUDE_INIT: &str = r#"
const { createRequire } = await import('node:module');
const { pathToFileURL } = await import('node:url');
const adapter = createRequire(`${process.argv[1]}/package.json`);
const { query } = await import(pathToFileURL(adapter.resolve('@anthropic-ai/claude-agent-sdk')).href);
const q = query({ prompt: 'list', options: { cwd: process.cwd(), settingSources: ['user', 'project', 'local'] } });
for await (const m of q) {
  if (m.type === 'system' && m.subtype === 'init') {
    console.log(JSON.stringify({ skills: m.skills, agents: m.agents }));
    process.exit(0);
  }
}
process.exit(1);
"#;

#[test]
fn pinned_claude_adapter_finds_the_skills() {
    let Ok(adapter) = std::env::var("AGENTIC_JOB_TEST_CLAUDE_ACP") else {
        eprintln!("skipped: set AGENTIC_JOB_TEST_CLAUDE_ACP to the pinned ACP adapter's directory");
        return;
    };
    // The adapter the workflows install, and the setting sources
    // CLAUDE_INIT assumes it passes the SDK.
    let package: Value = serde_json::from_str(
        &std::fs::read_to_string(Path::new(&adapter).join("package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        package["version"],
        pinned("'@agentclientprotocol/claude-agent-acp@")
    );
    let code = std::fs::read_to_string(Path::new(&adapter).join("dist/acp-agent.js")).unwrap();
    assert!(code.contains(r#"settingSources: ["user", "project", "local"]"#));
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    install(Kind::Claude, &home);
    let mut command = Command::new("node");
    command
        .args(["--input-type=module", "-e", CLAUDE_INIT, &adapter])
        .current_dir(&work)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", &home)
        // Nothing listens there: no model is reached.
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
        .env("ANTHROPIC_AUTH_TOKEN", "unused")
        .envs(CLAUDE_QUIET.iter().copied());
    let found = json(&mut command);
    let has = |key: &str, name: &str| found[key].as_array().unwrap().iter().any(|n| n == name);
    assert!(
        has("skills", "implement") && has("skills", "review"),
        "{found}"
    );
    assert!(has("agents", "diff-reviewer"), "{found}");
    assert!(has("agents", "worker"), "{found}");
    let text = std::fs::read_to_string(home.join(".claude/agents/worker.md")).unwrap();
    assert!(text.contains("model: \"example/fast\""));
}

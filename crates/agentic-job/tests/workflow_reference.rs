//! docs/workflow-reference.md, generated from the reusable workflow's
//! `workflow_call` declarations so the page cannot drift from them.
//! `just workflow-reference` writes it again.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use regex::Regex;
use yaml_rust2::{Yaml, YamlLoader};

const WORKFLOW: &str = ".github/workflows/agentic-job.yml";
const REFERENCE: &str = "docs/workflow-reference.md";
const BLESS_VAR: &str = "AGENTIC_JOB_BLESS_WORKFLOW_REFERENCE";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `text` as inline code; a value with a backtick would need longer fences.
fn code(text: &str) -> String {
    assert!(!text.contains('`'), "no backtick support in {text:?}");
    if text.is_empty() {
        "`\"\"`".into()
    } else {
        format!("`{text}`")
    }
}

/// A description as one table cell.
fn cell(value: &Yaml) -> String {
    value
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

fn scalar(value: &Yaml) -> String {
    match value {
        Yaml::String(text) | Yaml::Real(text) => text.clone(),
        Yaml::Integer(number) => number.to_string(),
        Yaml::Boolean(flag) => flag.to_string(),
        other => panic!("unsupported scalar {other:?}"),
    }
}

/// What a caller that leaves the input out gets: its default, or the
/// value GitHub passes for an unset input of its type.
fn default(input: &Yaml) -> String {
    if input["required"].as_bool() == Some(true) {
        return "required".into();
    }
    if !input["default"].is_badvalue() {
        return code(&scalar(&input["default"]));
    }
    let unset = match input["type"].as_str() {
        Some("boolean") => "false",
        Some("number") => "0",
        _ => "",
    };
    format!("unset, {}", code(unset))
}

/// The jobs an output's value reads, or the call's inputs if none.
fn source(value: &Yaml) -> String {
    let value = value.as_str().unwrap_or("");
    let jobs: BTreeSet<_> = Regex::new(r"\bjobs\.([\w-]+)\.")
        .unwrap()
        .captures_iter(value)
        .map(|found| code(&found[1]))
        .collect();
    if jobs.is_empty() {
        "the inputs".into()
    } else {
        jobs.into_iter().collect::<Vec<_>>().join(", ")
    }
}

fn entries(map: &Yaml) -> impl Iterator<Item = (&str, &Yaml)> {
    map.as_hash()
        .unwrap_or_else(|| panic!("a workflow_call section is not a map: {map:?}"))
        .iter()
        .map(|(name, value)| (name.as_str().unwrap(), value))
}

fn render(workflow: &str) -> String {
    let doc = &YamlLoader::load_from_str(workflow).unwrap()[0];
    let call = &doc["on"]["workflow_call"];
    assert!(!call.is_badvalue(), "no on.workflow_call in the workflow");
    let mut page = String::new();
    page.push_str(&format!(
        "# Reusable workflow reference\n\n\
         Generated from [agentic-job.yml](../{WORKFLOW}) by `just workflow-reference`:\n\
         change the workflow's declarations, not this page.\n\
         [Stable interfaces](stable-interfaces.md#the-reusable-workflow) says\n\
         which names are stable, and [the guide](workflow.md) how they combine.\n\n\
         ## Inputs\n\n\
         An input left out gets the default below. An optional input with none\n\
         is unset, which GitHub passes as `\"\"`, `false` or `0` by its type.\n\n\
         | Input | Type | Default | Description |\n| --- | --- | --- | --- |\n"
    ));
    for (name, input) in entries(&call["inputs"]) {
        let kind = input["type"].as_str().unwrap_or("string");
        writeln!(
            page,
            "| `{name}` | {kind} | {} | {} |",
            default(input),
            cell(&input["description"])
        )
        .unwrap();
    }
    page.push_str(
        "\n## Secrets\n\n\
         Each is passed by name, never with `inherit`; an optional secret left out is empty.\n\n\
         | Secret | Required | Description |\n| --- | --- | --- |\n",
    );
    for (name, secret) in entries(&call["secrets"]) {
        let required = secret["required"].as_bool() == Some(true);
        writeln!(
            page,
            "| `{name}` | {} | {} |",
            if required { "yes" } else { "no" },
            cell(&secret["description"])
        )
        .unwrap();
    }
    page.push_str(
        "\n## Outputs\n\n\
         Outputs resolve when the jobs they come from end. One is empty when\n\
         its job was skipped, for example by a refused event or a check\n\
         refusal, or did not set it.\n\n\
         | Output | From | Description |\n| --- | --- | --- |\n",
    );
    for (name, output) in entries(&call["outputs"]) {
        writeln!(
            page,
            "| `{name}` | {} | {} |",
            source(&output["value"]),
            cell(&output["description"])
        )
        .unwrap();
    }
    page.push_str(
        "\n## Shared bounds in `policy.yml`\n\n\
         When composing [the individual workflows](workflow.md#the-pieces-and-an-agent-job-of-your-own),\n\
         `policy.yml` accepts `shared-bounds: OWNER/REPO@COMMIT:PATH.toml` (empty by\n\
         default) for a public file at a pinned commit. With it, `allow` is an\n\
         optional tightening file in the trusted caller checkout, not standalone\n\
         bounds. Use `max-outputs: max` to take the effective ceiling for code\n\
         review events; advisory and dispatched reviews keep their existing\n\
         fixed counts. See the\n\
         [minimal review wrapper example](bounds-reference.md#use-shared-bounds-in-a-review-wrapper).\n",
    );
    page
}

#[test]
fn the_reference_matches_the_workflow() {
    let root = root();
    let generated = render(&std::fs::read_to_string(root.join(WORKFLOW)).unwrap());
    let path = root.join(REFERENCE);
    if std::env::var_os(BLESS_VAR).is_some() {
        std::fs::write(&path, &generated).unwrap();
        return;
    }
    let written = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        written == generated,
        "{REFERENCE} differs from {WORKFLOW}'s declarations: run `just workflow-reference`"
    );
}

#[test]
fn every_declaration_gets_a_row_with_its_empty_case() {
    let workflow = r#"
on:
  workflow_call:
    inputs:
      id: {type: string, required: true, description: "The item"}
      base: {type: string, default: main}
      prefix: {type: string, default: ""}
      runner: {type: string, default: '"ubuntu-26.04"'}
      review: {type: boolean, default: false}
      minutes: {type: number, default: 360}
      note: {type: string, description: "a | b"}
      flag: {type: boolean}
      count: {type: number}
    secrets:
      TOKEN: {description: "Write token", required: false}
      KEY: {required: true}
    outputs:
      exit: {description: "Exit", value: "${{ jobs.agent.outputs.exit }}"}
      trigger:
        description: "Decision"
        value: "${{ inputs.event && (jobs.policy.outputs.a == 'true' && 'x' || 'y') || '' }}"
      echo: {value: "${{ inputs.id }}"}
"#;
    let page = render(workflow);
    for row in [
        "| `id` | string | required | The item |",
        "| `base` | string | `main` |  |",
        "| `prefix` | string | `\"\"` |  |",
        "| `runner` | string | `\"ubuntu-26.04\"` |  |",
        "| `review` | boolean | `false` |  |",
        "| `minutes` | number | `360` |  |",
        "| `note` | string | unset, `\"\"` | a \\| b |",
        "| `flag` | boolean | unset, `false` |  |",
        "| `count` | number | unset, `0` |  |",
        "| `TOKEN` | no | Write token |",
        "| `KEY` | yes |  |",
        "| `exit` | `agent` | Exit |",
        "| `trigger` | `policy` | Decision |",
        "| `echo` | the inputs |  |",
    ] {
        assert!(
            page.lines().any(|line| line == row),
            "no row {row}:\n{page}"
        );
    }
}

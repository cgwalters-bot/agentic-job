//! Check the binary's failure kinds against provider classes and the docs.
//! The workflow tests exercise the shell allowlists by running the steps.

use agentic_job::run::summary::{FAILURE_KINDS, STARTUP_FAILURE_KINDS};
use agentic_job::session::provider::Class;

fn read(file: &str) -> String {
    let path = format!("{}/../../{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn documented_kinds_include_provider_classes() {
    let all: Vec<&str> = FAILURE_KINDS
        .iter()
        .copied()
        .chain(STARTUP_FAILURE_KINDS)
        .collect();
    for class in Class::ALL {
        if let Some(kind) = class.kind() {
            assert!(FAILURE_KINDS.contains(&kind), "{kind}");
        }
    }
    // The documented list, in the same words.
    for file in ["docs/workflow.md", "docs/stable-interfaces.md"] {
        let documented = read(file);
        for kind in &all {
            assert!(
                documented.contains(&format!("`{kind}`")),
                "{file} does not name `{kind}`"
            );
        }
    }
}

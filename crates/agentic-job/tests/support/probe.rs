use std::process::Command;

const REQUIRE_PROBES: &str = "AGENTIC_JOB_TEST_REQUIRE_GUARDED_PROBES";

/// Check the tool and its host prerequisites under the test's own uid.
pub fn available(command: &mut Command, prerequisite: &str) -> bool {
    let error = match command.output() {
        Ok(output) if output.status.success() => return true,
        Ok(output) => format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => error.to_string(),
    };
    assert!(
        std::env::var_os(REQUIRE_PROBES).as_deref() != Some("1".as_ref()),
        "required probe unavailable: {prerequisite}; {command:?}: {error}"
    );
    eprintln!("skipping probe: {prerequisite}; {command:?}: {error}");
    false
}

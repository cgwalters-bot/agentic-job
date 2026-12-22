use std::process::Command;

#[test]
fn help_exits_successfully() {
    for args in [&["--help"][..], &["install", "--help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_pinned-agents"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
}
